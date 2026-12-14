//! Memory-bounded verification of signed zones.
//!
//! Pipeline: parallel line parse → external canonical sort (same machinery
//! as the signer, honouring `--memory-limit`) → streaming checks:
//!
//! * every RRSIG verifies, and every authoritative RRset is signed;
//!   glue / occluded data and delegation NS are unsigned;
//! * NSEC: each name's bitmap is exact and `next` links form the full chain;
//! * NSEC3: the set of NSEC3 records equals the set derived from the zone
//!   (names + empty non-terminals, opt-out aware), bitmaps are exact, and the
//!   hash chain is complete and wraps;
//! * ZONEMD digests (RFC 8976 SIMPLE) match when present.
//!
//! The expectations are re-derived here, not shared with the signer.

mod check;
mod sigs;
mod store;
mod text;

pub use sigs::{verify_sig, DnskeyInfo};

use crate::mem::MemoryBudget;
use crate::name::encode_sort_key;
use crate::sort::{merge_runs_bounded, SortArena};
use anyhow::{bail, Context, Result};
use std::path::Path;

/// Local consistency requires a valid signature on each authoritative RRset.
/// Publication additionally requires coverage by every published algorithm.
/// In either mode an anchor must authenticate the DNSKEY RRset itself.
#[derive(Clone, Copy, Debug)]
pub struct VerifyPolicy<'a> {
    pub now: u32,
    pub publication: bool,
    pub trust_anchor: Option<&'a Path>,
    pub allow_nonstandard_denial_ttl: bool,
    pub direct_io: bool,
}

pub fn verify_signed_zone(
    zone: &str,
    input: &Path,
    memory_limit: usize,
    tmp_dir: &Path,
    threads: usize,
) -> Result<()> {
    verify_with_policy(
        zone,
        input,
        memory_limit,
        tmp_dir,
        threads,
        VerifyPolicy {
            now: time::OffsetDateTime::now_utc().unix_timestamp() as u32,
            publication: false,
            trust_anchor: None,
            allow_nonstandard_denial_ttl: false,
            direct_io: false,
        },
    )
}

pub fn verify_with_policy(
    zone: &str,
    input: &Path,
    memory_limit: usize,
    tmp_dir: &Path,
    threads: usize,
    policy: VerifyPolicy<'_>,
) -> Result<()> {
    let mut zone = zone.to_ascii_lowercase();
    if !zone.ends_with('.') {
        zone.push('.');
    }
    encode_sort_key(&zone, &zone).context("invalid zone name")?;
    let budget = MemoryBudget::new(memory_limit);
    if policy.direct_io {
        // Small inputs may never spill. Still reject a filesystem that
        // cannot honour the requested mode, before parsing the zone.
        let _buffer = budget.reserve(crate::mem::SPILL_BUFFER_BYTES)?;
        let probe = tempfile::NamedTempFile::new_in(tmp_dir)?;
        drop(crate::mem::SpillWriter::create(probe.path(), true)?);
        drop(crate::mem::SpillReader::open(probe.path(), true)?);
    }
    // The CLI configures the global Rayon pool. Limit concurrent parse and
    // crypto jobs independently for library callers and small memory limits.
    let workers = threads.min(budget.usable() / (2 << 20)).max(1);
    let _worker_scratch = budget.reserve(workers * (128 << 10))?;

    // Stage 1: parse every RR (keeping DNSSEC records) into the external sort.
    let mut arena = SortArena::new(&budget, tmp_dir.to_path_buf(), policy.direct_io);
    let census = text::load(input, &zone, &mut arena, &budget, workers)?;
    let merged = merge_runs_bounded(arena.finish()?, &budget, policy.direct_io)?;

    // Stage 2: stream owner blocks in canonical order through the checks.
    let mut checker = check::Checker::new(&zone, &census, &budget, tmp_dir, workers, policy)?;
    checker.run(merged)?;
    eprintln!(
        "verify details: {}{} records={} {}",
        if policy.trust_anchor.is_some() {
            "offline trust anchor"
        } else {
            "local consistency (unanchored)"
        },
        if policy.publication {
            ", publication coverage"
        } else {
            ""
        },
        census.records,
        checker.summary()
    );
    if checker.report.count > 0 {
        bail!("verify failed: {} problem(s)", checker.report.count);
    }
    Ok(())
}
