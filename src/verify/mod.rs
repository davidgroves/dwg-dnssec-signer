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

pub(crate) mod check;
mod sigs;
mod store;
pub(crate) mod text;

pub(crate) use check::check_time;
pub use check::{CheckStats, Checker, ExpiryStats, Report, SigExpiry};
pub(crate) use sigs::parse_rrsig_rdata;
pub use sigs::{verify_sig, DnskeyInfo};
pub use text::Census;

use crate::mem::MemoryBudget;
use crate::name::encode_sort_key;
use crate::sort::{merge_runs_bounded, SortArena};
use anyhow::{bail, Context, Result};
use std::path::Path;

use crate::crypto::SignCoverage;

/// Per-RRset algorithm coverage required during verify.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AlgorithmCoverage {
    /// Any one valid RRSIG suffices (default local consistency).
    #[default]
    Any,
    /// Every apex DNSKEY algorithm must cover each authoritative RRset.
    AllPublished,
    /// draft-ietf-dnsop-multi-alg-rules: UNIVERSAL-only when selective rules apply.
    MultiAlgRules,
}

impl AlgorithmCoverage {
    pub fn from_flags(publication: bool, multi_alg_rules: bool) -> Self {
        match (publication, multi_alg_rules) {
            (true, _) => Self::AllPublished,
            (_, true) => Self::MultiAlgRules,
            _ => Self::Any,
        }
    }

    pub fn from_sign_coverage(coverage: SignCoverage) -> Self {
        match coverage {
            SignCoverage::All => Self::AllPublished,
            SignCoverage::MultiAlgRules => Self::MultiAlgRules,
        }
    }
}

/// Local consistency requires a valid signature on each authoritative RRset.
/// Optional algorithm coverage tightens that to every published algorithm or
/// multi-alg-rules. An anchor authenticates the DNSKEY RRset when provided.
#[derive(Clone, Copy, Debug)]
pub struct VerifyPolicy<'a> {
    pub now: u32,
    pub algorithm_coverage: AlgorithmCoverage,
    pub trust_anchor: Option<&'a Path>,
    pub allow_nonstandard_denial_ttl: bool,
    pub direct_io: bool,
    /// Fail if any currently valid RRSIG has less than this remaining lifetime.
    pub expire_in: Option<u32>,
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
            algorithm_coverage: AlgorithmCoverage::Any,
            trust_anchor: None,
            allow_nonstandard_denial_ttl: false,
            direct_io: false,
            expire_in: None,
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
        match policy.algorithm_coverage {
            AlgorithmCoverage::Any => "",
            AlgorithmCoverage::AllPublished => ", publication coverage",
            AlgorithmCoverage::MultiAlgRules => ", multi-alg-rules coverage",
        },
        census.records,
        checker.summary()
    );
    if checker.report.count > 0 {
        bail!("verify failed: {} problem(s)", checker.report.count);
    }
    Ok(())
}
