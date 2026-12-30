//! Memory-bounded zone and DNSSEC check (`checkzone`).
//!
//! Unsigned zones are checked for RFC structure. Any DNSSEC material requires
//! a fully valid signed zone, using the independent verify checker.

mod join;
mod zone;

use crate::mem::MemoryBudget;
use crate::name::encode_sort_key;
use crate::progress::Progress;
use crate::rr::types;
use crate::sort::{merge_runs_bounded, SortArena, SortFinish, SpillEvent};
use crate::verify::{Census, CheckStats, Checker, Report, VerifyPolicy};
use crate::zonefile::{ParsedRecord, ZoneReader, ZoneReaderConfig};
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::{Arc, Mutex};
use zone::ZoneCheck;

/// Outcome of a `checkzone` run. Validation failures are counted, not thrown,
/// so `--stats` can still print after a failed check.
#[derive(Debug)]
pub struct CheckzoneResult {
    pub stats: CheckzoneStats,
    pub errors: u64,
    pub warnings: u64,
}

#[derive(Debug, Clone)]
pub struct CheckzoneStats {
    pub mode: &'static str,
    pub records: u64,
    pub owners: u64,
    pub rrsets: u64,
    pub wildcards: u64,
    pub cname: u64,
    pub dname: u64,
    pub glue_owners: u64,
    pub soa_serial: Option<u32>,
    pub soa_ttl: Option<u32>,
    pub soa_minimum: Option<u32>,
    pub delegations: u64,
    pub secure_delegations: u64,
    pub insecure_delegations: u64,
    pub dnskeys: u64,
    pub dnskey_algs: Vec<u8>,
    pub ksks: u64,
    pub zsks: u64,
    pub rrsigs: u64,
    pub nsec: u64,
    pub nsec3: u64,
    pub nsec3_iterations: Option<u16>,
    pub nsec3_salt: bool,
    pub zonemd: bool,
    pub cds: bool,
    pub cdnskey: bool,
    pub denial: String,
    pub verify: Option<CheckStats>,
}

impl CheckzoneStats {
    pub fn signed_delegations_pct(&self) -> f64 {
        if self.delegations == 0 {
            0.0
        } else {
            100.0 * self.secure_delegations as f64 / self.delegations as f64
        }
    }
}

pub struct CheckzoneConfig<'a> {
    pub zone: &'a str,
    pub input: &'a Path,
    pub memory_limit: usize,
    pub tmp_dir: &'a Path,
    pub threads: usize,
    pub policy: VerifyPolicy<'a>,
    pub progress: Progress,
}

pub fn check_zone(mut cfg: CheckzoneConfig<'_>) -> Result<CheckzoneResult> {
    let mut zone = cfg.zone.to_ascii_lowercase();
    if !zone.ends_with('.') {
        zone.push('.');
    }
    encode_sort_key(&zone, &zone).context("invalid zone name")?;

    let budget = MemoryBudget::new(cfg.memory_limit);
    if cfg.policy.direct_io {
        let _buffer = budget.reserve(crate::mem::SPILL_BUFFER_BYTES)?;
        let probe = tempfile::NamedTempFile::new_in(cfg.tmp_dir)?;
        drop(crate::mem::SpillWriter::create(probe.path(), true)?);
        drop(crate::mem::SpillReader::open(probe.path(), true)?);
    }
    let workers = cfg.threads.min(budget.usable() / (2 << 20)).max(1);
    let _worker_scratch = budget.reserve(workers * (128 << 10))?;

    cfg.progress.phase("parse");
    let reader = ZoneReader::new(ZoneReaderConfig {
        apex: zone.clone(),
        chunk_size: budget.parse_chunk_size(),
        threads: cfg.threads,
        keep_dnssec: true,
    });
    let progress = Arc::new(Mutex::new(cfg.progress));
    let (records_parsed, parts) = {
        let progress_cb = Arc::clone(&progress);
        reader.parse_to_sort(
            cfg.input,
            &budget,
            cfg.tmp_dir.to_path_buf(),
            cfg.policy.direct_io,
            Arc::new(|_: SpillEvent| {}),
            &move |done, total| {
                progress_cb
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .tick_bytes(done, total, "bytes");
            },
        )?
    };
    let mut progress = Arc::try_unwrap(progress)
        .map_err(|_| anyhow::anyhow!("progress still shared after parse"))?
        .into_inner()
        .map_err(|_| anyhow::anyhow!("progress mutex poisoned"))?;
    progress.done_phase(&format!("{records_parsed} records parsed"));

    progress.phase("sort");
    let finish = match parts {
        crate::zonefile::ParseSortParts::Single(arena) => arena.finish()?,
        crate::zonefile::ParseSortParts::Sharded {
            paths,
            owner_estimate,
        } => SortFinish::Runs {
            paths,
            owner_estimate,
        },
    };
    let owner_total = finish.owner_estimate();
    let merged = merge_runs_bounded(finish, &budget, cfg.policy.direct_io)?;
    progress.done_phase(&format!("sorted runs ready (~{owner_total} owners)"));

    progress.phase("zone");
    let mut report = Report::with_prefix("checkzone");
    let mut zone_check = ZoneCheck::new(&zone, cfg.tmp_dir, &budget, cfg.policy.direct_io)?;
    let mut census = Census::default();
    let replay_dir = cfg.tmp_dir.join("replay");
    std::fs::create_dir_all(&replay_dir)?;
    let mut replay = SortArena::new(&budget, replay_dir, cfg.policy.direct_io);
    let mut owners = 0u64;
    for block in merged {
        let block = block?;
        owners += 1;
        census.records += block.records.len() as u64;
        for r in &block.records {
            match r.rtype {
                types::T_NSEC => census.nsec += 1,
                types::T_NSEC3 => {
                    census.nsec3 += 1;
                    census.has_opt_out |= r.rdata.get(1) == Some(&1);
                }
                _ => {}
            }
            replay.push_record(ParsedRecord {
                owner: block.owner.clone(),
                key: block.key.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: r.rdata.clone(),
                strip: false,
            })?;
        }
        zone_check.observe(&block, &mut report)?;
        progress.tick_frac(owners, owner_total.max(owners), "owners", "");
    }
    progress.done_phase(&format!("{owners} owners checked"));

    progress.phase("joins");
    zone_check.finish_joins(&mut report)?;
    progress.done_phase("glue and alias joins");

    let signed = zone_check.stats.signed();
    let mut verify_stats = None;
    if signed {
        progress.phase("signatures");
        let replay_finish = replay.finish()?;
        let replay_merged = merge_runs_bounded(replay_finish, &budget, cfg.policy.direct_io)?;
        let mut checker = Checker::new(&zone, &census, &budget, cfg.tmp_dir, workers, cfg.policy)?;
        checker.report = Report::with_prefix("checkzone");
        let mut seen = 0u64;
        for block in replay_merged {
            checker.ingest(block?)?;
            seen += 1;
            progress.tick_frac(seen, owner_total.max(seen), "owners", "dnssec");
        }
        if seen == 0 {
            report.error("no records in input");
        } else {
            checker.ingest_finish()?;
        }
        report.count += checker.report.count;
        report.warnings += checker.report.warnings;
        verify_stats = Some(checker.stats);
        progress.done_phase("signatures and denial chain");
    }

    progress.phase("finish");
    progress.done_phase("check complete");

    let z = zone_check.stats;
    let denial = if !signed {
        "none".into()
    } else if census.nsec > 0 && census.nsec3 > 0 {
        "mixed".into()
    } else if census.nsec3 > 0 && census.has_opt_out {
        "nsec3-opt-out".into()
    } else if census.nsec3 > 0 {
        "nsec3".into()
    } else if census.nsec > 0 {
        "nsec".into()
    } else {
        "none".into()
    };

    Ok(CheckzoneResult {
        errors: report.count,
        warnings: report.warnings,
        stats: CheckzoneStats {
            mode: if signed { "signed" } else { "unsigned" },
            records: census.records,
            owners,
            rrsets: z.rrsets,
            wildcards: z.wildcards,
            cname: z.cname,
            dname: z.dname,
            glue_owners: z.glue_owners,
            soa_serial: z.soa_serial,
            soa_ttl: z.soa_ttl,
            soa_minimum: z.soa_minimum,
            delegations: z.delegations,
            secure_delegations: z.secure_delegations,
            insecure_delegations: z.insecure_delegations,
            dnskeys: z.dnskeys,
            dnskey_algs: z.dnskey_algs,
            ksks: z.ksks,
            zsks: z.zsks,
            rrsigs: z.rrsigs,
            nsec: census.nsec,
            nsec3: census.nsec3,
            nsec3_iterations: z.nsec3_iterations,
            nsec3_salt: z.nsec3_salt,
            zonemd: z.zonemd,
            cds: z.cds,
            cdnskey: z.cdnskey,
            denial,
            verify: verify_stats,
        },
    })
}
