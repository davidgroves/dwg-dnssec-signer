use crate::checkzone::{check_zone, CheckzoneConfig};
use crate::cli::{resolve_memory_limit, workdir::check_scratch_paths, CheckzoneArgs, WorkDir};
use crate::mem::RssWatchdog;
use crate::progress::{Progress, ProgressMode};
use crate::sign::pipeline::parse_time_arg;
use crate::verify::{AlgorithmCoverage, VerifyPolicy};
use anyhow::{bail, Context, Result};
use std::time::Instant;

pub fn run(args: CheckzoneArgs) -> Result<()> {
    let mut tune = crate::tune::snapshot();
    tune.verify_max_errors = args.max_errors;
    tune.verify_max_line = args.max_line;
    tune.max_zonefile_text = args.max_line;
    tune.max_include_depth = args.max_include_depth;
    crate::tune::configure(&tune);
    let started = Instant::now();
    let limit = resolve_memory_limit(&args.memory_limit)?;
    super::check_spill_mode(args.direct_io)?;
    let threads = super::configure_workers(args.threads, limit)?;
    let mut watchdog = RssWatchdog::start(limit);
    let wall = time::OffsetDateTime::now_utc().unix_timestamp();
    let expire_in = args
        .expire_in
        .as_deref()
        .map(crate::cli::verify::parse_expire_in)
        .transpose()?;
    let policy = VerifyPolicy {
        now: u32::try_from(parse_time_arg(args.now.as_deref(), wall)?.unwrap_or(wall))
            .context("--now outside DNSSEC time range")?,
        algorithm_coverage: AlgorithmCoverage::from_flags(args.publication, args.multi_alg_rules),
        trust_anchor: args.trust_anchor.as_deref(),
        allow_nonstandard_denial_ttl: args.allow_nonstandard_denial_ttl,
        direct_io: args.direct_io,
        expire_in,
    };

    let mut protected = vec![args.input.as_path()];
    protected.extend(policy.trust_anchor);
    check_scratch_paths(args.tmp_dir.as_deref(), &protected)?;
    let work = WorkDir::create(
        args.tmp_dir.as_deref(),
        "dwg-dnssec-checkzone-",
        args.start_clean,
        args.skip_clean,
    )?;
    let phases = ["parse", "sort", "zone", "joins", "signatures", "finish"];
    let progress = Progress::new(
        ProgressMode::resolve(args.progress_lines, args.tui, args.quiet),
        &phases,
    );
    let result = check_zone(CheckzoneConfig {
        zone: &args.zone,
        input: &args.input,
        memory_limit: limit,
        tmp_dir: work.path(),
        threads,
        policy,
        progress,
    });

    let peak = watchdog.stop()?;
    match result {
        Ok(checked) => {
            if args.stats {
                eprint!(
                    "\n{}",
                    crate::cli::stats::checkzone_toml(
                        started.elapsed().as_secs_f64(),
                        peak,
                        threads,
                        &checked,
                    )
                );
            }
            if checked.errors > 0 {
                bail!("checkzone failed: {} problem(s)", checked.errors);
            }
            eprintln!(
                "checkzone: ok ({} zone, {} warning(s))",
                checked.stats.mode, checked.warnings
            );
            drop(work);
            Ok(())
        }
        Err(e) => {
            if args.stats {
                eprint!(
                    "\n{}",
                    crate::cli::stats::verify_toml(started.elapsed().as_secs_f64(), peak)
                );
            }
            Err(e)
        }
    }
}
