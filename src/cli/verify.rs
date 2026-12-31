use crate::cli::{resolve_memory_limit, workdir::check_scratch_paths, VerifyArgs, WorkDir};
use crate::mem::RssWatchdog;
use crate::sign::pipeline::parse_time_arg;
use crate::verify::{verify_with_policy, AlgorithmCoverage, VerifyPolicy};
use anyhow::{Context, Result};
use std::time::Instant;

pub fn run(args: VerifyArgs) -> Result<()> {
    let mut tune = crate::tune::snapshot();
    tune.verify_max_errors = args.max_errors;
    tune.verify_max_line = args.max_line;
    crate::tune::configure(&tune);
    let started = Instant::now();
    let limit = resolve_memory_limit(&args.memory_limit)?;
    super::check_spill_mode(args.direct_io)?;
    let threads = super::configure_workers(args.threads, limit)?;
    let mut watchdog = RssWatchdog::start(limit);
    let wall = time::OffsetDateTime::now_utc().unix_timestamp();
    let expire_in = args.expire_in.as_deref().map(parse_expire_in).transpose()?;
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
        "dwg-dnssec-verify-",
        args.start_clean,
        args.skip_clean,
    )?;
    verify_with_policy(&args.zone, &args.input, limit, work.path(), threads, policy)?;

    let peak = watchdog.stop()?;
    if args.stats {
        eprint!(
            "\n{}",
            crate::cli::stats::verify_toml(started.elapsed().as_secs_f64(), peak)
        );
    }
    eprintln!("verify: ok");
    drop(work);
    Ok(())
}

pub(crate) fn parse_expire_in(s: &str) -> Result<u32> {
    let s = s.trim().to_ascii_lowercase();
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n);
    }
    let i = s
        .find(|c: char| c.is_ascii_alphabetic())
        .context("--expire-in needs a unit or bare seconds")?;
    let (n, unit) = s.split_at(i);
    let value: u32 = n.parse().context("--expire-in")?;
    let scale: u32 = match unit {
        "s" => 1,
        "m" | "mi" => 60,
        "h" => 3600,
        "d" => 86400,
        "w" => 604800,
        other => anyhow::bail!("unknown --expire-in unit {other}"),
    };
    value.checked_mul(scale).context("--expire-in overflow")
}
