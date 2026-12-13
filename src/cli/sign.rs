use crate::cli::{resolve_memory_limit, workdir::check_scratch_paths, SignArgs, WorkDir};
use crate::mem::{MemoryBudget, RssWatchdog};
use crate::output::OutputWriter;
use crate::sign::pipeline::{PhaseMetric, SignConfig};
use crate::sign::SignPipeline;
use crate::verify::{verify_with_policy, VerifyPolicy};
use anyhow::{bail, ensure, Context, Result};
use std::path::PathBuf;
use std::time::Instant;

fn check_workdir(args: &SignArgs) -> Result<()> {
    // BIND key bases contain dots; append rather than replacing an extension.
    let mut pairs = Vec::new();
    for base in &args.keys {
        for suffix in [".key", ".private"] {
            let mut file = base.clone();
            file.as_mut_os_string().push(suffix);
            pairs.push(file);
        }
    }
    let mut protected = vec![args.input.as_path(), args.output.as_path()];
    protected.extend(args.key_dir.as_deref());
    protected.extend(args.trust_anchor.as_deref());
    protected.extend(pairs.iter().map(PathBuf::as_path));
    check_scratch_paths(args.tmp_dir.as_deref(), &protected)
}

pub fn run(args: SignArgs) -> Result<()> {
    let started = Instant::now();
    let limit = resolve_memory_limit(&args.memory_limit)?;
    super::check_spill_mode(args.direct_io)?;
    let threads = super::configure_workers(args.threads, limit)?;
    let budget = MemoryBudget::new(limit);
    let mut watchdog = RssWatchdog::start(budget.hard_limit());

    if args.key_dir.is_none() && args.keys.is_empty() {
        bail!("provide --key-dir and/or --key");
    }
    check_workdir(&args)?;
    // Held until finalize cleans spill files (or --skip-clean keeps them).
    let mut work = WorkDir::create(
        args.tmp_dir.as_deref(),
        "dwg-dnssec-signer-",
        args.start_clean,
        args.skip_clean,
    )?;
    // A previously missing scratch directory now has an inode. Only now can
    // we detect a differently spelled alias in a new output's parent path.
    check_scratch_paths(args.tmp_dir.as_deref(), &[&args.output])?;

    let mut config = SignConfig::from_args(&args, budget, work.path_buf(), threads)?;
    let now = config.now as u32;
    let staged = OutputWriter::stage(&args.output)?;
    config.output = staged.path().to_owned();
    let (mut stats, mut progress) = SignPipeline::new(config)?.run()?;
    ensure!(
        stats.output_bytes > 0 && stats.rrsets_signed > 0,
        "empty or unsigned staged output"
    );
    stats.output = std::path::absolute(&args.output)?;

    // Keep the TUI/line progress up through sync, publish and spill cleanup so
    // `--stats` is the last thing before a near-instant exit.
    let phase_start = Instant::now();
    let phase_cpu = crate::mem::cpu_time_seconds();
    progress.phase("finalize");

    let verify = args.verify_after || args.trust_anchor.is_some();
    if verify {
        progress.activity("verify", "verifying staged output...");
        // Never reuse signing filenames when the operator wants to keep them.
        let verify_dir = if args.skip_clean {
            let dir = work.path().join("verify");
            std::fs::create_dir(&dir)?;
            dir
        } else {
            work.clear()?;
            work.path_buf()
        };
        verify_with_policy(
            &args.zone,
            staged.path(),
            limit,
            &verify_dir,
            threads,
            VerifyPolicy {
                now,
                publication: true,
                trust_anchor: args.trust_anchor.as_deref(),
                allow_nonstandard_denial_ttl: args.allow_nonstandard_denial_ttl,
                direct_io: args.direct_io,
            },
        )
        .context("verifying staged output")?;
        progress.clear_activity("verify");
    }

    progress.activity("sync", "syncing staged output to disk...");
    staged.sync()?;
    progress.clear_activity("sync");

    let peak = watchdog.stop()?;

    progress.activity("publish", "publishing signed zone...");
    staged.publish()?;
    progress.clear_activity("publish");

    progress.activity("cleanup", "removing spill files...");
    work.cleanup()?;
    progress.clear_activity("cleanup");

    progress.done_phase(&format!("published {}", stats.output.display()));
    stats.phases.push(PhaseMetric {
        name: "finalize",
        wall_secs: phase_start.elapsed().as_secs_f64(),
        cpu_secs: (crate::mem::cpu_time_seconds() - phase_cpu).max(0.0),
    });
    // Restore the terminal before printing TOML.
    drop(progress);

    if verify {
        eprintln!("verify-after: ok");
    }
    if args.stats {
        eprint!(
            "\n{}",
            crate::cli::stats::sign_toml(started.elapsed().as_secs_f64(), peak, threads, &stats)
        );
    }

    drop(work);
    Ok(())
}
