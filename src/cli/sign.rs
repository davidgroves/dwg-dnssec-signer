use crate::cli::{resolve_memory_limit, workdir::check_scratch_paths, SignArgs, WorkDir};
use crate::inline::tsig::{parse_bind_key_file, TsigAlgorithm, TsigKey};
use crate::mem::{MemoryBudget, RssWatchdog};
use crate::output::{write_presentation_rr, OutputWriter};
use crate::review::{ReviewDecision, ReviewRequest, ReviewStage};
use crate::rr::types::T_SOA;
use crate::sign::pipeline::{PhaseMetric, SignConfig};
use crate::sign::SignPipeline;
use crate::verify::{verify_with_policy, AlgorithmCoverage, VerifyPolicy};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Best-effort SOA serial from a presentation zonefile (`owner … IN SOA mname rname serial …`).
fn peek_soa_serial(path: &std::path::Path) -> Result<u32> {
    let file =
        File::open(path).with_context(|| format!("reading {} for SOA serial", path.display()))?;
    for line in BufReader::new(file).lines() {
        let line = line.with_context(|| format!("reading {} for SOA serial", path.display()))?;
        let t = line.trim();
        if t.is_empty() || t.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        let Some(i) = parts.iter().position(|p| p.eq_ignore_ascii_case("IN")) else {
            continue;
        };
        if i + 1 >= parts.len() || !parts[i + 1].eq_ignore_ascii_case("SOA") {
            continue;
        }
        // IN SOA mname rname serial …
        if parts.len() < i + 5 {
            continue;
        }
        return parts[i + 4]
            .parse()
            .with_context(|| format!("SOA serial in {}", path.display()));
    }
    bail!("no SOA found in {}", path.display())
}

fn check_workdir(args: &SignArgs) -> Result<()> {
    // BIND key bases contain dots; append rather than replacing an extension.
    let mut pairs = Vec::new();
    for base in &args.keys {
        for suffix in [".key", ".private", ".pem", ".p8"] {
            let mut file = base.clone();
            file.as_mut_os_string().push(suffix);
            pairs.push(file);
        }
    }
    let mut protected = vec![args.output.as_path()];
    if let Some(input) = args.input.as_deref() {
        protected.push(input);
    }
    protected.extend(args.key_dir.as_deref());
    protected.extend(args.trust_anchor.as_deref());
    protected.extend(args.tsig_file.as_deref());
    protected.extend(pairs.iter().map(PathBuf::as_path));
    check_scratch_paths(args.tmp_dir.as_deref(), &protected)
}

pub(crate) fn validate_sign_source(args: &SignArgs) -> Result<()> {
    match (&args.input, &args.axfr_from) {
        (Some(_), None) | (None, Some(_)) => {}
        (Some(_), Some(_)) => bail!("--input and --axfr-from are mutually exclusive"),
        (None, None) => bail!("provide --input or --axfr-from"),
    }
    let argv_tsig =
        args.tsig_algo.is_some() || args.tsig_name.is_some() || args.tsig_value.is_some();
    if args.tsig_file.is_some() && argv_tsig {
        bail!("--tsig-file cannot be combined with --tsig-algo, --tsig-name, or --tsig-value");
    }
    if (args.tsig_file.is_some() || argv_tsig) && args.axfr_from.is_none() {
        bail!("TSIG flags require --axfr-from");
    }
    if argv_tsig
        && (args.tsig_algo.is_none() || args.tsig_name.is_none() || args.tsig_value.is_none())
    {
        bail!("--tsig-algo, --tsig-name, and --tsig-value must be used together");
    }
    if let Some(addr) = &args.axfr_from {
        require_axfr_address_port(addr)?;
    }
    Ok(())
}

fn apex_qname(zone: &str) -> String {
    let mut z = zone.trim().to_ascii_lowercase();
    if !z.ends_with('.') {
        z.push('.');
    }
    z
}

fn require_axfr_address_port(spec: &str) -> Result<()> {
    let s = spec.trim();
    ensure!(!s.is_empty(), "--axfr-from is empty");
    if let Some(rest) = s.strip_prefix('[') {
        ensure!(
            rest.contains("]:")
                && rest.rsplit_once("]:").is_some_and(|(_, p)| {
                    !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())
                }),
            "--axfr-from IPv6 address must be [ADDRESS]:PORT"
        );
        return Ok(());
    }
    ensure!(
        s.matches(':').count() == 1
            && s.rsplit_once(':').is_some_and(|(host, port)| {
                !host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
            }),
        "--axfr-from requires ADDRESS:PORT (bracket IPv6 as [ADDRESS]:PORT)"
    );
    Ok(())
}

fn load_axfr_tsig(args: &SignArgs) -> Result<Option<TsigKey>> {
    if let Some(path) = &args.tsig_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading --tsig-file {}", path.display()))?;
        let keys = parse_bind_key_file(&text)
            .with_context(|| format!("parsing --tsig-file {}", path.display()))?;
        ensure!(
            keys.len() == 1,
            "--tsig-file {} must contain exactly one key (found {})",
            path.display(),
            keys.len()
        );
        return Ok(keys.into_iter().next());
    }
    match (&args.tsig_algo, &args.tsig_name, &args.tsig_value) {
        (None, None, None) => Ok(None),
        (Some(algo), Some(name), Some(value)) => {
            let algorithm = TsigAlgorithm::parse(algo).context("--tsig-algo")?;
            let secret = base64::engine::general_purpose::STANDARD
                .decode(value.trim())
                .context("decoding --tsig-value")?;
            ensure!(
                !secret.is_empty(),
                "--tsig-value decoded to an empty secret"
            );
            Ok(Some(TsigKey::new(name, algorithm, secret)))
        }
        _ => bail!("--tsig-algo, --tsig-name, and --tsig-value must be used together"),
    }
}

/// Stream AXFR records to a presentation master. One DNS message is held at a time.
fn dump_axfr_zone(
    addr: &str,
    zone: &str,
    tsig: Option<&TsigKey>,
    path: &Path,
    ignore_bad_import_zonemd: bool,
) -> Result<()> {
    require_axfr_address_port(addr)?;
    let qname = apex_qname(zone);
    let spool = crate::inline::client::axfr_pull_spool_opts(
        addr,
        &qname,
        tsig,
        &crate::inline::client::ConnectOpts::default(),
        path.parent(),
    )
    .with_context(|| format!("AXFR {qname} from {addr}"))?;
    crate::inline::import_zonemd::verify_import_spool(&qname, &spool, ignore_bad_import_zonemd)?;
    let file = File::create(path).with_context(|| format!("creating {}", path.display()))?;
    let mut out = BufWriter::new(file);
    let mut saw_soa = false;
    crate::inline::xfr_spool::for_each_spool_rr(spool.path(), |rr| {
        if rr.rtype == crate::inline::dnsmsg::TYPE_OPT || rr.rtype == crate::inline::tsig::T_TSIG {
            return Ok(());
        }
        if rr.rtype == T_SOA {
            if saw_soa {
                // AXFR bookend SOA.
                return Ok(());
            }
            saw_soa = true;
        }
        let owner = rr.owner.to_ascii_lowercase();
        let line = write_presentation_rr(&owner, rr.ttl, rr.rtype, &rr.rdata)
            .with_context(|| format!("presenting AXFR RR {owner} type {}", rr.rtype))?;
        writeln!(out, "{line}")?;
        Ok(())
    })?;
    ensure!(saw_soa, "AXFR from {addr} contained no SOA for {qname}");
    out.flush()
        .with_context(|| format!("flushing {}", path.display()))?;
    Ok(())
}

pub fn run(mut args: SignArgs) -> Result<()> {
    let mut tune = crate::tune::snapshot();
    tune.max_zonefile_text = args.max_zonefile_text;
    tune.max_include_depth = args.max_include_depth;
    crate::tune::configure(&tune);
    let started = Instant::now();
    let limit = resolve_memory_limit(&args.memory_limit)?;
    super::check_spill_mode(args.direct_io)?;
    let threads = super::configure_workers(args.threads, limit)?;
    let budget = MemoryBudget::new(limit);
    let mut watchdog = RssWatchdog::start(budget.hard_limit());

    if args.key_dir.is_none() && args.keys.is_empty() {
        bail!("provide --key-dir and/or --key");
    }
    if let Some(path) = &args.hsm_config {
        let cfg = crate::crypto::hsm::load_hsm_config_file(path)?;
        let reg = crate::crypto::hsm::HsmRegistry::from_config(&cfg)
            .with_context(|| format!("loading --hsm-config {}", path.display()))?;
        crate::crypto::hsm::set_global_hsm(Some(std::sync::Arc::new(reg)));
    }
    check_workdir(&args)?;
    validate_sign_source(&args)?;
    if args.review_timeout == 0 {
        bail!("--review-timeout must be > 0");
    }
    let review_timeout = Duration::from_secs(args.review_timeout);
    let tsig = if args.axfr_from.is_some() {
        load_axfr_tsig(&args)?
    } else {
        None
    };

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

    if let Some(addr) = args.axfr_from.clone() {
        let dump = work.path().join("axfr-unsigned.zone");
        dump_axfr_zone(
            &addr,
            &args.zone,
            tsig.as_ref(),
            &dump,
            args.ignore_bad_import_zonemd,
        )?;
        args.input = Some(dump);
    }

    let input = args
        .input
        .as_ref()
        .context("provide --input or --axfr-from")?;

    if let Some(prog) = &args.review_unsigned {
        let argv = vec![prog.display().to_string()];
        let req = ReviewRequest {
            zone: args.zone.clone(),
            serial: None,
            stage: ReviewStage::Unsigned,
            zonefile: std::path::absolute(input)?,
        };
        match crate::review::run_script(&argv, &req, review_timeout).context("review-unsigned")? {
            ReviewDecision::Approve => {}
            ReviewDecision::Reject => {
                bail!("review-unsigned rejected zone {}", args.zone);
            }
        }
    }

    let mut config = SignConfig::from_args(&args, budget, work.path_buf(), threads)?;
    let now = config.now as u32;
    let verify_coverage = AlgorithmCoverage::from_sign_coverage(config.sign_alg.coverage);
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
                algorithm_coverage: verify_coverage,
                trust_anchor: args.trust_anchor.as_deref(),
                allow_nonstandard_denial_ttl: args.allow_nonstandard_denial_ttl,
                direct_io: args.direct_io,
                expire_in: None,
            },
        )
        .context("verifying staged output")?;
        progress.clear_activity("verify");
    }

    if let Some(prog) = &args.review_signed {
        progress.activity("review", "running review-signed...");
        let argv = vec![prog.display().to_string()];
        let serial = peek_soa_serial(staged.path()).ok();
        let req = ReviewRequest {
            zone: args.zone.clone(),
            serial,
            stage: ReviewStage::Signed,
            zonefile: staged.path().to_owned(),
        };
        match crate::review::run_script(&argv, &req, review_timeout).context("review-signed")? {
            ReviewDecision::Approve => {}
            ReviewDecision::Reject => {
                bail!("review-signed rejected zone {}", args.zone);
            }
        }
        progress.clear_activity("review");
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    fn parse_sign(args: &[&str]) -> Result<SignArgs, clap::Error> {
        let mut argv = vec!["dwg-dnssec-signer", "sign"];
        argv.extend_from_slice(args);
        match Cli::try_parse_from(argv)?.command {
            Commands::Sign(a) => Ok(a),
            _ => panic!("expected sign"),
        }
    }

    fn parse_and_validate(args: &[&str]) -> Result<SignArgs> {
        let parsed = parse_sign(args).map_err(|e| anyhow::anyhow!(e.to_string()))?;
        validate_sign_source(&parsed)?;
        Ok(parsed)
    }

    const BASE: &[&str] = &[
        "--zone",
        "example.com.",
        "--output",
        "out.zone",
        "--key-dir",
        "keys",
    ];

    #[test]
    fn input_and_axfr_from_are_mutually_exclusive() {
        let mut both = BASE.to_vec();
        both.extend(["--input", "z.zone", "--axfr-from", "127.0.0.1:53"]);
        assert!(parse_and_validate(&both).is_err());

        let neither = BASE.to_vec();
        assert!(parse_and_validate(&neither).is_err());

        let mut file = BASE.to_vec();
        file.extend(["--input", "z.zone"]);
        assert!(parse_and_validate(&file).is_ok());

        let mut axfr = BASE.to_vec();
        axfr.extend(["--axfr-from", "127.0.0.1:53"]);
        assert!(parse_and_validate(&axfr).is_ok());
    }

    #[test]
    fn tsig_flags_require_axfr_and_are_exclusive() {
        let mut file_without_axfr = BASE.to_vec();
        file_without_axfr.extend(["--input", "z.zone", "--tsig-file", "k.conf"]);
        assert!(parse_and_validate(&file_without_axfr).is_err());

        let mut argv_without_axfr = BASE.to_vec();
        argv_without_axfr.extend([
            "--input",
            "z.zone",
            "--tsig-algo",
            "hmac-sha256",
            "--tsig-name",
            "k",
            "--tsig-value",
            "c2VjcmV0",
        ]);
        assert!(parse_and_validate(&argv_without_axfr).is_err());

        let mut mixed = BASE.to_vec();
        mixed.extend([
            "--axfr-from",
            "127.0.0.1:53",
            "--tsig-file",
            "k.conf",
            "--tsig-algo",
            "hmac-sha256",
            "--tsig-name",
            "k",
            "--tsig-value",
            "c2VjcmV0",
        ]);
        assert!(parse_and_validate(&mixed).is_err());

        let mut partial = BASE.to_vec();
        partial.extend(["--axfr-from", "127.0.0.1:53", "--tsig-name", "k"]);
        assert!(parse_and_validate(&partial).is_err());

        let mut ok_file = BASE.to_vec();
        ok_file.extend(["--axfr-from", "127.0.0.1:53", "--tsig-file", "k.conf"]);
        assert!(parse_and_validate(&ok_file).is_ok());

        let mut ok_argv = BASE.to_vec();
        ok_argv.extend([
            "--axfr-from",
            "[::1]:53",
            "--tsig-algo",
            "hmac-sha256",
            "--tsig-name",
            "k",
            "--tsig-value",
            "c2VjcmV0",
        ]);
        assert!(parse_and_validate(&ok_argv).is_ok());

        let mut no_port = BASE.to_vec();
        no_port.extend(["--axfr-from", "127.0.0.1"]);
        assert!(parse_and_validate(&no_port).is_err());
    }

    #[test]
    fn axfr_from_requires_address_port() {
        assert!(require_axfr_address_port("127.0.0.1:53").is_ok());
        assert!(require_axfr_address_port("[2001:db8::1]:5353").is_ok());
        assert!(require_axfr_address_port("ns.example:53").is_ok());
        assert!(require_axfr_address_port("127.0.0.1").is_err());
        assert!(require_axfr_address_port("[2001:db8::1]").is_err());
        assert!(require_axfr_address_port("2001:db8::1").is_err());
    }

    #[test]
    fn peek_soa_serial_streams_past_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("signed.zone");
        std::fs::write(
            &path,
            "; header\n\nexample.com. 3600 IN SOA ns.example.com. admin.example.com. 42 7200 3600 1209600 3600\nwww.example.com. 3600 IN A 192.0.2.1\n",
        )
        .unwrap();
        assert_eq!(peek_soa_serial(&path).unwrap(), 42);
    }
}
