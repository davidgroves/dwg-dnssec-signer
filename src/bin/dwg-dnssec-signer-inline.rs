//! Incremental / inline DNSSEC signer daemon (experimental).
//!
//! Hot path: apply small unsigned RR deltas, patch NSEC/NSEC3, emit signed
//! diffs. ZONEMD is not supported. `serve` speaks TCP AXFR/IXFR out, UPDATE in,
//! UDP/TCP NOTIFY, optional upstream IXFR/AXFR ingress, outbound NOTIFY/DDNS,
//! and TSIG (HMAC-SHA256/384/512). Multi-zone via `--config` TOML (catalog-ready).

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use dwg_dnssec_signer::crypto::algorithm::Algorithm;
use dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir;
use dwg_dnssec_signer::crypto::keygen::generate_key;
use dwg_dnssec_signer::inline::apply::{apply_rr_delta, UnsignedDelta};
use dwg_dnssec_signer::inline::bootstrap::bootstrap_from_zonefile;
use dwg_dnssec_signer::inline::config::load_file;
use dwg_dnssec_signer::inline::loader::serve_state_from_config;
use dwg_dnssec_signer::inline::nsec_incr;
use dwg_dnssec_signer::inline::observe::{
    emit_lifecycle, init_observe, install_metrics, serve_metrics, LogFormat, LogLevel,
    ObserveConfig,
};
use dwg_dnssec_signer::inline::resign::ResignPolicy;
use dwg_dnssec_signer::inline::serve::{
    serve_tcp, ServeOptions, ServeState, ZoneRole, ZoneRuntime,
};
use serde_json::json;
use dwg_dnssec_signer::inline::state::{DenialMode, InlineConfig, InlineZone, OwnerData};
use dwg_dnssec_signer::inline::verify_chain::verify_denial_chain;
use dwg_dnssec_signer::inline::DiffJournal;
use dwg_dnssec_signer::name::wire::to_wire_name;
use dwg_dnssec_signer::rr::types::{T_A, T_NS, T_SOA};
use dwg_dnssec_signer::rr::RecordRef;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug, Parser)]
#[command(
    name = "dwg-dnssec-signer-inline",
    about = "Incremental DNSSEC inline signer (experimental)",
    version = dwg_dnssec_signer::cli::VERSION
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Self-check against a synthetic tiny zone
    Smoke(SmokeArgs),
    /// Load an unsigned zonefile, apply N synthetic A updates, verify chain
    Load(LoadArgs),
    /// Load zonefile(s) and serve AXFR/IXFR / UPDATE / NOTIFY (optional TSIG)
    Serve(ServeArgs),
}

#[derive(Debug, Parser)]
struct SmokeArgs {
    #[arg(long, default_value = "example.")]
    zone: String,

    #[arg(long, value_enum, default_value_t = DenialCli::Nsec)]
    denial: DenialCli,

    #[arg(long, default_value_t = 10)]
    updates: usize,
}

#[derive(Debug, Parser)]
struct LoadArgs {
    #[arg(long)]
    zone: String,

    #[arg(long)]
    input: PathBuf,

    #[arg(long)]
    key_dir: PathBuf,

    #[arg(long, value_enum, default_value_t = DenialCli::Nsec)]
    denial: DenialCli,

    #[arg(long, default_value_t = 0)]
    nsec3_iterations: u16,

    #[arg(long, default_value = "")]
    nsec3_salt: String,

    /// Opt-out when denial=nsec3 (default on)
    #[arg(long, default_value_t = true)]
    nsec3_opt_out: bool,

    #[arg(long, default_value_t = 5)]
    updates: usize,
}

#[derive(Debug, Parser)]
struct ServeArgs {
    /// TOML config (multi-zone). When set, per-zone CLI flags below are ignored
    /// except `--listen` / `--no-udp` overrides for the daemon socket.
    #[arg(long)]
    config: Option<PathBuf>,

    #[arg(long)]
    zone: Option<String>,

    #[arg(long)]
    input: Option<PathBuf>,

    #[arg(long)]
    key_dir: Option<PathBuf>,

    /// Listen address (overrides [daemon].listen when used with --config)
    #[arg(long)]
    listen: Option<String>,

    /// Optional upstream host:port or [ipv6]:port for IXFR/AXFR ingress
    #[arg(long)]
    upstream: Option<String>,

    /// SOA poll interval when --upstream is set (0 = NOTIFY only)
    #[arg(long, default_value_t = 0)]
    refresh_secs: u64,

    /// Disable UDP on --listen (NOTIFY still accepted over TCP)
    #[arg(long)]
    no_udp: bool,

    /// Peers to NOTIFY after a successful sign/refresh (`host:port` or `[ipv6]:port`, repeatable)
    #[arg(long = "notify")]
    notify_peers: Vec<String>,

    /// Peers to push signed UPDATE after local UPDATE (`host:port` or `[ipv6]:port`, repeatable)
    #[arg(long = "ddns-peer")]
    ddns_peers: Vec<String>,

    #[arg(long, value_enum, default_value_t = DenialCli::Nsec)]
    denial: DenialCli,

    #[arg(long, default_value_t = 0)]
    nsec3_iterations: u16,

    #[arg(long, default_value = "")]
    nsec3_salt: String,

    #[arg(long, default_value_t = true)]
    nsec3_opt_out: bool,

    #[arg(long, default_value_t = 64)]
    journal: usize,

    /// TSIG key for the listen socket: `name:hmac-sha256:base64secret`
    #[arg(long)]
    tsig_key: Option<String>,

    /// BIND-style key file for listen-socket TSIG
    #[arg(long)]
    tsig_file: Option<PathBuf>,

    /// TSIG key for upstream XFR (defaults to --tsig-key)
    #[arg(long)]
    upstream_tsig_key: Option<String>,

    /// TSIG for outbound NOTIFY/DDNS (defaults to upstream or listen key)
    #[arg(long)]
    egress_tsig_key: Option<String>,

    /// Require TSIG on listen (default: on when any listen TSIG key is configured)
    #[arg(long, default_value_t = false)]
    tsig_required: bool,

    /// Durable redb zone store directory (omit = in-memory)
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Force zonefile bootstrap even when --data-dir already has data
    #[arg(long, default_value_t = false)]
    rebootstrap: bool,

    /// Log level: error|warn|info|debug (default info; env DWG_LOG_LEVEL / RUST_LOG)
    #[arg(long)]
    log_level: Option<String>,

    /// Log format: json (default) or text
    #[arg(long)]
    log_format: Option<String>,

    /// Prometheus scrape listen (empty disables). Overrides [daemon].metrics_listen
    #[arg(long)]
    metrics_listen: Option<String>,

    /// OTLP/HTTP logs endpoint (e.g. http://collector:4318). Overrides config/env
    #[arg(long)]
    otlp_endpoint: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DenialCli {
    Nsec,
    Nsec3,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Smoke(args) => run_smoke(args),
        Commands::Load(args) => run_load(args),
        Commands::Serve(args) => run_serve(args),
    }
}

fn run_smoke(args: SmokeArgs) -> Result<()> {
    let dir = tempfile::tempdir().context("temp key dir")?;
    generate_key(&args.zone, Algorithm::Ed25519, true, 0, dir.path())?;
    let keys = load_keys_from_dir(dir.path(), &args.zone)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut zone = make_empty_zone(&args.zone, args.denial, keys, now, true, 0, "")?;

    let apex = zone.cfg.apex.clone();
    let apex_key = zone.owner_key(&apex)?;
    let mut soa = Vec::new();
    soa.extend(to_wire_name(&format!("ns1.{apex}"))?);
    soa.extend(to_wire_name(&format!("hostmaster.{apex}"))?);
    for v in [1u32, 3600, 600, 86400, 3600] {
        soa.extend_from_slice(&v.to_be_bytes());
    }
    zone.store.insert_data(
        apex_key,
        OwnerData {
            owner: apex.clone(),
            records: vec![
                RecordRef {
                    rtype: T_SOA,
                    ttl: 3600,
                    rdata: soa,
                },
                RecordRef {
                    rtype: T_NS,
                    ttl: 3600,
                    rdata: to_wire_name(&format!("ns1.{apex}"))?,
                },
            ],
        },
    )?;
    zone.set_soa_serial(1)?;

    let boot = match zone.cfg.denial {
        DenialMode::Nsec => nsec_incr::nsec_rebuild_all(&mut zone)?,
        DenialMode::Nsec3 => {
            dwg_dnssec_signer::inline::nsec3_incr::nsec3_rebuild_all(&mut zone)?
        }
    };
    verify_denial_chain(&zone)?;
    println!(
        "bootstrap: serial={} nsec={} nsec3={} diff_rrs={}",
        zone.soa_serial(),
        zone.store.nsecs_len()?,
        zone.store.nsec3s_len()?,
        boot.changes.len()
    );

    let mut total_diff = 0usize;
    for i in 0..args.updates {
        let owner = format!("u{i}.{apex}");
        let delta = UnsignedDelta::add(
            owner,
            T_A,
            300,
            vec![10, 0, (i / 256) as u8, (i % 256) as u8],
        );
        let d = apply_rr_delta(&mut zone, &[delta]).context("apply")?;
        verify_denial_chain(&zone)?;
        total_diff += d.changes.len();
        if i == 0 || i + 1 == args.updates {
            println!(
                "update {}: serial {}→{} diff_rrs={}",
                i + 1,
                d.from_serial,
                d.to_serial,
                d.changes.len()
            );
        }
    }
    println!(
        "ok: {} updates, {} total signed RR changes, chain nsec={} nsec3={}",
        args.updates,
        total_diff,
        zone.store.nsecs_len()?,
        zone.store.nsec3s_len()?
    );
    Ok(())
}

fn run_load(args: LoadArgs) -> Result<()> {
    let keys = load_keys_from_dir(&args.key_dir, &args.zone)
        .with_context(|| format!("loading keys from {}", args.key_dir.display()))?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut zone = make_empty_zone(
        &args.zone,
        args.denial,
        keys,
        now,
        args.nsec3_opt_out,
        args.nsec3_iterations,
        &args.nsec3_salt,
    )?;
    bootstrap_from_zonefile(&mut zone, &args.input, now, 3600)?;
    verify_denial_chain(&zone)?;
    println!(
        "loaded {}: serial={} owners={} nsec={} nsec3={}",
        args.input.display(),
        zone.soa_serial(),
        zone.store.data_len()?,
        zone.store.nsecs_len()?,
        zone.store.nsec3s_len()?
    );

    let apex = zone.cfg.apex.clone();
    let mut total = 0usize;
    for i in 0..args.updates {
        let owner = format!("inline-u{i}.{apex}");
        let d = apply_rr_delta(
            &mut zone,
            &[UnsignedDelta::add(
                owner,
                T_A,
                300,
                vec![203, 0, 113, (i % 256) as u8],
            )],
        )?;
        verify_denial_chain(&zone)?;
        total += d.changes.len();
    }
    if args.updates > 0 {
        dwg_dnssec_signer::inline::assert_matches_rebuild(&mut zone)?;
        println!("oracle: incremental denial matches full rebuild");
    }
    println!(
        "ok: {} updates, {} signed RR changes, final serial={}",
        args.updates, total, zone.soa_serial()
    );
    Ok(())
}

fn run_serve(args: ServeArgs) -> Result<()> {
    let (state, listen, listen_udp) = if let Some(cfg_path) = &args.config {
        let mut cfg = load_file(cfg_path)?;
        if let Some(l) = &args.listen {
            cfg.listen = l.clone();
        }
        if args.no_udp {
            cfg.listen_udp = false;
        }
        if let Some(m) = &args.metrics_listen {
            cfg.metrics_listen = m.clone();
        }
        if let Some(e) = &args.otlp_endpoint {
            cfg.otlp_endpoint = Some(e.clone());
        }
        if let Some(l) = &args.log_level {
            cfg.log_level = l.clone();
        }
        if let Some(f) = &args.log_format {
            cfg.log_format = f.clone();
        }
        let listen = cfg.listen.clone();
        let listen_udp = cfg.listen_udp;
        init_observe_from(
            &cfg.log_level,
            &cfg.log_format,
            cfg.otlp_endpoint.clone(),
            cfg.otlp_service_name.clone(),
        )?;
        if !cfg.metrics_listen.trim().is_empty() {
            let handle = install_metrics()?;
            serve_metrics(&cfg.metrics_listen, handle)?;
        }
        let state = serve_state_from_config(&cfg)?;
        (state, listen, listen_udp)
    } else {
        let zone_name = args
            .zone
            .as_deref()
            .context("--zone required without --config")?;
        let input = args
            .input
            .as_ref()
            .context("--input required without --config")?;
        let key_dir = args
            .key_dir
            .as_ref()
            .context("--key-dir required without --config")?;

        let keys = load_keys_from_dir(key_dir, zone_name)
            .with_context(|| format!("loading keys from {}", key_dir.display()))?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut zone = make_zone_for_serve(&args, zone_name, keys, now)?;
        let empty = zone.store.backend_is_empty()?;
        if empty || args.rebootstrap {
            bootstrap_from_zonefile(&mut zone, input, now, 3600)?;
        }
        verify_denial_chain(&zone)?;
        let log_level = args
            .log_level
            .clone()
            .or_else(|| std::env::var("DWG_LOG_LEVEL").ok())
            .or_else(|| std::env::var("RUST_LOG").ok())
            .unwrap_or_else(|| "info".into());
        let log_format = args
            .log_format
            .clone()
            .unwrap_or_else(|| "json".into());
        let metrics_listen = args
            .metrics_listen
            .clone()
            .unwrap_or_else(|| "127.0.0.1:9100".into());
        let otlp_endpoint = args.otlp_endpoint.clone().or_else(|| {
            std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .ok()
                .filter(|s| !s.is_empty())
        });
        init_observe_from(&log_level, &log_format, otlp_endpoint.clone(), None)?;
        if !metrics_listen.trim().is_empty() {
            let handle = install_metrics()?;
            serve_metrics(&metrics_listen, handle)?;
        }
        emit_lifecycle(
            "zone.loaded",
            &[
                ("zone", json!(zone_name)),
                ("owners", json!(zone.store.data_len()?)),
                ("serial", json!(zone.soa_serial())),
                (
                    "store",
                    json!(if args.data_dir.is_some() {
                        "redb"
                    } else {
                        "memory"
                    }),
                ),
            ],
        );

        let mut tsig = dwg_dnssec_signer::inline::tsig::TsigKeyStore::new();
        if let Some(path) = &args.tsig_file {
            tsig = dwg_dnssec_signer::inline::tsig::TsigKeyStore::load_file(path)?;
        }
        if let Some(spec) = &args.tsig_key {
            tsig.insert(dwg_dnssec_signer::inline::tsig::TsigKey::parse_cli(spec)?);
        }
        let upstream_tsig = if let Some(spec) = &args.upstream_tsig_key {
            Some(dwg_dnssec_signer::inline::tsig::TsigKey::parse_cli(spec)?)
        } else {
            tsig.primary().cloned()
        };
        let egress_tsig = if let Some(spec) = &args.egress_tsig_key {
            Some(dwg_dnssec_signer::inline::tsig::TsigKey::parse_cli(spec)?)
        } else {
            upstream_tsig.clone()
        };
        let tsig_required = args.tsig_required || !tsig.is_empty();
        let journal = zone
            .store
            .load_journal(args.journal)
            .unwrap_or_else(|_| DiffJournal::new(args.journal));

        let mut state = ServeState::empty(tsig);
        state.tsig_required = tsig_required;
        state.insert_zone(ZoneRuntime {
            zone,
            journal,
            upstream: args.upstream.clone(),
            refresh_secs: args.refresh_secs,
            upstream_tsig,
            notify_peers: args.notify_peers.clone(),
            ddns_peers: args.ddns_peers.clone(),
            egress_tsig,
            refresh_tx: None,
            role: ZoneRole::Static,
            resign: ResignPolicy::default(),
            resign_cursor: None,
            resign_last_tick: None,
        })?;
        (
            state,
            args.listen
                .clone()
                .unwrap_or_else(|| "127.0.0.1:5353".into()),
            !args.no_udp,
        )
    };

    if state.zones.is_empty() {
        bail!("no zones loaded");
    }

    serve_tcp(
        ServeOptions {
            listen,
            listen_udp,
        },
        Arc::new(Mutex::new(state)),
    )
}

fn init_observe_from(
    log_level: &str,
    log_format: &str,
    otlp_endpoint: Option<String>,
    otlp_service_name: Option<String>,
) -> Result<()> {
    let level = std::env::var("DWG_LOG_LEVEL")
        .or_else(|_| std::env::var("RUST_LOG"))
        .unwrap_or_else(|_| log_level.to_string());
    init_observe(ObserveConfig {
        level: LogLevel::parse(&level),
        format: LogFormat::parse(log_format),
        service: "dwg-dnssec-signer-inline".into(),
        version: dwg_dnssec_signer::cli::VERSION.to_string(),
        otlp_endpoint,
        otlp_service_name,
    })?;
    Ok(())
}

fn make_empty_zone(
    zone_name: &str,
    denial: DenialCli,
    keys: Vec<dwg_dnssec_signer::crypto::DnssecKey>,
    now: i64,
    opt_out: bool,
    iterations: u16,
    salt_hex: &str,
) -> Result<InlineZone> {
    let cfg = make_cfg(zone_name, denial, now, opt_out, iterations, salt_hex)?;
    InlineZone::new(cfg, keys, now)
}

fn make_zone_for_serve(
    args: &ServeArgs,
    zone_name: &str,
    keys: Vec<dwg_dnssec_signer::crypto::DnssecKey>,
    now: i64,
) -> Result<InlineZone> {
    let cfg = make_cfg(
        zone_name,
        args.denial,
        now,
        args.nsec3_opt_out,
        args.nsec3_iterations,
        &args.nsec3_salt,
    )?;
    if let Some(dir) = &args.data_dir {
        let path = dir.join("zone.redb");
        InlineZone::open_redb(cfg, keys, now, path)
    } else {
        InlineZone::new(cfg, keys, now)
    }
}

fn make_cfg(
    zone_name: &str,
    denial: DenialCli,
    now: i64,
    opt_out: bool,
    iterations: u16,
    salt_hex: &str,
) -> Result<InlineConfig> {
    let denial = match denial {
        DenialCli::Nsec => DenialMode::Nsec,
        DenialCli::Nsec3 => DenialMode::Nsec3,
    };
    let apex = InlineZone::normalize_owner(zone_name);
    let nsec3 = if denial == DenialMode::Nsec3 {
        let salt = if salt_hex.is_empty() || salt_hex == "-" {
            Vec::new()
        } else {
            hex::decode(salt_hex).context("--nsec3-salt")?
        };
        Some(dwg_dnssec_signer::denial::nsec3::Nsec3Params {
            hash_alg: 1,
            flags: if opt_out { 1 } else { 0 },
            iterations,
            salt,
            apex: apex.clone(),
        })
    } else {
        None
    };
    Ok(InlineConfig {
        apex,
        denial,
        nsec3,
        nsec_ttl: 3600,
        inception: (now - 3600) as u32,
        expiration: (now + 86400 * 14) as u32,
    })
}
