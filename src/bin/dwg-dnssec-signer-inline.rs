//! Incremental / inline DNSSEC signer daemon (experimental).
//!
//! Hot path: apply small unsigned RR deltas, patch NSEC/NSEC3, emit signed
//! diffs. ZONEMD requires periodic publish (`signing.zonemd`). `serve` speaks TCP AXFR/IXFR out, UPDATE in,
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
use dwg_dnssec_signer::inline::control::{
    serve_control, AuthzConfig, ControlAuthSettings, ControlHandle, ControlStore, ProxyAuthConfig,
    ServeControlOpts,
};
use dwg_dnssec_signer::inline::observe::{
    emit_lifecycle, init_observe, install_metrics, serve_metrics, LogFormat, LogLevel,
    ObserveConfig,
};
use dwg_dnssec_signer::inline::reload::{
    apply_cli_overrides, spawn_sighup_watcher, BootDaemonSnapshot, CliOverrides, ReloadContext,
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
    /// Talk to a running daemon's control REST API
    Ctl(CtlArgs),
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

    /// Peak RSS cap (`auto` / `8G` / …). Requires --data-dir (or config data_dir). Overrides [daemon].memory_limit
    #[arg(long)]
    memory_limit: Option<String>,

    /// Control REST API listen (empty disables). Overrides [daemon].control_listen
    #[arg(long)]
    control_listen: Option<String>,

    /// Bearer token for the control API (or DWG_CONTROL_TOKEN / --control-token-file)
    #[arg(long)]
    control_token: Option<String>,

    /// File containing the control Bearer token
    #[arg(long)]
    control_token_file: Option<PathBuf>,

    /// Serve control Web UI from this directory instead of the embedded build
    #[arg(long, env = "DWG_UI_DIR")]
    ui_dir: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct CtlArgs {
    /// Control API base URL
    #[arg(long, default_value = "http://127.0.0.1:9101")]
    url: String,

    /// Bearer token (env DWG_CONTROL_TOKEN)
    #[arg(long, env = "DWG_CONTROL_TOKEN")]
    token: Option<String>,

    /// File containing the Bearer token
    #[arg(long)]
    token_file: Option<PathBuf>,

    /// Suppress JSON body on success
    #[arg(long, default_value_t = false)]
    quiet: bool,

    #[command(subcommand)]
    command: CtlCommand,
}

#[derive(Debug, Subcommand)]
enum CtlCommand {
    /// Daemon status
    Status,
    /// List zones
    Zones,
    /// Zone detail
    Zone { apex: String },
    /// Queue upstream refresh / transfer
    Refresh {
        apex: String,
        #[arg(long, default_value_t = false)]
        force: bool,
        #[arg(long, default_value_t = false)]
        axfr: bool,
    },
    /// Send outbound NOTIFY
    Notify { apex: String },
    /// Flush periodic publish
    Publish { apex: String },
    /// Block zone (no NOTIFY/DDNS; XFR REFUSED with EDE 18)
    Block { apex: String },
    /// Unblock zone (may publish if due + NOTIFY)
    Unblock { apex: String },
    /// Freeze published serial (dirty may accumulate; XFR still served)
    Freeze { apex: String },
    /// Unfreeze zone (timer / manual publish decides next release)
    Unfreeze { apex: String },
    /// Get or set log level
    LogLevel {
        #[arg(value_name = "LEVEL")]
        level: Option<String>,
    },
    /// List manual events
    Events,
    /// Trigger a manual event (e.g. key-rollover)
    Event { apex: String, name: String },
    /// Soft-reload TOML config (keep running state on parse failure)
    Reload,
    /// Clean shutdown: stop accept, drain TCP, flush periodic publish
    Shutdown {
        /// Block until drain completes (or timeout)
        #[arg(long, default_value_t = false)]
        wait: bool,
        /// Seconds to wait when --wait is set (default 60)
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
    },
    /// Reload zone keys from key_dir and sync apex DNSKEY
    KeysReload { apex: String },
    /// Show key + rollover status
    RolloverStatus { apex: String },
    /// Stream rollover progress (SSE) until Ctrl-C
    RolloverWatch {
        /// Zone apex; omit to watch the active-rolls index
        #[arg(long)]
        zone: Option<String>,
        /// Poll interval forwarded as `?interval_ms=` (100–5000)
        #[arg(long, default_value_t = 250)]
        interval_ms: u64,
    },
    /// Start a key rollover (explicit method; compressed timing via flags)
    RolloverStart {
        apex: String,
        /// zsk_pre_publication | zsk_double_signature | ksk_double_ds | ksk_double_ksk | csk | algorithm | …
        #[arg(long)]
        method: String,
        /// Target algorithm (required for `algorithm` rolls; number or mnemonic)
        #[arg(long)]
        algorithm: Option<String>,
        /// Existing successor key base (without .key/.private)
        #[arg(long)]
        successor: Option<String>,
        /// RSA modulus bits when minting a successor (alg 8; default 2048)
        #[arg(long)]
        bits: Option<u32>,
        /// Algorithm roll: mint a single CSK even if the zone has ZSKs
        #[arg(long, default_value_t = false)]
        algorithm_csk: bool,
        #[arg(long)]
        timing_ttl_dnskey: Option<u32>,
        #[arg(long)]
        timing_ttl_ds: Option<u32>,
        #[arg(long)]
        timing_ttl_data: Option<u32>,
        #[arg(long)]
        timing_propagation_delay: Option<u32>,
        #[arg(long)]
        timing_publish_safety: Option<u32>,
        #[arg(long)]
        timing_signature_validity: Option<u32>,
        #[arg(long)]
        timing_retire_safety: Option<u32>,
        #[arg(long)]
        timing_parent_registration_delay: Option<u32>,
    },
    /// Advance one rollover phase
    RolloverAdvance {
        apex: String,
        #[arg(long, default_value_t = 100)]
        resign_percent: u8,
        /// Force past safety gates; non-empty reason is sent as `X-DWG-JFDI` and logged.
        #[arg(long, value_name = "REASON")]
        jfdi: Option<String>,
    },
    /// Propose next roll step into an AXFR-able candidate (no key-file writes)
    RolloverPropose {
        apex: String,
        #[arg(long, default_value_t = 100)]
        resign_percent: u8,
        #[arg(long, value_name = "REASON")]
        jfdi: Option<String>,
    },
    /// Show the parked roll candidate
    RolloverCandidate { apex: String },
    /// Commit the parked candidate (write timings + promote exact zone bytes)
    RolloverCommit { apex: String },
    /// Discard the parked candidate without mutating key files
    RolloverDiscard { apex: String },
    /// Acknowledge a parent DS / trust-anchor step of a rollover
    RolloverAck {
        #[arg(long)]
        zone: String,
        /// parent_ds_seen | parent_ds_remove_seen | trust_anchor_seen
        #[arg(long)]
        kind: String,
    },
    /// Abort the in-progress rollover
    RolloverAbort {
        #[arg(long)]
        zone: String,
    },
    /// Show DS / CDS candidates to publish at the parent
    RolloverDs {
        #[arg(long)]
        zone: String,
    },
    /// Reconcile roll state (drop terminal roll / clear diverge marker) and reload keys
    RolloverReconcile {
        #[arg(long)]
        zone: String,
    },
    /// Show configured + effective rollover strategy (and override metadata)
    RolloverStrategy {
        #[arg(long)]
        zone: String,
    },
    /// Set a sidecar operator strategy override (reason required)
    RolloverStrategySet {
        #[arg(long)]
        zone: String,
        /// manual | supervised | automatic | lab_fast
        #[arg(long)]
        preset: Option<String>,
        #[arg(long)]
        auto_advance: Option<bool>,
        /// Scheduled ZSK roll interval in seconds (0 disables)
        #[arg(long)]
        zsk_interval_secs: Option<u64>,
        /// Scheduled KSK/CSK roll interval in seconds (0 disables)
        #[arg(long)]
        ksk_interval_secs: Option<u64>,
        #[arg(long)]
        reason: String,
    },
    /// Clear the sidecar strategy override (fall back to configured strategy)
    RolloverStrategyClear {
        #[arg(long)]
        zone: String,
    },
    /// Mint a new key into the zone's key_dir (disk or HSM) and reload keys
    KeysMint {
        apex: String,
        /// Algorithm number or mnemonic (e.g. 13)
        #[arg(long)]
        algorithm: String,
        /// zsk | ksk | csk
        #[arg(long)]
        role: String,
        /// disk | pkcs11 | kmip (default disk)
        #[arg(long)]
        engine: Option<String>,
        /// HSM server id (required for pkcs11 / kmip)
        #[arg(long)]
        hsm_server: Option<String>,
        /// RSA modulus bits
        #[arg(long)]
        size: Option<u32>,
        /// Write Spare: yes (for-later pool; not published until claimed)
        #[arg(long, default_value_t = false)]
        spare: bool,
    },
    /// List multi-signer peer DNSKEYs (RFC 8901 Model 2)
    PeerDnskeyList { apex: String },
    /// Add a peer public ZSK (path to .key or --presentation)
    PeerDnskeyAdd {
        apex: String,
        /// Path to a BIND `.key` file
        #[arg(long)]
        key: Option<PathBuf>,
        /// `flags protocol algorithm base64…`
        #[arg(long)]
        presentation: Option<String>,
        /// Optional provider label
        #[arg(long)]
        provider: Option<String>,
    },
    /// Remove an API-managed peer DNSKEY by key tag
    PeerDnskeyRemove {
        apex: String,
        #[arg(long)]
        key_tag: u16,
    },
    /// Show signer-owned apex CSYNC (RFC 7477)
    CsyncGet { apex: String },
    /// Publish apex CSYNC (default: immediate NS sync)
    CsyncSet {
        apex: String,
        /// RFC 7477 flags (overrides --immediate / --soaminimum)
        #[arg(long)]
        flags: Option<u16>,
        /// Comma-separated types (default NS)
        #[arg(long, value_delimiter = ',')]
        types: Option<Vec<String>>,
        #[arg(long)]
        ttl: Option<u32>,
        #[arg(long, default_value_t = true)]
        immediate: bool,
        #[arg(long, default_value_t = false)]
        soaminimum: bool,
    },
    /// Clear signer-owned apex CSYNC
    CsyncClear { apex: String },
    /// Show offline-KSK SKR status (coverage / id)
    SkrShow { apex: String },
    /// Import an SKR into the zone key_dir (requires [zones.offline_ksk] enabled)
    SkrImport {
        apex: String,
        /// Path to SKR presentation file (daemon-local)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Or raw SKR presentation text
        #[arg(long)]
        text: Option<String>,
    },
    /// List signed publishes held for operator review (review.mode = hold)
    Reviews,
    /// Approve a held publish (re-runs publish with the review gate bypassed once)
    ReviewApprove { id: String },
    /// Reject a held publish (discard the candidate; changes stay dirty)
    ReviewReject { id: String },
    /// Download a signer backup dump (live state + keys; optional TOML)
    Backup {
        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Omit TOML from the dump
        #[arg(long, default_value_t = false)]
        no_toml: bool,
        /// Omit private key material (.private / .pem)
        #[arg(long, default_value_t = false)]
        redact_secrets: bool,
    },
    /// Restore a signer backup dump
    Restore {
        /// Dump file path
        file: PathBuf,
        /// Write embedded TOML back to the daemon config path
        #[arg(long, default_value_t = false)]
        apply_toml: bool,
        /// Allow restore while a rollover is active
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Show effective resolved config summary
    ConfigEffective,
    /// Show per-zone live config (gates / strategy / roll)
    LiveConfig { apex: String },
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
        Commands::Ctl(args) => run_ctl(args),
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
    let cli_memory_limit = match &args.memory_limit {
        Some(s) if !s.trim().is_empty() => Some(
            dwg_dnssec_signer::mem::parse_memory_limit(s)
                .with_context(|| format!("--memory-limit {s:?}"))?,
        ),
        _ => None,
    };

    let mut reload_ctx: Option<Arc<ReloadContext>> = None;
    let mut control_opts = ServeControlOpts::default();

    let mut tls_listen = String::new();
    let mut tls_state: Option<dwg_dnssec_signer::inline::tls::TlsServerState> = None;
    let mut acme_cfg: Option<dwg_dnssec_signer::inline::acme::AcmeConfig> = None;
    let mut quic_cfg: Option<dwg_dnssec_signer::inline::config::ResolvedQuic> = None;

    let (
        state,
        listen,
        listen_udp,
        memory_limit,
        max_connections,
        tcp_idle_secs,
        control_listen,
        control_token,
        review_listen,
        review_allow_transfer,
        review_tls,
        review_tls_names,
    ) = if let Some(cfg_path) = &args.config {
        let mut cfg = load_file(cfg_path)?;
        let overrides = CliOverrides {
            listen: args.listen.clone(),
            no_udp: args.no_udp,
            metrics_listen: args.metrics_listen.clone(),
            control_listen: args.control_listen.clone(),
            control_token: resolve_cli_control_token(&args)?,
            otlp_endpoint: args.otlp_endpoint.clone(),
            log_level: args.log_level.clone(),
            log_format: args.log_format.clone(),
            memory_limit: cli_memory_limit,
        };
        apply_cli_overrides(&mut cfg, &overrides)?;
        let listen = cfg.listen.clone();
        let listen_udp = cfg.listen_udp;
        let memory_limit = cfg.memory_limit;
        let max_connections = cfg.max_connections;
        let tcp_idle_secs = cfg.tcp_idle_secs;
        let control_listen = cfg.control_listen.clone();
        let control_token = cfg.control_token.clone();
        let review_listen = cfg.review_listen.clone();
        let review_allow_transfer = cfg.review_allow_transfer.clone();
        let review_tls = cfg.review_tls;
        let review_tls_names = cfg.review_tls_names.clone();
        let metrics_listen = cfg.metrics_listen.clone();
        let boot = BootDaemonSnapshot {
            listen: listen.clone(),
            listen_udp,
            control_listen: control_listen.clone(),
            control_token: control_token.clone(),
            metrics_listen: metrics_listen.clone(),
            memory_limit,
            log_format: cfg.log_format.clone(),
            otlp_endpoint: cfg.otlp_endpoint.clone(),
            otlp_service_name: cfg.otlp_service_name.clone(),
        };
        init_observe_from(
            &cfg.log_level,
            &cfg.log_format,
            cfg.otlp_endpoint.clone(),
            cfg.otlp_service_name.clone(),
        )?;
        if !metrics_listen.trim().is_empty() {
            let handle = install_metrics()?;
            serve_metrics(&metrics_listen, handle)?;
        }
        let state = serve_state_from_config(&cfg)?;
        control_opts = serve_control_opts_from_cfg(&cfg)?;
        if let Some(tls) = &cfg.tls {
            tls_listen = tls.listen.clone();
            acme_cfg = tls.acme.clone();
            if acme_cfg.is_some() {
                ensure_bootstrap_certs(&tls.material)?;
            }
            tls_state = Some(
                dwg_dnssec_signer::inline::tls::TlsServerState::load(
                    tls.material.clone(),
                    tls.server_opts.clone(),
                )
                .context("daemon.tls certificate material")?,
            );
        }
        quic_cfg = cfg.quic.clone();
        reload_ctx = Some(Arc::new(ReloadContext::new(
            cfg_path.clone(),
            overrides,
            boot,
        )));
        (
            state,
            listen,
            listen_udp,
            memory_limit,
            max_connections,
            tcp_idle_secs,
            control_listen,
            control_token,
            review_listen,
            review_allow_transfer,
            review_tls,
            review_tls_names,
        )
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
        if cli_memory_limit.is_some() && args.data_dir.is_none() {
            bail!("--memory-limit requires --data-dir (MemoryStore forbidden under a memory cap)");
        }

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
        let control_listen = args.control_listen.clone().unwrap_or_default();
        let control_token = resolve_cli_control_token(&args)?.unwrap_or_default();
        if !control_listen.trim().is_empty() && control_token.is_empty() {
            bail!(
                "--control-listen is set but control token is empty \
                 (--control-token, --control-token-file, or DWG_CONTROL_TOKEN)"
            );
        }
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
        let upstreams = match &args.upstream {
            Some(addr) => vec![dwg_dnssec_signer::inline::serve::RuntimeUpstream {
                addr: addr.clone(),
                tsig: upstream_tsig,
                tls: false,
                tls_server_name: None,
                tls_ca: None,
                tls_insecure: false,
                tls_client_cert: None,
                tls_client_key: None,
            }],
            None => Vec::new(),
        };
        let notify_peers = args
            .notify_peers
            .iter()
            .map(|addr| dwg_dnssec_signer::inline::serve::RuntimeNotifyPeer {
                addr: addr.clone(),
                tsig: egress_tsig.clone(),
            })
            .collect();
        state.insert_zone(ZoneRuntime {
            zone,
            key_dir: key_dir.clone(),
            data_dir: args.data_dir.clone(),
            hooks: None,
            review: None,
            parent_ds: None,
            // CLI-only serve has no `[zones.dnskey_evidence]`; keep evidence off
            // (TOML path defaults require_dnskey_evidence = true).
            dnskey_evidence: dwg_dnssec_signer::inline::dnskey_evidence::DnskeyEvidenceConfig {
                require_dnskey_evidence: false,
                ..Default::default()
            },
            dsync: None,
            configured_strategy: dwg_dnssec_signer::crypto::rollover::RolloverStrategy::default(),
            journal,
            upstreams,
            refresh_secs: args.refresh_secs,
            notify_peers,
            notify_opts: dwg_dnssec_signer::inline::notify::NotifySendOpts::default(),
            ddns_peers: args.ddns_peers.clone(),
            egress_tsig,
            allow_transfer: dwg_dnssec_signer::inline::config::TransferAcl::Unrestricted,
            allow_query: None,
            transfer_auth: dwg_dnssec_signer::inline::acl::TransferAuth::Open,
            allow_update: dwg_dnssec_signer::inline::acl::PeerAcl::Any,
            allow_notify: dwg_dnssec_signer::inline::acl::PeerAcl::Any,
            refresh_tx: None,
            role: ZoneRole::Static,
            resign: ResignPolicy::default(),
            resign_cursor: None,
            keyset_cursor: None,
            resign_last_tick: None,
            publish: dwg_dnssec_signer::inline::PublishPolicy::stream(),
            serial_policy: dwg_dnssec_signer::serial::SerialPolicy::Increment,
            published: None,
            pending: dwg_dnssec_signer::inline::publish::PendingPublish::default(),
            zonemd: None,
            zonemd_scheme: dwg_dnssec_signer::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            merkle3: None,
            apex_txt: Vec::new(),
            provide_zoneversion: true,
            provide_backend_version: false,
            backend_version_rr: true,
            blocked: false,
            frozen: false,
            pending_review: None,
            review_bypass_once: false,
            pending_candidate: None,
            working_gen: 0,
            live_store: None,
            multi_signer: dwg_dnssec_signer::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: dwg_dnssec_signer::inline::config::ResolvedOfflineKsk::default(),
        })?;
        // Optional live-state DB beside the zone store (enables backup/restore).
        if let Some(dd) = &args.data_dir {
            let live = Arc::new(
                dwg_dnssec_signer::inline::live_state_store::LiveStateStore::open(dd)?,
            );
            state.live_store = Some(Arc::clone(&live));
            for arc in state.zones.values() {
                let mut rt = dwg_dnssec_signer::inline::lock_zone(arc);
                let _ = live.migrate_zone_from_sidecars(rt.apex(), &rt.key_dir, true);
                if let Ok(Some(g)) = live.load_gates(rt.apex()) {
                    rt.blocked = g.blocked;
                    rt.frozen = g.frozen;
                }
                rt.live_store = Some(Arc::clone(&live));
            }
        }
        (
            state,
            args.listen
                .clone()
                .unwrap_or_else(|| "127.0.0.1:5353".into()),
            !args.no_udp,
            cli_memory_limit,
            256usize,
            60u64,
            control_listen,
            control_token,
            String::new(),
            dwg_dnssec_signer::inline::acl::PeerAcl::loopback(),
            false,
            Vec::new(),
        )
    };

    if state.zones.is_empty() {
        bail!("no zones loaded");
    }

    attach_control_store(&mut control_opts, &state);
    let state = Arc::new(Mutex::new(state));
    if let Some(ctx) = &reload_ctx {
        spawn_sighup_watcher(Arc::clone(ctx), Arc::clone(&state));
    }
    let mut control_handle: Option<ControlHandle> = None;
    if !control_listen.trim().is_empty() {
        control_opts.ui_dir = args.ui_dir.clone();
        control_handle = Some(serve_control(
            &control_listen,
            &control_token,
            &listen,
            Arc::clone(&state),
            reload_ctx.clone(),
            control_opts,
        )?);
    }

    let serve_result = serve_tcp(
        ServeOptions {
            listen,
            listen_udp,
            memory_limit,
            max_connections,
            tcp_idle: std::time::Duration::from_secs(tcp_idle_secs.max(1)),
            shutdown_drain: std::time::Duration::from_secs(
                tcp_idle_secs.max(1).saturating_mul(2).max(60),
            ),
            review_listen,
            review_allow_transfer,
            review_tls,
            review_tls_names,
            tls: tls_state,
            tls_listen,
            acme: acme_cfg,
            quic: quic_cfg,
        },
        state,
    );
    // Flush in-flight control responses (e.g. shutdown wait:true) before exit.
    if let Some(h) = control_handle.take() {
        h.shutdown_and_join(std::time::Duration::from_secs(5));
    }
    serve_result
}

/// If ACME is enabled and cert/key files are missing, write a short-lived
/// self-signed pair so the XoT listener can bind; ACME overwrites them on issue.
fn ensure_bootstrap_certs(
    material: &dwg_dnssec_signer::inline::tls::TlsMaterial,
) -> Result<()> {
    use dwg_dnssec_signer::inline::tls::TlsMaterial;
    let TlsMaterial::Separate {
        cert_file,
        key_file,
    } = material
    else {
        return Ok(());
    };
    if cert_file.is_file() && key_file.is_file() {
        return Ok(());
    }
    eprintln!(
        "warning: daemon.tls certs missing; writing ephemeral self-signed to {} \
         (ACME will replace)",
        cert_file.display()
    );
    if let Some(parent) = cert_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(parent) = key_file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key = rcgen::KeyPair::generate().context("generate bootstrap TLS key")?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()])
        .context("bootstrap TLS params")?;
    // Expire quickly so ACME's renew-before-expiry logic issues a real cert soon.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(1);
    params.not_after = now + time::Duration::hours(1);
    params
        .key_usages
        .push(rcgen::KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let cert = params
        .self_signed(&key)
        .context("bootstrap self-signed cert")?;
    std::fs::write(cert_file, cert.pem())?;
    std::fs::write(key_file, key.serialize_pem())?;
    Ok(())
}

fn serve_control_opts_from_cfg(
    cfg: &dwg_dnssec_signer::inline::config::ResolvedConfig,
) -> Result<ServeControlOpts> {
    let auth = ControlAuthSettings {
        proxy: ProxyAuthConfig {
            enabled: cfg.proxy_auth.enabled,
            user_header: cfg.proxy_auth.user_header.clone(),
            name_header: cfg.proxy_auth.name_header.clone(),
            groups_header: cfg.proxy_auth.groups_header.clone(),
        },
        authz: AuthzConfig {
            read_groups: cfg.authz.read_groups.clone(),
            operator_groups: cfg.authz.operator_groups.clone(),
            admin_groups: cfg.authz.admin_groups.clone(),
        },
    };
    Ok(ServeControlOpts {
        auth,
        api_keys: None, // filled from ServeState.live_store after load
        ui_dir: None,
    })
}

fn attach_control_store(
    opts: &mut ServeControlOpts,
    state: &dwg_dnssec_signer::inline::ServeState,
) {
    if let Some(live) = &state.live_store {
        opts.api_keys = Some(Arc::new(ControlStore::from_live(Arc::clone(live))));
    }
}

fn resolve_cli_control_token(args: &ServeArgs) -> Result<Option<String>> {
    if let Some(path) = &args.control_token_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading --control-token-file {}", path.display()))?;
        return Ok(Some(text.trim().to_string()));
    }
    if let Some(t) = &args.control_token {
        return Ok(Some(t.clone()));
    }
    if let Ok(t) = std::env::var("DWG_CONTROL_TOKEN") {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Ok(Some(t));
        }
    }
    Ok(None)
}

fn run_ctl(args: CtlArgs) -> Result<()> {
    let token = if let Some(path) = &args.token_file {
        std::fs::read_to_string(path)
            .with_context(|| format!("reading --token-file {}", path.display()))?
            .trim()
            .to_string()
    } else if let Some(t) = args.token.clone() {
        t
    } else {
        // Optional ctl.toml: url + token
        load_ctl_config_token().unwrap_or_default()
    };
    if token.is_empty() {
        bail!("control token required (--token, --token-file, or DWG_CONTROL_TOKEN)");
    }
    let base = args.url.trim_end_matches('/').to_string();
    if let CtlCommand::RolloverWatch { zone, interval_ms } = &args.command {
        return run_ctl_rollover_watch(&base, &token, zone.as_deref(), *interval_ms, args.quiet);
    }
    if let CtlCommand::Backup {
        output,
        no_toml,
        redact_secrets,
    } = &args.command
    {
        return run_ctl_backup(
            &base,
            &token,
            output.as_deref(),
            !*no_toml,
            *redact_secrets,
            args.quiet,
        );
    }
    if let CtlCommand::Restore {
        file,
        apply_toml,
        force,
    } = &args.command
    {
        return run_ctl_restore(&base, &token, file, *apply_toml, *force, args.quiet);
    }
    let mut jfdi_header: Option<String> = None;
    let (method, path, body) = match &args.command {
        CtlCommand::Status => ("GET", "/v1/status".to_string(), None),
        CtlCommand::Zones => ("GET", "/v1/zones".to_string(), None),
        CtlCommand::Zone { apex } => ("GET", format!("/v1/zones/{}", enc_apex(apex)), None),
        CtlCommand::Refresh { apex, force, axfr } => (
            "POST",
            format!("/v1/zones/{}/refresh", enc_apex(apex)),
            Some(json!({"force": force, "axfr": axfr}).to_string()),
        ),
        CtlCommand::Notify { apex } => {
            ("POST", format!("/v1/zones/{}/notify", enc_apex(apex)), None)
        }
        CtlCommand::Publish { apex } => {
            ("POST", format!("/v1/zones/{}/publish", enc_apex(apex)), None)
        }
        CtlCommand::Block { apex } => {
            ("POST", format!("/v1/zones/{}/block", enc_apex(apex)), None)
        }
        CtlCommand::Unblock { apex } => {
            ("POST", format!("/v1/zones/{}/unblock", enc_apex(apex)), None)
        }
        CtlCommand::Freeze { apex } => {
            ("POST", format!("/v1/zones/{}/freeze", enc_apex(apex)), None)
        }
        CtlCommand::Unfreeze { apex } => {
            ("POST", format!("/v1/zones/{}/unfreeze", enc_apex(apex)), None)
        }
        CtlCommand::LogLevel { level: None } => ("GET", "/v1/log-level".to_string(), None),
        CtlCommand::LogLevel { level: Some(l) } => (
            "PUT",
            "/v1/log-level".to_string(),
            Some(json!({"level": l}).to_string()),
        ),
        CtlCommand::Events => ("GET", "/v1/events".to_string(), None),
        CtlCommand::Event { apex, name } => (
            "POST",
            format!("/v1/zones/{}/events/{}", enc_apex(apex), enc_apex(name)),
            None,
        ),
        CtlCommand::Reload => ("POST", "/v1/reload".to_string(), None),
        CtlCommand::Shutdown {
            wait,
            timeout_secs,
        } => (
            "POST",
            "/v1/shutdown".to_string(),
            Some(json!({"wait": wait, "timeout_secs": timeout_secs}).to_string()),
        ),
        CtlCommand::KeysReload { apex } => (
            "POST",
            format!("/v1/zones/{}/keys/reload", enc_apex(apex)),
            None,
        ),
        CtlCommand::RolloverStatus { apex } => (
            "GET",
            format!("/v1/zones/{}/rollover", enc_apex(apex)),
            None,
        ),
        CtlCommand::RolloverStart {
            apex,
            method,
            algorithm,
            successor,
            bits,
            algorithm_csk,
            timing_ttl_dnskey,
            timing_ttl_ds,
            timing_ttl_data,
            timing_propagation_delay,
            timing_publish_safety,
            timing_signature_validity,
            timing_retire_safety,
            timing_parent_registration_delay,
        } => {
            let mut body = json!({ "method": method });
            if let Some(v) = algorithm {
                body["algorithm"] = json!(v);
            }
            if let Some(v) = successor {
                body["successor"] = json!(v);
            }
            if let Some(v) = bits {
                body["bits"] = json!(v);
            }
            if *algorithm_csk {
                body["algorithm_csk"] = json!(true);
            }
            if let Some(v) = timing_ttl_dnskey {
                body["timing_ttl_dnskey"] = json!(v);
            }
            if let Some(v) = timing_ttl_ds {
                body["timing_ttl_ds"] = json!(v);
            }
            if let Some(v) = timing_ttl_data {
                body["timing_ttl_data"] = json!(v);
            }
            if let Some(v) = timing_propagation_delay {
                body["timing_propagation_delay"] = json!(v);
            }
            if let Some(v) = timing_publish_safety {
                body["timing_publish_safety"] = json!(v);
            }
            if let Some(v) = timing_signature_validity {
                body["timing_signature_validity"] = json!(v);
            }
            if let Some(v) = timing_retire_safety {
                body["timing_retire_safety"] = json!(v);
            }
            if let Some(v) = timing_parent_registration_delay {
                body["timing_parent_registration_delay"] = json!(v);
            }
            (
                "POST",
                format!("/v1/zones/{}/rollover", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::RolloverAdvance {
            apex,
            resign_percent,
            jfdi,
        } => {
            if let Some(r) = jfdi {
                let r = r.trim();
                if r.is_empty() {
                    bail!("--jfdi requires a non-empty reason");
                }
                jfdi_header = Some(r.to_string());
            }
            (
                "POST",
                format!("/v1/zones/{}/rollover/advance", enc_apex(apex)),
                Some(json!({"resign_percent": resign_percent}).to_string()),
            )
        }
        CtlCommand::RolloverPropose {
            apex,
            resign_percent,
            jfdi,
        } => {
            if let Some(r) = jfdi {
                let r = r.trim();
                if r.is_empty() {
                    bail!("--jfdi requires a non-empty reason");
                }
                jfdi_header = Some(r.to_string());
            }
            (
                "POST",
                format!("/v1/zones/{}/rollover/propose", enc_apex(apex)),
                Some(json!({"resign_percent": resign_percent}).to_string()),
            )
        }
        CtlCommand::RolloverCandidate { apex } => (
            "GET",
            format!("/v1/zones/{}/rollover/candidate", enc_apex(apex)),
            None,
        ),
        CtlCommand::RolloverCommit { apex } => (
            "POST",
            format!("/v1/zones/{}/rollover/candidate", enc_apex(apex)),
            None,
        ),
        CtlCommand::RolloverDiscard { apex } => (
            "DELETE",
            format!("/v1/zones/{}/rollover/candidate", enc_apex(apex)),
            None,
        ),
        CtlCommand::RolloverAck { zone, kind } => (
            "POST",
            format!("/v1/zones/{}/rollover/ack", enc_apex(zone)),
            Some(json!({"kind": kind}).to_string()),
        ),
        CtlCommand::RolloverAbort { zone } => (
            "POST",
            format!("/v1/zones/{}/rollover/abort", enc_apex(zone)),
            None,
        ),
        CtlCommand::RolloverDs { zone } => (
            "GET",
            format!("/v1/zones/{}/rollover/ds", enc_apex(zone)),
            None,
        ),
        CtlCommand::RolloverReconcile { zone } => (
            "POST",
            format!("/v1/zones/{}/rollover/reconcile", enc_apex(zone)),
            None,
        ),
        CtlCommand::RolloverStrategy { zone } => (
            "GET",
            format!("/v1/zones/{}/rollover/strategy", enc_apex(zone)),
            None,
        ),
        CtlCommand::RolloverStrategySet {
            zone,
            preset,
            auto_advance,
            zsk_interval_secs,
            ksk_interval_secs,
            reason,
        } => {
            if reason.trim().is_empty() {
                bail!("--reason must be non-empty");
            }
            let mut body = json!({"reason": reason});
            if let Some(v) = preset {
                body["preset"] = json!(v);
            }
            if let Some(v) = auto_advance {
                body["auto_advance"] = json!(v);
            }
            if let Some(v) = zsk_interval_secs {
                body["zsk_interval_secs"] = json!(v);
            }
            if let Some(v) = ksk_interval_secs {
                body["ksk_interval_secs"] = json!(v);
            }
            (
                "PUT",
                format!("/v1/zones/{}/rollover/strategy", enc_apex(zone)),
                Some(body.to_string()),
            )
        }
        CtlCommand::RolloverStrategyClear { zone } => (
            "DELETE",
            format!("/v1/zones/{}/rollover/strategy", enc_apex(zone)),
            None,
        ),
        CtlCommand::KeysMint {
            apex,
            algorithm,
            role,
            engine,
            hsm_server,
            size,
            spare,
        } => {
            let mut body = json!({"algorithm": algorithm, "role": role, "spare": spare});
            if let Some(v) = engine {
                body["engine"] = json!(v);
            }
            if let Some(v) = hsm_server {
                body["hsm_server"] = json!(v);
            }
            if let Some(v) = size {
                body["size"] = json!(v);
            }
            (
                "POST",
                format!("/v1/zones/{}/keys", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::PeerDnskeyList { apex } => (
            "GET",
            format!("/v1/zones/{}/peer-dnskeys", enc_apex(apex)),
            None,
        ),
        CtlCommand::PeerDnskeyAdd {
            apex,
            key,
            presentation,
            provider,
        } => {
            let mut body = json!({});
            if let Some(p) = key {
                body["path"] = json!(p.display().to_string());
            }
            if let Some(p) = presentation {
                body["presentation"] = json!(p);
            }
            if let Some(p) = provider {
                body["provider"] = json!(p);
            }
            (
                "POST",
                format!("/v1/zones/{}/peer-dnskeys", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::PeerDnskeyRemove { apex, key_tag } => (
            "DELETE",
            format!("/v1/zones/{}/peer-dnskeys/{key_tag}", enc_apex(apex)),
            None,
        ),
        CtlCommand::CsyncGet { apex } => {
            ("GET", format!("/v1/zones/{}/csync", enc_apex(apex)), None)
        }
        CtlCommand::CsyncSet {
            apex,
            flags,
            types,
            ttl,
            immediate,
            soaminimum,
        } => {
            let mut body = json!({
                "immediate": immediate,
                "soaminimum": soaminimum,
            });
            if let Some(f) = flags {
                body["flags"] = json!(f);
            }
            if let Some(t) = types {
                body["types"] = json!(t);
            }
            if let Some(t) = ttl {
                body["ttl"] = json!(t);
            }
            (
                "PUT",
                format!("/v1/zones/{}/csync", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::CsyncClear { apex } => (
            "DELETE",
            format!("/v1/zones/{}/csync", enc_apex(apex)),
            None,
        ),
        CtlCommand::SkrShow { apex } => {
            ("GET", format!("/v1/zones/{}/skr", enc_apex(apex)), None)
        }
        CtlCommand::SkrImport { apex, path, text } => {
            let mut body = json!({});
            if let Some(p) = path {
                body["path"] = json!(p.display().to_string());
            }
            if let Some(t) = text {
                body["text"] = json!(t);
            }
            (
                "POST",
                format!("/v1/zones/{}/skr", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::Reviews => ("GET", "/v1/reviews".to_string(), None),
        CtlCommand::ReviewApprove { id } => (
            "POST",
            format!("/v1/reviews/{}/approve", enc_apex(id)),
            None,
        ),
        CtlCommand::ReviewReject { id } => (
            "POST",
            format!("/v1/reviews/{}/reject", enc_apex(id)),
            None,
        ),
        CtlCommand::RolloverWatch { .. } => unreachable!("handled above"),
        CtlCommand::Backup { .. } | CtlCommand::Restore { .. } => {
            unreachable!("handled above")
        }
        CtlCommand::ConfigEffective => ("GET", "/v1/config/effective".to_string(), None),
        CtlCommand::LiveConfig { apex } => (
            "GET",
            format!("/v1/zones/{}/live-config", enc_apex(apex)),
            None,
        ),
    };
    let url = format!("{base}{path}");
    let auth = format!("Bearer {token}");
    let result = match (method, body) {
        ("GET", _) => ureq::get(&url).header("Authorization", &auth).call(),
        ("DELETE", _) => ureq::delete(&url).header("Authorization", &auth).call(),
        ("PUT", Some(b)) => ureq::put(&url)
            .header("Authorization", &auth)
            .header("Content-Type", "application/json")
            .send(b),
        ("PUT", None) => ureq::put(&url)
            .header("Authorization", &auth)
            .header("Content-Type", "application/json")
            .send("{}"),
        (_, b) => {
            let mut req = ureq::post(&url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json");
            if let Some(j) = &jfdi_header {
                req = req.header("X-DWG-JFDI", j);
            }
            req.send(b.unwrap_or_else(|| "{}".to_string()))
        }
    };
    match result {
        Ok(mut r) => {
            let status = r.status();
            let text = r
                .body_mut()
                .read_to_string()
                .unwrap_or_else(|_| String::new());
            if !args.quiet {
                if text.is_empty() {
                    println!("{}", status.as_u16());
                } else {
                    println!("{text}");
                }
            }
            if status.as_u16() >= 400 {
                std::process::exit(1);
            }
            Ok(())
        }
        Err(e) => {
            // ureq 3: HTTP error responses are Ok with status; transport errors are Err.
            eprintln!("{e}");
            Err(e.into())
        }
    }
}

fn run_ctl_backup(
    base: &str,
    token: &str,
    output: Option<&std::path::Path>,
    include_toml: bool,
    redact_secrets: bool,
    quiet: bool,
) -> Result<()> {
    let url = format!(
        "{base}/v1/backup?include_toml={include_toml}&redact_secrets={redact_secrets}"
    );
    let auth = format!("Bearer {token}");
    let mut resp = ureq::get(&url)
        .header("Authorization", &auth)
        .call()
        .context("GET /v1/backup")?;
    let status = resp.status();
    let text = resp
        .body_mut()
        .read_to_string()
        .unwrap_or_else(|_| String::new());
    if status.as_u16() >= 400 {
        eprintln!("{text}");
        bail!("backup failed: HTTP {}", status.as_u16());
    }
    if let Some(path) = output {
        std::fs::write(path, &text).with_context(|| format!("write {}", path.display()))?;
        if !quiet {
            eprintln!("wrote {}", path.display());
        }
    } else {
        print!("{text}");
    }
    Ok(())
}

fn run_ctl_restore(
    base: &str,
    token: &str,
    file: &std::path::Path,
    apply_toml: bool,
    force: bool,
    quiet: bool,
) -> Result<()> {
    let body = std::fs::read_to_string(file)
        .with_context(|| format!("reading dump {}", file.display()))?;
    let url = format!("{base}/v1/restore?apply_toml={apply_toml}&force={force}");
    let auth = format!("Bearer {token}");
    let mut resp = ureq::post(&url)
        .header("Authorization", &auth)
        .header("Content-Type", "application/json")
        .send(&body)
        .context("POST /v1/restore")?;
    let status = resp.status();
    let text = resp
        .body_mut()
        .read_to_string()
        .unwrap_or_else(|_| String::new());
    if !quiet {
        println!("{text}");
    }
    if status.as_u16() >= 400 {
        bail!("restore failed: HTTP {}", status.as_u16());
    }
    Ok(())
}

fn run_ctl_rollover_watch(
    base: &str,
    token: &str,
    zone: Option<&str>,
    interval_ms: u64,
    quiet: bool,
) -> Result<()> {
    let path = match zone {
        Some(z) => format!(
            "/v1/zones/{}/rollover/stream?interval_ms={interval_ms}",
            enc_apex(z)
        ),
        None => format!("/v1/rollover/stream?interval_ms={interval_ms}"),
    };
    let url = format!("{base}{path}");
    let auth = format!("Bearer {token}");
    // No global timeout — the stream stays open until the operator hits Ctrl-C.
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(None)
        .build()
        .new_agent();
    let mut resp = agent
        .get(&url)
        .header("Authorization", &auth)
        .header("Accept", "text/event-stream")
        .call()
        .with_context(|| format!("GET {url}"))?;
    let status = resp.status().as_u16();
    if status >= 400 {
        let text = resp
            .body_mut()
            .read_to_string()
            .unwrap_or_else(|_| String::new());
        eprintln!("{text}");
        bail!("HTTP {status}");
    }
    // Long-lived SSE: disable ureq's default body read timeout via unlimited reader.
    let body = resp.body_mut().as_reader();
    use std::io::{BufRead, BufReader};
    let reader = BufReader::new(body);
    let mut data = String::new();
    let mut event = String::from("message");
    for line in reader.lines() {
        let line = line.context("reading SSE")?;
        if line.is_empty() {
            if !data.is_empty() && !quiet {
                if event != "message" {
                    println!("event: {event}");
                }
                println!("{data}");
                println!();
            }
            data.clear();
            event = String::from("message");
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("data:") {
            let piece = rest.strip_prefix(' ').unwrap_or(rest);
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(piece);
        }
    }
    Ok(())
}

fn enc_apex(s: &str) -> String {
    // Percent-encode for path segments (dots are fine unencoded).
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn load_ctl_config_token() -> Option<String> {
    let home = std::env::var_os("HOME")?;
    let path = PathBuf::from(home).join(".config/dwg-dnssec-signer/ctl.toml");
    let text = std::fs::read_to_string(path).ok()?;
    // Minimal parse: token = "..."
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("token") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let v = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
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
        sign_alg: Default::default(),
    })
}
