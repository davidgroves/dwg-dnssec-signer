//! Incremental / inline DNSSEC signer daemon (experimental).
//!
//! Hot path: apply small unsigned RR deltas, patch NSEC/NSEC3, emit signed
//! diffs. ZONEMD requires periodic publish (`signing.zonemd`). `serve` speaks TCP AXFR/IXFR out, UPDATE in,
//! UDP/TCP NOTIFY, optional upstream IXFR/AXFR ingress, outbound NOTIFY/DDNS,
//! and TSIG (HMAC-SHA256/384/512). Multi-zone via `--config` TOML (catalog-ready).

use anyhow::{bail, Context, Result};
use clap::Parser;
use dwg_dnssec_signer::cli::inline::{
    Cli, Commands, ControlKeygenArgs, CtlApiKeyCommand, CtlArgs, CtlCommand, CtlOutputFormat,
    DenialCli, LoadArgs, ServeArgs, SmokeArgs,
};
use dwg_dnssec_signer::crypto::algorithm::Algorithm;
use dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir;
use dwg_dnssec_signer::crypto::keygen::generate_key;
use dwg_dnssec_signer::inline::apply::{apply_rr_delta, UnsignedDelta};
use dwg_dnssec_signer::inline::bootstrap::bootstrap_from_zonefile;
use dwg_dnssec_signer::inline::config::load_file_with_raw;
use dwg_dnssec_signer::inline::control::{
    serve_control, AuthzConfig, ControlAuthSettings, ControlHandle, ControlStore, ProxyAuthConfig,
    ServeControlOpts,
};
use dwg_dnssec_signer::inline::loader::serve_state_from_config;
use dwg_dnssec_signer::inline::nsec_incr;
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
use dwg_dnssec_signer::inline::state::{DenialMode, InlineConfig, InlineZone, OwnerData};
use dwg_dnssec_signer::inline::verify_chain::verify_denial_chain;
use dwg_dnssec_signer::inline::DiffJournal;
use dwg_dnssec_signer::name::wire::to_wire_name;
use dwg_dnssec_signer::rr::types::{T_A, T_NS, T_SOA};
use dwg_dnssec_signer::rr::RecordRef;
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Smoke(args) => run_smoke(args),
        Commands::Load(args) => run_load(args),
        Commands::Serve(args) => run_serve(args),
        Commands::ControlKeygen(args) => run_control_keygen(args),
        Commands::Ctl(args) => run_ctl(args),
    }
}

fn run_control_keygen(args: ControlKeygenArgs) -> Result<()> {
    let token = dwg_dnssec_signer::inline::control_token::mint_token_file(&args.file, args.force)?;
    println!(
        "wrote {} (mode 0600, {} bytes)",
        args.file.display(),
        token.len()
    );
    if args.print_toml {
        dwg_dnssec_signer::inline::control_token::print_toml_snippet(&args.listen, &args.file);
    }
    Ok(())
}

fn run_smoke(args: SmokeArgs) -> Result<()> {
    let dir = tempfile::tempdir().context("temp key dir")?;
    generate_key(&args.zone, Algorithm::Ed25519, true, 0, dir.path())?;
    let keys = load_keys_from_dir(dir.path(), &args.zone)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut zone = make_empty_zone(&args.zone, args.denial, keys, now, false, 0, "")?;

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
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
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
        args.updates,
        total,
        zone.soa_serial()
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
        tcp_keepalive_secs,
        xfr_keepalive,
        xfr_pad_block,
        single_outgoing_xfr,
        control_listen,
        control_token,
        review_listen,
        review_allow_transfer,
        review_tls,
        review_tls_names,
    ) = if let Some(cfg_path) = &args.config {
        let (raw_cfg, mut cfg) = load_file_with_raw(cfg_path)?;
        let overrides = CliOverrides {
            listen: args.listen.clone(),
            no_udp: args.no_udp,
            metrics_listen: args.metrics_listen.clone(),
            control_listen: args.control_listen.clone(),
            control_token: resolve_cli_control_token_override(&args)?,
            otlp_endpoint: args.otlp_endpoint.clone(),
            log_level: args.log_level.clone(),
            log_format: args.log_format.clone(),
            memory_limit: cli_memory_limit,
            hostname_target_dnssec: args.hostname_target_dnssec.clone(),
            ignore_bad_import_zonemd: args.ignore_bad_import_zonemd,
        };
        apply_cli_overrides(&mut cfg, &overrides)?;
        // CLI --control-token-file pointing at a missing path: mint there.
        if let Some(path) = &args.control_token_file {
            if cfg.control_token.is_empty() && !path.is_file() {
                let ensured = dwg_dnssec_signer::inline::control_token::ensure_control_token(
                    &cfg.control_listen,
                    cfg.control_token_auto,
                    dwg_dnssec_signer::inline::control_token::ResolvedControlToken {
                        token: String::new(),
                        path: Some(path.clone()),
                        auto_minted: false,
                    },
                    path,
                )?;
                cfg.control_token = ensured.token;
                cfg.control_token_path = ensured.path;
                cfg.control_token_auto_minted = ensured.auto_minted;
            } else if path.is_file() && overrides.control_token.is_some() {
                cfg.control_token_path = Some(path.clone());
                cfg.control_token_auto_minted = false;
            }
        }
        let listen = cfg.listen.clone();
        let listen_udp = cfg.listen_udp;
        let memory_limit = cfg.memory_limit;
        let max_connections = cfg.max_connections;
        let tcp_idle_secs = cfg.tcp_idle_secs;
        let tcp_keepalive_secs = cfg.tcp_keepalive_secs;
        let xfr_keepalive = cfg.xfr_keepalive;
        let xfr_pad_block = cfg.xfr_pad_block;
        let single_outgoing_xfr = cfg.single_outgoing_xfr;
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
            single_outgoing_xfr,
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
            raw_cfg,
        )));
        (
            state,
            listen,
            listen_udp,
            memory_limit,
            max_connections,
            tcp_idle_secs,
            tcp_keepalive_secs,
            xfr_keepalive,
            xfr_pad_block,
            single_outgoing_xfr,
            control_listen,
            control_token,
            review_listen,
            review_allow_transfer,
            review_tls,
            review_tls_names,
        )
    } else {
        let dnssec_mode = dwg_dnssec_signer::inline::dns_target::parse_hostname_target_dnssec(
            args.hostname_target_dnssec.as_deref().unwrap_or("off"),
        )
        .context("--hostname-target-dnssec")?;
        dwg_dnssec_signer::inline::dns_target::configure_hostname_resolver(dnssec_mode);
        let mut tune = dwg_dnssec_signer::tune::snapshot();
        tune.edns_udp_size = args.edns_udp_size;
        tune.udp_recv_bytes = args.udp_recv_bytes;
        tune.axfr_msg_max = args.axfr_msg_max;
        tune.transfer_history_cap = args.transfer_history_cap;
        tune.transfer_history_per_zone = args.transfer_history_per_zone;
        tune.transfer_stall_secs = args.transfer_stall_secs;
        tune.xfr_connect_timeout_secs = args.xfr_connect_timeout_secs;
        tune.xfr_io_timeout_secs = args.xfr_io_timeout_secs;
        tune.notify_timeout_secs = args.notify_timeout_secs;
        tune.tsig_fudge_secs = args.tsig_fudge_secs;
        dwg_dnssec_signer::tune::configure(&tune);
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
            bootstrap_from_zonefile(&mut zone, input, now, args.dnskey_ttl)?;
        }
        verify_denial_chain(&zone)?;
        let log_level = args
            .log_level
            .clone()
            .or_else(|| std::env::var("DWG_LOG_LEVEL").ok())
            .or_else(|| std::env::var("RUST_LOG").ok())
            .unwrap_or_else(|| "info".into());
        let log_format = args.log_format.clone().unwrap_or_else(|| "json".into());
        let metrics_listen = args
            .metrics_listen
            .clone()
            .unwrap_or_else(|| "127.0.0.1:9100".into());
        let control_listen = args.control_listen.clone().unwrap_or_default();
        let mint_path = args
            .control_token_file
            .clone()
            .or_else(|| {
                args.data_dir
                    .as_ref()
                    .map(|d| d.join(dwg_dnssec_signer::inline::control_token::DEFAULT_TOKEN_REL))
            })
            .unwrap_or_else(|| {
                PathBuf::from(dwg_dnssec_signer::inline::control_token::DEFAULT_TOKEN_REL)
            });
        let explicit = dwg_dnssec_signer::inline::control_token::resolve_explicit_token(
            args.control_token.as_deref().unwrap_or(""),
            args.control_token_file.as_deref(),
            None,
        )?;
        let resolved = dwg_dnssec_signer::inline::control_token::ensure_control_token(
            &control_listen,
            None,
            explicit,
            &mint_path,
        )?;
        let control_token = resolved.token;
        control_opts.control_token_path = resolved.path;
        control_opts.control_token_auto_minted = resolved.auto_minted;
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
        let sig0 = args
            .sig0_key
            .as_deref()
            .map(|p| dwg_dnssec_signer::inline::sig0::load_sig0_key(p, None))
            .transpose()
            .context("--sig0-key")?;
        if let Some(k) = &sig0 {
            if k.signer.is_none() {
                bail!("--sig0-key needs a matching .private file");
            }
        }
        if sig0.is_some() && (upstream_tsig.is_some() || !tsig.is_empty()) {
            bail!("--sig0-key cannot be combined with TSIG on the same CLI-only serve");
        }
        if args.gss_keytab.is_some()
            && (sig0.is_some() || upstream_tsig.is_some() || !tsig.is_empty())
        {
            bail!("--gss-keytab cannot be combined with TSIG or SIG(0) on the same CLI-only serve");
        }
        let journal = zone
            .store
            .load_journal(args.journal)
            .unwrap_or_else(|_| DiffJournal::new(args.journal));

        let mut state = ServeState::empty(tsig);
        state.ignore_bad_import_zonemd = args.ignore_bad_import_zonemd;
        state.tsig_required = tsig_required;
        if let Some(k) = sig0.clone() {
            state.sig0.insert(k);
        }
        if let Some(kt) = &args.gss_keytab {
            state
                .gss
                .configure(Some(kt.clone()), args.gss_principal.clone(), None)?;
            dwg_dnssec_signer::inline::gss_tsig::set_daemon_state(state.gss.clone());
        }
        let upstreams = match &args.upstream {
            Some(addr) => vec![dwg_dnssec_signer::inline::serve::RuntimeUpstream {
                addr: addr.clone(),
                tsig: upstream_tsig,
                sig0: sig0.clone(),
                gss: args.gss_keytab.is_some(),
                tls: false,
                tls_server_name: None,
                tls_ca: None,
                tls_insecure: false,
                tls_client_cert: None,
                tls_client_key: None,
            }],
            None => Vec::new(),
        };
        if let Some(addr) = &args.upstream {
            dwg_dnssec_signer::inline::dns_target::validate_target(
                addr,
                dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
                "--upstream",
            )?;
            if dwg_dnssec_signer::inline::dns_target::spec_is_hostname(
                addr,
                dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
            ) {
                dwg_dnssec_signer::inline::dns_target::warn_hostname_target("--upstream", addr);
            }
        }
        for addr in args.notify_peers.iter().chain(args.ddns_peers.iter()) {
            dwg_dnssec_signer::inline::dns_target::validate_target(
                addr,
                dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
                "--notify/--ddns-peer",
            )?;
            if dwg_dnssec_signer::inline::dns_target::spec_is_hostname(
                addr,
                dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
            ) {
                dwg_dnssec_signer::inline::dns_target::warn_hostname_target(
                    "--notify/--ddns-peer",
                    addr,
                );
            }
        }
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
            allow_update_sig0: Vec::new(),
            transfer_sig0_keys: Vec::new(),
            allow_gss_principals: Vec::new(),
            refresh_tx: None,
            role: ZoneRole::Static,
            resign: ResignPolicy::default(),
            resign_cursor: None,
            keyset_cursor: None,
            resign_last_tick: None,
            signals_last_tick: None,
            publish: dwg_dnssec_signer::inline::PublishPolicy::stream(),
            serial_policy: dwg_dnssec_signer::serial::SerialPolicy::Increment,
            published: None,
            pending: dwg_dnssec_signer::inline::publish::PendingPublish::default(),
            zonemd: None,
            zonemd_scheme: dwg_dnssec_signer::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            merkle3: None,
            stream_zonemd_good: None,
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
            refreshing: false,
            live_store: None,
            multi_signer: dwg_dnssec_signer::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: dwg_dnssec_signer::inline::config::ResolvedOfflineKsk::default(),
            dnssec_mode: dwg_dnssec_signer::inline::dnssec_mode::DnssecMode::StripResign,
            out_xfr_busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })?;
        // Optional live-state DB beside the zone store (enables backup/restore).
        if let Some(dd) = &args.data_dir {
            let live =
                Arc::new(dwg_dnssec_signer::inline::live_state_store::LiveStateStore::open(dd)?);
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
            args.max_connections,
            args.tcp_idle_secs,
            args.tcp_keepalive_secs,
            true,
            args.xfr_pad_block,
            false,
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
            single_outgoing_xfr,
            tcp_idle: std::time::Duration::from_secs(tcp_idle_secs.max(1)),
            tcp_keepalive_secs,
            xfr_pad_block,
            xfr_keepalive,
            shutdown_drain: dwg_dnssec_signer::tune::shutdown_drain(tcp_idle_secs),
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
fn ensure_bootstrap_certs(material: &dwg_dnssec_signer::inline::tls::TlsMaterial) -> Result<()> {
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
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".into()]).context("bootstrap TLS params")?;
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
        control_token_path: cfg.control_token_path.clone(),
        control_token_auto_minted: cfg.control_token_auto_minted,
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

/// CLI override token when the file already exists (missing files mint later).
fn resolve_cli_control_token_override(args: &ServeArgs) -> Result<Option<String>> {
    if let Some(path) = &args.control_token_file {
        if path.is_file() {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading --control-token-file {}", path.display()))?;
            return Ok(Some(text.trim().to_string()));
        }
        return Ok(None);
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

fn ctl_auth_header(token: &str) -> (&'static str, String) {
    if let Some(key) = token.strip_prefix("\u{1}api:") {
        ("X-API-Key", key.to_string())
    } else {
        ("Authorization", format!("Bearer {token}"))
    }
}

fn run_ctl(args: CtlArgs) -> Result<()> {
    reset_sigpipe();
    if let CtlCommand::ConfigFmt {
        file,
        outfile,
        inplace,
    } = &args.command
    {
        return run_ctl_config_fmt(file, outfile.as_deref(), *inplace, args.quiet);
    }
    let (toml_token, toml_token_file) = load_ctl_config();
    let token = if let Some(k) = args
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        format!("\u{1}api:{k}")
    } else {
        dwg_dnssec_signer::inline::control_token::resolve_ctl_token(
            args.token.as_deref(),
            args.token_file.as_deref(),
            toml_token.as_deref(),
            toml_token_file.as_deref(),
        )?
    };
    let base = args.url.trim_end_matches('/').to_string();
    if let CtlCommand::RolloverWatch { zone, interval_ms } = &args.command {
        return run_ctl_rollover_watch(
            &base,
            &token,
            zone.as_deref(),
            *interval_ms,
            CtlPrint {
                quiet: args.quiet,
                format: args.output_format,
            },
        );
    }
    if let CtlCommand::TransferWatch {
        interval_ms,
        r#type,
        live,
        recent,
    } = &args.command
    {
        return run_ctl_transfer_watch(
            &base,
            &token,
            *interval_ms,
            r#type.as_deref(),
            *live,
            *recent,
            CtlPrint {
                quiet: args.quiet,
                format: args.output_format,
            },
        );
    }
    if let CtlCommand::Zonefile {
        apex,
        all,
        output,
        compress,
        view,
    } = &args.command
    {
        return run_ctl_zonefile(
            &base,
            &token,
            ZonefileCtlOpts {
                apex: apex.as_deref(),
                all: *all,
                output: output.as_deref(),
                compress,
                view,
                quiet: args.quiet,
            },
        );
    }
    if let CtlCommand::Backup {
        output,
        no_toml,
        include_secrets,
        redact_secrets: _,
    } = &args.command
    {
        return run_ctl_backup(
            &base,
            &token,
            output.as_deref(),
            !*no_toml,
            !*include_secrets,
            args.quiet,
        );
    }
    if let CtlCommand::Restore {
        file,
        apply_toml,
        force,
    } = &args.command
    {
        return run_ctl_restore(
            &base,
            &token,
            file,
            *apply_toml,
            *force,
            CtlPrint {
                quiet: args.quiet,
                format: args.output_format,
            },
        );
    }
    if let CtlCommand::Config { output } = &args.command {
        return run_ctl_config_toml(&base, &token, "/v1/config", output.as_deref(), args.quiet);
    }
    if let CtlCommand::ConfigEffective { output } = &args.command {
        return run_ctl_config_toml(
            &base,
            &token,
            "/v1/config/effective",
            output.as_deref(),
            args.quiet,
        );
    }
    let mut jfdi_header: Option<String> = None;
    let (method, path, body) = match &args.command {
        CtlCommand::Status => ("GET", "/v1/status".to_string(), None),
        CtlCommand::Zones => ("GET", "/v1/zones".to_string(), None),
        CtlCommand::Zone { apex } => ("GET", format!("/v1/zones/{}", enc_apex(apex)), None),
        CtlCommand::Transfers {
            r#type,
            direction,
            zone,
            live,
            recent,
        } => {
            let mut qs = Vec::new();
            if let Some(t) = r#type {
                qs.push(format!("type={t}"));
            }
            if let Some(d) = direction {
                qs.push(format!("direction={d}"));
            }
            if let Some(z) = zone {
                qs.push(format!("zone={}", enc_apex(z)));
            }
            if *live {
                qs.push("live=true".to_string());
            } else if *recent {
                qs.push("live=false".to_string());
            }
            let path = if qs.is_empty() {
                "/v1/transfers".to_string()
            } else {
                format!("/v1/transfers?{}", qs.join("&"))
            };
            ("GET", path, None)
        }
        CtlCommand::TransferCancel { id } => ("POST", format!("/v1/transfers/{id}/cancel"), None),
        CtlCommand::Refresh { apex, force, axfr } => (
            "POST",
            format!("/v1/zones/{}/refresh", enc_apex(apex)),
            Some(json!({"force": force, "axfr": axfr}).to_string()),
        ),
        CtlCommand::Notify { apex } => {
            ("POST", format!("/v1/zones/{}/notify", enc_apex(apex)), None)
        }
        CtlCommand::Publish { apex } => (
            "POST",
            format!("/v1/zones/{}/publish", enc_apex(apex)),
            None,
        ),
        CtlCommand::Block { apex } => ("POST", format!("/v1/zones/{}/block", enc_apex(apex)), None),
        CtlCommand::Unblock { apex } => (
            "POST",
            format!("/v1/zones/{}/unblock", enc_apex(apex)),
            None,
        ),
        CtlCommand::Freeze { apex } => {
            ("POST", format!("/v1/zones/{}/freeze", enc_apex(apex)), None)
        }
        CtlCommand::Unfreeze { apex } => (
            "POST",
            format!("/v1/zones/{}/unfreeze", enc_apex(apex)),
            None,
        ),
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
        CtlCommand::Shutdown { wait, timeout_secs } => (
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
        CtlCommand::KeysImport {
            apex,
            from_dir,
            replace,
        } => (
            "POST",
            format!("/v1/zones/{}/keys/import", enc_apex(apex)),
            Some(
                json!({
                    "from_dir": from_dir.display().to_string(),
                    "replace": replace,
                })
                .to_string(),
            ),
        ),
        CtlCommand::KeysExport { apex, out_dir } => (
            "POST",
            format!("/v1/zones/{}/keys/export", enc_apex(apex)),
            Some(json!({ "out_dir": out_dir.display().to_string() }).to_string()),
        ),
        CtlCommand::KeysBackup {
            apex,
            output,
            mode,
            operator_a_pub,
            operator_b_pub,
            dest_pub,
            passphrase,
        } => {
            let mut body = json!({
                "output": output.display().to_string(),
                "mode": mode,
            });
            if let Some(p) = operator_a_pub {
                body["operator_a_pub"] = json!(p.display().to_string());
            }
            if let Some(p) = operator_b_pub {
                body["operator_b_pub"] = json!(p.display().to_string());
            }
            if let Some(p) = dest_pub {
                body["dest_pub"] = json!(p.display().to_string());
            }
            if let Some(p) = passphrase {
                body["passphrase"] = json!(p);
            }
            (
                "POST",
                format!("/v1/zones/{}/keys/backup", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::KeysRestore {
            apex,
            bundle,
            mode,
            operator_a_priv,
            operator_b_priv,
            dest_priv,
            passphrase,
            replace,
        } => {
            let mut body = json!({
                "bundle": bundle.display().to_string(),
                "mode": mode,
                "replace": replace,
            });
            if let Some(p) = operator_a_priv {
                body["operator_a_priv"] = json!(p.display().to_string());
            }
            if let Some(p) = operator_b_priv {
                body["operator_b_priv"] = json!(p.display().to_string());
            }
            if let Some(p) = dest_priv {
                body["dest_priv"] = json!(p.display().to_string());
            }
            if let Some(p) = passphrase {
                body["passphrase"] = json!(p);
            }
            (
                "POST",
                format!("/v1/zones/{}/keys/restore", enc_apex(apex)),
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
            publish_cds,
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
            if let Some(v) = publish_cds {
                body["publish_cds"] = json!(v);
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
        CtlCommand::SignalsGet { apex } => {
            ("GET", format!("/v1/zones/{}/signals", enc_apex(apex)), None)
        }
        CtlCommand::SignalsSet {
            apex,
            children,
            sources,
        } => (
            "PUT",
            format!("/v1/zones/{}/signals", enc_apex(apex)),
            Some(json!({ "children": children, "sources": sources }).to_string()),
        ),
        CtlCommand::CsyncClear { apex } => (
            "DELETE",
            format!("/v1/zones/{}/csync", enc_apex(apex)),
            None,
        ),
        CtlCommand::MsStatus { apex } => (
            "GET",
            format!("/v1/zones/{}/multi-signer", enc_apex(apex)),
            None,
        ),
        CtlCommand::MsNsAdd {
            apex,
            name,
            provider,
            a,
            aaaa,
            ttl,
        } => {
            let mut body = json!({
                "name": name,
                "provider": provider,
            });
            if let Some(v) = a {
                body["a"] = json!(v);
            }
            if let Some(v) = aaaa {
                body["aaaa"] = json!(v);
            }
            if let Some(t) = ttl {
                body["ttl"] = json!(t);
            }
            (
                "POST",
                format!("/v1/zones/{}/multi-signer/ns", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::MsNsRemove {
            apex,
            name,
            provider,
        } => {
            let mut path = format!(
                "/v1/zones/{}/multi-signer/ns/{}",
                enc_apex(apex),
                enc_apex(name)
            );
            if let Some(p) = provider {
                path.push_str(&format!("?provider={}", enc_apex(p)));
            }
            ("DELETE", path, None)
        }
        CtlCommand::MsJoin {
            apex,
            provider,
            nameservers,
            a,
            aaaa,
        } => {
            let ns: Vec<_> = nameservers
                .iter()
                .map(|n| {
                    json!({
                        "name": n,
                        "provider": provider,
                        "a": a.clone().unwrap_or_default(),
                        "aaaa": aaaa.clone().unwrap_or_default(),
                    })
                })
                .collect();
            let body = json!({
                "provider": provider,
                "nameservers": ns,
            });
            (
                "POST",
                format!("/v1/zones/{}/multi-signer/join", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::MsAdvance { apex, ack } => {
            let body = json!({ "ack": ack });
            (
                "POST",
                format!("/v1/zones/{}/multi-signer/join/advance", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::MsLeave { apex, provider } => {
            let body = json!({ "provider": provider });
            (
                "POST",
                format!("/v1/zones/{}/multi-signer/leave", enc_apex(apex)),
                Some(body.to_string()),
            )
        }
        CtlCommand::MsAbort { apex } => (
            "DELETE",
            format!("/v1/zones/{}/multi-signer/recipe", enc_apex(apex)),
            None,
        ),
        CtlCommand::SkrShow { apex } => ("GET", format!("/v1/zones/{}/skr", enc_apex(apex)), None),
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
        CtlCommand::ReviewReject { id } => {
            ("POST", format!("/v1/reviews/{}/reject", enc_apex(id)), None)
        }
        CtlCommand::RolloverWatch { .. } | CtlCommand::TransferWatch { .. } => {
            unreachable!("handled above")
        }
        CtlCommand::Zonefile { .. } | CtlCommand::Backup { .. } | CtlCommand::Restore { .. } => {
            unreachable!("handled above")
        }
        CtlCommand::Config { .. }
        | CtlCommand::ConfigEffective { .. }
        | CtlCommand::ConfigFmt { .. } => {
            unreachable!("handled above")
        }
        CtlCommand::ConfigSummary => ("GET", "/v1/config/summary".to_string(), None),
        CtlCommand::LiveConfig { apex } => (
            "GET",
            format!("/v1/zones/{}/live-config", enc_apex(apex)),
            None,
        ),
        CtlCommand::AuthzMe => ("GET", "/v1/authz/me".to_string(), None),
        CtlCommand::Groups => ("GET", "/v1/authz/groups".to_string(), None),
        CtlCommand::Group { name } => ("GET", format!("/v1/authz/groups/{name}"), None),
        CtlCommand::ApiKeys { command } => match command {
            CtlApiKeyCommand::List { all } => (
                "GET",
                if *all {
                    "/v1/api-keys?all=true".to_string()
                } else {
                    "/v1/api-keys".to_string()
                },
                None,
            ),
            CtlApiKeyCommand::Mint {
                name,
                privileges,
                groups,
            } => {
                let mut binds = Vec::new();
                for g in groups {
                    let (gname, privs) = g.split_once(':').unwrap_or((g.as_str(), "view"));
                    let privileges: Vec<&str> =
                        privs.split(',').filter(|s| !s.is_empty()).collect();
                    binds.push(json!({"name": gname, "privileges": privileges}));
                }
                (
                    "POST",
                    "/v1/api-keys".to_string(),
                    Some(
                        json!({
                            "name": name,
                            "privileges": privileges,
                            "groups": binds,
                        })
                        .to_string(),
                    ),
                )
            }
            CtlApiKeyCommand::Revoke { id } => ("DELETE", format!("/v1/api-keys/{id}"), None),
        },
    };
    let url = format!("{base}{path}");
    let (hname, hval) = ctl_auth_header(&token);
    let result = match (method, body) {
        ("GET", _) => ureq::get(&url).header(hname, &hval).call(),
        ("DELETE", _) => ureq::delete(&url).header(hname, &hval).call(),
        ("PUT", Some(b)) => ureq::put(&url)
            .header(hname, &hval)
            .header("Content-Type", "application/json")
            .send(b),
        ("PUT", None) => ureq::put(&url)
            .header(hname, &hval)
            .header("Content-Type", "application/json")
            .send("{}"),
        (_, b) => {
            let mut req = ureq::post(&url)
                .header(hname, &hval)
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
                    print_ctl_body(&text, args.output_format);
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

fn run_ctl_config_fmt(
    file: &Path,
    outfile: Option<&Path>,
    inplace: bool,
    quiet: bool,
) -> Result<()> {
    let formatted = match dwg_dnssec_signer::inline::config_fmt::format_config_file(file) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("{e:#}");
            return Err(e);
        }
    };
    if inplace {
        dwg_dnssec_signer::inline::config_fmt::write_atomic(file, &formatted)?;
        if !quiet {
            eprintln!("wrote {}", file.display());
        }
    } else if let Some(out) = outfile {
        dwg_dnssec_signer::inline::config_fmt::write_atomic(out, &formatted)?;
        if !quiet {
            eprintln!("wrote {}", out.display());
        }
    } else {
        print!("{formatted}");
    }
    Ok(())
}

fn run_ctl_config_toml(
    base: &str,
    token: &str,
    path: &str,
    output: Option<&std::path::Path>,
    quiet: bool,
) -> Result<()> {
    let url = format!("{base}{path}");
    let (hname, hval) = ctl_auth_header(token);
    let mut resp = ureq::get(&url)
        .header(hname, &hval)
        .call()
        .with_context(|| format!("GET {path}"))?;
    let status = resp.status();
    let text = resp
        .body_mut()
        .read_to_string()
        .unwrap_or_else(|_| String::new());
    if status.as_u16() >= 400 {
        eprintln!("{text}");
        bail!("config dump failed: HTTP {}", status.as_u16());
    }
    if let Some(out) = output {
        std::fs::write(out, &text).with_context(|| format!("write {}", out.display()))?;
        if !quiet {
            eprintln!("wrote {}", out.display());
        }
    } else if !quiet {
        print!("{text}");
    }
    Ok(())
}

struct ZonefileCtlOpts<'a> {
    apex: Option<&'a str>,
    all: bool,
    output: Option<&'a std::path::Path>,
    compress: &'a str,
    view: &'a str,
    quiet: bool,
}

fn run_ctl_zonefile(base: &str, token: &str, opts: ZonefileCtlOpts<'_>) -> Result<()> {
    use dwg_dnssec_signer::inline::zonefile_export::{
        ensure_output_suffix, ZonefileCompress, ZonefileView,
    };

    let view: ZonefileView = opts.view.parse().context("parse --view")?;
    let compress: ZonefileCompress = opts.compress.parse().context("parse --compress")?;
    if opts.all && opts.apex.is_some() {
        bail!("pass either <APEX> or --all, not both");
    }
    if !opts.all && opts.apex.is_none() {
        bail!("need <APEX> or --all");
    }

    let path = if opts.all {
        format!(
            "{base}/v1/zonefiles?view={}&compress={}",
            view.as_str(),
            compress.as_str()
        )
    } else {
        format!(
            "{base}/v1/zones/{}/zonefile?view={}&compress={}",
            enc_apex(opts.apex.expect("apex checked above")),
            view.as_str(),
            compress.as_str()
        )
    };
    let (hname, hval) = ctl_auth_header(token);
    let mut resp = ureq::get(&path)
        .header(hname, &hval)
        .call()
        .with_context(|| {
            format!(
                "GET zonefile {}",
                if opts.all {
                    "--all"
                } else {
                    opts.apex.expect("apex checked above")
                }
            )
        })?;
    let status = resp.status();
    if status.as_u16() >= 400 {
        let mut text = String::new();
        resp.body_mut()
            .as_reader()
            .read_to_string(&mut text)
            .unwrap_or_default();
        eprintln!("{text}");
        bail!("zonefile failed: HTTP {}", status.as_u16());
    }
    let mut reader = resp.body_mut().as_reader();
    if let Some(out) = opts.output {
        let out = ensure_output_suffix(out, opts.all, compress);
        let mut file =
            std::fs::File::create(&out).with_context(|| format!("create {}", out.display()))?;
        std::io::copy(&mut reader, &mut file)
            .with_context(|| format!("write {}", out.display()))?;
        if !opts.quiet {
            eprintln!("wrote {}", out.display());
        }
    } else {
        let mut stdout = std::io::stdout();
        std::io::copy(&mut reader, &mut stdout).context("write zonefile to stdout")?;
    }
    Ok(())
}

fn run_ctl_backup(
    base: &str,
    token: &str,
    output: Option<&std::path::Path>,
    include_toml: bool,
    redact_secrets: bool,
    quiet: bool,
) -> Result<()> {
    let url =
        format!("{base}/v1/backup?include_toml={include_toml}&redact_secrets={redact_secrets}");
    let (hname, hval) = ctl_auth_header(token);
    let mut resp = ureq::get(&url)
        .header(hname, &hval)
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

#[derive(Clone, Copy)]
struct CtlPrint {
    quiet: bool,
    format: CtlOutputFormat,
}

fn run_ctl_restore(
    base: &str,
    token: &str,
    file: &std::path::Path,
    apply_toml: bool,
    force: bool,
    print: CtlPrint,
) -> Result<()> {
    let body = std::fs::read_to_string(file)
        .with_context(|| format!("reading dump {}", file.display()))?;
    let url = format!("{base}/v1/restore?apply_toml={apply_toml}&force={force}");
    let (hname, hval) = ctl_auth_header(token);
    let mut resp = ureq::post(&url)
        .header(hname, &hval)
        .header("Content-Type", "application/json")
        .send(&body)
        .context("POST /v1/restore")?;
    let status = resp.status();
    let text = resp
        .body_mut()
        .read_to_string()
        .unwrap_or_else(|_| String::new());
    if !print.quiet {
        print_ctl_body(&text, print.format);
    }
    if status.as_u16() >= 400 {
        bail!("restore failed: HTTP {}", status.as_u16());
    }
    Ok(())
}

fn run_ctl_transfer_watch(
    base: &str,
    token: &str,
    interval_ms: u64,
    kind: Option<&str>,
    live: bool,
    recent: bool,
    print: CtlPrint,
) -> Result<()> {
    let mut qs = vec![format!("interval_ms={interval_ms}")];
    if let Some(t) = kind {
        qs.push(format!("type={t}"));
    }
    if live {
        qs.push("live=true".to_string());
    } else if recent {
        qs.push("live=false".to_string());
    }
    let path = format!("/v1/transfers/stream?{}", qs.join("&"));
    let url = format!("{base}{path}");
    let (hname, hval) = ctl_auth_header(token);
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(None)
        .build()
        .new_agent();
    let mut resp = agent
        .get(&url)
        .header(hname, &hval)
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
    let body = resp.body_mut().as_reader();
    use std::io::{BufRead, BufReader};
    let reader = BufReader::new(body);
    let mut data = String::new();
    for line in reader.lines() {
        let line = line.context("reading SSE")?;
        if line.is_empty() {
            if !data.is_empty() && !print.quiet {
                print_ctl_body(&data, print.format);
                println!();
            }
            data.clear();
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            let piece = rest.strip_prefix(' ').unwrap_or(rest);
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(piece);
        }
    }
    Ok(())
}

fn run_ctl_rollover_watch(
    base: &str,
    token: &str,
    zone: Option<&str>,
    interval_ms: u64,
    print: CtlPrint,
) -> Result<()> {
    let path = match zone {
        Some(z) => format!(
            "/v1/zones/{}/rollover/stream?interval_ms={interval_ms}",
            enc_apex(z)
        ),
        None => format!("/v1/rollover/stream?interval_ms={interval_ms}"),
    };
    let url = format!("{base}{path}");
    let (hname, hval) = ctl_auth_header(token);
    // No global timeout — the stream stays open until the operator hits Ctrl-C.
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(None)
        .build()
        .new_agent();
    let mut resp = agent
        .get(&url)
        .header(hname, &hval)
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
            if !data.is_empty() && !print.quiet {
                if event != "message" {
                    println!("event: {event}");
                }
                print_ctl_body(&data, print.format);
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

fn reset_sigpipe() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn print_ctl_body(text: &str, format: CtlOutputFormat) {
    use std::io::{self, Write};
    let rendered = dwg_dnssec_signer::cli::ctl_output::format_ctl_body(text, format);
    let mut stdout = io::stdout();
    let write = stdout
        .write_all(rendered.as_bytes())
        .and_then(|_| {
            if rendered.ends_with('\n') {
                Ok(())
            } else {
                stdout.write_all(b"\n")
            }
        })
        .and_then(|_| stdout.flush());
    if let Err(err) = write {
        if err.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("{err}");
        std::process::exit(1);
    }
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

/// Minimal ctl.toml parse: `token` and/or `token_file`.
fn load_ctl_config() -> (Option<String>, Option<PathBuf>) {
    let Some(home) = std::env::var_os("HOME") else {
        return (None, None);
    };
    let path = PathBuf::from(home).join(".config/dwg-dnssec-signer/ctl.toml");
    let Ok(text) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    let mut token = None;
    let mut token_file = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("token_file") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let v = rest.trim().trim_matches('"').trim_matches('\'');
                if !v.is_empty() {
                    token_file = Some(PathBuf::from(v));
                }
            }
        } else if let Some(rest) = line.strip_prefix("token") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=') {
                let v = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                if !v.is_empty() {
                    token = Some(v);
                }
            }
        }
    }
    (token, token_file)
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
    let cfg = make_cfg(
        zone_name,
        denial,
        now,
        opt_out,
        iterations,
        salt_hex,
        ServeSignKnobs::default(),
    )?;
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
        ServeSignKnobs {
            nsec_ttl: args.nsec_ttl,
            inception_offset_secs: args.inception_offset_secs,
            expiration_offset_secs: args.expiration_offset_secs,
            jitter: args.jitter,
            dnskey_ttl: args.dnskey_ttl,
        },
    )?;
    if let Some(dir) = &args.data_dir {
        let path = dir.join("zone.redb");
        InlineZone::open_redb(cfg, keys, now, path)
    } else {
        InlineZone::new(cfg, keys, now)
    }
}

struct ServeSignKnobs {
    nsec_ttl: u32,
    inception_offset_secs: i64,
    expiration_offset_secs: i64,
    jitter: u32,
    dnskey_ttl: u32,
}

impl Default for ServeSignKnobs {
    fn default() -> Self {
        Self {
            nsec_ttl: 3600,
            inception_offset_secs: -3600,
            expiration_offset_secs: 86400 * 14,
            jitter: 0,
            dnskey_ttl: 3600,
        }
    }
}

fn make_cfg(
    zone_name: &str,
    denial: DenialCli,
    now: i64,
    opt_out: bool,
    iterations: u16,
    salt_hex: &str,
    knobs: ServeSignKnobs,
) -> Result<InlineConfig> {
    let denial = match denial {
        DenialCli::Nsec => DenialMode::Nsec,
        DenialCli::Nsec3 => {
            if opt_out {
                DenialMode::Nsec3OptOut
            } else {
                DenialMode::Nsec3
            }
        }
        DenialCli::Nsec3OptOut => DenialMode::Nsec3OptOut,
    };
    let opt_out = denial.opt_out();
    let apex = InlineZone::normalize_owner(zone_name);
    let nsec3 = if denial.is_nsec3() {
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
        nsec_ttl: knobs.nsec_ttl,
        inception: (now + knobs.inception_offset_secs) as u32,
        expiration: (now + knobs.expiration_offset_secs) as u32,
        sign_alg: Default::default(),
        jitter: knobs.jitter,
        dnskey_ttl: knobs.dnskey_ttl,
        cds_ttl: 0,
        cds_digests: Vec::new(),
    })
}
