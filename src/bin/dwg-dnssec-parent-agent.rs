//! Parent agent, in one of two modes:
//!
//! - `--mode pusher` (default): receives signer rollover hooks, updates the
//!   parent's DS RRset via RFC 2136 UPDATE to the parent primary, confirms at
//!   every parent nameserver, then acks the signer.
//! - `--mode parental`: polls each managed child's CDS / CDNSKEY / CSYNC from
//!   every delegated nameserver, validates them (RFC 7344 / 8078 / 9615 /
//!   7477), and UPDATEs the parent. Optional `--dsync-listen` accepts RFC 9859
//!   NOTIFY(CDS|CSYNC) and polls the named child immediately.

use anyhow::{bail, Context, Result};
use clap::Parser;
use dwg_dnssec_signer::cli::parent_agent::Cli;
use dwg_dnssec_signer::inline::dns_target;
use dwg_dnssec_signer::inline::parent_agent::{
    new_report_channels, normalize_name, run_hook_server, run_parental, spawn_dsync_listener,
    AcceptancePolicy, AgentConfig, AgentMode, AxfrChildSource, BootstrapPolicy, ChildSource,
    ChildSourceKind, DnsChildSource, DsyncNudgeBus, ParentAgent, Parental, ParentalConfig,
    Reporter, ReporterConfig,
};
use dwg_dnssec_signer::inline::tsig::TsigKey;
use std::net::ToSocketAddrs;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

fn check_target(spec: &str, flag: &str) -> Result<()> {
    dns_target::validate_target(spec, dns_target::DEFAULT_DNS_PORT, flag)?;
    if dns_target::spec_is_hostname(spec, dns_target::DEFAULT_DNS_PORT) {
        dns_target::warn_hostname_target(flag, spec);
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut tune = dwg_dnssec_signer::tune::snapshot();
    tune.parent_agent_connect_cap_secs = cli.connect_cap_secs;
    tune.parent_agent_recheck_secs = cli.recheck_secs;
    tune.parent_agent_retry_max_secs = cli.retry_max_secs;
    tune.parent_agent_hook_skew_secs = cli.hook_skew_secs;
    tune.parent_agent_dsync_timeout_secs = cli.dsync_timeout_secs;
    tune.parent_agent_report_backoff_max_secs = cli.report_backoff_max_secs;
    dwg_dnssec_signer::tune::configure(&tune);
    let dnssec_mode = dns_target::parse_hostname_target_dnssec(&cli.hostname_target_dnssec)
        .context("--hostname-target-dnssec")?;
    dns_target::configure_hostname_resolver(dnssec_mode);
    let tsig = cli
        .tsig
        .as_deref()
        .map(TsigKey::parse_cli)
        .transpose()
        .context("--tsig")?;
    let sig0 = cli
        .sig0_key
        .as_deref()
        .map(|p| dwg_dnssec_signer::inline::sig0::load_sig0_key(p, None))
        .transpose()
        .context("--sig0-key")?;
    if tsig.is_some() && sig0.is_some() {
        bail!("--tsig and --sig0-key cannot both sign the same request");
    }
    if cli.gss_keytab.is_some() && (tsig.is_some() || sig0.is_some()) {
        bail!("--gss-keytab cannot be combined with --tsig or --sig0-key");
    }
    let gss = if let Some(kt) = &cli.gss_keytab {
        let st = dwg_dnssec_signer::inline::gss_tsig::GssState::new();
        st.configure(Some(kt.clone()), cli.gss_principal.clone(), None)?;
        dwg_dnssec_signer::inline::gss_tsig::set_daemon_state(st.clone());
        Some(st)
    } else {
        None
    };
    if let Some(k) = &sig0 {
        if k.signer.is_none() {
            bail!("--sig0-key needs a matching .private file");
        }
    }
    check_target(&cli.parent, "--parent")?;
    if let Some(p) = &cli.parent_primary {
        check_target(p, "--parent-primary")?;
    }
    for s in &cli.confirm_servers {
        check_target(s, "--confirm-server")?;
    }
    if let Some(server) = &cli.child_server {
        check_target(server, "--child-server")?;
    }
    let children = load_children(&cli)?;
    let signer_url = cli.signer_url.clone().unwrap_or_default();
    let signer_token = cli.signer_token.clone().unwrap_or_default();

    let mut cfg = match cli.mode {
        AgentMode::Pusher => {
            if signer_url.is_empty() || signer_token.is_empty() {
                bail!("--mode pusher requires --signer-url and --signer-token");
            }
            if cli.cds_poll || cli.csync_poll || cli.dsync_listen.is_some() {
                bail!(
                    "--cds-poll / --csync-poll / --dsync-listen need --mode parental \
                     (pusher mode only applies signer hooks)"
                );
            }
            if children.len() > 1 {
                bail!("--mode pusher manages at most one --child");
            }
            let mut c = AgentConfig::new(&cli.parent, &cli.parent_zone, &signer_url, &signer_token);
            c.child = children.first().cloned();
            c.hook_secret = load_hook_secret(&cli)?;
            c
        }
        AgentMode::Parental => {
            if children.is_empty() {
                bail!("--mode parental needs at least one --child (or --children-file)");
            }
            if cli.child_source == ChildSourceKind::Dns {
                if !signer_url.is_empty() {
                    bail!(
                        "--signer-url is not used with --child-source dns: a parental agent \
                         talks to the parent only (use --child-source axfr for the legacy lab path)"
                    );
                }
                if !cli.cds_owned_tags.is_empty() {
                    bail!("--cds-owned-tags only applies to --child-source axfr");
                }
                if cli.resolvers.is_empty() {
                    bail!(
                        "--child-source dns needs --resolver: child nameserver addresses are                          looked up through a validating resolver (RFC 9975)"
                    );
                }
            }
            let mut c = AgentConfig::parental(&cli.parent, &cli.parent_zone, &children);
            c.signer_url = signer_url.clone();
            c.signer_token = signer_token.clone();
            c
        }
    };
    cfg.mode = cli.mode;
    cfg.parent_primary = cli.parent_primary.clone();
    cfg.confirm_servers = cli.confirm_servers.clone();
    cfg.tsig = tsig.clone();
    cfg.sig0 = sig0.clone();
    cfg.gss = gss.clone();
    cfg.tsig_ds_queries = cli.tsig_ds_queries;
    cfg.confirm_timeout = Duration::from_secs(cli.confirm_timeout_secs);
    cfg.io_timeout = Duration::from_secs(cli.io_timeout_secs.max(1));
    cfg.ds_ttl = cli.ds_ttl;
    cfg.policy = AcceptancePolicy {
        digest_types: cli.digest_types.clone(),
        algorithms: cli.algorithms.clone(),
        cdnskey_digest: cli.cdnskey_digest,
        stable_polls: cli.stable_polls,
        allow_delete: cli.allow_delete,
        delete_hold_down: Duration::from_secs(cli.delete_hold_down_secs),
        bootstrap: BootstrapPolicy {
            resolvers: cli.bootstrap_resolvers.clone(),
            accept_after: cli.bootstrap_accept_after_secs.map(Duration::from_secs),
        },
    };
    if cfg.policy.digest_types.iter().any(|t| !matches!(t, 2 | 4)) {
        bail!("--digest-types accepts 2 (SHA-256) and 4 (SHA-384)");
    }
    if !matches!(cfg.policy.cdnskey_digest, 2 | 4) {
        bail!("--cdnskey-digest accepts 2 or 4");
    }
    let agent = ParentAgent::new(cfg);
    dwg_dnssec_signer::inline::parent_agent::metrics::metrics().set_info(
        cli.mode.as_str(),
        match cli.mode {
            AgentMode::Pusher => "hook",
            AgentMode::Parental => cli.child_source.as_str(),
        },
        &normalize_name(&cli.parent_zone),
        children.len(),
    );

    if cli.mode == AgentMode::Parental {
        start_parental(&cli, &agent, children, tsig, sig0)?;
    }
    run_hook_server(agent, &cli.listen)
}

fn start_parental(
    cli: &Cli,
    agent: &Arc<ParentAgent>,
    children: Vec<String>,
    tsig: Option<TsigKey>,
    sig0: Option<dwg_dnssec_signer::inline::sig0::Sig0Key>,
) -> Result<()> {
    let source: Box<dyn ChildSource> = match cli.child_source {
        ChildSourceKind::Dns => Box::new(DnsChildSource {
            parent: cli.parent.clone(),
            servers: Vec::new(),
            timeout: agent.cfg.io_timeout,
            parent_tsig: tsig.clone().filter(|_| cli.tsig_ds_queries),
            port: cli.child_port,
            resolvers: cli.resolvers.clone(),
            unreachable_since: Default::default(),
            drop_after: Duration::from_secs(cli.ns_unreachable_secs),
        }),
        ChildSourceKind::Axfr => {
            let Some(server) = cli.child_server.clone() else {
                bail!("--child-source axfr requires --child-server");
            };
            eprintln!(
                "[parent-agent] WARNING: --child-source axfr trusts {server} without DNSSEC \
                 validation (lab / closed setups only)"
            );
            Box::new(AxfrChildSource { server, tsig, sig0 })
        }
    };
    let (cds, csync) = if !cli.cds_poll && !cli.csync_poll {
        (true, true)
    } else {
        (cli.cds_poll, cli.csync_poll)
    };
    let mut interval = cli.poll_interval_secs;
    if let Some(c) = cli.csync_poll_interval_secs {
        interval = interval.min(c);
    }
    let pcfg = ParentalConfig {
        cds,
        csync,
        interval: Duration::from_secs(interval.max(1)),
        csync_ttl: cli.csync_ttl.unwrap_or(cli.ds_ttl),
        owned_key_tags: cli.cds_owned_tags.clone(),
        retry_base: Duration::from_secs(cli.ns_retry_base_secs.max(1)),
    };
    if cli.report_smtp.is_some() && cli.report_from.is_none() {
        bail!("--report-smtp needs --report-from");
    }
    let stop = Arc::new(AtomicBool::new(false));
    let reports = new_report_channels();
    let nudges = match &cli.dsync_listen {
        Some(addr) => {
            let sock = addr
                .to_socket_addrs()
                .with_context(|| format!("--dsync-listen {addr}"))?
                .next()
                .with_context(|| format!("--dsync-listen {addr}: no address"))?;
            let (bus, rx) = DsyncNudgeBus::new();
            spawn_dsync_listener(
                sock,
                children.clone(),
                bus,
                Arc::clone(&reports),
                Arc::clone(&stop),
            )?;
            Some(rx)
        }
        None => None,
    };
    eprintln!(
        "[parent-agent] parental mode: {} child(ren), source {}, cds={cds} csync={csync}",
        children.len(),
        cli.child_source.as_str()
    );
    let query_server = cli
        .resolvers
        .first()
        .cloned()
        .or_else(|| Some(cli.parent.clone()));
    let report_cfg = ReporterConfig {
        smtp: cli.report_smtp.clone(),
        from: cli.report_from.clone(),
        webhook: cli.report_webhook.clone(),
        query_server,
        timeout: agent.cfg.io_timeout,
        backoff_base: Duration::from_secs(cli.poll_interval_secs.max(1)),
    };
    let mut parental = Parental::new(Arc::clone(agent), source, pcfg);
    if report_cfg.enabled() || cli.dsync_listen.is_some() {
        parental = parental.with_reporter(Arc::new(Reporter::new(report_cfg, reports)));
    }
    let parental = Arc::new(parental);
    std::thread::Builder::new()
        .name("parent-agent-parental".into())
        .spawn(move || run_parental(parental, children, stop, nudges))
        .context("spawn parental scheduler")?;
    Ok(())
}

fn load_children(cli: &Cli) -> Result<Vec<String>> {
    let mut out: Vec<String> = cli.child.iter().map(|c| normalize_name(c)).collect();
    if let Some(path) = &cli.children_file {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading --children-file {}", path.display()))?;
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if !line.is_empty() {
                out.push(normalize_name(line));
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn load_hook_secret(cli: &Cli) -> Result<Option<Vec<u8>>> {
    if let Some(path) = &cli.hook_secret_file {
        let raw = std::fs::read(path)
            .with_context(|| format!("reading --hook-secret-file {}", path.display()))?;
        let s = String::from_utf8_lossy(&raw);
        let trimmed = s.trim();
        if trimmed.is_empty() {
            bail!("--hook-secret-file is empty");
        }
        return Ok(Some(trimmed.as_bytes().to_vec()));
    }
    if let Some(s) = &cli.hook_secret {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            bail!("--hook-secret is empty");
        }
        return Ok(Some(trimmed.as_bytes().to_vec()));
    }
    Ok(None)
}
