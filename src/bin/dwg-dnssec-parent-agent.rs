//! Parent agent: receives signer rollover hooks, updates the parent's DS RRset
//! via RFC 2136 UPDATE, confirms with DS queries, then acks the signer.
//!
//! Default mode is hook-server only. `--cds-poll` / `--csync-poll` additionally
//! reconcile parent DS (from CDS) and NS/glue (from CSYNC). Optional
//! `--dsync-listen` accepts RFC 9859 NOTIFY(CDS|CSYNC) and nudges those polls.

use anyhow::{bail, Context, Result};
use clap::Parser;
use dwg_dnssec_signer::cli::parent_agent::Cli;
use dwg_dnssec_signer::inline::parent_agent::{
    normalize_name, run_cds_poll, run_csync_poll, run_hook_server, spawn_dsync_listener,
    AgentConfig, CdsPollConfig, CsyncPollConfig, DsyncNudgeBus, ParentAgent,
};
use dwg_dnssec_signer::inline::tsig::TsigKey;
use std::net::ToSocketAddrs;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

fn main() -> Result<()> {
    let cli = Cli::parse();
    let dnssec_mode = dwg_dnssec_signer::inline::dns_target::parse_hostname_target_dnssec(
        &cli.hostname_target_dnssec,
    )
    .context("--hostname-target-dnssec")?;
    dwg_dnssec_signer::inline::dns_target::configure_hostname_resolver(dnssec_mode);
    let tsig = cli
        .tsig
        .as_deref()
        .map(TsigKey::parse_cli)
        .transpose()
        .context("--tsig")?;
    dwg_dnssec_signer::inline::dns_target::validate_target(
        &cli.parent,
        dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
        "--parent",
    )?;
    if dwg_dnssec_signer::inline::dns_target::spec_is_hostname(
        &cli.parent,
        dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
    ) {
        dwg_dnssec_signer::inline::dns_target::warn_hostname_target("--parent", &cli.parent);
    }
    if let Some(server) = &cli.child_server {
        dwg_dnssec_signer::inline::dns_target::validate_target(
            server,
            dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
            "--child-server",
        )?;
        if dwg_dnssec_signer::inline::dns_target::spec_is_hostname(
            server,
            dwg_dnssec_signer::inline::dns_target::DEFAULT_DNS_PORT,
        ) {
            dwg_dnssec_signer::inline::dns_target::warn_hostname_target("--child-server", server);
        }
    }
    let mut cfg = AgentConfig::new(
        &cli.parent,
        &cli.parent_zone,
        &cli.signer_url,
        &cli.signer_token,
    );
    cfg.child = cli.child.clone();
    cfg.tsig = tsig.clone();
    cfg.tsig_ds_queries = cli.tsig_ds_queries;
    cfg.confirm_timeout = Duration::from_secs(cli.confirm_timeout_secs);
    cfg.ds_ttl = cli.ds_ttl;
    cfg.hook_secret = load_hook_secret(&cli)?;
    let agent = ParentAgent::new(cfg);

    let mut cds_nudge = None;
    let mut csync_nudge = None;
    if let Some(ref addr) = cli.dsync_listen {
        let Some(child) = cli.child.as_deref() else {
            bail!("--dsync-listen requires --child");
        };
        if !cli.cds_poll && !cli.csync_poll {
            bail!("--dsync-listen requires --cds-poll and/or --csync-poll");
        }
        let sock = addr
            .to_socket_addrs()
            .with_context(|| format!("--dsync-listen {addr}"))?
            .next()
            .with_context(|| format!("--dsync-listen {addr}: no address"))?;
        let (bus, rx) = DsyncNudgeBus::new();
        let stop = Arc::new(AtomicBool::new(false));
        spawn_dsync_listener(sock, normalize_name(child), bus, Arc::clone(&stop))?;
        cds_nudge = Some(rx.cds);
        csync_nudge = Some(rx.csync);
        // stop is never set in this process (hook server runs forever); threads exit with process.
        std::mem::forget(stop);
    }

    if cli.cds_poll {
        let Some(child) = cli.child.as_deref() else {
            bail!("--cds-poll requires --child");
        };
        let Some(server) = cli.child_server.clone() else {
            bail!("--cds-poll requires --child-server");
        };
        let poll = CdsPollConfig {
            child_server: server,
            interval: Duration::from_secs(cli.cds_poll_interval_secs.max(1)),
            tsig: tsig.clone(),
            owned_key_tags: cli.cds_owned_tags.clone(),
        };
        if !cli.cds_owned_tags.is_empty() {
            eprintln!(
                "[parent-agent] CDS poll ownership scope: tags {:?}",
                cli.cds_owned_tags
            );
        }
        let a = Arc::clone(&agent);
        let child = normalize_name(child);
        let stop = Arc::new(AtomicBool::new(false));
        let nudge = cds_nudge.take();
        std::thread::Builder::new()
            .name("parent-agent-cds".into())
            .spawn(move || run_cds_poll(a, poll, child, stop, nudge))
            .context("spawn cds poll")?;
        eprintln!("[parent-agent] CDS poll enabled");
    }

    if cli.csync_poll {
        let Some(child) = cli.child.as_deref() else {
            bail!("--csync-poll requires --child");
        };
        let Some(server) = cli.child_server.clone() else {
            bail!("--csync-poll requires --child-server");
        };
        let poll = CsyncPollConfig {
            child_server: server,
            interval: Duration::from_secs(cli.csync_poll_interval_secs.max(1)),
            tsig: tsig.clone(),
            ttl: cli.csync_ttl.unwrap_or(cli.ds_ttl),
        };
        let a = Arc::clone(&agent);
        let child = normalize_name(child);
        let stop = Arc::new(AtomicBool::new(false));
        let nudge = csync_nudge.take();
        std::thread::Builder::new()
            .name("parent-agent-csync".into())
            .spawn(move || run_csync_poll(a, poll, child, stop, nudge))
            .context("spawn csync poll")?;
        eprintln!("[parent-agent] CSYNC poll enabled");
    }

    run_hook_server(agent, &cli.listen)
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
