//! Parent agent: receives signer rollover hooks, updates the parent's DS RRset
//! via RFC 2136 UPDATE, confirms with DS queries, then acks the signer.
//!
//! Default mode is hook-server only. `--cds-poll` / `--csync-poll` additionally
//! reconcile parent DS (from CDS) and NS/glue (from CSYNC). Optional
//! `--dsync-listen` accepts RFC 9859 NOTIFY(CDS|CSYNC) and nudges those polls.

use anyhow::{bail, Context, Result};
use clap::Parser;
use dwg_dnssec_signer::inline::parent_agent::{
    normalize_name, run_cds_poll, run_csync_poll, run_hook_server, spawn_dsync_listener,
    AgentConfig, CdsPollConfig, CsyncPollConfig, DsyncNudgeBus, ParentAgent,
};
use dwg_dnssec_signer::inline::tsig::TsigKey;
use std::net::ToSocketAddrs;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(
    name = "dwg-dnssec-parent-agent",
    about = "Parent DS agent for dwg-dnssec-signer-inline KSK/CSK rolls",
    version = dwg_dnssec_signer::cli::VERSION
)]
struct Cli {
    /// Hook HTTP listen address (signer `[hooks]` endpoint: http://HOST:PORT/hook)
    #[arg(long, default_value = "127.0.0.1:9053")]
    listen: String,
    /// Parent authoritative HOST:PORT (TCP UPDATE + DS queries)
    #[arg(long)]
    parent: String,
    /// Parent zone apex for the UPDATE zone section (e.g. com.)
    #[arg(long)]
    parent_zone: String,
    /// Child zone this agent manages (hooks for other zones are rejected)
    #[arg(long, visible_alias = "zone")]
    child: Option<String>,
    /// Signer control API base URL (e.g. http://127.0.0.1:8081)
    #[arg(long)]
    signer_url: String,
    /// Signer control bearer token
    #[arg(long, env = "DWG_SIGNER_TOKEN", hide_env_values = true)]
    signer_token: String,
    /// Optional TSIG for parent UPDATE (and child AXFR in CDS poll): name:alg:base64secret
    #[arg(long)]
    tsig: Option<String>,
    /// Also sign/verify parent DS queries with --tsig (off: many parents answer unsigned)
    #[arg(long)]
    tsig_ds_queries: bool,
    /// Also poll the child's CDS and reconcile parent DS (off by default)
    #[arg(long)]
    cds_poll: bool,
    /// Child server HOST:PORT for CDS/CSYNC AXFR (required with --cds-poll / --csync-poll)
    #[arg(long)]
    child_server: Option<String>,
    #[arg(long, default_value_t = 30)]
    cds_poll_interval_secs: u64,
    /// Multi-signer: only remove parent DS for these key tags (comma-separated).
    /// Leave empty for legacy exact-match CDS→DS. Required for Model 2 peers.
    #[arg(long, value_delimiter = ',')]
    cds_owned_tags: Vec<u16>,
    /// Also poll child CSYNC and sync parent NS + in-bailiwick A/AAAA (RFC 7477)
    #[arg(long)]
    csync_poll: bool,
    #[arg(long, default_value_t = 30)]
    csync_poll_interval_secs: u64,
    /// TTL written on parent NS/glue from CSYNC (default: --ds-ttl)
    #[arg(long)]
    csync_ttl: Option<u32>,
    /// Listen for RFC 9859 NOTIFY(CDS|CSYNC) (UDP+TCP) and nudge poll loops
    #[arg(long)]
    dsync_listen: Option<String>,
    /// Max seconds for UPDATE + parent confirmation + ack per task
    #[arg(long, default_value_t = 300)]
    confirm_timeout_secs: u64,
    /// TTL written on parent DS ADD updates (default 3600; use a low value for lab/fastroll)
    #[arg(long, default_value_t = 3600)]
    ds_ttl: u32,
    /// HMAC secret file for verifying `X-DWG-Signature` on hooks (required for non-loopback listen)
    #[arg(long, env = "DWG_HOOK_SECRET_FILE", hide_env_values = true)]
    hook_secret_file: Option<std::path::PathBuf>,
    /// Inline HMAC secret (prefer --hook-secret-file); also `DWG_HOOK_SECRET`
    #[arg(long, env = "DWG_HOOK_SECRET", hide_env_values = true)]
    hook_secret: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let tsig = cli
        .tsig
        .as_deref()
        .map(TsigKey::parse_cli)
        .transpose()
        .context("--tsig")?;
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
