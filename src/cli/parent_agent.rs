//! Clap surface for `dwg-dnssec-parent-agent` (completions + binary).

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "dwg-dnssec-parent-agent",
    about = "Parent DS agent for dwg-dnssec-signer-inline KSK/CSK rolls",
    version = crate::cli::VERSION
)]
pub struct Cli {
    /// Hook HTTP listen address (signer `[hooks]` endpoint: http://HOST:PORT/hook)
    #[arg(long, default_value = "127.0.0.1:9053")]
    pub listen: String,
    /// Parent authoritative HOST:PORT (TCP UPDATE + DS queries). DNS names accepted, not recommended
    #[arg(long)]
    pub parent: String,
    /// Parent zone apex for the UPDATE zone section (e.g. com.)
    #[arg(long)]
    pub parent_zone: String,
    /// Child zone this agent manages (hooks for other zones are rejected)
    #[arg(long, visible_alias = "zone")]
    pub child: Option<String>,
    /// Signer control API base URL (e.g. http://127.0.0.1:8081)
    #[arg(long)]
    pub signer_url: String,
    /// Signer control bearer token
    #[arg(long, env = "DWG_SIGNER_TOKEN", hide_env_values = true)]
    pub signer_token: String,
    /// Optional TSIG for parent UPDATE (and child AXFR in CDS poll): name:alg:base64secret
    #[arg(long)]
    pub tsig: Option<String>,
    /// Also sign/verify parent DS queries with --tsig (off: many parents answer unsigned)
    #[arg(long)]
    pub tsig_ds_queries: bool,
    /// Also poll the child's CDS and reconcile parent DS (off by default)
    #[arg(long)]
    pub cds_poll: bool,
    /// Child server HOST:PORT for CDS/CSYNC AXFR (required with --cds-poll / --csync-poll). DNS names accepted, not recommended
    #[arg(long)]
    pub child_server: Option<String>,
    #[arg(long, default_value_t = 30)]
    pub cds_poll_interval_secs: u64,
    /// Multi-signer: only remove parent DS for these key tags (comma-separated).
    /// Leave empty for legacy exact-match CDS→DS. Required for Model 2 peers.
    #[arg(long, value_delimiter = ',')]
    pub cds_owned_tags: Vec<u16>,
    /// Also poll child CSYNC and sync parent NS + in-bailiwick A/AAAA (RFC 7477)
    #[arg(long)]
    pub csync_poll: bool,
    #[arg(long, default_value_t = 30)]
    pub csync_poll_interval_secs: u64,
    /// TTL written on parent NS/glue from CSYNC (default: --ds-ttl)
    #[arg(long)]
    pub csync_ttl: Option<u32>,
    /// Listen for RFC 9859 NOTIFY(CDS|CSYNC) (UDP+TCP) and nudge poll loops
    #[arg(long)]
    pub dsync_listen: Option<String>,
    /// Max seconds for UPDATE + parent confirmation + ack per task
    #[arg(long, default_value_t = 300)]
    pub confirm_timeout_secs: u64,
    /// TTL written on parent DS ADD updates (default 3600; use a low value for lab/fastroll)
    #[arg(long, default_value_t = 3600)]
    pub ds_ttl: u32,
    /// HMAC secret file for verifying `X-DWG-Signature` on hooks (required for non-loopback listen)
    #[arg(long, env = "DWG_HOOK_SECRET_FILE", hide_env_values = true)]
    pub hook_secret_file: Option<std::path::PathBuf>,
    /// Inline HMAC secret (prefer --hook-secret-file); also `DWG_HOOK_SECRET`
    #[arg(long, env = "DWG_HOOK_SECRET", hide_env_values = true)]
    pub hook_secret: Option<String>,
    /// Hostname DNS-target DNSSEC policy: off (default) or require
    #[arg(long, default_value = "off")]
    pub hostname_target_dnssec: String,
}
