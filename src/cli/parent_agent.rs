//! Clap surface for `dwg-dnssec-parent-agent` (completions + binary).

use crate::inline::parent_agent::{AgentMode, ChildSourceKind};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "dwg-dnssec-parent-agent",
    about = "Parent DS agent: signer-hook pusher, or RFC 7344/7477 parental agent",
    version = crate::cli::VERSION
)]
pub struct Cli {
    /// pusher: apply signer rollover hooks and ack the signer (child operator).
    /// parental: poll children's CDS/CDNSKEY/CSYNC, validate, UPDATE the parent (parent operator)
    #[arg(long, value_enum, default_value_t = AgentMode::Pusher)]
    pub mode: AgentMode,
    /// HTTP listen address: POST /hook (pusher), GET /health, GET /status
    #[arg(long, default_value = "127.0.0.1:9053")]
    pub listen: String,
    /// Parent authoritative HOST:PORT (discovery + DS queries). DNS names accepted, not recommended
    #[arg(long)]
    pub parent: String,
    /// Parent zone apex for the UPDATE zone section (e.g. com.)
    #[arg(long)]
    pub parent_zone: String,
    /// UPDATE target HOST:PORT (default: the parent zone's SOA MNAME, falling back to --parent)
    #[arg(long)]
    pub parent_primary: Option<String>,
    /// Servers that must all show a DS change before it is confirmed (repeatable;
    /// default: every NS of the parent zone, falling back to --parent)
    #[arg(long = "confirm-server")]
    pub confirm_servers: Vec<String>,
    /// Child zone(s) this agent manages (repeatable). Pusher: at most one; hooks
    /// for other zones are rejected
    #[arg(long, visible_alias = "zone")]
    pub child: Vec<String>,
    /// File with one child zone per line (`#` comments); parental mode
    #[arg(long)]
    pub children_file: Option<std::path::PathBuf>,
    /// Signer control API base URL (pusher; parental only with --child-source axfr)
    #[arg(long)]
    pub signer_url: Option<String>,
    /// Signer control bearer token
    #[arg(long, env = "DWG_SIGNER_TOKEN", hide_env_values = true)]
    pub signer_token: Option<String>,
    /// Optional TSIG for parent UPDATE (and child AXFR with --child-source axfr): name:alg:base64secret
    #[arg(long)]
    pub tsig: Option<String>,
    /// BIND KEY / `.private` path for SIG(0) on parent UPDATE (and child AXFR). Exclusive with --tsig
    #[arg(long)]
    pub sig0_key: Option<std::path::PathBuf>,
    /// Keytab for GSS-TSIG on parent UPDATE (and child AXFR). Exclusive with --tsig / --sig0-key
    #[arg(long)]
    pub gss_keytab: Option<std::path::PathBuf>,
    /// GSS principal for `--gss-keytab`
    #[arg(long)]
    pub gss_principal: Option<String>,
    /// Also sign/verify parent DS queries with --tsig (off: many parents answer unsigned)
    #[arg(long)]
    pub tsig_ds_queries: bool,
    /// Parental: run the CDS/CDNSKEY pass (default on when neither --cds-poll nor --csync-poll is given)
    #[arg(long)]
    pub cds_poll: bool,
    /// Parental: run the CSYNC pass (default on when neither --cds-poll nor --csync-poll is given)
    #[arg(long)]
    pub csync_poll: bool,
    /// Parental: dns = query and validate every delegated child nameserver (RFC 7344 §6.1);
    /// axfr = legacy TSIG AXFR from --child-server, not validated (closed labs)
    #[arg(long, value_enum, default_value_t = ChildSourceKind::Dns)]
    pub child_source: ChildSourceKind,
    /// Child server HOST:PORT for --child-source axfr. DNS names accepted, not recommended
    #[arg(long)]
    pub child_server: Option<String>,
    /// Validating resolver HOST:PORT for child nameserver addresses (repeatable;
    /// required with --child-source dns). Answers must carry the AD bit (RFC 9975)
    #[arg(long = "resolver")]
    pub resolvers: Vec<String>,
    /// Seconds a child nameserver may stay unreachable before it is left out
    /// of consistency checks (retried with exponential back-off until then)
    #[arg(long, default_value_t = 86_400)]
    pub ns_unreachable_secs: u64,
    /// First retry delay for an unreachable child nameserver (doubles per failure)
    #[arg(long, default_value_t = 300, hide = true)]
    pub ns_retry_base_secs: u64,
    /// Port used for child nameservers found in the delegation (testing)
    #[arg(long, default_value_t = 53, hide = true)]
    pub child_port: u16,
    /// Seconds between polls of each child
    #[arg(long, default_value_t = 30, visible_alias = "cds-poll-interval-secs")]
    pub poll_interval_secs: u64,
    /// Deprecated: use --poll-interval-secs (the lower of the two is used)
    #[arg(long, hide = true)]
    pub csync_poll_interval_secs: Option<u64>,
    /// Legacy axfr source only: only remove parent DS for these key tags (comma-separated).
    /// Refreshed from the signer's published SEP tags when --signer-url is set
    #[arg(long, value_delimiter = ',')]
    pub cds_owned_tags: Vec<u16>,
    /// TTL written on parent NS/glue from CSYNC (default: --ds-ttl)
    #[arg(long)]
    pub csync_ttl: Option<u32>,
    /// Listen for RFC 9859 NOTIFY(CDS|CSYNC) (UDP+TCP); a NOTIFY for a managed child polls it now
    #[arg(long)]
    pub dsync_listen: Option<String>,
    /// DS digest types the parent publishes from CDS (comma-separated)
    #[arg(long, value_delimiter = ',', default_value = "2,4")]
    pub digest_types: Vec<u8>,
    /// DNSKEY algorithms accepted from CDS/CDNSKEY (comma-separated; default: all this build supports)
    #[arg(long, value_delimiter = ',')]
    pub algorithms: Vec<u8>,
    /// Digest type used when DS is computed from CDNSKEY alone
    #[arg(long, default_value_t = 2)]
    pub cdnskey_digest: u8,
    /// Identical consecutive polls required before changing the parent
    #[arg(long, default_value_t = 2)]
    pub stable_polls: u32,
    /// Honour the RFC 8078 delete signal (CDS 0 0 0 00 / CDNSKEY 0 3 0 AA==)
    #[arg(long)]
    pub allow_delete: bool,
    /// Seconds a delete signal must persist before the parent DS is removed
    #[arg(long, default_value_t = 3600)]
    pub delete_hold_down_secs: u64,
    /// Validating resolver HOST:PORT for RFC 9615 authenticated bootstrap (repeatable)
    #[arg(long = "bootstrap-resolver")]
    pub bootstrap_resolvers: Vec<String>,
    /// RFC 8078 §3.3 accept-after-delay: bootstrap an insecure child once its
    /// self-consistent CDS has been stable this many seconds (off by default)
    #[arg(long)]
    pub bootstrap_accept_after_secs: Option<u64>,
    /// Max seconds for UPDATE + parent confirmation + ack per task
    #[arg(long, default_value_t = 300)]
    pub confirm_timeout_secs: u64,
    /// TTL written on parent DS ADD updates (default 3600; use a low value for lab/fastroll)
    #[arg(long, default_value_t = 3600)]
    pub ds_ttl: u32,
    /// HMAC secret file for verifying `X-DWG-Signature` on hooks (required for non-loopback listen in pusher mode)
    #[arg(long, env = "DWG_HOOK_SECRET_FILE", hide_env_values = true)]
    pub hook_secret_file: Option<std::path::PathBuf>,
    /// Inline HMAC secret (prefer --hook-secret-file); also `DWG_HOOK_SECRET`
    #[arg(long, env = "DWG_HOOK_SECRET", hide_env_values = true)]
    pub hook_secret: Option<String>,
    /// Hostname DNS-target DNSSEC policy: off (default) or require
    #[arg(long, default_value = "off")]
    pub hostname_target_dnssec: String,
    /// SMTP relay HOST:PORT for RFC 10026 notices to the child SOA RNAME
    #[arg(long)]
    pub report_smtp: Option<String>,
    /// Envelope From address used with --report-smtp
    #[arg(long)]
    pub report_from: Option<String>,
    /// HTTP URL that receives a JSON POST for every reported state change
    #[arg(long)]
    pub report_webhook: Option<String>,
    /// DNS / UPDATE I/O timeout seconds (default 30)
    #[arg(long, default_value_t = 30)]
    pub io_timeout_secs: u64,
    /// TCP connect timeout cap seconds (default 10)
    #[arg(long, default_value_t = 10)]
    pub connect_cap_secs: u64,
    /// Settled-view recheck interval seconds (default 3600)
    #[arg(long, default_value_t = 3600)]
    pub recheck_secs: u64,
    /// Longest nameserver retry back-off seconds (default 21600)
    #[arg(long, default_value_t = 21600)]
    pub retry_max_secs: u64,
    /// Hook HMAC timestamp skew seconds (default 300)
    #[arg(long, default_value_t = 300)]
    pub hook_skew_secs: u64,
    /// DSYNC NOTIFY TCP timeout seconds (default 2)
    #[arg(long, default_value_t = 2)]
    pub dsync_timeout_secs: u64,
    /// Report retry back-off cap seconds (default 86400)
    #[arg(long, default_value_t = 86400)]
    pub report_backoff_max_secs: u64,
}
