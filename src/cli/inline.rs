//! Clap surface for `dwg-dnssec-signer-inline` (completions + binary).

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "dwg-dnssec-signer-inline",
    about = "Incremental DNSSEC inline signer (experimental)",
    version = crate::cli::VERSION
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)] // CLI parse-once enum; boxing adds churn
pub enum Commands {
    /// Self-check against a synthetic tiny zone
    Smoke(SmokeArgs),
    /// Load an unsigned zonefile, apply N synthetic A updates, verify chain
    Load(LoadArgs),
    /// Load zonefile(s) and serve AXFR/IXFR / UPDATE / NOTIFY (optional TSIG)
    Serve(ServeArgs),
    /// Generate a break-glass control Bearer token file (rndc-confgen-style)
    ControlKeygen(ControlKeygenArgs),
    /// Talk to a running daemon's control REST API
    Ctl(CtlArgs),
}

#[derive(Debug, Parser)]
pub struct ControlKeygenArgs {
    /// Output path for the token file
    #[arg(short = 'f', long, default_value = "control/break-glass.token")]
    pub file: PathBuf,

    /// Print a `[daemon]` TOML snippet after writing the file
    #[arg(short = 'a', long = "print-toml", default_value_t = false)]
    pub print_toml: bool,

    /// `control_listen` value to include in the TOML snippet
    #[arg(long, default_value = "127.0.0.1:9101")]
    pub listen: String,

    /// Overwrite an existing token file
    #[arg(long, default_value_t = false)]
    pub force: bool,
}

#[derive(Debug, Parser)]
pub struct SmokeArgs {
    #[arg(long, default_value = "example.")]
    pub zone: String,

    #[arg(long, value_enum, default_value_t = DenialCli::Nsec)]
    pub denial: DenialCli,

    #[arg(long, default_value_t = 10)]
    pub updates: usize,
}

#[derive(Debug, Parser)]
pub struct LoadArgs {
    #[arg(long)]
    pub zone: String,

    #[arg(long)]
    pub input: PathBuf,

    #[arg(long)]
    pub key_dir: PathBuf,

    #[arg(long, value_enum, default_value_t = DenialCli::Nsec)]
    pub denial: DenialCli,

    #[arg(long, default_value_t = 0)]
    pub nsec3_iterations: u16,

    #[arg(long, default_value = "")]
    pub nsec3_salt: String,

    /// Opt-out when denial=nsec3 (default on)
    #[arg(long, default_value_t = true)]
    pub nsec3_opt_out: bool,

    #[arg(long, default_value_t = 5)]
    pub updates: usize,
}

#[derive(Debug, Parser)]
pub struct ServeArgs {
    /// TOML config (multi-zone). When set, per-zone CLI flags below are ignored
    /// except `--listen` / `--no-udp` overrides for the daemon socket.
    #[arg(long)]
    pub config: Option<PathBuf>,

    #[arg(long)]
    pub zone: Option<String>,

    #[arg(long)]
    pub input: Option<PathBuf>,

    #[arg(long)]
    pub key_dir: Option<PathBuf>,

    /// Listen address (overrides [daemon].listen when used with --config)
    #[arg(long)]
    pub listen: Option<String>,

    /// Optional upstream host:port or [ipv6]:port for IXFR/AXFR ingress (DNS names accepted, not recommended)
    #[arg(long)]
    pub upstream: Option<String>,

    /// SOA poll interval when --upstream is set (0 = NOTIFY only)
    #[arg(long, default_value_t = 0)]
    pub refresh_secs: u64,

    /// Disable UDP on --listen (NOTIFY still accepted over TCP)
    #[arg(long)]
    pub no_udp: bool,

    /// Peers to NOTIFY after a successful sign/refresh (`host:port` or `[ipv6]:port`, repeatable; DNS names accepted, not recommended)
    #[arg(long = "notify")]
    pub notify_peers: Vec<String>,

    /// Peers to push signed UPDATE after local UPDATE (`host:port` or `[ipv6]:port`, repeatable; DNS names accepted, not recommended)
    #[arg(long = "ddns-peer")]
    pub ddns_peers: Vec<String>,

    #[arg(long, value_enum, default_value_t = DenialCli::Nsec)]
    pub denial: DenialCli,

    #[arg(long, default_value_t = 0)]
    pub nsec3_iterations: u16,

    #[arg(long, default_value = "")]
    pub nsec3_salt: String,

    #[arg(long, default_value_t = true)]
    pub nsec3_opt_out: bool,

    #[arg(long, default_value_t = 64)]
    pub journal: usize,

    /// TSIG key for the listen socket: `name:hmac-sha256:base64secret`
    #[arg(long)]
    pub tsig_key: Option<String>,

    /// BIND-style key file for listen-socket TSIG
    #[arg(long)]
    pub tsig_file: Option<PathBuf>,

    /// TSIG key for upstream XFR (defaults to --tsig-key)
    #[arg(long)]
    pub upstream_tsig_key: Option<String>,

    /// TSIG for outbound NOTIFY/DDNS (defaults to upstream or listen key)
    #[arg(long)]
    pub egress_tsig_key: Option<String>,

    /// Require TSIG on listen (default: on when any listen TSIG key is configured)
    #[arg(long, default_value_t = false)]
    pub tsig_required: bool,

    /// BIND KEY / `.private` path for SIG(0): inbound verify and outbound XFR
    #[arg(long)]
    pub sig0_key: Option<PathBuf>,

    /// Keytab for GSS-TSIG (RFC 3645). Requires a `--features gssapi` build
    #[arg(long)]
    pub gss_keytab: Option<PathBuf>,

    /// GSS principal for `--gss-keytab` (for example `DNS/ns.example@REALM`)
    #[arg(long)]
    pub gss_principal: Option<String>,

    /// Durable redb zone store directory (omit = in-memory)
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    /// Force zonefile bootstrap even when --data-dir already has data
    #[arg(long, default_value_t = false)]
    pub rebootstrap: bool,

    /// Log level: error|warn|info|debug (default info; env DWG_LOG_LEVEL / RUST_LOG)
    #[arg(long)]
    pub log_level: Option<String>,

    /// Log format: json (default) or text
    #[arg(long)]
    pub log_format: Option<String>,

    /// Prometheus scrape listen (empty disables). Overrides [daemon].metrics_listen
    #[arg(long)]
    pub metrics_listen: Option<String>,

    /// OTLP/HTTP logs endpoint (e.g. http://collector:4318). Overrides config/env
    #[arg(long)]
    pub otlp_endpoint: Option<String>,

    /// Current-RSS serving bound (`auto` / `8G` / …). Requires --data-dir (or config data_dir). Overrides [daemon].memory_limit. Exceeding the cap logs memory.limit_exceeded and keeps serving.
    #[arg(long)]
    pub memory_limit: Option<String>,

    /// Hostname DNS-target DNSSEC policy: off (default) or require. Overrides [daemon].hostname_target_dnssec
    #[arg(long)]
    pub hostname_target_dnssec: Option<String>,

    /// Accept inbound XFR even when a present ZONEMD fails verification. Overrides [daemon].ignore_bad_import_zonemd
    #[arg(long, default_value_t = false)]
    pub ignore_bad_import_zonemd: bool,

    /// Control REST API listen (empty disables). Overrides [daemon].control_listen
    #[arg(long)]
    pub control_listen: Option<String>,

    /// Bearer token for the control API (or DWG_CONTROL_TOKEN / --control-token-file)
    #[arg(long)]
    pub control_token: Option<String>,

    /// File containing the control Bearer token
    #[arg(long)]
    pub control_token_file: Option<PathBuf>,

    /// Serve control Web UI from this directory instead of the embedded build
    #[arg(long, env = "DWG_UI_DIR")]
    pub ui_dir: Option<PathBuf>,

    /// Max concurrent TCP DNS connections (`0` = unlimited). CLI-only serve default 256
    #[arg(long, default_value_t = 256)]
    pub max_connections: usize,

    /// TCP idle timeout seconds. CLI-only serve default 60
    #[arg(long, default_value_t = 60)]
    pub tcp_idle_secs: u64,

    /// RFC 7828 keepalive seconds (`0` disables). CLI-only serve default 60
    #[arg(long, default_value_t = 60)]
    pub tcp_keepalive_secs: u64,

    /// RFC 7830 pad block for encrypted XFR (`0` disables). CLI-only serve default 468
    #[arg(long, default_value_t = 468)]
    pub xfr_pad_block: u16,

    /// NSEC/NSEC3 TTL. CLI-only serve default 3600
    #[arg(long, default_value_t = 3600)]
    pub nsec_ttl: u32,

    /// RRSIG inception offset seconds relative to now (negative = past). CLI-only default -3600
    #[arg(long, default_value_t = -3600, allow_hyphen_values = true)]
    pub inception_offset_secs: i64,

    /// RRSIG expiration offset seconds relative to now. CLI-only default 14 days
    #[arg(long, default_value_t = 1_209_600)]
    pub expiration_offset_secs: i64,

    /// Per-RRset expiration jitter seconds. CLI-only serve default 0
    #[arg(long, default_value_t = 0)]
    pub jitter: u32,

    /// Apex DNSKEY TTL. CLI-only serve default 3600
    #[arg(long, default_value_t = 3600)]
    pub dnskey_ttl: u32,

    /// EDNS UDP payload size (default 1232)
    #[arg(long, default_value_t = 1232)]
    pub edns_udp_size: u16,

    /// UDP receive buffer bytes (default 4096)
    #[arg(long, default_value_t = 4096)]
    pub udp_recv_bytes: usize,

    /// Max AXFR/IXFR TCP message size bytes (default 12000)
    #[arg(long, default_value_t = 12000)]
    pub axfr_msg_max: usize,

    /// Completed transfer history cap (default 512)
    #[arg(long, default_value_t = 512)]
    pub transfer_history_cap: usize,

    /// Completed transfer history per zone (default 8)
    #[arg(long, default_value_t = 8)]
    pub transfer_history_per_zone: usize,

    /// Seconds without progress before a transfer is marked stalled (default 10)
    #[arg(long, default_value_t = 10)]
    pub transfer_stall_secs: u64,

    /// Outbound XFR connect timeout seconds (default 30)
    #[arg(long, default_value_t = 30)]
    pub xfr_connect_timeout_secs: u64,

    /// Outbound XFR I/O timeout seconds (default 30)
    #[arg(long, default_value_t = 30)]
    pub xfr_io_timeout_secs: u64,

    /// Outbound NOTIFY timeout seconds (default 2)
    #[arg(long, default_value_t = 2)]
    pub notify_timeout_secs: u64,

    /// TSIG fudge seconds (default 300)
    #[arg(long, default_value_t = 300)]
    pub tsig_fudge_secs: u16,
}

#[derive(Debug, Parser)]
pub struct CtlArgs {
    /// Control API base URL
    #[arg(long, default_value = "http://127.0.0.1:9101")]
    pub url: String,

    /// Bearer token (env DWG_CONTROL_TOKEN)
    #[arg(long, env = "DWG_CONTROL_TOKEN")]
    pub token: Option<String>,

    /// File containing the Bearer token
    #[arg(long)]
    pub token_file: Option<PathBuf>,

    /// Minted API key (`dwg_…`). Sent as `X-API-Key` (env `DWG_CONTROL_API_KEY`).
    #[arg(long, env = "DWG_CONTROL_API_KEY")]
    pub api_key: Option<String>,

    /// Suppress the response body on success
    #[arg(long, default_value_t = false)]
    pub quiet: bool,

    /// Response format for JSON control commands
    #[arg(long, value_enum, default_value_t = CtlOutputFormat::Json)]
    pub output_format: CtlOutputFormat,

    #[command(subcommand)]
    pub command: CtlCommand,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum CtlOutputFormat {
    /// Tables and key/value lists for operators
    Text,
    /// Raw control API JSON (default; stable for scripts)
    #[default]
    Json,
}

#[derive(Debug, Subcommand)]
pub enum CtlCommand {
    /// Daemon status
    Status,
    /// List zones
    Zones,
    /// Zone detail
    Zone { apex: String },
    /// List live and recent AXFR/IXFR sessions
    Transfers {
        /// axfr or ixfr
        #[arg(long)]
        r#type: Option<String>,
        /// in or out
        #[arg(long)]
        direction: Option<String>,
        #[arg(long)]
        zone: Option<String>,
        /// Only sessions that are still running
        #[arg(long, visible_alias = "in-flight", conflicts_with = "recent")]
        live: bool,
        /// Only completed sessions still held in history
        #[arg(long)]
        recent: bool,
    },
    /// Cancel a live outbound AXFR/IXFR
    TransferCancel {
        /// Transfer session id from `ctl transfers`
        id: String,
    },
    /// Watch the transfer list SSE stream until Ctrl-C
    TransferWatch {
        #[arg(long, default_value_t = 250)]
        interval_ms: u64,
        /// axfr or ixfr
        #[arg(long)]
        r#type: Option<String>,
        /// Only sessions that are still running
        #[arg(long, visible_alias = "in-flight", conflicts_with = "recent")]
        live: bool,
        /// Only completed sessions still held in history
        #[arg(long)]
        recent: bool,
    },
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
        /// zsk_pre_publication | zsk_double_signature | ksk_double_ds | ksk_double_ksk | csk | algorithm | go_insecure | …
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
        /// disk | pkcs11 | kmip | tpm (default disk)
        #[arg(long)]
        engine: Option<String>,
        /// HSM/TPM server id (required for pkcs11 / kmip / tpm)
        #[arg(long)]
        hsm_server: Option<String>,
        /// RSA modulus bits
        #[arg(long)]
        size: Option<u32>,
        /// Write Spare: yes (for-later pool; not published until claimed)
        #[arg(long, default_value_t = false)]
        spare: bool,
    },
    /// Import BIND key pairs from a directory into the zone key store
    KeysImport {
        apex: String,
        #[arg(long)]
        from_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        replace: bool,
    },
    /// Export zone keys to a BIND key_dir
    KeysExport {
        apex: String,
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Sealed dual-credential KeyBundle backup for a zone
    KeysBackup {
        apex: String,
        #[arg(long, short = 'o')]
        output: PathBuf,
        /// a1 or b1
        #[arg(long, default_value = "a1")]
        mode: String,
        #[arg(long)]
        operator_a_pub: Option<PathBuf>,
        #[arg(long)]
        operator_b_pub: Option<PathBuf>,
        #[arg(long)]
        dest_pub: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Restore a sealed KeyBundle into the zone key store
    KeysRestore {
        apex: String,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long, default_value = "a1")]
        mode: String,
        #[arg(long)]
        operator_a_priv: Option<PathBuf>,
        #[arg(long)]
        operator_b_priv: Option<PathBuf>,
        #[arg(long)]
        dest_priv: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value_t = false)]
        replace: bool,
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
        /// SEP peers: advertise CDS/CDNSKEY (default true). Use false when the
        /// peer has withdrawn CDS but the DNSKEY is still published.
        #[arg(long)]
        publish_cds: Option<bool>,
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
        /// Comma-separated types (default NS; use NS,A,AAAA when nameservers are in bailiwick)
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
    /// Show RFC 9615 `_dsboot` children for this zone
    SignalsGet { apex: String },
    /// Set RFC 9615 children republished as `_dsboot` signals
    SignalsSet {
        apex: String,
        /// Child zone apex (repeatable)
        #[arg(long = "child")]
        children: Vec<String>,
        /// Authoritative server for a child not loaded on this daemon
        #[arg(long = "source")]
        sources: Vec<String>,
    },
    /// Multi-signer status (NS merge + join/leave recipe)
    MsStatus { apex: String },
    /// Add/update a peer NS in the multi-signer union
    MsNsAdd {
        apex: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        provider: String,
        #[arg(long, value_delimiter = ',')]
        a: Option<Vec<String>>,
        #[arg(long, value_delimiter = ',')]
        aaaa: Option<Vec<String>>,
        #[arg(long)]
        ttl: Option<u32>,
    },
    /// Remove an API-managed NS from the union
    MsNsRemove {
        apex: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        provider: Option<String>,
    },
    /// Start a multi-signer join recipe
    MsJoin {
        apex: String,
        #[arg(long)]
        provider: String,
        /// NS hostname (repeatable via multiple --ns)
        #[arg(long = "ns")]
        nameservers: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        a: Option<Vec<String>>,
        #[arg(long, value_delimiter = ',')]
        aaaa: Option<Vec<String>>,
    },
    /// Advance the active join/leave recipe (override; `--ack keys|ds|parent_ns`)
    MsAdvance {
        apex: String,
        #[arg(long)]
        ack: Option<String>,
    },
    /// Start a multi-signer leave recipe for a provider
    MsLeave {
        apex: String,
        #[arg(long)]
        provider: String,
    },
    /// Abort the active multi-signer recipe
    MsAbort { apex: String },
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
    /// Dump a zone (or all zones) as RFC 1035 presentation text
    Zonefile {
        /// Zone apex (omit with `--all`)
        apex: Option<String>,
        /// Dump every loaded zone into a ustar archive
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Output file (default: stdout); may append `.gz` / `.zst` / `.tar*` for compress
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// none | gzip | zstd (default none)
        #[arg(long, default_value = "none")]
        compress: String,
        /// published | working | candidate (default published)
        #[arg(long, default_value = "published")]
        view: String,
    },
    /// Download a signer backup dump (live state + keys; optional TOML)
    Backup {
        /// Output file (default: stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Omit TOML from the dump
        #[arg(long, default_value_t = false)]
        no_toml: bool,
        /// Include `.private` / `.pem` files in the dump (needed to restore keys).
        /// Default dumps omit private material.
        #[arg(long, default_value_t = false)]
        include_secrets: bool,
        /// Omit private key material (default). Kept for compatibility.
        #[arg(long, default_value_t = true, hide = true)]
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
    /// Dump loaded config as redacted TOML
    Config {
        /// Write TOML to this path instead of stdout
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Pretty-print an inline TOML config file (offline; no daemon)
    ConfigFmt {
        /// Config file to format
        file: PathBuf,
        /// Write formatted TOML to this path
        #[arg(long, conflicts_with = "inplace")]
        outfile: Option<PathBuf>,
        /// Replace FILE with the formatted TOML
        #[arg(long, default_value_t = false)]
        inplace: bool,
    },
    /// Dump effective TOML (CLI/boot overrides crystallised; secrets redacted)
    ConfigEffective {
        /// Write TOML to this path instead of stdout
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Show shallow runtime config summary (zones / paths)
    ConfigSummary,
    /// Show per-zone live config (gates / strategy / roll)
    LiveConfig { apex: String },
    /// Show the caller's effective authz groups and privileges
    AuthzMe,
    /// List tenant authz groups (platform admin)
    Groups,
    /// Show one tenant authz group (platform admin)
    Group { name: String },
    /// List, mint, or revoke control API keys
    ApiKeys {
        #[command(subcommand)]
        command: CtlApiKeyCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum CtlApiKeyCommand {
    /// List API keys visible to the caller
    List {
        /// Platform admin: list every key
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Mint an API key (proxy or break-glass; keys cannot mint keys)
    Mint {
        name: String,
        /// Platform privilege names (`read`, `operator`, `admin`)
        #[arg(long = "privilege")]
        privileges: Vec<String>,
        /// Tenant group binding `name:priv,priv` (repeatable)
        #[arg(long = "group")]
        groups: Vec<String>,
    },
    /// Revoke an API key by id
    Revoke { id: String },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DenialCli {
    Nsec,
    Nsec3,
    /// NSEC3 with RFC 5155 opt-out (same as `--denial nsec3 --nsec3-opt-out`).
    #[value(name = "nsec3optout", aliases = ["nsec3-optout", "nsec3-opt-out"])]
    Nsec3OptOut,
}
