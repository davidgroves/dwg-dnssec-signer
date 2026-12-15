//! TOML configuration for `dwg-dnssec-signer-inline serve`.

use crate::crypto::rollover::HookConfig;
use crate::inline::acl::{AclPolicy, PeerAcl};
use crate::inline::parent_ds::ParentDsConfig;
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::tsig::{TsigAlgorithm, TsigKey, TsigKeyStore};
use crate::review::ReviewConfig;
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// One upstream XFR endpoint (host:port + optional TSIG key name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamEndpoint {
    pub addr: String,
    pub tsig: Option<String>,
}

/// One outbound NOTIFY peer (host:port + optional TSIG key name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyPeerSpec {
    pub addr: String,
    pub tsig: Option<String>,
}

/// Inbound AXFR/IXFR access control for a zone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TransferAcl {
    /// No catalog IP ACL (TSIG-only / open as configured).
    #[default]
    Unrestricted,
    /// Catalog XFR properties enabled but no `allow-transfer` → deny all.
    DenyAll,
    /// Explicit APL/TSIG policy from the catalog.
    Policy(AclPolicy),
}

impl TransferAcl {
    pub fn allows(&self, ip: std::net::IpAddr, tsig_key: Option<&str>) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::DenyAll => false,
            Self::Policy(p) => p.allows(ip, tsig_key),
        }
    }
}

fn upstreams_from_ingress(ingress: &IngressSection) -> Vec<UpstreamEndpoint> {
    match &ingress.upstream {
        Some(addr) => vec![UpstreamEndpoint {
            addr: addr.clone(),
            tsig: ingress.upstream_tsig.as_ref().map(|s| normalize_name(s)),
        }],
        None => Vec::new(),
    }
}

fn notify_peers_from_egress(egress: &EgressSection) -> Vec<NotifyPeerSpec> {
    let tsig = egress.notify_tsig.as_ref().map(|s| normalize_name(s));
    egress
        .notify
        .iter()
        .map(|addr| NotifyPeerSpec {
            addr: addr.clone(),
            tsig: tsig.clone(),
        })
        .collect()
}

#[derive(Debug, Deserialize)]
pub struct FileConfig {
    pub version: u32,
    #[serde(default)]
    pub daemon: DaemonSection,
    #[serde(default)]
    pub paths: PathsSection,
    #[serde(default)]
    pub tsig: TsigSection,
    #[serde(default)]
    pub templates: Vec<TemplateSection>,
    #[serde(default)]
    pub catalogs: Vec<CatalogSection>,
    #[serde(default)]
    pub zones: Vec<ZoneSection>,
    /// Daemon-wide rollover / lifecycle hooks (inherited by zones unless overridden).
    #[serde(default)]
    pub hooks: Option<HookConfig>,
    /// Daemon-wide signed-publish review (inherited by zones unless overridden).
    /// Incompatible with `signing.publish_mode = "stream"`.
    #[serde(default)]
    pub review: Option<ReviewConfig>,
    /// Named PKCS#11 / KMIP HSM backends (`[hsm]` / `[[hsm.pkcs11]]` / `[[hsm.kmip]]`).
    #[serde(default)]
    pub hsm: crate::crypto::hsm::HsmSection,
}

/// Per-zone signer-side parent DS observation (`[zones.parent_ds]`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ParentDsSection {
    /// Parent authoritative addresses (`host:port`). Empty = disabled.
    #[serde(default)]
    pub servers: Vec<String>,
    /// TSIG key name from `[[tsig.keys]]` for parent queries.
    #[serde(default)]
    pub tsig: Option<String>,
    #[serde(default = "default_parent_ds_timeout_ms")]
    pub timeout_ms: u64,
    /// Reject control `ack` unless parent DS evidence matches.
    #[serde(default)]
    pub require_parent_evidence: bool,
}

fn default_parent_ds_timeout_ms() -> u64 {
    5_000
}

impl ParentDsSection {
    fn resolve(&self) -> Option<ParentDsConfig> {
        if self.servers.is_empty() {
            return None;
        }
        Some(ParentDsConfig {
            servers: self.servers.clone(),
            tsig: self.tsig.as_ref().map(|s| normalize_name(s)),
            timeout_ms: self.timeout_ms,
            require_parent_evidence: self.require_parent_evidence,
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct DaemonSection {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_true")]
    pub listen_udp: bool,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default = "default_log_format")]
    pub log_format: String,
    /// Prometheus scrape listen address; empty = metrics off.
    #[serde(default = "default_metrics_listen")]
    pub metrics_listen: String,
    /// Control REST API listen; empty = disabled. Recommended `127.0.0.1:9101`.
    #[serde(default)]
    pub control_listen: String,
    /// Bearer token for the control API (or set `control_token_file` / `DWG_CONTROL_TOKEN`).
    #[serde(default)]
    pub control_token: String,
    /// Path to a file containing the control Bearer token (trimmed).
    #[serde(default)]
    pub control_token_file: Option<PathBuf>,
    /// Trust reverse-proxy identity headers (oauth2-proxy / Entra).
    #[serde(default)]
    pub proxy_auth: ProxyAuthSection,
    /// Map IdP groups to control privileges.
    #[serde(default)]
    pub authz: AuthzSection,
    /// Durable control store (API keys). Empty `data_dir` → `{paths.data_root}/control`.
    #[serde(default)]
    pub control_store: ControlStoreSection,
    /// Default seconds between per-zone signature-refresh ticks.
    #[serde(default = "default_resign_interval")]
    pub resign_interval_secs: u64,
    /// Peak RSS cap (`auto` / `8G` / …). Empty = uncapped. Requires redb `data_dir` for all zones.
    #[serde(default)]
    pub memory_limit: String,
    /// Max concurrent TCP DNS connections (default 256). `0` = unlimited.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// TCP read/write idle timeout seconds (default 60).
    #[serde(default = "default_tcp_idle_secs")]
    pub tcp_idle_secs: u64,
    #[serde(default)]
    pub otlp: OtlpSection,
}

fn default_max_connections() -> usize {
    256
}

fn default_tcp_idle_secs() -> u64 {
    60
}

impl Default for DaemonSection {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            listen_udp: true,
            log_level: default_log_level(),
            log_format: default_log_format(),
            metrics_listen: default_metrics_listen(),
            control_listen: String::new(),
            control_token: String::new(),
            control_token_file: None,
            proxy_auth: ProxyAuthSection::default(),
            authz: AuthzSection::default(),
            control_store: ControlStoreSection::default(),
            resign_interval_secs: default_resign_interval(),
            memory_limit: String::new(),
            max_connections: default_max_connections(),
            tcp_idle_secs: default_tcp_idle_secs(),
            otlp: OtlpSection::default(),
        }
    }
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct ProxyAuthSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_user_header")]
    pub user_header: String,
    #[serde(default = "default_name_header")]
    pub name_header: String,
    #[serde(default = "default_groups_header")]
    pub groups_header: String,
}

fn default_user_header() -> String {
    "X-Auth-Request-Email".into()
}
fn default_name_header() -> String {
    "X-Auth-Request-Preferred-Username".into()
}
fn default_groups_header() -> String {
    "X-Auth-Request-Groups".into()
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct AuthzSection {
    #[serde(default)]
    pub read_groups: Vec<String>,
    #[serde(default)]
    pub operator_groups: Vec<String>,
    #[serde(default)]
    pub admin_groups: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct ControlStoreSection {
    /// Directory for `control.redb`. Empty = `{paths.data_root}/control` when set.
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize, Clone)]
pub struct OtlpSection {
    pub endpoint: Option<String>,
    #[serde(default = "default_otlp_protocol")]
    pub protocol: String,
    pub service_name: Option<String>,
}

fn default_otlp_protocol() -> String {
    "http".into()
}
fn default_log_format() -> String {
    "json".into()
}
fn default_metrics_listen() -> String {
    "127.0.0.1:9100".into()
}

fn default_resign_interval() -> u64 {
    60
}

fn default_listen() -> String {
    "127.0.0.1:5353".into()
}
fn default_true() -> bool {
    true
}
fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Default, Deserialize)]
pub struct PathsSection {
    pub data_root: Option<PathBuf>,
    pub keys_root: Option<PathBuf>,
    pub zones_root: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
pub struct TsigSection {
    #[serde(default)]
    pub keys: Vec<TsigKeySection>,
}

#[derive(Debug, Deserialize)]
pub struct TsigKeySection {
    pub name: String,
    #[serde(default = "default_hmac_sha256")]
    pub algorithm: String,
    pub secret_file: Option<PathBuf>,
    pub secret_base64: Option<String>,
}

fn default_hmac_sha256() -> String {
    "hmac-sha256".into()
}

#[derive(Debug, Deserialize)]
pub struct ZoneSection {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub data_dir: Option<PathBuf>,
    pub key_dir: Option<PathBuf>,
    pub bootstrap: Option<PathBuf>,
    #[serde(default)]
    pub rebootstrap: bool,
    #[serde(default)]
    pub denial: DenialSection,
    #[serde(default)]
    pub signing: SigningSection,
    #[serde(default)]
    pub listen: ZoneListenSection,
    #[serde(default)]
    pub ingress: IngressSection,
    #[serde(default)]
    pub egress: EgressSection,
    /// Peer IP ACLs for UPDATE / inbound NOTIFY.
    #[serde(default)]
    pub acl: ZoneAclSection,
    /// Per-zone hooks; when absent the top-level `[hooks]` section is inherited.
    #[serde(default)]
    pub hooks: Option<HookConfig>,
    /// Per-zone signed-publish review; when absent the top-level `[review]` is inherited.
    /// Requires `signing.publish_mode = "periodic"`.
    #[serde(default)]
    pub review: Option<ReviewConfig>,
    #[serde(default)]
    pub parent_ds: ParentDsSection,
    /// Signer-owned apex TXT annotations (`[[zones.apex_txt]]`).
    #[serde(default)]
    pub apex_txt: Vec<ApexTxtSection>,
}

/// One signer-owned apex TXT rule (`[[zones.apex_txt]]` / `[[templates.apex_txt]]`).
#[derive(Debug, Deserialize, Clone)]
pub struct ApexTxtSection {
    /// Regex matched against the full decoded TXT text to identify owned RRs.
    #[serde(rename = "match")]
    pub match_pat: String,
    /// Template with `{serial}` replaced by the unsigned SOA serial.
    pub template: String,
    /// Optional TTL; default = SOA TTL at inject time.
    #[serde(default)]
    pub ttl: Option<u32>,
}

/// Per-zone peer ACLs (`[zones.acl]` / `[templates.acl]`).
#[derive(Debug, Default, Deserialize, Clone)]
pub struct ZoneAclSection {
    /// CIDRs / `any` / `none`. Default when omitted: loopback only.
    #[serde(default)]
    pub allow_update: Option<Vec<String>>,
    /// CIDRs / `any` / `none`. Default when omitted: `any` (NOTIFY from any peer).
    #[serde(default)]
    pub allow_notify: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct DenialSection {
    #[serde(default = "default_denial_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub opt_out: bool,
    #[serde(default)]
    pub iterations: u16,
    #[serde(default)]
    pub salt: String,
}

impl Default for DenialSection {
    fn default() -> Self {
        Self {
            mode: default_denial_mode(),
            opt_out: true,
            iterations: 0,
            salt: String::new(),
        }
    }
}

fn default_denial_mode() -> String {
    "nsec3".into()
}

/// How zone changes become visible to secondaries / egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PublishMode {
    /// Each mutation bumps SOA visibility, journal, and NOTIFY/DDNS immediately.
    #[default]
    Stream,
    /// Mutations accumulate in the working store; SOA/AXFR/IXFR/NOTIFY wait for a timer.
    Periodic,
}

#[derive(Debug, Deserialize)]
pub struct SigningSection {
    #[serde(default = "default_journal")]
    pub journal: usize,
    /// New-signature inception relative to resign time (`now-1h`).
    #[serde(default = "default_inception")]
    pub inception: String,
    /// New-signature expiration relative to resign time (`now+14d`).
    #[serde(default = "default_expiration")]
    pub expiration: String,
    /// Resign when less than this remains before expiration (`7d` / `now+7d`).
    #[serde(default = "default_refresh_window")]
    pub refresh: String,
    /// Override daemon resign tick interval (0 = use daemon default).
    #[serde(default)]
    pub resign_interval_secs: u64,
    /// Max RRSIG RRsets examined per tick (sharded sweep).
    #[serde(default = "default_resign_budget")]
    pub budget: usize,
    /// Max RRSIG RRsets resigned per tick.
    #[serde(default = "default_resign_limit")]
    pub resign_limit: usize,
    /// Set false to disable background signature refresh for this zone/template.
    #[serde(default = "default_true")]
    pub resign: bool,
    /// `stream` (default) or `periodic`.
    #[serde(default = "default_publish_mode")]
    pub publish_mode: String,
    /// Publish coalescing interval when `publish_mode = "periodic"` (`60s`, `5m`, …).
    #[serde(default)]
    pub publish_interval: String,
    /// Apex ZONEMD hash (`sha384` / `sha512`). Requires `publish_mode = "periodic"`.
    #[serde(default)]
    pub zonemd: String,
    /// ZONEMD TTL (`3600`, `1h`, …). Empty = match SOA TTL (RFC 8976 SHOULD).
    #[serde(default)]
    pub zonemd_ttl: String,
}

impl Default for SigningSection {
    fn default() -> Self {
        Self {
            journal: default_journal(),
            inception: default_inception(),
            expiration: default_expiration(),
            refresh: default_refresh_window(),
            resign_interval_secs: 0,
            budget: default_resign_budget(),
            resign_limit: default_resign_limit(),
            resign: true,
            publish_mode: default_publish_mode(),
            publish_interval: String::new(),
            zonemd: String::new(),
            zonemd_ttl: String::new(),
        }
    }
}

fn default_publish_mode() -> String {
    "stream".into()
}

fn default_journal() -> usize {
    64
}
fn default_inception() -> String {
    "now-1h".into()
}
fn default_expiration() -> String {
    "now+14d".into()
}
fn default_refresh_window() -> String {
    "7d".into()
}
fn default_resign_budget() -> usize {
    500
}
fn default_resign_limit() -> usize {
    50
}

#[derive(Debug, Default, Deserialize)]
pub struct ZoneListenSection {
    #[serde(default)]
    pub tsig: Vec<String>,
    #[serde(default)]
    pub tsig_required: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct IngressSection {
    pub upstream: Option<String>,
    pub upstream_tsig: Option<String>,
    #[serde(default)]
    pub refresh_secs: u64,
}

#[derive(Debug, Default, Deserialize)]
pub struct EgressSection {
    #[serde(default)]
    pub notify: Vec<String>,
    #[serde(default)]
    pub ddns: Vec<String>,
    pub notify_tsig: Option<String>,
    pub ddns_tsig: Option<String>,
}

/// Named settings block applied to catalog member zones (and reusable later).
#[derive(Debug, Deserialize)]
pub struct TemplateSection {
    pub name: String,
    #[serde(default)]
    pub denial: DenialSection,
    #[serde(default)]
    pub signing: SigningSection,
    #[serde(default)]
    pub listen: ZoneListenSection,
    #[serde(default)]
    pub ingress: IngressSection,
    #[serde(default)]
    pub egress: EgressSection,
    #[serde(default)]
    pub acl: ZoneAclSection,
    /// Signer-owned apex TXT annotations (`[[templates.apex_txt]]`).
    #[serde(default)]
    pub apex_txt: Vec<ApexTxtSection>,
}

/// Per-catalog draft-axu XFR property options (`[catalogs.xfr_properties]`).
#[derive(Debug, Deserialize)]
pub struct CatalogXfrPropertiesSection {
    /// Consume `primaries` / `notify` / `allow-transfer` / `allow-query` / apex `groups`.
    #[serde(default)]
    pub enabled: bool,
    /// When enabled, allow catalog RRs to override template defaults.
    #[serde(default = "default_true")]
    pub allow_override: bool,
}

impl Default for CatalogXfrPropertiesSection {
    fn default() -> Self {
        // Match serde field defaults: a missing `[catalogs.xfr_properties]`
        // section must not flip `allow_override` to false.
        Self {
            enabled: false,
            allow_override: true,
        }
    }
}

/// Catalog zone consumer: pulls `$CATZ`, expands members via a template.
#[derive(Debug, Deserialize)]
pub struct CatalogSection {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Default [[templates]] name for members without a mapped `group`.
    pub template: String,
    /// Map RFC 9432 `group` TXT values → template names.
    #[serde(default)]
    pub groups: HashMap<String, String>,
    /// Draft-axu catalog zone XFR properties (per catalog).
    #[serde(default)]
    pub xfr_properties: CatalogXfrPropertiesSection,
    pub data_dir: Option<PathBuf>,
    pub key_dir: Option<PathBuf>,
    pub bootstrap: Option<PathBuf>,
    #[serde(default)]
    pub rebootstrap: bool,
    #[serde(default)]
    pub denial: DenialSection,
    #[serde(default)]
    pub signing: SigningSection,
    #[serde(default)]
    pub listen: ZoneListenSection,
    #[serde(default)]
    pub ingress: IngressSection,
    #[serde(default)]
    pub egress: EgressSection,
    #[serde(default)]
    pub acl: ZoneAclSection,
    #[serde(default)]
    pub hooks: Option<HookConfig>,
    #[serde(default)]
    pub review: Option<ReviewConfig>,
    #[serde(default)]
    pub parent_ds: ParentDsSection,
}

/// Fully resolved runtime settings for one zone.
#[derive(Debug, Clone)]
pub struct ResolvedZone {
    pub name: String,
    pub data_dir: Option<PathBuf>,
    pub key_dir: PathBuf,
    pub bootstrap: Option<PathBuf>,
    pub rebootstrap: bool,
    pub denial: DenialMode,
    pub nsec3_opt_out: bool,
    pub nsec3_iterations: u16,
    pub nsec3_salt: String,
    pub journal: usize,
    pub inception_offset_secs: i64,
    pub expiration_offset_secs: i64,
    pub resign_window_secs: u64,
    pub resign_interval_secs: u64,
    pub resign_examine_budget: usize,
    pub resign_limit: usize,
    pub resign_enabled: bool,
    pub publish_mode: PublishMode,
    /// Seconds between coalesced publishes; `0` when [`PublishMode::Stream`].
    pub publish_interval_secs: u64,
    /// Apex ZONEMD algorithm when set (periodic publish only).
    pub zonemd: Option<crate::cli::ZonemdHash>,
    /// Explicit ZONEMD TTL; `None` = use SOA TTL at publish time.
    pub zonemd_ttl: Option<u32>,
    pub listen_tsig_names: Vec<String>,
    pub tsig_required: bool,
    pub upstreams: Vec<UpstreamEndpoint>,
    pub refresh_secs: u64,
    pub notify_peers: Vec<NotifyPeerSpec>,
    pub ddns: Vec<String>,
    pub ddns_tsig: Option<String>,
    pub allow_transfer: TransferAcl,
    pub allow_query: Option<AclPolicy>,
    pub allow_update: PeerAcl,
    pub allow_notify: PeerAcl,
    /// Fingerprint of catalog XFR props (0 when unused).
    pub props_fingerprint: u64,
    /// True when this zone was synthesized from a catalog member.
    pub from_catalog: bool,
    /// Effective rollover hooks (zone override or top-level `[hooks]`).
    pub hooks: Option<HookConfig>,
    /// Effective signed-publish review (zone override or top-level `[review]`).
    /// `None` or `mode=off` means disabled. Script mode requires periodic publish.
    pub review: Option<ReviewConfig>,
    /// Signer-side parent DS observer (`[zones.parent_ds]`).
    pub parent_ds: Option<ParentDsConfig>,
    /// Signer-owned apex TXT annotation rules.
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
}

impl ResolvedZone {
    pub fn has_upstream(&self) -> bool {
        !self.upstreams.is_empty()
    }
}

/// Resolved named template (TSIG / transfer / denial / signing).
#[derive(Debug, Clone)]
pub struct ResolvedTemplate {
    pub name: String,
    pub denial: DenialMode,
    pub nsec3_opt_out: bool,
    pub nsec3_iterations: u16,
    pub nsec3_salt: String,
    pub journal: usize,
    pub inception_offset_secs: i64,
    pub expiration_offset_secs: i64,
    pub resign_window_secs: u64,
    pub resign_interval_secs: u64,
    pub resign_examine_budget: usize,
    pub resign_limit: usize,
    pub resign_enabled: bool,
    pub publish_mode: PublishMode,
    pub publish_interval_secs: u64,
    pub zonemd: Option<crate::cli::ZonemdHash>,
    pub zonemd_ttl: Option<u32>,
    pub listen_tsig_names: Vec<String>,
    pub tsig_required: bool,
    pub upstreams: Vec<UpstreamEndpoint>,
    pub refresh_secs: u64,
    pub notify_peers: Vec<NotifyPeerSpec>,
    pub ddns: Vec<String>,
    /// Default NOTIFY TSIG when catalog `notify` omits a key.
    pub notify_tsig: Option<String>,
    pub ddns_tsig: Option<String>,
    pub allow_update: PeerAcl,
    pub allow_notify: PeerAcl,
    /// Signer-owned apex TXT annotation rules.
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
}

/// One catalog zone + template selection policy.
#[derive(Debug, Clone)]
pub struct ResolvedCatalog {
    /// Catalog zone apex (loaded as a normal zone too).
    pub zone: ResolvedZone,
    pub default_template: String,
    /// group TXT value → template name.
    pub groups: HashMap<String, String>,
    pub xfr_properties: bool,
    pub allow_xfr_override: bool,
}

/// Path roots kept for expanding catalog members at runtime.
#[derive(Debug, Clone, Default)]
pub struct ResolvedPaths {
    pub data_root: Option<PathBuf>,
    pub keys_root: Option<PathBuf>,
    pub zones_root: Option<PathBuf>,
}

/// Resolved daemon config ready to load zones.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub listen: String,
    pub listen_udp: bool,
    pub log_level: String,
    pub log_format: String,
    pub metrics_listen: String,
    /// Empty = control API disabled.
    pub control_listen: String,
    /// Required when `control_listen` is non-empty.
    pub control_token: String,
    pub proxy_auth: ProxyAuthSection,
    pub authz: AuthzSection,
    /// Directory for control.redb (API keys); None = disabled.
    pub control_store_dir: Option<PathBuf>,
    pub resign_interval_secs: u64,
    /// Peak RSS bytes; `None` = uncapped.
    pub memory_limit: Option<usize>,
    /// Max concurrent TCP DNS connections; `0` = unlimited.
    pub max_connections: usize,
    /// TCP idle timeout seconds.
    pub tcp_idle_secs: u64,
    pub otlp_endpoint: Option<String>,
    pub otlp_service_name: Option<String>,
    /// Top-level `[hooks]` (inherited by zones without an override).
    pub hooks: Option<HookConfig>,
    /// Top-level `[review]` (inherited by zones without an override).
    pub review: Option<ReviewConfig>,
    pub tsig_keys: TsigKeyStore,
    pub paths: ResolvedPaths,
    pub templates: HashMap<String, ResolvedTemplate>,
    pub catalogs: Vec<ResolvedCatalog>,
    pub zones: Vec<ResolvedZone>,
}

pub fn load_file(path: &Path) -> Result<ResolvedConfig> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    let raw: FileConfig = toml::from_str(&text)
        .with_context(|| format!("parsing config {}", path.display()))?;
    resolve(raw, path.parent().unwrap_or_else(|| Path::new(".")))
}

fn resolve(raw: FileConfig, base: &Path) -> Result<ResolvedConfig> {
    ensure!(raw.version == 1, "unsupported config version {}", raw.version);

    // Install HSM pools before zone key load (Engine: pkcs11/kmip + Server=).
    install_hsm_registry(&raw.hsm, base)?;

    let mut tsig_keys = TsigKeyStore::new();
    for k in &raw.tsig.keys {
        tsig_keys.insert(load_tsig_key(k, base)?);
    }

    let paths = ResolvedPaths {
        data_root: raw.paths.data_root.as_ref().map(|p| abs(base, p.clone())),
        keys_root: raw.paths.keys_root.as_ref().map(|p| abs(base, p.clone())),
        zones_root: raw.paths.zones_root.as_ref().map(|p| abs(base, p.clone())),
    };

    let mut templates = HashMap::new();
    for t in &raw.templates {
        let name = t.name.trim().to_string();
        ensure!(!name.is_empty(), "template name must be non-empty");
        ensure!(
            templates
                .insert(
                    name.clone(),
                    resolve_template(t, raw.daemon.resign_interval_secs)?,
                )
                .is_none(),
            "duplicate template {name}"
        );
    }

    let mut zones = Vec::new();
    let mut seen = HashMap::new();
    for z in &raw.zones {
        if !z.enabled {
            continue;
        }
        let name = InlineZone::normalize_owner(&z.name);
        ensure!(
            seen.insert(name.clone(), ()).is_none(),
            "duplicate zone {name}"
        );
        zones.push(resolve_zone(
            z,
            &raw.paths,
            base,
            &name,
            false,
            raw.daemon.resign_interval_secs,
            raw.hooks.as_ref(),
            raw.review.as_ref(),
        )?);
    }

    let mut catalogs = Vec::new();
    for c in &raw.catalogs {
        if !c.enabled {
            continue;
        }
        let name = InlineZone::normalize_owner(&c.name);
        ensure!(
            seen.insert(name.clone(), ()).is_none(),
            "duplicate zone/catalog {name}"
        );
        ensure!(
            templates.contains_key(&c.template),
            "catalog {name} references unknown template {}",
            c.template
        );
        for (g, t) in &c.groups {
            ensure!(
                templates.contains_key(t),
                "catalog {name} group {g:?} references unknown template {t}"
            );
        }
        catalogs.push(resolve_catalog(
            c,
            &raw.paths,
            base,
            &name,
            raw.daemon.resign_interval_secs,
            raw.hooks.as_ref(),
            raw.review.as_ref(),
        )?);
    }

    ensure!(
        !zones.is_empty() || !catalogs.is_empty(),
        "config must list at least one [[zones]] or [[catalogs]] entry"
    );

    validate_tsig_refs(&tsig_keys, &zones, &templates, &catalogs)?;

    let memory_limit = if raw.daemon.memory_limit.trim().is_empty() {
        None
    } else {
        Some(
            crate::mem::parse_memory_limit(&raw.daemon.memory_limit)
                .with_context(|| {
                    format!(
                        "daemon.memory_limit {:?}",
                        raw.daemon.memory_limit
                    )
                })?,
        )
    };
    if memory_limit.is_some() {
        for z in zones.iter().chain(catalogs.iter().map(|c| &c.zone)) {
            ensure!(
                z.data_dir.is_some() || paths.data_root.is_some(),
                "daemon.memory_limit requires data_dir (or paths.data_root) for zone {}; MemoryStore is forbidden under a memory cap",
                z.name
            );
        }
        // Catalog members resolve data_dir from paths.data_root at load time.
        if !catalogs.is_empty() {
            ensure!(
                paths.data_root.is_some(),
                "daemon.memory_limit with [[catalogs]] requires paths.data_root so members use redb"
            );
        }
    }

    let otlp_endpoint = raw
        .daemon
        .otlp
        .endpoint
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    let otlp_service_name = raw.daemon.otlp.service_name.or_else(|| {
        std::env::var("OTEL_SERVICE_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });

    let control_token = resolve_control_token(
        &raw.daemon.control_token,
        raw.daemon.control_token_file.as_ref(),
        base,
    )?;
    let control_listen = raw.daemon.control_listen;
    if !control_listen.trim().is_empty() && control_token.is_empty() {
        bail!(
            "daemon.control_listen is set but control token is empty \
             (set daemon.control_token, daemon.control_token_file, or DWG_CONTROL_TOKEN)"
        );
    }

    let control_store_dir = resolve_control_store_dir(
        raw.daemon.control_store.data_dir.as_ref(),
        paths.data_root.as_ref(),
        base,
    );

    Ok(ResolvedConfig {
        listen: raw.daemon.listen,
        listen_udp: raw.daemon.listen_udp,
        log_level: raw.daemon.log_level,
        log_format: raw.daemon.log_format,
        metrics_listen: raw.daemon.metrics_listen,
        control_listen,
        control_token,
        proxy_auth: raw.daemon.proxy_auth,
        authz: raw.daemon.authz,
        control_store_dir,
        resign_interval_secs: raw.daemon.resign_interval_secs,
        memory_limit,
        max_connections: raw.daemon.max_connections,
        tcp_idle_secs: raw.daemon.tcp_idle_secs.max(1),
        otlp_endpoint,
        otlp_service_name,
        hooks: raw.hooks,
        review: raw.review,
        tsig_keys,
        paths,
        templates,
        catalogs,
        zones,
    })
}

fn resolve_zone_acls(acl: &ZoneAclSection, ctx: &str) -> Result<(PeerAcl, PeerAcl)> {
    let allow_update = match &acl.allow_update {
        None => PeerAcl::loopback(),
        Some(list) => PeerAcl::parse_list(list)
            .with_context(|| format!("{ctx}.acl.allow_update"))?,
    };
    let allow_notify = match &acl.allow_notify {
        None => PeerAcl::Any,
        Some(list) => PeerAcl::parse_list(list)
            .with_context(|| format!("{ctx}.acl.allow_notify"))?,
    };
    Ok((allow_update, allow_notify))
}

fn resolve_control_store_dir(
    explicit: Option<&PathBuf>,
    data_root: Option<&PathBuf>,
    base: &Path,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        let s = p.to_string_lossy();
        if s.trim().is_empty() {
            return None;
        }
        return Some(abs(base, p.clone()));
    }
    data_root.map(|root| root.join("control"))
}

fn resolve_control_token(
    inline: &str,
    file: Option<&PathBuf>,
    base: &Path,
) -> Result<String> {
    if let Some(p) = file {
        let path = abs(base, p.clone());
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading control_token_file {}", path.display()))?;
        return Ok(text.trim().to_string());
    }
    let from_cfg = inline.trim().to_string();
    if !from_cfg.is_empty() {
        return Ok(from_cfg);
    }
    Ok(std::env::var("DWG_CONTROL_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default())
}

fn validate_tsig_refs(
    tsig_keys: &TsigKeyStore,
    zones: &[ResolvedZone],
    templates: &HashMap<String, ResolvedTemplate>,
    catalogs: &[ResolvedCatalog],
) -> Result<()> {
    let check = |ctx: &str, names: &[String]| -> Result<()> {
        for n in names {
            ensure!(
                tsig_keys.get(n).is_some(),
                "{ctx} references unknown TSIG key {n}"
            );
        }
        Ok(())
    };
    for z in zones.iter().chain(catalogs.iter().map(|c| &c.zone)) {
        let mut names = z.listen_tsig_names.clone();
        for u in &z.upstreams {
            if let Some(n) = &u.tsig {
                names.push(n.clone());
            }
        }
        for p in &z.notify_peers {
            if let Some(n) = &p.tsig {
                names.push(n.clone());
            }
        }
        if let Some(n) = &z.ddns_tsig {
            names.push(n.clone());
        }
        if let Some(n) = z.parent_ds.as_ref().and_then(|p| p.tsig.clone()) {
            names.push(n);
        }
        check(&format!("zone {}", z.name), &names)?;
    }
    for t in templates.values() {
        let mut names = t.listen_tsig_names.clone();
        for u in &t.upstreams {
            if let Some(n) = &u.tsig {
                names.push(n.clone());
            }
        }
        if let Some(n) = &t.notify_tsig {
            names.push(n.clone());
        }
        for p in &t.notify_peers {
            if let Some(n) = &p.tsig {
                names.push(n.clone());
            }
        }
        if let Some(n) = &t.ddns_tsig {
            names.push(n.clone());
        }
        check(&format!("template {}", t.name), &names)?;
    }
    Ok(())
}

fn resolve_review(
    zone_review: Option<&ReviewConfig>,
    daemon_review: Option<&ReviewConfig>,
    publish_mode: PublishMode,
    ctx: &str,
) -> Result<Option<ReviewConfig>> {
    let Some(raw) = zone_review.or(daemon_review) else {
        return Ok(None);
    };
    let cfg = raw.clone();
    cfg.validate(ctx)?;
    if cfg.is_enabled() && publish_mode != PublishMode::Periodic {
        bail!(
            "{ctx}: [review] mode=script requires publish_mode=periodic \
             (review is incompatible with streaming publish)"
        );
    }
    // Keep Off explicit so soft-reload can clear a previous script config.
    Ok(Some(cfg))
}

fn resolve_zone(
    z: &ZoneSection,
    paths: &PathsSection,
    base: &Path,
    name: &str,
    from_catalog: bool,
    daemon_resign_interval: u64,
    daemon_hooks: Option<&HookConfig>,
    daemon_review: Option<&ReviewConfig>,
) -> Result<ResolvedZone> {
    let key_dir = z
        .key_dir
        .clone()
        .or_else(|| {
            paths
                .keys_root
                .as_ref()
                .map(|r| r.join(name.trim_end_matches('.')))
        })
        .context("zone key_dir (or paths.keys_root) required")?;
    let key_dir = abs(base, key_dir);

    let data_dir = z
        .data_dir
        .clone()
        .or_else(|| {
            paths
                .data_root
                .as_ref()
                .map(|r| r.join(name.trim_end_matches('.')))
        })
        .map(|p| abs(base, p));

    let bootstrap = z
        .bootstrap
        .clone()
        .or_else(|| {
            paths.zones_root.as_ref().map(|r| {
                r.join(format!("{}.zone", name.trim_end_matches('.')))
            })
        })
        .map(|p| abs(base, p));

    let denial = parse_denial(&z.denial.mode, name)?;
    let resign = resolve_resign_fields(&z.signing, name, daemon_resign_interval)?;
    let (publish_mode, publish_interval_secs) = resolve_publish_fields(&z.signing, name)?;
    let (zonemd, zonemd_ttl) = resolve_zonemd_fields(&z.signing, name, publish_mode)?;
    let (allow_update, allow_notify) = resolve_zone_acls(&z.acl, &format!("zone {name}"))?;
    let review = resolve_review(
        z.review.as_ref(),
        daemon_review,
        publish_mode,
        &format!("zone {name}"),
    )?;

    Ok(ResolvedZone {
        name: name.to_string(),
        data_dir,
        key_dir,
        bootstrap,
        rebootstrap: z.rebootstrap,
        denial,
        nsec3_opt_out: z.denial.opt_out,
        nsec3_iterations: z.denial.iterations,
        nsec3_salt: z.denial.salt.clone(),
        journal: z.signing.journal.max(1),
        inception_offset_secs: resign.inception_offset_secs,
        expiration_offset_secs: resign.expiration_offset_secs,
        resign_window_secs: resign.window_secs,
        resign_interval_secs: resign.interval_secs,
        resign_examine_budget: resign.examine_budget,
        resign_limit: resign.resign_limit,
        resign_enabled: resign.enabled,
        publish_mode,
        publish_interval_secs,
        zonemd,
        zonemd_ttl,
        listen_tsig_names: z
            .listen
            .tsig
            .iter()
            .map(|s| normalize_name(s))
            .collect(),
        tsig_required: z.listen.tsig_required,
        upstreams: upstreams_from_ingress(&z.ingress),
        refresh_secs: z.ingress.refresh_secs,
        notify_peers: notify_peers_from_egress(&z.egress),
        ddns: z.egress.ddns.clone(),
        ddns_tsig: z.egress.ddns_tsig.as_ref().map(|s| normalize_name(s)),
        allow_transfer: TransferAcl::Unrestricted,
        allow_query: None,
        allow_update,
        allow_notify,
        props_fingerprint: 0,
        from_catalog,
        hooks: z.hooks.clone().or_else(|| daemon_hooks.cloned()),
        review,
        parent_ds: z.parent_ds.resolve(),
        apex_txt: resolve_apex_txt(&z.apex_txt, &format!("zone {name}"))?,
    })
}

fn resolve_apex_txt(
    sections: &[ApexTxtSection],
    ctx: &str,
) -> Result<Vec<crate::apex_txt::ApexTxtRule>> {
    let mut out = Vec::with_capacity(sections.len());
    for (i, s) in sections.iter().enumerate() {
        out.push(
            crate::apex_txt::ApexTxtRule::new(&s.match_pat, &s.template, s.ttl).with_context(
                || format!("{ctx} apex_txt[{i}]"),
            )?,
        );
    }
    Ok(out)
}

struct ResignFields {
    inception_offset_secs: i64,
    expiration_offset_secs: i64,
    window_secs: u64,
    interval_secs: u64,
    examine_budget: usize,
    resign_limit: usize,
    enabled: bool,
}

fn resolve_resign_fields(
    s: &SigningSection,
    ctx: &str,
    daemon_resign_interval: u64,
) -> Result<ResignFields> {
    Ok(ResignFields {
        inception_offset_secs: parse_offset(&s.inception)
            .with_context(|| format!("{ctx} signing.inception"))?,
        expiration_offset_secs: parse_offset(&s.expiration)
            .with_context(|| format!("{ctx} signing.expiration"))?,
        window_secs: parse_duration_secs(&s.refresh)
            .with_context(|| format!("{ctx} signing.refresh"))?,
        interval_secs: if s.resign_interval_secs > 0 {
            s.resign_interval_secs
        } else {
            daemon_resign_interval.max(1)
        },
        examine_budget: s.budget.max(1),
        resign_limit: s.resign_limit.max(1),
        enabled: s.resign,
    })
}

fn resolve_publish_fields(s: &SigningSection, ctx: &str) -> Result<(PublishMode, u64)> {
    let mode = match s.publish_mode.trim().to_ascii_lowercase().as_str() {
        "stream" | "" => PublishMode::Stream,
        "periodic" => PublishMode::Periodic,
        other => bail!("{ctx}: unknown signing.publish_mode {other} (want stream|periodic)"),
    };
    match mode {
        PublishMode::Stream => Ok((PublishMode::Stream, 0)),
        PublishMode::Periodic => {
            ensure!(
                !s.publish_interval.trim().is_empty(),
                "{ctx}: signing.publish_interval required when publish_mode=periodic"
            );
            let secs = parse_duration_secs(&s.publish_interval)
                .with_context(|| format!("{ctx} signing.publish_interval"))?;
            ensure!(
                secs > 0,
                "{ctx}: signing.publish_interval must be > 0 for periodic publish"
            );
            if secs < 900 {
                eprintln!(
                    "warning: {ctx}: signing.publish_interval={secs}s is short; \
                     ZONEMD (when enabled) runs inside each publish under that \
                     zone's lock — a too-low interval does not parallelize hashing \
                     for the zone, it only stretches its schedule (other zones \
                     are not blocked)"
                );
            }
            Ok((PublishMode::Periodic, secs))
        }
    }
}

fn resolve_zonemd_fields(
    s: &SigningSection,
    ctx: &str,
    mode: PublishMode,
) -> Result<(Option<crate::cli::ZonemdHash>, Option<u32>)> {
    let hash = parse_zonemd_hash(&s.zonemd)
        .with_context(|| format!("{ctx} signing.zonemd"))?;
    if hash.is_some() && mode != PublishMode::Periodic {
        bail!(
            "{ctx}: signing.zonemd requires publish_mode=periodic \
             (ZONEMD is computed only at coalesced publish time; stream mode refuses to start)"
        );
    }
    let ttl = if s.zonemd_ttl.trim().is_empty() {
        None
    } else {
        let secs = parse_duration_secs(&s.zonemd_ttl)
            .with_context(|| format!("{ctx} signing.zonemd_ttl"))?;
        ensure!(
            secs > 0 && secs <= u64::from(u32::MAX),
            "{ctx}: signing.zonemd_ttl out of range"
        );
        Some(secs as u32)
    };
    if ttl.is_some() && hash.is_none() {
        bail!("{ctx}: signing.zonemd_ttl set without signing.zonemd");
    }
    Ok((hash, ttl))
}

fn parse_zonemd_hash(s: &str) -> Result<Option<crate::cli::ZonemdHash>> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "off" | "false" => Ok(None),
        "sha384" => Ok(Some(crate::cli::ZonemdHash::Sha384)),
        "sha512" => Ok(Some(crate::cli::ZonemdHash::Sha512)),
        other => bail!("unknown zonemd {other} (want sha384|sha512)"),
    }
}

fn resolve_template(t: &TemplateSection, daemon_resign_interval: u64) -> Result<ResolvedTemplate> {
    let name = t.name.trim();
    let denial = parse_denial(&t.denial.mode, name)?;
    let resign = resolve_resign_fields(&t.signing, name, daemon_resign_interval)?;
    let (publish_mode, publish_interval_secs) = resolve_publish_fields(&t.signing, name)?;
    let (zonemd, zonemd_ttl) = resolve_zonemd_fields(&t.signing, name, publish_mode)?;
    let (allow_update, allow_notify) =
        resolve_zone_acls(&t.acl, &format!("template {name}"))?;
    Ok(ResolvedTemplate {
        name: name.to_string(),
        denial,
        nsec3_opt_out: t.denial.opt_out,
        nsec3_iterations: t.denial.iterations,
        nsec3_salt: t.denial.salt.clone(),
        journal: t.signing.journal.max(1),
        inception_offset_secs: resign.inception_offset_secs,
        expiration_offset_secs: resign.expiration_offset_secs,
        resign_window_secs: resign.window_secs,
        resign_interval_secs: resign.interval_secs,
        resign_examine_budget: resign.examine_budget,
        resign_limit: resign.resign_limit,
        resign_enabled: resign.enabled,
        publish_mode,
        publish_interval_secs,
        zonemd,
        zonemd_ttl,
        listen_tsig_names: t
            .listen
            .tsig
            .iter()
            .map(|s| normalize_name(s))
            .collect(),
        tsig_required: t.listen.tsig_required,
        upstreams: upstreams_from_ingress(&t.ingress),
        refresh_secs: t.ingress.refresh_secs,
        notify_peers: notify_peers_from_egress(&t.egress),
        ddns: t.egress.ddns.clone(),
        notify_tsig: t.egress.notify_tsig.as_ref().map(|s| normalize_name(s)),
        ddns_tsig: t.egress.ddns_tsig.as_ref().map(|s| normalize_name(s)),
        allow_update,
        allow_notify,
        apex_txt: resolve_apex_txt(&t.apex_txt, &format!("template {name}"))?,
    })
}

fn resolve_catalog(
    c: &CatalogSection,
    paths: &PathsSection,
    base: &Path,
    name: &str,
    daemon_resign_interval: u64,
    daemon_hooks: Option<&HookConfig>,
    daemon_review: Option<&ReviewConfig>,
) -> Result<ResolvedCatalog> {
    // Reuse zone path resolution by synthesizing a ZoneSection.
    let zs = ZoneSection {
        name: c.name.clone(),
        enabled: true,
        data_dir: c.data_dir.clone(),
        key_dir: c.key_dir.clone(),
        bootstrap: c.bootstrap.clone(),
        rebootstrap: c.rebootstrap,
        denial: DenialSection {
            mode: c.denial.mode.clone(),
            opt_out: c.denial.opt_out,
            iterations: c.denial.iterations,
            salt: c.denial.salt.clone(),
        },
        signing: SigningSection {
            journal: c.signing.journal,
            inception: c.signing.inception.clone(),
            expiration: c.signing.expiration.clone(),
            refresh: c.signing.refresh.clone(),
            resign_interval_secs: c.signing.resign_interval_secs,
            budget: c.signing.budget,
            resign_limit: c.signing.resign_limit,
            resign: c.signing.resign,
            publish_mode: c.signing.publish_mode.clone(),
            publish_interval: c.signing.publish_interval.clone(),
            zonemd: c.signing.zonemd.clone(),
            zonemd_ttl: c.signing.zonemd_ttl.clone(),
        },
        listen: ZoneListenSection {
            tsig: c.listen.tsig.clone(),
            tsig_required: c.listen.tsig_required,
        },
        ingress: IngressSection {
            upstream: c.ingress.upstream.clone(),
            upstream_tsig: c.ingress.upstream_tsig.clone(),
            refresh_secs: c.ingress.refresh_secs,
        },
        egress: EgressSection {
            notify: c.egress.notify.clone(),
            ddns: c.egress.ddns.clone(),
            notify_tsig: c.egress.notify_tsig.clone(),
            ddns_tsig: c.egress.ddns_tsig.clone(),
        },
        acl: c.acl.clone(),
        hooks: c.hooks.clone(),
        review: c.review.clone(),
        parent_ds: c.parent_ds.clone(),
        apex_txt: Vec::new(),
    };
    let zone = resolve_zone(
        &zs,
        paths,
        base,
        name,
        false,
        daemon_resign_interval,
        daemon_hooks,
        daemon_review,
    )?;
    Ok(ResolvedCatalog {
        zone,
        default_template: c.template.clone(),
        groups: c.groups.clone(),
        xfr_properties: c.xfr_properties.enabled,
        allow_xfr_override: c.xfr_properties.allow_override,
    })
}

fn parse_denial(mode: &str, ctx: &str) -> Result<DenialMode> {
    match mode.to_ascii_lowercase().as_str() {
        "nsec" => Ok(DenialMode::Nsec),
        "nsec3" => Ok(DenialMode::Nsec3),
        other => bail!("{ctx}: unknown denial mode {other}"),
    }
}

fn load_tsig_key(k: &TsigKeySection, base: &Path) -> Result<TsigKey> {
    let algorithm = TsigAlgorithm::parse(&k.algorithm)?;
    let secret = if let Some(path) = &k.secret_file {
        let path = abs(base, path.clone());
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("reading TSIG secret {}", path.display()))?;
        let trimmed = raw.trim();
        // Accept raw base64 or `secret "..."`; `name:alg:b64` one-liner.
        if trimmed.contains(':') && trimmed.matches(':').count() >= 2 {
            return TsigKey::parse_cli(trimmed);
        }
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            trimmed.trim_matches('"'),
        )
        .with_context(|| format!("base64 in {}", path.display()))?
    } else if let Some(b64) = &k.secret_base64 {
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.trim())
            .context("secret_base64")?
    } else {
        bail!("TSIG key {}: need secret_file or secret_base64", k.name);
    };
    Ok(TsigKey::new(&k.name, algorithm, secret))
}

fn install_hsm_registry(hsm: &crate::crypto::hsm::HsmSection, base: &Path) -> Result<()> {
    use crate::crypto::hsm::{set_global_hsm, HsmConfigFile, HsmRegistry};
    let mut cfg = HsmConfigFile::from(hsm.clone());
    for s in &mut cfg.pkcs11 {
        s.module = abs(base, s.module.clone());
        if let Some(p) = s.pin_file.take() {
            s.pin_file = Some(abs(base, p));
        }
    }
    for s in &mut cfg.kmip {
        if let Some(p) = s.password_file.take() {
            s.password_file = Some(abs(base, p));
        }
        if let Some(p) = s.tls_ca.take() {
            s.tls_ca = Some(abs(base, p));
        }
    }
    if cfg.pkcs11.is_empty() && cfg.kmip.is_empty() {
        set_global_hsm(None);
        return Ok(());
    }
    let reg = HsmRegistry::from_config(&cfg).context("initializing [hsm] backends")?;
    set_global_hsm(Some(std::sync::Arc::new(reg)));
    Ok(())
}

fn abs(base: &Path, p: PathBuf) -> PathBuf {
    if p.is_absolute() {
        p
    } else {
        base.join(p)
    }
}

fn normalize_name(s: &str) -> String {
    InlineZone::normalize_owner(s)
}

/// Parse `now`, `now+14d`, `now-1h`, or bare integer seconds offset.
fn parse_offset(s: &str) -> Result<i64> {
    let s = s.trim().to_ascii_lowercase();
    if s == "now" {
        return Ok(0);
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix("now+") {
        (1i64, r)
    } else if let Some(r) = s.strip_prefix("now-") {
        (-1i64, r)
    } else if let Ok(n) = s.parse::<i64>() {
        return Ok(n);
    } else {
        // Bare duration like `14d` treated as positive offset from now.
        return Ok(parse_duration_secs(&s)? as i64);
    };
    let secs = parse_duration_secs(rest)?;
    Ok(sign * secs as i64)
}

/// Parse `7d`, `1h`, `now+7d`, or bare seconds into a positive duration.
fn parse_duration_secs(s: &str) -> Result<u64> {
    let s = s.trim().to_ascii_lowercase();
    let rest = s
        .strip_prefix("now+")
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(&s);
    if let Ok(n) = rest.parse::<u64>() {
        return Ok(n);
    }
    let (num, unit) = split_duration(rest)?;
    let secs = match unit {
        "s" => num,
        "m" | "mi" => num * 60,
        "h" => num * 3600,
        "d" => num * 86400,
        "w" => num * 86400 * 7,
        _ => bail!("unknown duration unit in {rest}"),
    };
    ensure!(secs >= 0, "duration must be non-negative");
    Ok(secs as u64)
}

fn split_duration(s: &str) -> Result<(i64, &str)> {
    let i = s
        .find(|c: char| c.is_ascii_alphabetic())
        .context("duration needs a unit")?;
    let (n, u) = s.split_at(i);
    Ok((n.parse()?, u))
}

impl ResolvedZone {
    pub fn inline_config(&self, now: i64) -> Result<InlineConfig> {
        let apex = self.name.clone();
        let nsec3 = if self.denial == DenialMode::Nsec3 {
            let salt = if self.nsec3_salt.is_empty() || self.nsec3_salt == "-" {
                Vec::new()
            } else {
                hex::decode(&self.nsec3_salt).context("nsec3 salt")?
            };
            Some(crate::denial::nsec3::Nsec3Params {
                hash_alg: 1,
                flags: if self.nsec3_opt_out { 1 } else { 0 },
                iterations: self.nsec3_iterations,
                salt,
                apex: apex.clone(),
            })
        } else {
            None
        };
        Ok(InlineConfig {
            apex,
            denial: self.denial,
            nsec3,
            nsec_ttl: 3600,
            inception: (now + self.inception_offset_secs) as u32,
            expiration: (now + self.expiration_offset_secs) as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parse_minimal_config() {
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "dGVzdHNlY3JldHRlc3RzZWNyZXQ=").unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[daemon]
listen = "127.0.0.1:5353"
[[tsig.keys]]
name = "xfer.example.com."
secret_file = "secret"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.ingress]
upstream = "192.0.2.53:53"
upstream_tsig = "xfer.example.com."
[zones.egress]
notify = ["192.0.2.54:53"]
"#
            ),
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones.len(), 1);
        assert_eq!(r.zones[0].name, "example.com.");
        assert!(r.tsig_keys.get("xfer.example.com.").is_some());
        assert_eq!(r.zones[0].upstreams[0].addr, "192.0.2.53:53");
        assert_eq!(r.log_format, "json");
        assert_eq!(r.metrics_listen, "127.0.0.1:9100");
        assert!(r.otlp_endpoint.is_none());
    }

    #[test]
    fn parse_apex_txt_rules() {
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "dGVzdHNlY3JldHRlc3RzZWNyZXQ=").unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r##"
version = 1
[daemon]
listen = "127.0.0.1:5353"
[[tsig.keys]]
name = "xfer.example.com."
secret_file = "secret"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[[zones.apex_txt]]
match = "^#Unsigned_Serial:"
template = "#Unsigned_Serial: {serial}"
ttl = 3600
[zones.denial]
mode = "nsec"
"##,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].apex_txt.len(), 1);
        assert_eq!(
            r.zones[0].apex_txt[0].render(99),
            "#Unsigned_Serial: 99"
        );
        assert_eq!(r.zones[0].apex_txt[0].ttl, Some(3600));
    }

    #[test]
    fn parse_offset_examples() {
        assert_eq!(parse_offset("now").unwrap(), 0);
        assert_eq!(parse_offset("now-1h").unwrap(), -3600);
        assert_eq!(parse_offset("now+14d").unwrap(), 14 * 86400);
        assert_eq!(parse_duration_secs("7d").unwrap(), 7 * 86400);
        assert_eq!(parse_duration_secs("now+7d").unwrap(), 7 * 86400);
    }

    #[test]
    fn parse_periodic_publish() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.signing]
publish_mode = "periodic"
publish_interval = "30s"
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].publish_mode, PublishMode::Periodic);
        assert_eq!(r.zones[0].publish_interval_secs, 30);
    }

    #[test]
    fn reject_periodic_without_interval() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
[zones.signing]
publish_mode = "periodic"
"#,
        )
        .unwrap();
        assert!(load_file(&cfg_path).is_err());
    }

    #[test]
    fn reject_stream_with_zonemd() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.signing]
publish_mode = "stream"
zonemd = "sha384"
"#,
        )
        .unwrap();
        let err = load_file(&cfg_path).unwrap_err().to_string();
        assert!(
            err.contains("zonemd") && err.contains("periodic"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn reject_stream_with_review() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.signing]
publish_mode = "stream"
[zones.review]
mode = "script"
argv = ["/bin/true"]
"#,
        )
        .unwrap();
        let err = load_file(&cfg_path).unwrap_err().to_string();
        assert!(
            err.contains("review") && err.contains("periodic"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_periodic_review() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.signing]
publish_mode = "periodic"
publish_interval = "5m"
[zones.review]
mode = "script"
argv = ["/usr/local/bin/review-signed.sh"]
timeout_ms = 12000
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        let rev = r.zones[0].review.as_ref().unwrap();
        assert!(rev.is_enabled());
        assert_eq!(rev.argv, vec!["/usr/local/bin/review-signed.sh"]);
        assert_eq!(rev.timeout_ms, 12000);
    }

    #[test]
    fn parse_periodic_zonemd() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.signing]
publish_mode = "periodic"
publish_interval = "5m"
zonemd = "sha384"
zonemd_ttl = "3600"
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].zonemd, Some(crate::cli::ZonemdHash::Sha384));
        assert_eq!(r.zones[0].zonemd_ttl, Some(3600));
    }

    #[test]
    fn memory_limit_requires_data_dir() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
memory_limit = "512M"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
"#,
        )
        .unwrap();
        assert!(load_file(&cfg_path).is_err());
    }

    #[test]
    fn memory_limit_with_data_dir_ok() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
memory_limit = "512M"
[paths]
data_root = "data"
keys_root = "keys"
[[zones]]
name = "example.com."
bootstrap = "example.com.zone"
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.memory_limit, Some(512 * 1024 * 1024));
    }

    #[test]
    fn parse_two_zones() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "zones"
[[zones]]
name = "a.example."
[zones.denial]
mode = "nsec"
[[zones]]
name = "b.example."
enabled = true
[zones.denial]
mode = "nsec3"
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones.len(), 2);
        assert_eq!(r.zones[0].name, "a.example.");
        assert_eq!(r.zones[1].name, "b.example.");
        assert_eq!(r.zones[1].denial, DenialMode::Nsec3);
        assert!(r.zones[0]
            .key_dir
            .ends_with(std::path::Path::new("keys/a.example")));
    }

    #[test]
    fn parse_templates_and_two_catalogs() {
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "dGVzdHNlY3JldHRlc3RzZWNyZXQ=").unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[paths]
keys_root = "keys"
data_root = "data"
[[tsig.keys]]
name = "xfer.example."
secret_file = "secret"
[[templates]]
name = "signed-sec"
[templates.denial]
mode = "nsec3"
[templates.listen]
tsig = ["xfer.example."]
[templates.ingress]
upstream = "192.0.2.53:53"
upstream_tsig = "xfer.example."
refresh_secs = 60
[[templates]]
name = "unsigned-sec"
[templates.denial]
mode = "nsec"
[templates.ingress]
upstream = "192.0.2.53:53"
[[catalogs]]
name = "cat-a.example."
template = "signed-sec"
key_dir = "keys/cat-a"
bootstrap = "cat-a.zone"
[catalogs.groups]
"unsigned" = "unsigned-sec"
[catalogs.ingress]
upstream = "192.0.2.1:53"
[[catalogs]]
name = "cat-b.example."
template = "unsigned-sec"
key_dir = "keys/cat-b"
bootstrap = "cat-b.zone"
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert!(r.zones.is_empty());
        assert_eq!(r.templates.len(), 2);
        assert_eq!(r.catalogs.len(), 2);
        assert_eq!(r.catalogs[0].default_template, "signed-sec");
        assert_eq!(
            r.catalogs[0].groups.get("unsigned").map(|s| s.as_str()),
            Some("unsigned-sec")
        );
        assert_eq!(r.templates["signed-sec"].upstreams[0].addr, "192.0.2.53:53");
        assert_eq!(r.catalogs[1].default_template, "unsigned-sec");
        assert!(!r.catalogs[0].xfr_properties);
        assert!(r.catalogs[0].allow_xfr_override);
    }

    #[test]
    fn parse_catalog_xfr_properties_section() {
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret.b64");
        fs::write(&secret, "dGVzdA==\n").unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "zones"
[[tsig.keys]]
name = "xfer.example."
algorithm = "hmac-sha256"
secret_file = "{}"
[[templates]]
name = "sec"
[templates.ingress]
upstream = "192.0.2.53:53"
[[catalogs]]
name = "catalog.example."
template = "sec"
[catalogs.xfr_properties]
enabled = true
allow_override = false
[catalogs.denial]
mode = "nsec"
"#,
                secret.display()
            ),
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert!(r.catalogs[0].xfr_properties);
        assert!(!r.catalogs[0].allow_xfr_override);
    }
}
