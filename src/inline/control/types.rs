//! JSON request/response types for the control API.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

pub use crate::inline::xfr_session::{
    TransferDetail, TransferList, TransferSummary, ZoneTransferFacts,
};

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub ok: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StatusResponse {
    pub listen: String,
    pub zones: usize,
    pub log_level: String,
    pub rss_bytes: Option<u64>,
    pub rss_limit_bytes: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneSummary {
    pub apex: String,
    /// `static` | `catalog` | `catalog_member`
    pub role: String,
    pub published_serial: u32,
    pub working_serial: u32,
    /// Last observed unsigned/upstream SOA serial (0 if unknown).
    pub unsigned_serial: u32,
    pub dirty: bool,
    /// `stream` | `periodic`
    pub publish_mode: String,
    /// Coalesce interval when `publish_mode` is `periodic`; 0 for stream.
    pub publish_interval_secs: u64,
    /// Seconds the zone has been dirty (unpublished); omitted when clean.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty_for_secs: Option<u64>,
    /// Seconds until the next periodic publish may run; omitted when not dirty
    /// or not in periodic mode. `0` means due now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_publish_secs: Option<u64>,
    pub has_upstream: bool,
    /// Upstream primary addresses (ingress), in config order.
    pub primaries: Vec<String>,
    pub notify_peers: usize,
    pub journal_depth: usize,
    /// Whether background resign is enabled for this zone.
    pub resign_enabled: bool,
    /// Convenience inverse of `resign_enabled`.
    pub resign_paused: bool,
    /// Effective DNSSEC serving mode (`strip_resign` | `unsign`).
    pub dnssec_mode: String,
    /// Block mode: no NOTIFY/DDNS; AXFR/IXFR REFUSED (EDE 18).
    pub blocked: bool,
    /// Freeze mode: hold published serial; dirty may accumulate; XFR still served.
    pub frozen: bool,
    /// Where this zone came from (`config` or `catalog`).
    pub membership: String,
    /// Catalog apex when `role` is `catalog_member`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<String>,
    /// Named `[[templates]]` entry when this is a catalog member.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// How zone settings were assembled.
    /// `config` | `template` | `template_with_catalog_props`
    pub settings_source: String,
    /// BIND key directory for this zone.
    pub key_dir: String,
    pub keys: Vec<ZoneKeySummary>,
    /// Active rollover phase (`roll.phase`), omitted when no roll state exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roll_phase: Option<String>,
    /// Active rollover method, omitted when no roll state exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roll_method: Option<String>,
    /// Effective rollover strategy display name (preset or `custom`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roll_strategy: Option<String>,
    /// True when a sidecar operator override is active for the strategy.
    #[serde(default)]
    pub strategy_overridden: bool,
    /// True when a signed publish is parked by `[review] mode = "hold"`.
    #[serde(default)]
    pub review_pending: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneKeySummary {
    pub key_tag: u16,
    pub algorithm: u8,
    pub algorithm_name: String,
    pub flags: u16,
    /// `zsk` | `ksk` | `csk` | `revoked_*` (SEP/REVOKE bits).
    pub role: String,
    /// Effective timing state: `future` | `published` | `active` | `retired` | `deleted`.
    /// UI maps published→prepublished, active→signing.
    pub state: String,
    /// Optional Publish/Activate/Inactive/Delete unix times from the `.private` file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publish: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activate: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactive: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delete: Option<i64>,
    /// `disk` | `pkcs11` | `kmip` | `unknown` | `external` (peer)
    pub storage: String,
    /// Optional HSM server id from `Server=` in the `.private` file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hsm_server: Option<String>,
    pub key_file: String,
    /// `local` | `peer` — peer keys are public-only multi-signer imports.
    pub origin: String,
    /// Peer provider label when `origin == "peer"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PeerDnskeyListResponse {
    pub apex: String,
    pub multi_signer_enabled: bool,
    /// Local published SEP key tags — pass to parent-agent `--cds-owned-tags`.
    pub owned_sep_key_tags: Vec<u16>,
    pub peers: Vec<PeerDnskeySummary>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PeerDnskeySummary {
    pub key_tag: u16,
    pub algorithm: u8,
    pub flags: u16,
    /// `zsk` (apex DNSKEY) or `sep` (CDS/CDNSKEY only).
    pub role: String,
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// DNSKEY RDATA as `flags protocol algorithm base64`.
    pub presentation: String,
    /// SEP peers: whether this key is currently advertised in CDS/CDNSKEY.
    pub publish_cds: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CsyncStatusResponse {
    pub apex: String,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soa_serial: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presentation: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignalsStatusResponse {
    pub apex: String,
    pub children: Vec<String>,
    pub sources: Vec<String>,
    pub owners: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SignalsSetBody {
    pub children: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CsyncSetBody {
    /// RFC 7477 flags (default 1 = immediate).
    #[serde(default)]
    pub flags: Option<u16>,
    /// Types to sync (default `["NS"]`).
    #[serde(default)]
    pub types: Option<Vec<String>>,
    #[serde(default)]
    pub ttl: Option<u32>,
    /// When true, set soaminimum flag (0x0002) in addition to flags.
    #[serde(default)]
    pub soaminimum: bool,
    /// When true (default), set immediate flag (0x0001) unless flags is explicit.
    #[serde(default = "default_true_bool")]
    pub immediate: bool,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CsyncMutateResponse {
    pub apex: String,
    pub present: bool,
    pub apex_changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub presentation: Option<String>,
}

/// Status of the opt-in offline-KSK SKR for a zone.
#[derive(Debug, Serialize, ToSchema)]
pub struct SkrStatusResponse {
    pub apex: String,
    /// `[zones.offline_ksk] enabled`
    pub offline_ksk_enabled: bool,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skr_id: Option<String>,
    /// Seconds of remaining coverage from bundles that include `now`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_remaining_secs: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warn: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SkrImportBody {
    /// Absolute path to an SKR presentation file readable by the daemon.
    #[serde(default)]
    pub path: Option<String>,
    /// Or raw SKR presentation text.
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SkrImportResponse {
    pub apex: String,
    pub skr_id: String,
    pub coverage_remaining_secs: i64,
    pub apex_changed: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PeerDnskeyAddBody {
    /// Path to a BIND `.key` file readable by the daemon.
    #[serde(default)]
    pub path: Option<String>,
    /// Or `flags protocol algorithm base64…`.
    #[serde(default)]
    pub presentation: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    /// SEP peers only: publish CDS/CDNSKEY (default true). False keeps DNSKEY union.
    #[serde(default)]
    pub publish_cds: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PeerDnskeyMutateResponse {
    pub apex: String,
    pub key_tag: u16,
    pub peers: Vec<PeerDnskeySummary>,
    pub apex_changed: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ResignToggleResponse {
    pub apex: String,
    pub resign_enabled: bool,
    pub resign_paused: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneGateResponse {
    pub apex: String,
    pub blocked: bool,
    pub frozen: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricsSnapshot {
    pub rss_bytes: Option<u64>,
    pub rss_limit_bytes: Option<u64>,
    pub zones: usize,
    pub dirty_zones: usize,
    pub dns_requests_total: u64,
    pub xfr_out_total: u64,
    pub xfr_in_total: u64,
    pub resign_examined_total: u64,
    pub resign_resigned_total: u64,
    pub per_zone: Vec<ZoneMetricSnap>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneMetricSnap {
    pub apex: String,
    pub published_serial: u32,
    pub working_serial: u32,
    pub dirty: bool,
    pub journal_depth: usize,
    pub resign_enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UiConfigResponse {
    pub proxy_auth_enabled: bool,
    pub control_store_enabled: bool,
    pub version: String,
    pub control_docs_url: String,
    /// Host path of the break-glass token file (hint only; never the secret).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_token_file: Option<String>,
    /// True when the daemon auto-minted `control_token_file` at startup.
    #[serde(default)]
    pub control_token_auto_minted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UiUser>,
    pub privileges: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenant_groups: Vec<crate::inline::control::groups::TenantGrant>,
    #[serde(default)]
    pub tenant_mode: bool,
    pub features: UiFeatures,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UiUser {
    pub id: String,
    pub name: String,
    pub email: String,
    pub auth_type: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UiFeatures {
    pub api_keys: bool,
    pub pause_resign: bool,
    pub zone_block: bool,
    pub zone_freeze: bool,
    pub key_rollover: bool,
    pub key_mint: bool,
    pub review_hold: bool,
    /// Zone peer-DNSKEY multi-signer UI (RFC 8901 Model 2).
    pub multi_signer: bool,
}

#[derive(Debug, Deserialize, Default, ToSchema)]
pub struct ShutdownBody {
    /// When true, block until drain completes or `timeout_secs` elapses.
    #[serde(default)]
    pub wait: bool,
    /// Max seconds to wait when `wait` is true (default 60).
    #[serde(default = "default_shutdown_timeout")]
    pub timeout_secs: u64,
}

fn default_shutdown_timeout() -> u64 {
    60
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ShutdownResponse {
    pub shutting_down: bool,
    pub complete: bool,
    pub connections_remaining: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waited_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ZoneListResponse {
    pub zones: Vec<ZoneSummary>,
}

#[derive(Debug, Deserialize, Default, ToSchema)]
pub struct RefreshBody {
    /// Skip same-serial / upstream-behind short-circuits.
    #[serde(default)]
    pub force: bool,
    /// Skip IXFR and pull a full AXFR.
    #[serde(default)]
    pub axfr: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RefreshQueued {
    pub queued: bool,
    pub force: bool,
    pub axfr: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct NotifyResponse {
    pub sent: bool,
    pub peers: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PublishResponse {
    pub published: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LogLevelBody {
    /// One of: `error`, `warn`, `info`, `debug`
    pub level: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LogLevelResponse {
    pub level: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EventInfo {
    pub name: String,
    /// `implemented` or `stub`
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EventsResponse {
    pub events: Vec<EventInfo>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EventOkResponse {
    pub ok: bool,
    pub event: String,
    pub zone: String,
    /// Present when the event returns structured rollover/key status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<serde_json::Value>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KeysReloadResponse {
    pub ok: bool,
    pub zone: String,
    pub key_count: usize,
    pub phase: Option<String>,
}

#[derive(Debug, Deserialize, Default, ToSchema)]
pub struct RolloverStartBody {
    /// Rollover method (required for hand-started rolls).
    pub method: String,
    /// Optional successor key base path (without .key/.private).
    #[serde(default)]
    pub successor: Option<String>,
    /// Target DNSSEC algorithm (number or mnemonic). Required for `algorithm` rolls.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// RSA modulus bits when minting a successor (alg 8; default 2048).
    #[serde(default)]
    pub bits: Option<u32>,
    /// Algorithm roll: mint a single CSK even if the zone has active ZSKs.
    #[serde(default)]
    pub algorithm_csk: Option<bool>,
    /// DNSKEY TTL for timing intervals (seconds).
    #[serde(default)]
    pub timing_ttl_dnskey: Option<u32>,
    #[serde(default)]
    pub timing_ttl_ds: Option<u32>,
    /// Longest authoritative data RR TTL (algorithm-roll publish/drain).
    #[serde(default)]
    pub timing_ttl_data: Option<u32>,
    #[serde(default)]
    pub timing_signature_validity: Option<u32>,
    #[serde(default)]
    pub timing_propagation_delay: Option<u32>,
    #[serde(default)]
    pub timing_publish_safety: Option<u32>,
    #[serde(default)]
    pub timing_retire_safety: Option<u32>,
    #[serde(default)]
    pub timing_parent_registration_delay: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RolloverAdvanceBody {
    /// Measured or operator-supplied resign progress (0–100).
    #[serde(default = "default_resign_percent")]
    pub resign_percent: u8,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RolloverAckBody {
    /// `parent_ds_seen` | `parent_ds_remove_seen` | `trust_anchor_seen` |
    /// `parent_ds_rollback_seen` | `parent_ds_remove_rollback_seen`
    pub kind: String,
}

fn default_resign_percent() -> u8 {
    100
}

impl Default for RolloverAdvanceBody {
    fn default() -> Self {
        Self {
            resign_percent: 100,
        }
    }
}

/// Body for `PUT /v1/zones/{apex}/rollover/strategy` (sidecar operator override).
#[derive(Debug, Deserialize, ToSchema)]
pub struct RolloverStrategyPutBody {
    /// Preset to start from: `manual` | `supervised` | `automatic` | `lab_fast`.
    #[serde(default)]
    pub preset: Option<String>,
    /// Daemon may auto-advance rolls when gates/checks clear.
    #[serde(default)]
    pub auto_advance: Option<bool>,
    /// Scheduled ZSK roll interval (seconds); 0 disables.
    #[serde(default)]
    pub zsk_interval_secs: Option<u64>,
    /// Scheduled KSK/CSK roll interval (seconds); 0 disables.
    #[serde(default)]
    pub ksk_interval_secs: Option<u64>,
    /// Required, non-empty justification recorded with the override.
    pub reason: String,
}

/// Body for `POST /v1/zones/{apex}/keys/import`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct KeysImportBody {
    /// Directory of BIND `K*.key` / `.private` pairs.
    pub from_dir: String,
    /// Overwrite same zone+alg+tag; still refuses cross-algorithm keytag clashes.
    #[serde(default)]
    pub replace: bool,
}

/// Body for `POST /v1/zones/{apex}/keys/export`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct KeysExportBody {
    pub out_dir: String,
}

/// Body for `POST /v1/zones/{apex}/keys/backup` (sealed KeyBundle).
#[derive(Debug, Deserialize, ToSchema)]
pub struct KeysBackupBody {
    pub output: String,
    /// `a1` (split) or `b1` (dest + passphrase).
    #[serde(default = "default_bundle_mode")]
    pub mode: String,
    #[serde(default)]
    pub operator_a_pub: Option<String>,
    #[serde(default)]
    pub operator_b_pub: Option<String>,
    #[serde(default)]
    pub dest_pub: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
}

fn default_bundle_mode() -> String {
    "a1".into()
}

/// Body for `POST /v1/zones/{apex}/keys/restore`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct KeysRestoreBody {
    pub bundle: String,
    #[serde(default = "default_bundle_mode")]
    pub mode: String,
    #[serde(default)]
    pub operator_a_priv: Option<String>,
    #[serde(default)]
    pub operator_b_priv: Option<String>,
    #[serde(default)]
    pub dest_priv: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub replace: bool,
}

/// Body for `POST /v1/zones/{apex}/keys` (mint a new key into `key_dir`).
#[derive(Debug, Deserialize, ToSchema)]
pub struct KeysMintBody {
    /// Algorithm number or mnemonic (e.g. `13`, `ECDSAP256SHA256`).
    pub algorithm: String,
    /// `zsk` | `ksk` | `csk`
    pub role: String,
    /// `disk` (default) | `pkcs11` | `kmip` | `tpm`
    #[serde(default)]
    pub engine: Option<String>,
    /// HSM/TPM server id; required for `pkcs11` / `kmip` / `tpm`.
    #[serde(default)]
    pub hsm_server: Option<String>,
    /// Key size in bits (RSA only; ignored otherwise).
    #[serde(default)]
    pub size: Option<u32>,
    /// When true, write `Spare: yes` (for-later); not published until claimed.
    #[serde(default)]
    pub spare: bool,
}

/// A signed publish candidate parked by `review.mode = "hold"`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReviewSummary {
    pub id: String,
    pub zone: String,
    pub serial: u32,
    /// Presentation dump of the held signed zone (server-side path).
    pub path: String,
    pub created_at: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReviewListResponse {
    pub reviews: Vec<ReviewSummary>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReviewDecisionResponse {
    pub id: String,
    pub zone: String,
    /// `approved` | `rejected`
    pub decision: String,
    /// For approve: whether the follow-up publish advanced the published view.
    pub published: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReloadSkipped {
    /// `daemon_restart` or `zone_disruptive`
    pub class: String,
    pub setting: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// What to do to get this change applied.
    pub action: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReloadResponse {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub updated: Vec<String>,
    pub skipped: Vec<ReloadSkipped>,
}

// ---- Multi-signer NS merge / join-leave ------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct PeerNsSummary {
    pub name: String,
    pub provider: String,
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub ttl: u32,
    pub origin: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MultiSignerStatusResponse {
    pub apex: String,
    pub enabled: bool,
    pub ns_merge: bool,
    pub nameservers: Vec<PeerNsSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipe: Option<MultiSignerRecipeSummary>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MultiSignerRecipeSummary {
    pub kind: String,
    pub provider: String,
    pub phase: String,
    pub next_action: String,
    pub nameservers: Vec<PeerNsSummary>,
    pub updated_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub stalled: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PeerNsAddBody {
    pub name: String,
    pub provider: String,
    #[serde(default)]
    pub a: Vec<String>,
    #[serde(default)]
    pub aaaa: Vec<String>,
    #[serde(default)]
    pub ttl: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PeerNsMutateResponse {
    pub apex: String,
    pub nameservers: Vec<PeerNsSummary>,
    pub apex_changed: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MultiSignerJoinNs {
    pub name: String,
    #[serde(default)]
    pub a: Vec<String>,
    #[serde(default)]
    pub aaaa: Vec<String>,
    #[serde(default)]
    pub ttl: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MultiSignerJoinBody {
    pub provider: String,
    pub nameservers: Vec<MultiSignerJoinNs>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MultiSignerLeaveBody {
    pub provider: String,
}

#[derive(Debug, Deserialize, ToSchema, Default)]
pub struct MultiSignerAdvanceBody {
    /// Optional ack: `keys` | `ds` | `parent_ns`
    #[serde(default)]
    pub ack: Option<String>,
}
