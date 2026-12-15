//! JSON request/response types for the control API.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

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
    pub dirty: bool,
    pub has_upstream: bool,
    pub notify_peers: usize,
    pub journal_depth: usize,
    /// Whether background resign is enabled for this zone.
    pub resign_enabled: bool,
    /// Convenience inverse of `resign_enabled`.
    pub resign_paused: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ResignToggleResponse {
    pub apex: String,
    pub resign_enabled: bool,
    pub resign_paused: bool,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<UiUser>,
    pub privileges: Vec<String>,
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
    /// Rollover method (default: inferred from active keys).
    #[serde(default)]
    pub method: Option<String>,
    /// Optional successor key base path (without .key/.private).
    #[serde(default)]
    pub successor: Option<String>,
    /// Target DNSSEC algorithm (number or mnemonic). Required for `algorithm` rolls.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// DNSKEY TTL for timing intervals (seconds).
    #[serde(default)]
    pub timing_ttl_dnskey: Option<u32>,
    #[serde(default)]
    pub timing_ttl_ds: Option<u32>,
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
    /// `parent_ds_seen` | `parent_ds_remove_seen` | `trust_anchor_seen`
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
