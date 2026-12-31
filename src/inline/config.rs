//! TOML configuration for `dwg-dnssec-signer-inline serve`.

use crate::crypto::rollover::HookConfig;
use crate::inline::acl::{AclPolicy, AuthIds, PeerAcl, TransferAuth};
use crate::inline::dnskey_evidence::DnskeyEvidenceConfig;
use crate::inline::dsync::DsyncConfig;
use crate::inline::parent_ds::ParentDsConfig;
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::tsig::{TsigAlgorithm, TsigKey, TsigKeyStore};
use crate::review::ReviewConfig;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// One upstream XFR endpoint (host:port + optional TSIG key name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamEndpoint {
    pub addr: String,
    pub tsig: Option<String>,
    /// SIG(0) key name from `[[sig0.keys]]` for outbound XFR.
    pub sig0: Option<String>,
    /// Use daemon GSS-TSIG credentials for this upstream.
    pub gss: bool,
    /// Pull over TLS (RFC 9103 XoT); default port in catalog TLSA case is 853.
    pub tls: bool,
    /// SNI / certificate name; required when `addr` is an IP.
    pub tls_server_name: Option<String>,
    /// Optional PEM CA path for upstream verify (else web PKI).
    pub tls_ca: Option<PathBuf>,
    /// Lab only: skip TLS verify.
    pub tls_insecure: bool,
    /// Client certificate for outbound mTLS.
    pub tls_client_cert: Option<PathBuf>,
    /// Client key for outbound mTLS.
    pub tls_client_key: Option<PathBuf>,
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
    pub fn allows(&self, ip: std::net::IpAddr, auth: &AuthIds<'_>) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::DenyAll => false,
            Self::Policy(p) => p.allows(ip, auth),
        }
    }
}

fn upstreams_from_ingress(ingress: &IngressSection, base: &Path) -> Vec<UpstreamEndpoint> {
    match &ingress.upstream {
        Some(addr) => vec![UpstreamEndpoint {
            addr: addr.clone(),
            tsig: ingress.upstream_tsig.as_ref().map(|s| normalize_name(s)),
            sig0: ingress
                .upstream_sig0_key
                .as_ref()
                .map(|s| normalize_name(s)),
            gss: ingress.upstream_gss,
            tls: ingress.upstream_tls,
            tls_server_name: ingress.upstream_tls_server_name.clone(),
            tls_ca: ingress.upstream_tls_ca.clone().map(|p| abs(base, p)),
            tls_insecure: ingress.upstream_tls_insecure,
            tls_client_cert: ingress.upstream_tls_cert.clone().map(|p| abs(base, p)),
            tls_client_key: ingress.upstream_tls_key.clone().map(|p| abs(base, p)),
        }],
        None => Vec::new(),
    }
}

fn resolve_ingress_dnssec(
    ingress: &IngressSection,
    ctx: &str,
) -> Result<crate::inline::dnssec_mode::DnssecMode> {
    match &ingress.dnssec {
        None => Ok(crate::inline::dnssec_mode::DnssecMode::StripResign),
        Some(s) => crate::inline::dnssec_mode::DnssecMode::parse(s).ok_or_else(|| {
            anyhow::anyhow!("{ctx}: ingress.dnssec {s:?} (expected strip_resign or unsign)")
        }),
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

fn notify_opts_from_egress(
    egress: &EgressSection,
    base: &Path,
    ctx: &str,
) -> Result<crate::inline::notify::NotifySendOpts> {
    use crate::inline::notify::{NotifySendOpts, NotifyTransport};
    use crate::inline::tls::ClientTlsOpts;

    let transport = match &egress.notify_transport {
        None => NotifyTransport::Udp,
        Some(s) => {
            NotifyTransport::parse(s).with_context(|| format!("{ctx}.egress.notify_transport"))?
        }
    };
    let tls = if egress.notify_tls {
        if transport == NotifyTransport::Udp {
            bail!("{ctx}.egress.notify_tls requires notify_transport tcp or udp_then_tcp");
        }
        Some(ClientTlsOpts {
            server_name: egress.notify_tls_server_name.clone(),
            ca_file: egress.notify_tls_ca.clone().map(|p| abs(base, p)),
            insecure: egress.notify_tls_insecure,
            client_cert_file: egress.notify_tls_cert.clone().map(|p| abs(base, p)),
            client_key_file: egress.notify_tls_key.clone().map(|p| abs(base, p)),
        })
    } else {
        None
    };
    Ok(NotifySendOpts {
        transport,
        wait_ack: egress.notify_wait_ack,
        tls,
        report_agent: None,
        gss: egress.notify_gss,
    })
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct FileConfig {
    pub version: u32,
    #[serde(default)]
    pub daemon: DaemonSection,
    #[serde(default)]
    pub paths: PathsSection,
    #[serde(default)]
    pub tsig: TsigSection,
    #[serde(default)]
    pub sig0: Sig0Section,
    #[serde(default)]
    pub templates: Vec<TemplateSection>,
    #[serde(default)]
    pub catalogs: Vec<CatalogSection>,
    #[serde(default)]
    pub zones: Vec<ZoneSection>,
    /// Tenant groups (`[[authz.groups]]`). Empty = daemon-wide `[daemon.authz]` only.
    #[serde(default)]
    pub authz: AuthzFileSection,
    /// Daemon-wide rollover / lifecycle hooks (inherited by zones unless overridden).
    #[serde(default)]
    pub hooks: Option<HookConfig>,
    /// Daemon-wide signed-publish review (inherited by zones unless overridden).
    /// Incompatible with `signing.publish_mode = "stream"`.
    #[serde(default)]
    pub review: Option<ReviewConfig>,
    /// Named PKCS#11 / KMIP / TPM backends (`[hsm]` / `[[hsm.pkcs11]]` / `[[hsm.kmip]]` / `[[hsm.tpm]]`).
    #[serde(default)]
    pub hsm: crate::crypto::hsm::HsmSection,
}

/// Per-zone signer-side parent DS observation (`[zones.parent_ds]`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ParentDsSection {
    /// Parent authoritative addresses (`host:port`). Non-empty skips NS discovery.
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
    /// Apex whose NS set is walked when `servers` is empty.
    #[serde(default)]
    pub parent_zone: Option<String>,
    /// Where to ask for parent NS / glue when `servers` is empty.
    #[serde(default)]
    pub bootstrap: Vec<String>,
    /// When true, reject DS answers without AA (default false).
    #[serde(default)]
    pub require_aa: bool,
    /// `off` | `not_bogus` — optional validating-recursive path check.
    #[serde(default)]
    pub validation: Option<String>,
    /// Validating recursive addresses for `validation = "not_bogus"`.
    #[serde(default)]
    pub resolvers: Vec<String>,
    /// Ack parent-DS waits automatically once parent evidence matches (for
    /// parents run by an RFC 7344 parental agent, which never calls the
    /// signer). Needs `servers` or `bootstrap`.
    #[serde(default)]
    pub auto_ack: bool,
    /// Seconds between auto-ack evidence probes.
    #[serde(default = "default_auto_ack_interval_secs")]
    pub auto_ack_interval_secs: u64,
}

fn default_auto_ack_interval_secs() -> u64 {
    10
}

fn default_parent_ds_timeout_ms() -> u64 {
    5_000
}

/// Per-zone RFC 9859 child-side generalized NOTIFY (`[zones.dsync]`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DsyncSection {
    /// Send NOTIFY(CDS)/NOTIFY(CSYNC) after apex CDS/CDNSKEY/CSYNC changes.
    #[serde(default)]
    pub notify: bool,
    /// Addresses used to query DSYNC / resolve targets (`host:port`).
    #[serde(default)]
    pub resolvers: Vec<String>,
    /// Optional parent apex hint for discovery.
    #[serde(default)]
    pub parent_zone: Option<String>,
    #[serde(default = "default_parent_ds_timeout_ms")]
    pub timeout_ms: u64,
    /// Delay before sending (ms); RFC recommends waiting for a consistent public view.
    #[serde(default)]
    pub delay_ms: u64,
    /// Static `host:port` endpoints (skip DSYNC discovery when set).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// RFC 9567 agent domain on outgoing DSYNC NOTIFY (EDNS Report-Channel).
    #[serde(default)]
    pub report_agent: Option<String>,
}

impl DsyncSection {
    fn resolve(&self) -> Result<Option<DsyncConfig>> {
        if !self.notify && self.resolvers.is_empty() && self.endpoints.is_empty() {
            return Ok(None);
        }
        if self.notify && self.resolvers.is_empty() && self.endpoints.is_empty() {
            bail!("dsync.notify requires resolvers or endpoints");
        }
        Ok(Some(DsyncConfig {
            notify: self.notify,
            resolvers: self.resolvers.clone(),
            parent_zone: self.parent_zone.as_ref().map(|s| normalize_name(s)),
            timeout_ms: self.timeout_ms,
            delay_ms: self.delay_ms,
            endpoints: self.endpoints.clone(),
            report_agent: self.report_agent.as_ref().map(|s| normalize_name(s)),
        }))
    }
}

/// Per-zone DNSKEY live observation (`[zones.dnskey_evidence]`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DnskeyEvidenceSection {
    /// Authoritative addresses (`host:port`). Non-empty skips NS discovery.
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub tsig: Option<String>,
    #[serde(default = "default_parent_ds_timeout_ms")]
    pub timeout_ms: u64,
    /// Default true: publish-phase advance waits for live DNSKEY evidence.
    #[serde(default = "default_true")]
    pub require_dnskey_evidence: bool,
    /// Where to ask for the zone's NS / glue when `servers` is empty.
    #[serde(default)]
    pub bootstrap: Vec<String>,
    #[serde(default)]
    pub require_aa: bool,
}

impl Default for DnskeyEvidenceSection {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            tsig: None,
            timeout_ms: default_parent_ds_timeout_ms(),
            require_dnskey_evidence: true,
            bootstrap: Vec::new(),
            require_aa: false,
        }
    }
}

impl DnskeyEvidenceSection {
    fn resolve(&self) -> Result<DnskeyEvidenceConfig> {
        // Empty servers+bootstrap is allowed at load time; probes then fail with a
        // clear "configure servers or bootstrap" reason (default-on fail-closed).
        Ok(DnskeyEvidenceConfig {
            servers: self.servers.clone(),
            tsig: self.tsig.as_ref().map(|s| normalize_name(s)),
            timeout_ms: self.timeout_ms,
            require_dnskey_evidence: self.require_dnskey_evidence,
            bootstrap: self.bootstrap.clone(),
            require_aa: self.require_aa,
        })
    }
}

impl ParentDsSection {
    fn resolve(&self) -> Result<Option<ParentDsConfig>> {
        use crate::inline::parent_ds::ParentDsValidation;

        let validation = match self.validation.as_deref() {
            None | Some("") | Some("off") => ParentDsValidation::Off,
            Some("not_bogus") => ParentDsValidation::NotBogus,
            Some(other) => bail!("parent_ds.validation: unknown value {other:?}"),
        };
        let enabled = !self.servers.is_empty()
            || !self.bootstrap.is_empty()
            || self.require_parent_evidence
            || validation != ParentDsValidation::Off
            || self.parent_zone.is_some()
            || !self.resolvers.is_empty()
            || self.require_aa
            || self.auto_ack;
        if !enabled {
            return Ok(None);
        }
        if self.require_parent_evidence && self.servers.is_empty() && self.bootstrap.is_empty() {
            bail!("parent_ds.require_parent_evidence needs servers or bootstrap");
        }
        if self.auto_ack && self.servers.is_empty() && self.bootstrap.is_empty() {
            bail!("parent_ds.auto_ack needs servers or bootstrap");
        }
        if validation == ParentDsValidation::NotBogus && self.resolvers.is_empty() {
            bail!("parent_ds.validation=not_bogus requires resolvers");
        }
        Ok(Some(ParentDsConfig {
            servers: self.servers.clone(),
            tsig: self.tsig.as_ref().map(|s| normalize_name(s)),
            timeout_ms: self.timeout_ms,
            require_parent_evidence: self.require_parent_evidence,
            parent_zone: self.parent_zone.as_ref().map(|s| normalize_name(s)),
            bootstrap: self.bootstrap.clone(),
            require_aa: self.require_aa,
            validation,
            resolvers: self.resolvers.clone(),
            auto_ack: self.auto_ack,
            auto_ack_interval_secs: self.auto_ack_interval_secs.max(1),
        }))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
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
    /// Auto-mint a break-glass token file when listen is set and no token is found.
    /// `None` = allow only for loopback `control_listen`; `true` opts in for any bind;
    /// `false` disables auto-mint (require an explicit token).
    #[serde(default)]
    pub control_token_auto: Option<bool>,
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
    /// Current-RSS serving bound (`auto` / `8G` / …). Empty = uncapped. Requires redb `data_dir` for all zones. Over-limit logs and keeps serving.
    #[serde(default)]
    pub memory_limit: String,
    /// Max concurrent TCP DNS connections (default 256). `0` = unlimited.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Max 1 Hz transfer samples kept per connection (default 3600, about one hour).
    #[serde(default = "default_transfer_sample_cap")]
    pub transfer_sample_cap: usize,
    /// TCP read/write idle timeout seconds (default 60).
    #[serde(default = "default_tcp_idle_secs")]
    pub tcp_idle_secs: u64,
    /// RFC 7828 idle timeout advertised on TCP/TLS (default 60; `0` disables).
    #[serde(default = "default_tcp_idle_secs")]
    pub tcp_keepalive_secs: u64,
    /// Send edns-tcp-keepalive on outbound XFR (default true).
    #[serde(default = "default_true")]
    pub xfr_keepalive: bool,
    /// RFC 7830 pad block for XFR on TLS/QUIC (default 468; `0` disables).
    #[serde(default = "default_xfr_pad_block")]
    pub xfr_pad_block: u16,
    /// MIT / Samba keytab for GSS-TSIG (RFC 3645). Requires `--features gssapi`.
    #[serde(default)]
    pub gss_keytab: Option<PathBuf>,
    /// Acceptor / initiator principal (for example `DNS/signer.example@REALM`).
    #[serde(default)]
    pub gss_principal: Option<String>,
    /// Host-based service name used as the GSS target (`dns@host`).
    #[serde(default)]
    pub gss_service: Option<String>,
    /// Allow at most one live outbound data AXFR/IXFR per zone. Restart to change.
    #[serde(default)]
    pub single_outgoing_xfr: bool,
    /// TCP listen for roll-candidate AXFR (Cascade-style review server). Empty = disabled.
    #[serde(default)]
    pub review_listen: String,
    /// Peer ACL for candidate AXFR (CIDRs). Empty = loopback only.
    #[serde(default)]
    pub review_allow_transfer: Vec<String>,
    /// Wrap `review_listen` with `[daemon.tls]` (same cert / client CA).
    #[serde(default)]
    pub review_tls: bool,
    /// Optional mTLS SAN/CN allowlist for the review listener.
    #[serde(default)]
    pub review_tls_names: Vec<String>,
    #[serde(default)]
    pub otlp: OtlpSection,
    /// Optional XFR-over-TLS (RFC 9103) listener + PEM / ACME settings.
    #[serde(default)]
    pub tls: Option<DaemonTlsSection>,
    /// Optional DNS-over-QUIC / XoQ (RFC 9250) listener; reuses `[daemon.tls]` material.
    #[serde(default)]
    pub quic: Option<DaemonQuicSection>,
    /// Hostname DNS-target lookups: `off` (default) or `require` (DNSSEC Secure only).
    #[serde(default = "default_hostname_target_dnssec")]
    pub hostname_target_dnssec: String,
    /// Accept inbound XFR even when a present ZONEMD fails RFC 8976 verification.
    #[serde(default)]
    pub ignore_bad_import_zonemd: bool,
    /// Outbound AXFR/IXFR TCP connect timeout seconds (default 30).
    #[serde(default = "default_xfr_timeout_secs")]
    pub xfr_connect_timeout_secs: u64,
    /// Outbound AXFR/IXFR TCP read/write timeout seconds (default 30).
    #[serde(default = "default_xfr_timeout_secs")]
    pub xfr_io_timeout_secs: u64,
    /// Outbound NOTIFY timeout seconds (default 2).
    #[serde(default = "default_notify_timeout_secs")]
    pub notify_timeout_secs: u64,
    /// DDNS TCP connect timeout seconds (`0` = OS default).
    #[serde(default)]
    pub ddns_connect_timeout_secs: u64,
    /// DDNS TCP read/write timeout seconds (default 10).
    #[serde(default = "default_ddns_io_timeout_secs")]
    pub ddns_io_timeout_secs: u64,
    /// GSS-TSIG TCP connect timeout seconds (`0` = OS default).
    #[serde(default)]
    pub gss_connect_timeout_secs: u64,
    /// Hostname DNS lookup timeout seconds (default 2).
    #[serde(default = "default_hostname_query_timeout_secs")]
    pub hostname_query_timeout_secs: u64,
    /// Hostname DNS lookup attempts (default 2).
    #[serde(default = "default_hostname_query_attempts")]
    pub hostname_query_attempts: u32,
    /// Hostname cache refresh floor seconds (default 5).
    #[serde(default = "default_hostname_retry_secs")]
    pub hostname_min_refresh_secs: u32,
    /// Hostname lookup failure retry seconds (default 5).
    #[serde(default = "default_hostname_retry_secs")]
    pub hostname_failure_retry_secs: u32,
    /// RFC 9615 child CDS/CDNSKEY fetch timeout seconds (default 5).
    #[serde(default = "default_signals_query_timeout_secs")]
    pub signals_query_timeout_secs: u64,
    /// TSIG fudge seconds (default 300).
    #[serde(default = "default_fudge_u16")]
    pub tsig_fudge_secs: u16,
    /// SIG(0) signing fudge seconds (default 300).
    #[serde(default = "default_fudge_u32")]
    pub sig0_fudge_secs: u32,
    /// GSS-TSIG fudge seconds (default 300).
    #[serde(default = "default_fudge_u16")]
    pub gss_fudge_secs: u16,
    /// GSS-TSIG context TTL seconds (default 3600).
    #[serde(default = "default_gss_context_ttl_secs")]
    pub gss_context_ttl_secs: u32,
    /// EDNS UDP payload advertised in responses (default 1232).
    #[serde(default = "default_edns_udp_size")]
    pub edns_udp_size: u16,
    /// UDP receive buffer bytes (default 4096). Queries larger than this are truncated at recv.
    #[serde(default = "default_udp_recv_bytes")]
    pub udp_recv_bytes: usize,
    /// Max AXFR/IXFR TCP DNS message size in bytes (default 12000).
    #[serde(default = "default_axfr_msg_max")]
    pub axfr_msg_max: usize,
    /// Max AXFR/IXFR records collected into RAM (default 10_000_000).
    #[serde(default = "default_xfr_ram_record_cap")]
    pub xfr_ram_record_cap: usize,
    /// Max AXFR/IXFR records spilled to disk (default 250_000_000).
    #[serde(default = "default_xfr_spool_record_cap")]
    pub xfr_spool_record_cap: usize,
    /// Completed transfer sessions kept in history (default 512).
    #[serde(default = "default_transfer_history_cap")]
    pub transfer_history_cap: usize,
    /// Completed transfer sessions kept per zone (default 8).
    #[serde(default = "default_transfer_history_per_zone")]
    pub transfer_history_per_zone: usize,
    /// Seconds without progress before a transfer is marked stalled (default 10).
    #[serde(default = "default_transfer_stall_secs")]
    pub transfer_stall_secs: u64,
    /// Review-listener AXFR idle timeout seconds (default 30).
    #[serde(default = "default_review_idle_secs")]
    pub review_idle_secs: u64,
    /// DoQ idle timeout seconds (`0` = follow `tcp_idle_secs`). Restart to change.
    #[serde(default)]
    pub quic_idle_secs: u64,
    /// SIGTERM drain budget seconds (`0` = max(2 × tcp_idle, 60)).
    #[serde(default)]
    pub shutdown_drain_secs: u64,
    /// Bulk resign RSS budget when `memory_limit` is unset (default 1G).
    #[serde(default = "default_bulk_memory")]
    pub bulk_memory: String,
    /// Inline bulk sign batch owner count (default 4096).
    #[serde(default = "default_sign_batch_owners")]
    pub sign_batch_owners: usize,
    /// Inline bulk sign batch bytes (default 8M).
    #[serde(default = "default_sign_batch_bytes")]
    pub sign_batch_bytes: String,
    /// Inline bulk sign batch tasks (default 512).
    #[serde(default = "default_sign_batch_tasks")]
    pub sign_batch_tasks: usize,
    /// Inline bulk scan segment owners (default 8192).
    #[serde(default = "default_segment_owners")]
    pub segment_owners: usize,
    /// Inline bulk scan segment bytes (default 16M).
    #[serde(default = "default_segment_bytes")]
    pub segment_bytes: String,
    /// Min seconds between automatic parent-DS / DNSKEY evidence probes (default 5).
    #[serde(default = "default_parent_evidence_probe_min_secs")]
    pub parent_evidence_probe_min_secs: u64,
    /// Max master-file logical record bytes (default 524288).
    #[serde(default = "default_max_zonefile_text")]
    pub max_zonefile_text: usize,
    /// Max `$INCLUDE` nesting (default 16).
    #[serde(default = "default_max_include_depth")]
    pub max_include_depth: usize,
    /// Multi-signer peer poll timeout cap milliseconds (default 1000).
    #[serde(default = "default_peer_poll_cap_ms")]
    pub multi_signer_peer_poll_cap_ms: u64,
}

/// `[daemon.quic]` — inbound DoQ listen (UDP). Certificate material comes from `[daemon.tls]`.
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct DaemonQuicSection {
    /// Empty = DoQ listener disabled.
    #[serde(default)]
    pub listen: String,
}

/// `[daemon.tls]` — inbound XoT listen and certificate material.
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct DaemonTlsSection {
    /// Empty = TLS listener disabled.
    #[serde(default)]
    pub listen: String,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Combined PEM (certs + key). Mutually exclusive with cert_file/key_file.
    pub pem_file: Option<PathBuf>,
    /// PEM CA for verifying client certificates (mTLS).
    pub client_ca_file: Option<PathBuf>,
    /// `none` | `optional` | `required` (default none).
    #[serde(default)]
    pub client_auth: Option<String>,
    #[serde(default)]
    pub acme: Option<DaemonTlsAcmeSection>,
}

/// Optional `[daemon.tls.acme]` Let's Encrypt HTTP-01.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct DaemonTlsAcmeSection {
    #[serde(default)]
    pub enabled: bool,
    pub domain: Option<String>,
    pub email: Option<String>,
    /// ACME directory URL (default: Let's Encrypt production).
    #[serde(default = "default_acme_directory")]
    pub directory: String,
    /// HTTP-01 challenge listen (default `0.0.0.0:80`).
    #[serde(default = "default_acme_listen")]
    pub listen: String,
    /// Account key storage; empty → `{paths.data_root}/tls/acme` or `./tls/acme`.
    #[serde(default)]
    pub storage_dir: Option<PathBuf>,
    /// Renew when this many seconds remain (default 30 days).
    #[serde(default = "default_acme_renew_before_secs")]
    pub renew_before_secs: u64,
    /// Seconds between renew checks (default 24 hours).
    #[serde(default = "default_acme_renew_poll_secs")]
    pub renew_poll_secs: u64,
}

fn default_acme_renew_before_secs() -> u64 {
    30 * 24 * 3600
}
fn default_acme_renew_poll_secs() -> u64 {
    24 * 3600
}

impl Default for DaemonTlsAcmeSection {
    fn default() -> Self {
        Self {
            enabled: false,
            domain: None,
            email: None,
            directory: default_acme_directory(),
            listen: default_acme_listen(),
            storage_dir: None,
            renew_before_secs: default_acme_renew_before_secs(),
            renew_poll_secs: default_acme_renew_poll_secs(),
        }
    }
}

fn default_acme_directory() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".into()
}

fn default_acme_listen() -> String {
    "0.0.0.0:80".into()
}

fn default_max_connections() -> usize {
    256
}

fn default_transfer_sample_cap() -> usize {
    3600
}

fn default_tcp_idle_secs() -> u64 {
    60
}
fn default_xfr_pad_block() -> u16 {
    468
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
            control_token_auto: None,
            proxy_auth: ProxyAuthSection::default(),
            authz: AuthzSection::default(),
            control_store: ControlStoreSection::default(),
            resign_interval_secs: default_resign_interval(),
            memory_limit: String::new(),
            max_connections: default_max_connections(),
            transfer_sample_cap: default_transfer_sample_cap(),
            tcp_idle_secs: default_tcp_idle_secs(),
            tcp_keepalive_secs: default_tcp_idle_secs(),
            xfr_keepalive: true,
            xfr_pad_block: default_xfr_pad_block(),
            gss_keytab: None,
            gss_principal: None,
            gss_service: None,
            single_outgoing_xfr: false,
            review_listen: String::new(),
            review_allow_transfer: Vec::new(),
            review_tls: false,
            review_tls_names: Vec::new(),
            otlp: OtlpSection::default(),
            tls: None,
            quic: None,
            hostname_target_dnssec: default_hostname_target_dnssec(),
            ignore_bad_import_zonemd: false,
            xfr_connect_timeout_secs: default_xfr_timeout_secs(),
            xfr_io_timeout_secs: default_xfr_timeout_secs(),
            notify_timeout_secs: default_notify_timeout_secs(),
            ddns_connect_timeout_secs: 0,
            ddns_io_timeout_secs: default_ddns_io_timeout_secs(),
            gss_connect_timeout_secs: 0,
            hostname_query_timeout_secs: default_hostname_query_timeout_secs(),
            hostname_query_attempts: default_hostname_query_attempts(),
            hostname_min_refresh_secs: default_hostname_retry_secs(),
            hostname_failure_retry_secs: default_hostname_retry_secs(),
            signals_query_timeout_secs: default_signals_query_timeout_secs(),
            tsig_fudge_secs: default_fudge_u16(),
            sig0_fudge_secs: default_fudge_u32(),
            gss_fudge_secs: default_fudge_u16(),
            gss_context_ttl_secs: default_gss_context_ttl_secs(),
            edns_udp_size: default_edns_udp_size(),
            udp_recv_bytes: default_udp_recv_bytes(),
            axfr_msg_max: default_axfr_msg_max(),
            xfr_ram_record_cap: default_xfr_ram_record_cap(),
            xfr_spool_record_cap: default_xfr_spool_record_cap(),
            transfer_history_cap: default_transfer_history_cap(),
            transfer_history_per_zone: default_transfer_history_per_zone(),
            transfer_stall_secs: default_transfer_stall_secs(),
            review_idle_secs: default_review_idle_secs(),
            quic_idle_secs: 0,
            shutdown_drain_secs: 0,
            bulk_memory: default_bulk_memory(),
            sign_batch_owners: default_sign_batch_owners(),
            sign_batch_bytes: default_sign_batch_bytes(),
            sign_batch_tasks: default_sign_batch_tasks(),
            segment_owners: default_segment_owners(),
            segment_bytes: default_segment_bytes(),
            parent_evidence_probe_min_secs: default_parent_evidence_probe_min_secs(),
            max_zonefile_text: default_max_zonefile_text(),
            max_include_depth: default_max_include_depth(),
            multi_signer_peer_poll_cap_ms: default_peer_poll_cap_ms(),
        }
    }
}

fn default_xfr_timeout_secs() -> u64 {
    30
}
fn default_notify_timeout_secs() -> u64 {
    2
}
fn default_ddns_io_timeout_secs() -> u64 {
    10
}
fn default_hostname_query_timeout_secs() -> u64 {
    2
}
fn default_hostname_query_attempts() -> u32 {
    2
}
fn default_hostname_retry_secs() -> u32 {
    5
}
fn default_signals_query_timeout_secs() -> u64 {
    5
}
fn default_fudge_u16() -> u16 {
    300
}
fn default_fudge_u32() -> u32 {
    300
}
fn default_gss_context_ttl_secs() -> u32 {
    3600
}
fn default_edns_udp_size() -> u16 {
    1232
}
fn default_udp_recv_bytes() -> usize {
    4096
}
fn default_axfr_msg_max() -> usize {
    12_000
}
fn default_xfr_ram_record_cap() -> usize {
    10_000_000
}
fn default_xfr_spool_record_cap() -> usize {
    250_000_000
}
fn default_transfer_history_cap() -> usize {
    512
}
fn default_transfer_history_per_zone() -> usize {
    8
}
fn default_transfer_stall_secs() -> u64 {
    10
}
fn default_review_idle_secs() -> u64 {
    30
}
fn default_bulk_memory() -> String {
    "1G".into()
}
fn default_sign_batch_owners() -> usize {
    4096
}
fn default_sign_batch_bytes() -> String {
    "8M".into()
}
fn default_sign_batch_tasks() -> usize {
    512
}
fn default_segment_owners() -> usize {
    8192
}
fn default_segment_bytes() -> String {
    "16M".into()
}
fn default_parent_evidence_probe_min_secs() -> u64 {
    5
}
fn default_max_zonefile_text() -> usize {
    512 * 1024
}
fn default_max_include_depth() -> usize {
    16
}
fn default_peer_poll_cap_ms() -> u64 {
    1000
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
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

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct AuthzSection {
    #[serde(default)]
    pub read_groups: Vec<String>,
    #[serde(default)]
    pub operator_groups: Vec<String>,
    #[serde(default)]
    pub admin_groups: Vec<String>,
}

/// Top-level `[authz]` / `[[authz.groups]]` tenant bindings.
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct AuthzFileSection {
    #[serde(default)]
    pub groups: Vec<crate::inline::control::groups::AuthzGroup>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ControlStoreSection {
    /// Directory for `state.redb` (live state + API keys).
    /// Empty = `{paths.data_root}` when set (legacy: also migrates from
    /// `{paths.data_root}/control/control.redb`).
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct OtlpSection {
    pub endpoint: Option<String>,
    #[serde(default = "default_otlp_protocol")]
    pub protocol: String,
    pub service_name: Option<String>,
    /// Connect timeout seconds (default 2).
    #[serde(default = "default_otlp_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Request timeout seconds (default 5).
    #[serde(default = "default_otlp_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_otlp_connect_timeout_secs() -> u64 {
    2
}
fn default_otlp_timeout_secs() -> u64 {
    5
}

impl Default for OtlpSection {
    fn default() -> Self {
        Self {
            endpoint: None,
            protocol: default_otlp_protocol(),
            service_name: None,
            connect_timeout_secs: default_otlp_connect_timeout_secs(),
            timeout_secs: default_otlp_timeout_secs(),
        }
    }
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

fn default_hostname_target_dnssec() -> String {
    "off".into()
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

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct PathsSection {
    pub data_root: Option<PathBuf>,
    pub keys_root: Option<PathBuf>,
    pub zones_root: Option<PathBuf>,
    /// Default multi-zone `keys.redb` when a zone uses `keys.backend = "database"`.
    pub keys_db: Option<PathBuf>,
}

/// Per-zone key store settings (`[zones.keys]`).
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ZoneKeysSection {
    /// `files` (default) or `database`.
    #[serde(default = "default_keys_backend")]
    pub backend: String,
    /// Path to `keys.redb` (default: `{paths.keys_db}` or `{paths.data_root}/keys.redb`).
    pub store_path: Option<PathBuf>,
    /// 32-byte (or base64) KEK file for database envelope encryption.
    pub kek_file: Option<PathBuf>,
    /// TPM-sealed KEK blob. Unusable without the originating TPM.
    pub kek_tpm: Option<PathBuf>,
    /// `[[hsm.tpm]]` id used to seal/unseal `kek_tpm`.
    pub kek_tpm_server: Option<String>,
}

impl Default for ZoneKeysSection {
    fn default() -> Self {
        Self {
            backend: default_keys_backend(),
            store_path: None,
            kek_file: None,
            kek_tpm: None,
            kek_tpm_server: None,
        }
    }
}

fn default_keys_backend() -> String {
    "files".into()
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct TsigSection {
    #[serde(default)]
    pub keys: Vec<TsigKeySection>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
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

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct Sig0Section {
    #[serde(default)]
    pub keys: Vec<Sig0KeySection>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Sig0KeySection {
    pub name: String,
    pub key_file: PathBuf,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ZoneSection {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub data_dir: Option<PathBuf>,
    pub key_dir: Option<PathBuf>,
    /// Key inventory backend (`files` default, or `database` for keys.redb).
    #[serde(default)]
    pub keys: ZoneKeysSection,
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
    /// Live DNSKEY checks for publish phases (`[zones.dnskey_evidence]`; default on).
    #[serde(default)]
    pub dnskey_evidence: DnskeyEvidenceSection,
    /// RFC 9859 generalized NOTIFY child egress (`[zones.dsync]`).
    #[serde(default)]
    pub dsync: DsyncSection,
    /// Signer-owned apex TXT annotations (`[[zones.apex_txt]]`).
    #[serde(default)]
    pub apex_txt: Vec<ApexTxtSection>,
    /// Honour EDNS ZONEVERSION (RFC 9660) with SOA-SERIAL. Default true.
    #[serde(default = "default_true")]
    pub provide_zoneversion: bool,
    /// Opt-in ZONEVERSION BACKEND-SERIAL (draft-ubbink; Private Use type 246).
    #[serde(default)]
    pub provide_backend_version: bool,
    /// When [`Self::provide_backend_version`], also publish `_backend-version` TXT.
    #[serde(default = "default_true")]
    pub backend_version_rr: bool,
    /// Rollover strategy (`[zones.rollover]`). Default = manual.
    #[serde(default)]
    pub rollover: RolloverSection,
    /// RFC 8901 Model 2 peer DNSKEY import (`[zones.multi_signer]`).
    #[serde(default)]
    pub multi_signer: MultiSignerSection,
    /// Opt-in air-gapped KSK (`[zones.offline_ksk]`; default off).
    #[serde(default)]
    pub offline_ksk: OfflineKskSection,
    /// RFC 9615 `_dsboot` publication (`[zones.signals]`).
    #[serde(default)]
    pub signals: crate::inline::signals::SignalsConfig,
}

/// Per-zone offline KSK ceremony (`[zones.offline_ksk]`). Strict opt-in.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct OfflineKskSection {
    /// Must be true to enable SKR-based DNSKEY signatures. Default false.
    #[serde(default)]
    pub enabled: bool,
    /// Optional path to SKR presentation file; default `{key_dir}/.dwg-skr.json` text.
    #[serde(default)]
    pub skr_path: Option<PathBuf>,
    /// Warn when coverage remaining drops below this many seconds (default 21d).
    #[serde(default)]
    pub warn_before_secs: Option<u64>,
    /// Require this many seconds of remaining SKR coverage (default 0).
    #[serde(default)]
    pub min_coverage_secs: Option<u64>,
}

/// Per-zone multi-signer peer import (`[zones.multi_signer]`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct MultiSignerSection {
    /// When true (or when peer_dnskeys is non-empty), multi-signer UI/features activate.
    #[serde(default)]
    pub enabled: bool,
    /// When true, daemon owns apex NS (+ in-bailiwick glue) as local ∪ peer NS.
    #[serde(default)]
    pub ns_merge: bool,
    /// Shorthand peer NS hostnames (provider=`peer`, no glue). Prefer `peer_ns`.
    #[serde(default)]
    pub peer_nameservers: Vec<String>,
    /// Local nameservers this signer contributes to the NS union.
    #[serde(default)]
    pub local_ns: Vec<PeerNsSection>,
    /// Peer nameservers with ownership + optional glue.
    #[serde(default)]
    pub peer_ns: Vec<PeerNsSection>,
    /// Parent CDS-poll scope; `owned` | `off`.
    #[serde(default)]
    pub cds_poll_scope: Option<String>,
    #[serde(default)]
    pub peer_dnskeys: Vec<PeerDnskeySection>,
    /// Seconds a parent/peer wait may last before the recipe stalls.
    /// Default 86400. `0` disables the timeout.
    #[serde(default)]
    pub step_timeout: Option<u64>,
    /// Peer poll timeout milliseconds; `0` uses `[daemon].multi_signer_peer_poll_cap_ms`.
    #[serde(default)]
    pub peer_poll_timeout_ms: u64,
    /// Apex CSYNC TTL (default 3600).
    #[serde(default = "default_dnskey_ttl")]
    pub csync_ttl: u32,
}

/// One NS entry under `[zones.multi_signer.local_ns]` / `peer_ns`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PeerNsSection {
    /// Absolute NS hostname.
    pub name: String,
    /// Ownership label (required for `peer_ns`; defaults to `local` for `local_ns`).
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub a: Vec<String>,
    #[serde(default)]
    pub aaaa: Vec<String>,
    #[serde(default)]
    pub ttl: Option<u32>,
}

/// One peer public ZSK (`[[zones.multi_signer.peer_dnskeys]]`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PeerDnskeySection {
    /// Path to a BIND `.key` file (public DNSKEY only).
    pub path: Option<PathBuf>,
    /// Alternate: `flags protocol algorithm base64…` presentation (no owner).
    pub presentation: Option<String>,
    /// Optional provider label for UI/ctl.
    #[serde(default)]
    pub provider: Option<String>,
}

/// One signer-owned apex TXT rule (`[[zones.apex_txt]]` / `[[templates.apex_txt]]`).
#[derive(Debug, Deserialize, Serialize, Clone)]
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
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ZoneAclSection {
    /// CIDRs / `any` / `none`. Default when omitted: loopback only.
    #[serde(default)]
    pub allow_update: Option<Vec<String>>,
    /// CIDRs / `any` / `none`. Default when omitted: `any` (NOTIFY from any peer).
    #[serde(default)]
    pub allow_notify: Option<Vec<String>>,
    /// CIDRs / `any` / `none` for inbound AXFR/IXFR. Required on every zone,
    /// template, and catalog. Use `["0.0.0.0/0", "::/0"]` (or `["any"]`) to
    /// allow any peer.
    #[serde(default)]
    pub allow_transfer: Option<Vec<String>>,
    /// SIG(0) signer names allowed to UPDATE this zone. Empty = no SIG(0) UPDATE ACL.
    #[serde(default)]
    pub allow_update_sig0: Vec<String>,
    /// GSS principals allowed to UPDATE / transfer / NOTIFY when non-empty.
    #[serde(default)]
    pub allow_gss_principals: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct DenialSection {
    #[serde(default = "default_denial_mode")]
    pub mode: String,
    #[serde(default)]
    pub iterations: u16,
    #[serde(default)]
    pub salt: String,
    /// TTL for NSEC/NSEC3/NSEC3PARAM (default 3600). Use a low value for lab/fastroll.
    #[serde(default = "default_nsec_ttl")]
    pub ttl: u32,
}

impl Default for DenialSection {
    fn default() -> Self {
        Self {
            mode: default_denial_mode(),
            iterations: 0,
            salt: String::new(),
            ttl: default_nsec_ttl(),
        }
    }
}

fn default_nsec_ttl() -> u32 {
    3600
}

fn default_denial_mode() -> String {
    "nsec3optout".into()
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

#[derive(Debug, Deserialize, Serialize, Clone)]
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
    /// Max RRsets per MTL node set / signed ladder (alg 19). Default 512.
    #[serde(default = "default_mtl_batch")]
    pub mtl_batch: usize,
    /// Set false to disable background signature refresh for this zone/template.
    #[serde(default = "default_true")]
    pub resign: bool,
    /// `stream` (default) or `periodic`.
    #[serde(default = "default_publish_mode")]
    pub publish_mode: String,
    /// Publish coalescing interval when `publish_mode = "periodic"` (`60s`, `5m`, …).
    /// Short intervals (e.g. `1s`) are highly recommended for production / `unixtime` serials.
    #[serde(default)]
    pub publish_interval: String,
    /// Signed SOA serial policy: `increment` (default) | `unixtime` | `yyyymmdd` | `keep`.
    /// Prefer `unixtime` with `publish_mode = "periodic"` and a short `publish_interval`.
    #[serde(default)]
    pub serial_policy: String,
    /// Apex ZONEMD hash (`sha384` / `sha512`). SIMPLE requires periodic publish;
    /// MERKLE3 may use stream or periodic.
    #[serde(default)]
    pub zonemd: String,
    /// ZONEMD collation: `simple` (default) or `merkle3` (experimental).
    #[serde(default)]
    pub zonemd_scheme: String,
    /// ZONEMD TTL (`3600`, `1h`, …). Empty = match SOA TTL (RFC 8976 SHOULD).
    #[serde(default)]
    pub zonemd_ttl: String,
    /// RRSIG algorithm coverage: `all` (RFC 4035, default) or `multi-alg-rules`
    /// (draft-ietf-dnsop-multi-alg-rules). See STANDARDS.md — selective mode is
    /// for multi-signer / pre-publish, not orphan PQC DNSKEYs.
    #[serde(default)]
    pub multi_alg_policy: String,
    /// Optional comma/space list of algorithms that produce RRSIGs (`13` or `13,18`).
    #[serde(default)]
    pub rrsig_algorithms: String,
    /// Optional DS/TA algorithm set for multi-alg-rules (default: published DNSKEYs).
    #[serde(default)]
    pub ds_algorithms: String,
    /// Per-RRset expiration jitter in seconds (default 0).
    #[serde(default)]
    pub jitter: u32,
    /// Apex DNSKEY TTL when rollover timing does not set `ttl_dnskey` (default 3600).
    #[serde(default = "default_dnskey_ttl")]
    pub dnskey_ttl: u32,
    /// CDS/CDNSKEY TTL; `0` matches DNSKEY TTL.
    #[serde(default)]
    pub cds_ttl: u32,
    /// CDS digest types: empty/`sha256` (default), `sha384`, or `sha256,sha384`.
    #[serde(default)]
    pub cds_digest_types: String,
}

fn default_dnskey_ttl() -> u32 {
    3600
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
            mtl_batch: default_mtl_batch(),
            resign: true,
            publish_mode: default_publish_mode(),
            publish_interval: String::new(),
            serial_policy: String::new(),
            zonemd: String::new(),
            zonemd_scheme: String::new(),
            zonemd_ttl: String::new(),
            multi_alg_policy: String::new(),
            rrsig_algorithms: String::new(),
            ds_algorithms: String::new(),
            jitter: 0,
            dnskey_ttl: default_dnskey_ttl(),
            cds_ttl: 0,
            cds_digest_types: String::new(),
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
fn default_mtl_batch() -> usize {
    crate::inline::sign_queue::BATCH_LIMIT
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ZoneListenSection {
    #[serde(default)]
    pub tsig: Vec<String>,
    #[serde(default)]
    pub tsig_required: bool,
    /// `open` | `tsig` | `mtls` | `either` | `both` (default open).
    #[serde(default)]
    pub transfer_auth: Option<String>,
    /// Allowed TLS client identities (SAN DNS / CN) for transfer ACL.
    #[serde(default)]
    pub transfer_tls_names: Vec<String>,
    /// SIG(0) signer names allowed to AXFR/IXFR this zone. Empty = SIG(0) not required.
    #[serde(default)]
    pub transfer_sig0_keys: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct IngressSection {
    pub upstream: Option<String>,
    pub upstream_tsig: Option<String>,
    /// SIG(0) key name from `[[sig0.keys]]` used to sign outbound XFR.
    pub upstream_sig0_key: Option<String>,
    /// Negotiate GSS-TSIG (RFC 3645) for outbound XFR using `[daemon]` keytab.
    #[serde(default)]
    pub upstream_gss: bool,
    #[serde(default)]
    pub refresh_secs: u64,
    /// How to treat inbound DNSSEC: `strip_resign` (default) or `unsign`.
    #[serde(default)]
    pub dnssec: Option<String>,
    /// Fetch upstream XFR over TLS (XoT).
    #[serde(default)]
    pub upstream_tls: bool,
    /// SNI / certificate name when `upstream` is an IP (or to override hostname).
    pub upstream_tls_server_name: Option<String>,
    /// Optional PEM CA for upstream TLS verify.
    pub upstream_tls_ca: Option<PathBuf>,
    /// Lab only: skip upstream TLS verify.
    #[serde(default)]
    pub upstream_tls_insecure: bool,
    /// Client certificate PEM for outbound mTLS.
    pub upstream_tls_cert: Option<PathBuf>,
    /// Client private key PEM for outbound mTLS.
    pub upstream_tls_key: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct EgressSection {
    #[serde(default)]
    pub notify: Vec<String>,
    #[serde(default)]
    pub ddns: Vec<String>,
    pub notify_tsig: Option<String>,
    pub ddns_tsig: Option<String>,
    /// `udp` (default) | `tcp` | `udp_then_tcp`.
    #[serde(default)]
    pub notify_transport: Option<String>,
    /// Wait for NOTIFY response (default false).
    #[serde(default)]
    pub notify_wait_ack: bool,
    /// Wrap the TCP leg with TLS (ALPN `dot`); requires tcp or udp_then_tcp.
    #[serde(default)]
    pub notify_tls: bool,
    pub notify_tls_server_name: Option<String>,
    pub notify_tls_ca: Option<PathBuf>,
    #[serde(default)]
    pub notify_tls_insecure: bool,
    pub notify_tls_cert: Option<PathBuf>,
    pub notify_tls_key: Option<PathBuf>,
    /// Sign outbound NOTIFY with GSS-TSIG using `[daemon]` keytab.
    #[serde(default)]
    pub notify_gss: bool,
}

/// Per-zone / template rollover strategy (`[zones.rollover]` / `[templates.rollover]`).
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct RolloverSection {
    /// Named preset: `manual` | `supervised` | `automatic` | `lab_fast`.
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub auto_advance: Option<bool>,
    #[serde(default)]
    pub zsk_interval_secs: Option<u64>,
    #[serde(default)]
    pub ksk_interval_secs: Option<u64>,
    #[serde(default)]
    pub method_zsk: Option<String>,
    #[serde(default)]
    pub method_ksk: Option<String>,
    #[serde(default)]
    pub resign_percent: Option<u8>,
    /// Unlink local key files at RemoveOld (default true).
    #[serde(default)]
    pub purge_deleted_keys: Option<bool>,
    /// Max finished key-roll entries kept in zone history (default 10).
    #[serde(default)]
    pub history_max: Option<usize>,
    /// `always_mint` | `prefer_spare` | `require_spare` — successor CreateKeyPair policy.
    #[serde(default)]
    pub mint_policy: Option<String>,
    /// Alert when spare ZSK count falls below this (0 = disabled).
    #[serde(default)]
    pub min_spare_zsk: Option<usize>,
    /// Alert when spare KSK/CSK count falls below this (0 = disabled).
    #[serde(default)]
    pub min_spare_ksk: Option<usize>,
    #[serde(default)]
    pub timing: Option<RolloverTimingSection>,
    #[serde(default)]
    pub gates: Option<RolloverGatesSection>,
    #[serde(default)]
    pub checks: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct RolloverTimingSection {
    pub ttl_dnskey: Option<u32>,
    pub ttl_ds: Option<u32>,
    /// Longest authoritative data RR TTL (algorithm-roll publish/drain).
    pub ttl_data: Option<u32>,
    pub signature_validity: Option<u32>,
    pub propagation_delay: Option<u32>,
    pub publish_safety: Option<u32>,
    pub retire_safety: Option<u32>,
    pub parent_registration_delay: Option<u32>,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct RolloverGatesSection {
    pub start: Option<String>,
    pub propagation: Option<String>,
    pub resign: Option<String>,
    pub parent_ds: Option<String>,
    pub parent_ds_remove: Option<String>,
    pub trust_anchor: Option<String>,
    pub remove_old: Option<String>,
    /// Opt-in offline KSK SKR coverage gate.
    pub skr: Option<String>,
}

/// Named settings block applied to catalog member zones (and reusable later).
#[derive(Debug, Deserialize, Serialize, Clone)]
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
    /// Honour EDNS ZONEVERSION (RFC 9660) with SOA-SERIAL. Default true.
    #[serde(default = "default_true")]
    pub provide_zoneversion: bool,
    /// Opt-in ZONEVERSION BACKEND-SERIAL (draft-ubbink; Private Use type 246).
    #[serde(default)]
    pub provide_backend_version: bool,
    /// When [`Self::provide_backend_version`], also publish `_backend-version` TXT.
    #[serde(default = "default_true")]
    pub backend_version_rr: bool,
    #[serde(default)]
    pub rollover: RolloverSection,
}

/// Per-catalog draft-axu XFR property options (`[catalogs.xfr_properties]`).
#[derive(Debug, Deserialize, Serialize, Clone)]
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
#[derive(Debug, Deserialize, Serialize, Clone)]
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
    #[serde(default)]
    pub dnskey_evidence: DnskeyEvidenceSection,
    #[serde(default)]
    pub dsync: DsyncSection,
}

/// Fully resolved runtime settings for one zone.
#[derive(Debug, Clone)]
pub struct ResolvedZone {
    pub name: String,
    pub data_dir: Option<PathBuf>,
    pub key_dir: PathBuf,
    /// `files` or `database`.
    pub key_backend: String,
    /// Multi-zone keys database path when `key_backend == "database"`.
    pub keys_db: Option<PathBuf>,
    /// KEK file for database private-blob encryption.
    pub keys_kek_file: Option<PathBuf>,
    /// TPM-sealed KEK blob for database private-blob encryption.
    pub keys_kek_tpm: Option<PathBuf>,
    /// TPM server id for `keys_kek_tpm`.
    pub keys_kek_tpm_server: Option<String>,
    pub bootstrap: Option<PathBuf>,
    pub rebootstrap: bool,
    pub denial: DenialMode,
    pub nsec3_iterations: u16,
    pub nsec3_salt: String,
    /// TTL for NSEC/NSEC3/NSEC3PARAM RRsets.
    pub nsec_ttl: u32,
    pub journal: usize,
    pub inception_offset_secs: i64,
    pub expiration_offset_secs: i64,
    pub resign_window_secs: u64,
    pub resign_interval_secs: u64,
    pub resign_examine_budget: usize,
    pub resign_limit: usize,
    pub resign_enabled: bool,
    /// Max RRsets per MTL signed ladder (alg 19).
    pub mtl_batch: usize,
    pub publish_mode: PublishMode,
    /// Seconds between coalesced publishes; `0` when [`PublishMode::Stream`].
    pub publish_interval_secs: u64,
    /// How to choose the next signed SOA serial on local bumps.
    pub serial_policy: crate::serial::SerialPolicy,
    /// Apex ZONEMD algorithm when set.
    pub zonemd: Option<crate::cli::ZonemdHash>,
    /// ZONEMD collation scheme (ignored when `zonemd` is None).
    pub zonemd_scheme: crate::cli::ZonemdScheme,
    /// Explicit ZONEMD TTL; `None` = use SOA TTL at publish time.
    pub zonemd_ttl: Option<u32>,
    pub listen_tsig_names: Vec<String>,
    pub tsig_required: bool,
    pub transfer_auth: TransferAuth,
    pub transfer_tls_names: Vec<String>,
    pub upstreams: Vec<UpstreamEndpoint>,
    pub refresh_secs: u64,
    /// Ingress DNSSEC policy (`strip_resign` | `unsign`).
    pub ingress_dnssec: crate::inline::dnssec_mode::DnssecMode,
    pub notify_peers: Vec<NotifyPeerSpec>,
    pub notify_opts: crate::inline::notify::NotifySendOpts,
    pub ddns: Vec<String>,
    pub ddns_tsig: Option<String>,
    pub allow_transfer: TransferAcl,
    pub allow_query: Option<AclPolicy>,
    pub allow_update: PeerAcl,
    pub allow_notify: PeerAcl,
    /// SIG(0) names allowed to UPDATE; empty means SIG(0) is not an UPDATE credential.
    pub allow_update_sig0: Vec<String>,
    /// SIG(0) names required for AXFR/IXFR when non-empty.
    pub transfer_sig0_keys: Vec<String>,
    /// GSS principals allowed when non-empty.
    pub allow_gss_principals: Vec<String>,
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
    /// Live DNSKEY evidence for publish phases (`[zones.dnskey_evidence]`).
    pub dnskey_evidence: DnskeyEvidenceConfig,
    /// RFC 9859 child generalized NOTIFY (`[zones.dsync]`).
    pub dsync: Option<DsyncConfig>,
    /// Signer-owned apex TXT annotation rules.
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
    /// Honour EDNS ZONEVERSION SOA-SERIAL on authoritative replies.
    pub provide_zoneversion: bool,
    /// Emit ZONEVERSION BACKEND-SERIAL (Private Use 246) from unsigned SOA.
    pub provide_backend_version: bool,
    /// Publish `_backend-version` TXT when [`Self::provide_backend_version`].
    pub backend_version_rr: bool,
    /// Configured rollover strategy (TOML baseline; override may sit in key_dir).
    pub rollover_strategy: crate::crypto::rollover::RolloverStrategy,
    /// Multi-signer peer import (RFC 8901 Model 2).
    pub multi_signer: ResolvedMultiSigner,
    /// Opt-in air-gapped KSK (default disabled).
    pub offline_ksk: ResolvedOfflineKsk,
    /// RFC 9615 signal publication for configured children.
    pub signals: crate::inline::signals::SignalsConfig,
    /// Which algorithms produce RRSIGs.
    pub sign_alg: crate::crypto::multi_alg::SignAlgOpts,
    /// Per-RRset expiration jitter in seconds.
    pub jitter: u32,
    /// Apex DNSKEY TTL when rollover timing does not override it.
    pub dnskey_ttl: u32,
    /// CDS/CDNSKEY TTL; `0` matches DNSKEY TTL.
    pub cds_ttl: u32,
    /// CDS digest types; empty means SHA-256 only.
    pub cds_digests: Vec<crate::crypto::ds::DigestType>,
}

/// Resolved offline-KSK settings.
#[derive(Debug, Clone, Default)]
pub struct ResolvedOfflineKsk {
    pub enabled: bool,
    pub skr_path: Option<PathBuf>,
    pub warn_before_secs: u64,
    pub min_coverage_secs: u64,
}

/// Resolved multi-signer settings (TOML peers loaded; API peers merged at runtime).
#[derive(Debug, Clone, Default)]
pub struct ResolvedMultiSigner {
    pub enabled: bool,
    /// Own apex NS from [`Self::toml_ns`] ∪ API sidecar when true.
    pub ns_merge: bool,
    pub peer_nameservers: Vec<String>,
    /// `owned` | `off` | unset
    pub cds_poll_scope: Option<String>,
    /// Peers declared in TOML (origin=Toml).
    pub toml_peers: Vec<crate::crypto::peer_dnskey::PeerDnskey>,
    /// Local + peer NS from TOML (origin=Toml), before API merge.
    pub toml_ns: Vec<crate::inline::peer_ns::PeerNs>,
    /// Parent-wait timeout in seconds (`0` = no timeout).
    pub step_timeout: u64,
    /// Peer poll timeout milliseconds; `0` uses the daemon cap.
    pub peer_poll_timeout_ms: u64,
    /// Apex CSYNC TTL.
    pub csync_ttl: u32,
}

impl ResolvedMultiSigner {
    pub fn is_active(&self) -> bool {
        self.enabled || !self.toml_peers.is_empty() || !self.toml_ns.is_empty() || self.ns_merge
    }
}

impl ResolvedZone {
    pub fn has_upstream(&self) -> bool {
        !self.upstreams.is_empty()
    }

    /// Inject/maintain `_backend-version` TXT in the zone.
    pub fn backend_version_rr_enabled(&self) -> bool {
        self.provide_backend_version && self.backend_version_rr
    }
}

/// Resolved named template (TSIG / transfer / denial / signing).
#[derive(Debug, Clone)]
pub struct ResolvedTemplate {
    pub name: String,
    pub denial: DenialMode,
    pub nsec3_iterations: u16,
    pub nsec3_salt: String,
    pub nsec_ttl: u32,
    pub journal: usize,
    pub inception_offset_secs: i64,
    pub expiration_offset_secs: i64,
    pub resign_window_secs: u64,
    pub resign_interval_secs: u64,
    pub resign_examine_budget: usize,
    pub resign_limit: usize,
    pub resign_enabled: bool,
    /// Max RRsets per MTL signed ladder (alg 19).
    pub mtl_batch: usize,
    pub publish_mode: PublishMode,
    pub publish_interval_secs: u64,
    pub serial_policy: crate::serial::SerialPolicy,
    pub zonemd: Option<crate::cli::ZonemdHash>,
    pub zonemd_scheme: crate::cli::ZonemdScheme,
    pub zonemd_ttl: Option<u32>,
    pub listen_tsig_names: Vec<String>,
    pub tsig_required: bool,
    pub transfer_auth: TransferAuth,
    pub transfer_tls_names: Vec<String>,
    /// Static allow_transfer CIDRs from template ACL (`any` or default-route CIDRs).
    pub allow_transfer: TransferAcl,
    pub upstreams: Vec<UpstreamEndpoint>,
    pub refresh_secs: u64,
    /// Ingress DNSSEC policy (`strip_resign` | `unsign`).
    pub ingress_dnssec: crate::inline::dnssec_mode::DnssecMode,
    pub notify_peers: Vec<NotifyPeerSpec>,
    pub notify_opts: crate::inline::notify::NotifySendOpts,
    pub ddns: Vec<String>,
    /// Default NOTIFY TSIG when catalog `notify` omits a key.
    pub notify_tsig: Option<String>,
    pub ddns_tsig: Option<String>,
    pub allow_update: PeerAcl,
    pub allow_notify: PeerAcl,
    pub allow_update_sig0: Vec<String>,
    pub transfer_sig0_keys: Vec<String>,
    pub allow_gss_principals: Vec<String>,
    /// Signer-owned apex TXT annotation rules.
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
    pub provide_zoneversion: bool,
    pub provide_backend_version: bool,
    pub backend_version_rr: bool,
    /// Rollover strategy inherited by catalog members from this template.
    pub rollover_strategy: crate::crypto::rollover::RolloverStrategy,
    /// Which algorithms produce RRSIGs.
    pub sign_alg: crate::crypto::multi_alg::SignAlgOpts,
    /// Per-RRset expiration jitter in seconds.
    pub jitter: u32,
    /// Apex DNSKEY TTL when rollover timing does not override it.
    pub dnskey_ttl: u32,
    /// CDS/CDNSKEY TTL; `0` matches DNSKEY TTL.
    pub cds_ttl: u32,
    /// CDS digest types; empty means SHA-256 only.
    pub cds_digests: Vec<crate::crypto::ds::DigestType>,
}

impl ResolvedTemplate {
    pub fn backend_version_rr_enabled(&self) -> bool {
        self.provide_backend_version && self.backend_version_rr
    }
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
    pub keys_db: Option<PathBuf>,
}

/// Resolved inbound XoT + optional ACME.
#[derive(Debug, Clone)]
pub struct ResolvedTls {
    pub listen: String,
    pub material: crate::inline::tls::TlsMaterial,
    pub server_opts: crate::inline::tls::ServerTlsOpts,
    pub acme: Option<crate::inline::acme::AcmeConfig>,
}

/// Resolved inbound DoQ / XoQ (shares TLS material).
#[derive(Debug, Clone)]
pub struct ResolvedQuic {
    pub listen: String,
    pub material: crate::inline::tls::TlsMaterial,
    pub server_opts: crate::inline::tls::ServerTlsOpts,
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
    /// On-disk break-glass path when the token came from / was minted to a file.
    pub control_token_path: Option<PathBuf>,
    /// True when this process created `control_token_path`.
    pub control_token_auto_minted: bool,
    /// Operator policy for auto-mint (`None` = loopback-only default).
    pub control_token_auto: Option<bool>,
    pub proxy_auth: ProxyAuthSection,
    pub authz: AuthzSection,
    /// Resolved `[[authz.groups]]` tenant bindings.
    pub authz_groups: Vec<crate::inline::control::groups::AuthzGroup>,
    /// Directory for `state.redb` (live state + API keys); None = disabled.
    pub control_store_dir: Option<PathBuf>,
    pub resign_interval_secs: u64,
    /// Current-RSS serving bound in bytes; `None` = uncapped.
    pub memory_limit: Option<usize>,
    /// Max concurrent TCP DNS connections; `0` = unlimited.
    pub max_connections: usize,
    /// Max 1 Hz transfer samples kept per connection.
    pub transfer_sample_cap: usize,
    /// TCP idle timeout seconds.
    pub tcp_idle_secs: u64,
    /// RFC 7828 advertised idle timeout; `0` disables.
    pub tcp_keepalive_secs: u64,
    /// Outbound XFR sends edns-tcp-keepalive.
    pub xfr_keepalive: bool,
    /// RFC 7830 pad block for encrypted XFR; `0` disables.
    pub xfr_pad_block: u16,
    pub gss_keytab: Option<PathBuf>,
    pub gss_principal: Option<String>,
    pub gss_service: Option<String>,
    /// At most one live outbound data AXFR/IXFR per zone.
    pub single_outgoing_xfr: bool,
    /// Empty = roll-candidate AXFR listener disabled.
    pub review_listen: String,
    /// Peer ACL for candidate AXFR (default loopback).
    pub review_allow_transfer: PeerAcl,
    /// Wrap review listener with `[daemon.tls]`.
    pub review_tls: bool,
    /// Optional mTLS SAN/CN allowlist for review AXFR.
    pub review_tls_names: Vec<String>,
    /// Inbound XoT; `None` = disabled.
    pub tls: Option<ResolvedTls>,
    /// Inbound DoQ / XoQ; `None` = disabled.
    pub quic: Option<ResolvedQuic>,
    pub otlp_endpoint: Option<String>,
    pub otlp_service_name: Option<String>,
    /// Hostname-target DNSSEC policy (`off` or `require`).
    pub hostname_target_dnssec: crate::inline::dns_target::HostnameTargetDnssec,
    /// Accept inbound XFR even when a present ZONEMD fails verification.
    pub ignore_bad_import_zonemd: bool,
    /// Top-level `[hooks]` (inherited by zones without an override).
    pub hooks: Option<HookConfig>,
    /// Top-level `[review]` (inherited by zones without an override).
    pub review: Option<ReviewConfig>,
    pub tsig_keys: TsigKeyStore,
    pub sig0_keys: crate::inline::sig0::Sig0KeyStore,
    pub paths: ResolvedPaths,
    pub templates: HashMap<String, ResolvedTemplate>,
    pub catalogs: Vec<ResolvedCatalog>,
    pub zones: Vec<ResolvedZone>,
}

pub fn load_file(path: &Path) -> Result<ResolvedConfig> {
    Ok(load_file_with_raw(path)?.1)
}

/// Parse TOML and resolve, retaining the typed raw form for config dump / crystallization.
pub fn load_file_with_raw(path: &Path) -> Result<(FileConfig, ResolvedConfig)> {
    let text =
        fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
    let raw: FileConfig =
        toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
    let resolved = resolve(raw.clone(), path.parent().unwrap_or_else(|| Path::new(".")))?;
    crate::tune::configure(&tune_from_raw(&raw));
    Ok((raw, resolved))
}

fn resolve(raw: FileConfig, base: &Path) -> Result<ResolvedConfig> {
    ensure!(
        raw.version == 1,
        "unsupported config version {}",
        raw.version
    );

    // Install HSM/TPM pools before zone key load (Engine: pkcs11/kmip/tpm + Server=).
    install_hsm_registry(&raw.hsm, base)?;

    let mut tsig_keys = TsigKeyStore::new();
    for k in &raw.tsig.keys {
        tsig_keys.insert(load_tsig_key(k, base)?);
    }
    let mut sig0_keys = crate::inline::sig0::Sig0KeyStore::new();
    for k in &raw.sig0.keys {
        let path = abs(base, k.key_file.clone());
        let mut key = crate::inline::sig0::load_sig0_key(&path, Some(&k.name))?;
        key.name = normalize_name(&k.name);
        sig0_keys.insert(key);
    }

    let paths = ResolvedPaths {
        data_root: raw.paths.data_root.as_ref().map(|p| abs(base, p.clone())),
        keys_root: raw.paths.keys_root.as_ref().map(|p| abs(base, p.clone())),
        zones_root: raw.paths.zones_root.as_ref().map(|p| abs(base, p.clone())),
        keys_db: raw.paths.keys_db.as_ref().map(|p| abs(base, p.clone())),
    };

    let mut templates = HashMap::new();
    for t in &raw.templates {
        let name = t.name.trim().to_string();
        ensure!(!name.is_empty(), "template name must be non-empty");
        ensure!(
            templates
                .insert(
                    name.clone(),
                    resolve_template(t, raw.daemon.resign_interval_secs, base)?,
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
    for z in &zones {
        if z.keys_kek_tpm.is_some() && raw.hsm.tpm.is_empty() {
            bail!("zone {}: keys.kek_tpm requires [[hsm.tpm]]", z.name);
        }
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
    ensure!(
        raw.daemon.transfer_sample_cap > 0,
        "daemon.transfer_sample_cap must be at least 1"
    );

    validate_tsig_refs(&tsig_keys, &zones, &templates, &catalogs)?;
    validate_sig0_refs(&sig0_keys, &zones, &templates, &catalogs)?;

    let memory_limit = if raw.daemon.memory_limit.trim().is_empty() {
        None
    } else {
        Some(
            crate::mem::parse_memory_limit(&raw.daemon.memory_limit)
                .with_context(|| format!("daemon.memory_limit {:?}", raw.daemon.memory_limit))?,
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

    let control_listen = raw.daemon.control_listen;
    let control_token_auto = raw.daemon.control_token_auto;
    let file_abs = raw
        .daemon
        .control_token_file
        .as_ref()
        .map(|p| abs(base, p.clone()));
    let explicit = crate::inline::control_token::resolve_explicit_token(
        &raw.daemon.control_token,
        file_abs.as_deref(),
        None,
    )?;
    let mint_path =
        crate::inline::control_token::default_token_path(paths.data_root.as_deref(), base);
    let resolved_token = crate::inline::control_token::ensure_control_token(
        &control_listen,
        control_token_auto,
        explicit,
        &mint_path,
    )?;
    let control_token = resolved_token.token;
    let control_token_path = resolved_token.path;
    let control_token_auto_minted = resolved_token.auto_minted;

    let control_store_dir = resolve_control_store_dir(
        raw.daemon.control_store.data_dir.as_ref(),
        paths.data_root.as_ref(),
        base,
    );

    let review_allow_transfer = if raw.daemon.review_allow_transfer.is_empty() {
        PeerAcl::loopback()
    } else {
        PeerAcl::parse_list(&raw.daemon.review_allow_transfer)
            .context("daemon.review_allow_transfer")?
    };

    let review_tls = raw.daemon.review_tls;
    let review_tls_names: Vec<String> = raw
        .daemon
        .review_tls_names
        .iter()
        .map(|s| normalize_name(s))
        .collect();

    let tls = resolve_daemon_tls(raw.daemon.tls, paths.data_root.as_ref(), base)?;
    if review_tls && tls.is_none() {
        bail!("daemon.review_tls requires [daemon.tls] certificate material");
    }
    let quic = resolve_daemon_quic(raw.daemon.quic, tls.as_ref())?;
    let hostname_target_dnssec =
        crate::inline::dns_target::parse_hostname_target_dnssec(&raw.daemon.hostname_target_dnssec)
            .context("daemon.hostname_target_dnssec")?;
    crate::inline::dns_target::configure_hostname_resolver(hostname_target_dnssec);

    let resolved = ResolvedConfig {
        listen: raw.daemon.listen,
        listen_udp: raw.daemon.listen_udp,
        log_level: raw.daemon.log_level,
        log_format: raw.daemon.log_format,
        metrics_listen: raw.daemon.metrics_listen,
        control_listen,
        control_token,
        control_token_path,
        control_token_auto_minted,
        control_token_auto,
        proxy_auth: raw.daemon.proxy_auth,
        authz: raw.daemon.authz,
        authz_groups: resolve_authz_groups(&raw.authz.groups)?,
        control_store_dir,
        resign_interval_secs: raw.daemon.resign_interval_secs,
        memory_limit,
        max_connections: raw.daemon.max_connections,
        transfer_sample_cap: raw.daemon.transfer_sample_cap,
        tcp_idle_secs: raw.daemon.tcp_idle_secs.max(1),
        tcp_keepalive_secs: raw.daemon.tcp_keepalive_secs,
        xfr_keepalive: raw.daemon.xfr_keepalive,
        xfr_pad_block: raw.daemon.xfr_pad_block,
        gss_keytab: raw.daemon.gss_keytab.clone().map(|p| abs(base, p)),
        gss_principal: raw.daemon.gss_principal.clone(),
        gss_service: raw.daemon.gss_service.clone(),
        single_outgoing_xfr: raw.daemon.single_outgoing_xfr,
        review_listen: raw.daemon.review_listen,
        review_allow_transfer,
        review_tls,
        review_tls_names,
        tls,
        quic,
        otlp_endpoint,
        otlp_service_name,
        hostname_target_dnssec,
        ignore_bad_import_zonemd: raw.daemon.ignore_bad_import_zonemd,
        hooks: raw.hooks,
        review: raw.review,
        tsig_keys,
        sig0_keys,
        paths,
        templates,
        catalogs,
        zones,
    };
    check_dns_targets(&resolved)?;
    Ok(resolved)
}

fn parse_size_or(s: &str, fallback: usize) -> usize {
    crate::mem::parse_memory_limit(s).unwrap_or(fallback)
}

fn tune_from_raw(raw: &FileConfig) -> crate::tune::Tune {
    let d = &raw.daemon;
    let defaults = crate::tune::Tune::default();
    let (acme_renew_before_secs, acme_renew_poll_secs) = raw
        .daemon
        .tls
        .as_ref()
        .and_then(|tls| tls.acme.as_ref())
        .map(|acme| (acme.renew_before_secs, acme.renew_poll_secs))
        .unwrap_or((
            defaults.acme_renew_before_secs,
            defaults.acme_renew_poll_secs,
        ));
    crate::tune::Tune {
        xfr_connect_timeout_secs: d.xfr_connect_timeout_secs,
        xfr_io_timeout_secs: d.xfr_io_timeout_secs,
        notify_timeout_secs: d.notify_timeout_secs,
        ddns_connect_timeout_secs: d.ddns_connect_timeout_secs,
        ddns_io_timeout_secs: d.ddns_io_timeout_secs,
        gss_connect_timeout_secs: d.gss_connect_timeout_secs,
        hostname_query_timeout_secs: d.hostname_query_timeout_secs,
        hostname_query_attempts: d.hostname_query_attempts,
        hostname_min_refresh_secs: d.hostname_min_refresh_secs,
        hostname_failure_retry_secs: d.hostname_failure_retry_secs,
        signals_query_timeout_secs: d.signals_query_timeout_secs,
        tsig_fudge_secs: d.tsig_fudge_secs,
        sig0_fudge_secs: d.sig0_fudge_secs,
        gss_fudge_secs: d.gss_fudge_secs,
        gss_context_ttl_secs: d.gss_context_ttl_secs,
        edns_udp_size: d.edns_udp_size,
        udp_recv_bytes: d.udp_recv_bytes,
        axfr_msg_max: d.axfr_msg_max,
        xfr_ram_record_cap: d.xfr_ram_record_cap,
        xfr_spool_record_cap: d.xfr_spool_record_cap,
        transfer_history_cap: d.transfer_history_cap,
        transfer_history_per_zone: d.transfer_history_per_zone,
        transfer_stall_secs: d.transfer_stall_secs,
        review_idle_secs: d.review_idle_secs,
        quic_idle_secs: d.quic_idle_secs,
        shutdown_drain_secs: d.shutdown_drain_secs,
        bulk_memory: parse_size_or(&d.bulk_memory, 1 << 30),
        sign_batch_owners: d.sign_batch_owners,
        sign_batch_bytes: parse_size_or(&d.sign_batch_bytes, 8 << 20),
        sign_batch_tasks: d.sign_batch_tasks,
        segment_owners: d.segment_owners,
        segment_bytes: parse_size_or(&d.segment_bytes, 16 << 20),
        parent_evidence_probe_min_secs: d.parent_evidence_probe_min_secs,
        max_zonefile_text: d.max_zonefile_text,
        max_include_depth: d.max_include_depth,
        verify_max_line: defaults.verify_max_line,
        verify_max_errors: defaults.verify_max_errors,
        acme_renew_before_secs,
        acme_renew_poll_secs,
        otlp_connect_timeout_secs: d.otlp.connect_timeout_secs,
        otlp_timeout_secs: d.otlp.timeout_secs,
        parent_agent_connect_cap_secs: defaults.parent_agent_connect_cap_secs,
        parent_agent_recheck_secs: defaults.parent_agent_recheck_secs,
        parent_agent_retry_max_secs: defaults.parent_agent_retry_max_secs,
        parent_agent_hook_skew_secs: defaults.parent_agent_hook_skew_secs,
        parent_agent_dsync_timeout_secs: defaults.parent_agent_dsync_timeout_secs,
        parent_agent_report_backoff_max_secs: defaults.parent_agent_report_backoff_max_secs,
        multi_signer_peer_poll_cap_ms: d.multi_signer_peer_poll_cap_ms,
    }
}

/// Validate outbound DNS target syntax and warn (non-fatal) for hostnames.
fn check_dns_targets(cfg: &ResolvedConfig) -> Result<()> {
    use crate::inline::dns_target::{
        prefetch_hostname_specs, spec_is_hostname, validate_target, warn_hostname_specs,
        warn_hostname_target, DEFAULT_DNS_PORT,
    };

    let mut prefetch = Vec::new();
    let check_zone = |ctx: &str, z: &ResolvedZone, prefetch: &mut Vec<String>| -> Result<()> {
        for u in &z.upstreams {
            validate_target(
                &u.addr,
                DEFAULT_DNS_PORT,
                &format!("{ctx}.ingress.upstream"),
            )?;
            if spec_is_hostname(&u.addr, DEFAULT_DNS_PORT) {
                warn_hostname_target(&format!("{ctx}.ingress.upstream"), &u.addr);
            }
            prefetch.push(u.addr.clone());
        }
        for p in &z.notify_peers {
            validate_target(&p.addr, DEFAULT_DNS_PORT, &format!("{ctx}.egress.notify"))?;
            if spec_is_hostname(&p.addr, DEFAULT_DNS_PORT) {
                warn_hostname_target(&format!("{ctx}.egress.notify"), &p.addr);
            }
            prefetch.push(p.addr.clone());
        }
        for d in &z.ddns {
            validate_target(d, DEFAULT_DNS_PORT, &format!("{ctx}.egress.ddns"))?;
        }
        warn_hostname_specs(&format!("{ctx}.egress.ddns"), &z.ddns, DEFAULT_DNS_PORT);
        prefetch.extend(z.ddns.iter().cloned());
        if let Some(pd) = &z.parent_ds {
            for s in pd
                .servers
                .iter()
                .chain(pd.bootstrap.iter())
                .chain(pd.resolvers.iter())
            {
                validate_target(s, DEFAULT_DNS_PORT, &format!("{ctx}.parent_ds"))?;
            }
            warn_hostname_specs(
                &format!("{ctx}.parent_ds.servers"),
                &pd.servers,
                DEFAULT_DNS_PORT,
            );
            warn_hostname_specs(
                &format!("{ctx}.parent_ds.bootstrap"),
                &pd.bootstrap,
                DEFAULT_DNS_PORT,
            );
            warn_hostname_specs(
                &format!("{ctx}.parent_ds.resolvers"),
                &pd.resolvers,
                DEFAULT_DNS_PORT,
            );
            prefetch.extend(pd.servers.iter().cloned());
            prefetch.extend(pd.bootstrap.iter().cloned());
            prefetch.extend(pd.resolvers.iter().cloned());
        }
        for s in z
            .dnskey_evidence
            .servers
            .iter()
            .chain(z.dnskey_evidence.bootstrap.iter())
        {
            validate_target(s, DEFAULT_DNS_PORT, &format!("{ctx}.dnskey_evidence"))?;
        }
        warn_hostname_specs(
            &format!("{ctx}.dnskey_evidence.servers"),
            &z.dnskey_evidence.servers,
            DEFAULT_DNS_PORT,
        );
        warn_hostname_specs(
            &format!("{ctx}.dnskey_evidence.bootstrap"),
            &z.dnskey_evidence.bootstrap,
            DEFAULT_DNS_PORT,
        );
        prefetch.extend(z.dnskey_evidence.servers.iter().cloned());
        prefetch.extend(z.dnskey_evidence.bootstrap.iter().cloned());
        if let Some(ds) = &z.dsync {
            for s in ds.resolvers.iter().chain(ds.endpoints.iter()) {
                validate_target(s, DEFAULT_DNS_PORT, &format!("{ctx}.dsync"))?;
            }
            warn_hostname_specs(
                &format!("{ctx}.dsync.resolvers"),
                &ds.resolvers,
                DEFAULT_DNS_PORT,
            );
            warn_hostname_specs(
                &format!("{ctx}.dsync.endpoints"),
                &ds.endpoints,
                DEFAULT_DNS_PORT,
            );
            prefetch.extend(ds.resolvers.iter().cloned());
            prefetch.extend(ds.endpoints.iter().cloned());
        }
        Ok(())
    };

    for z in &cfg.zones {
        check_zone(
            &format!("zones.{}", z.name.trim_end_matches('.')),
            z,
            &mut prefetch,
        )?;
    }
    for t in cfg.templates.values() {
        let ctx = format!("templates.{}", t.name);
        for u in &t.upstreams {
            validate_target(
                &u.addr,
                DEFAULT_DNS_PORT,
                &format!("{ctx}.ingress.upstream"),
            )?;
            if spec_is_hostname(&u.addr, DEFAULT_DNS_PORT) {
                warn_hostname_target(&format!("{ctx}.ingress.upstream"), &u.addr);
            }
            prefetch.push(u.addr.clone());
        }
        for p in &t.notify_peers {
            validate_target(&p.addr, DEFAULT_DNS_PORT, &format!("{ctx}.egress.notify"))?;
            if spec_is_hostname(&p.addr, DEFAULT_DNS_PORT) {
                warn_hostname_target(&format!("{ctx}.egress.notify"), &p.addr);
            }
            prefetch.push(p.addr.clone());
        }
        for d in &t.ddns {
            validate_target(d, DEFAULT_DNS_PORT, &format!("{ctx}.egress.ddns"))?;
        }
        warn_hostname_specs(&format!("{ctx}.egress.ddns"), &t.ddns, DEFAULT_DNS_PORT);
        prefetch.extend(t.ddns.iter().cloned());
    }
    for c in &cfg.catalogs {
        check_zone(
            &format!("catalogs.{}", c.zone.name.trim_end_matches('.')),
            &c.zone,
            &mut prefetch,
        )?;
    }
    prefetch_hostname_specs(&prefetch, DEFAULT_DNS_PORT);
    Ok(())
}

/// Warn when a catalog member zone inherits hostname targets from a template.
pub fn warn_zone_hostname_targets(ctx: &str, z: &ResolvedZone) {
    use crate::inline::dns_target::{
        spec_is_hostname, warn_hostname_specs, warn_hostname_target, DEFAULT_DNS_PORT,
    };
    for u in &z.upstreams {
        if spec_is_hostname(&u.addr, DEFAULT_DNS_PORT) {
            warn_hostname_target(&format!("{ctx}.ingress.upstream"), &u.addr);
        }
    }
    for p in &z.notify_peers {
        if spec_is_hostname(&p.addr, DEFAULT_DNS_PORT) {
            warn_hostname_target(&format!("{ctx}.egress.notify"), &p.addr);
        }
    }
    warn_hostname_specs(&format!("{ctx}.egress.ddns"), &z.ddns, DEFAULT_DNS_PORT);
}

fn resolve_authz_groups(
    groups: &[crate::inline::control::groups::AuthzGroup],
) -> Result<Vec<crate::inline::control::groups::AuthzGroup>> {
    let mut seen = HashMap::new();
    let mut out = Vec::new();
    for g in groups {
        let g = g.clone().normalize();
        ensure!(!g.name.is_empty(), "authz.groups entry missing name");
        ensure!(
            seen.insert(g.name.to_ascii_lowercase(), ()).is_none(),
            "duplicate authz group {}",
            g.name
        );
        out.push(g);
    }
    Ok(out)
}

fn resolve_zone_acls(acl: &ZoneAclSection, ctx: &str) -> Result<(PeerAcl, PeerAcl, TransferAcl)> {
    let allow_update = match &acl.allow_update {
        None => PeerAcl::loopback(),
        Some(list) => {
            PeerAcl::parse_list(list).with_context(|| format!("{ctx}.acl.allow_update"))?
        }
    };
    let allow_notify = match &acl.allow_notify {
        None => PeerAcl::Any,
        Some(list) => {
            PeerAcl::parse_list(list).with_context(|| format!("{ctx}.acl.allow_notify"))?
        }
    };
    let allow_transfer = match &acl.allow_transfer {
        None => bail!(
            "{ctx}.acl.allow_transfer is required (use [\"none\"] to deny, or [\"0.0.0.0/0\", \"::/0\"] to allow any peer)"
        ),
        Some(list) => transfer_acl_from_peer_list(list, ctx)?,
    };
    Ok((allow_update, allow_notify, allow_transfer))
}

/// Build a transfer ACL from CIDR list + optional identity names (filled later).
fn transfer_acl_from_peer_list(list: &[String], ctx: &str) -> Result<TransferAcl> {
    let peer = PeerAcl::parse_list(list).with_context(|| format!("{ctx}.acl.allow_transfer"))?;
    match peer {
        PeerAcl::Any => Ok(TransferAcl::Unrestricted),
        PeerAcl::None => Ok(TransferAcl::DenyAll),
        PeerAcl::Cidrs(cidrs) if cidrs_allow_any_host(&cidrs) => Ok(TransferAcl::Unrestricted),
        PeerAcl::Cidrs(cidrs) => {
            use crate::inline::acl::AclEntry;
            use crate::rr::apl::AplItem;
            let mut prefixes = Vec::new();
            for c in &cidrs {
                let (family, address) = match c.addr {
                    std::net::IpAddr::V4(v4) => (1u16, v4.octets().to_vec()),
                    std::net::IpAddr::V6(v6) => (2u16, v6.octets().to_vec()),
                };
                prefixes.push(AplItem {
                    family,
                    prefix: c.prefix,
                    negation: false,
                    address,
                });
            }
            Ok(TransferAcl::Policy(AclPolicy {
                entries: vec![AclEntry {
                    label: String::new(),
                    prefixes,
                    tsig_names: Vec::new(),
                    tls_names: Vec::new(),
                }],
            }))
        }
    }
}

/// `0.0.0.0/0` plus `::/0` is the explicit allow-any form for dual-stack peers.
fn cidrs_allow_any_host(cidrs: &[crate::inline::acl::Cidr]) -> bool {
    let v4_any = cidrs
        .iter()
        .any(|c| matches!(c.addr, std::net::IpAddr::V4(_)) && c.prefix == 0);
    let v6_any = cidrs
        .iter()
        .any(|c| matches!(c.addr, std::net::IpAddr::V6(_)) && c.prefix == 0);
    v4_any && v6_any
}

fn enrich_transfer_acl(
    mut acl: TransferAcl,
    tsig_names: &[String],
    tls_names: &[String],
) -> TransferAcl {
    use crate::inline::acl::AclEntry;
    match &mut acl {
        TransferAcl::Policy(pol) => {
            for e in &mut pol.entries {
                if e.tsig_names.is_empty() && !tsig_names.is_empty() {
                    e.tsig_names = tsig_names.to_vec();
                }
                if e.tls_names.is_empty() && !tls_names.is_empty() {
                    e.tls_names = tls_names.to_vec();
                }
            }
        }
        TransferAcl::Unrestricted if !tsig_names.is_empty() || !tls_names.is_empty() => {
            return TransferAcl::Policy(AclPolicy {
                entries: vec![AclEntry {
                    label: String::new(),
                    prefixes: Vec::new(),
                    tsig_names: tsig_names.to_vec(),
                    tls_names: tls_names.to_vec(),
                }],
            });
        }
        _ => {}
    }
    acl
}

fn parse_transfer_auth(listen: &ZoneListenSection, ctx: &str) -> Result<TransferAuth> {
    match &listen.transfer_auth {
        None => Ok(TransferAuth::Open),
        Some(s) => TransferAuth::parse(s).with_context(|| format!("{ctx}.listen.transfer_auth")),
    }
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
    // Prefer data_root itself (`state.redb`); legacy control.redb was under
    // `{data_root}/control/` and is migrated on open.
    data_root.cloned()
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
        if let Some(n) = z.dnskey_evidence.tsig.clone() {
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

fn validate_sig0_refs(
    keys: &crate::inline::sig0::Sig0KeyStore,
    zones: &[ResolvedZone],
    templates: &HashMap<String, ResolvedTemplate>,
    catalogs: &[ResolvedCatalog],
) -> Result<()> {
    let check = |ctx: &str, names: &[String]| -> Result<()> {
        for n in names {
            ensure!(
                keys.get(n).is_some(),
                "{ctx} references unknown SIG(0) key {n}"
            );
        }
        Ok(())
    };
    for z in zones.iter().chain(catalogs.iter().map(|c| &c.zone)) {
        let mut names = z.allow_update_sig0.clone();
        names.extend(z.transfer_sig0_keys.iter().cloned());
        for u in &z.upstreams {
            if u.tsig.is_some() && u.sig0.is_some() {
                bail!(
                    "zone {}: upstream {} cannot use both TSIG and SIG(0)",
                    z.name,
                    u.addr
                );
            }
            if let Some(n) = &u.sig0 {
                names.push(n.clone());
            }
        }
        check(&format!("zone {}", z.name), &names)?;
    }
    for t in templates.values() {
        let mut names = t.allow_update_sig0.clone();
        names.extend(t.transfer_sig0_keys.iter().cloned());
        for u in &t.upstreams {
            if u.tsig.is_some() && u.sig0.is_some() {
                bail!(
                    "template {}: upstream {} cannot use both TSIG and SIG(0)",
                    t.name,
                    u.addr
                );
            }
            if let Some(n) = &u.sig0 {
                names.push(n.clone());
            }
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
            "{ctx}: [review] mode=script|hold requires publish_mode=periodic \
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
    let ingress_dnssec = resolve_ingress_dnssec(&z.ingress, &format!("zone {name}"))?;
    // Unsign serves no local keys: skip keys_root fallback unless key_dir is explicit.
    let key_dir = if ingress_dnssec.is_unsign() {
        z.key_dir.clone().map(|p| abs(base, p)).unwrap_or_default()
    } else {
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
        abs(base, key_dir)
    };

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
            paths
                .zones_root
                .as_ref()
                .map(|r| r.join(format!("{}.zone", name.trim_end_matches('.'))))
        })
        .map(|p| abs(base, p));

    let denial = parse_denial(&z.denial.mode, name)?;
    let resign = resolve_resign_fields(&z.signing, name, daemon_resign_interval)?;
    let (publish_mode, publish_interval_secs) = resolve_publish_fields(&z.signing, name)?;
    let serial_policy = resolve_serial_policy(&z.signing, name, publish_mode)?;
    let (zonemd, zonemd_scheme, zonemd_ttl) =
        resolve_zonemd_fields(&z.signing, name, publish_mode)?;
    let (allow_update, allow_notify, allow_transfer_base) =
        resolve_zone_acls(&z.acl, &format!("zone {name}"))?;
    let review = resolve_review(
        z.review.as_ref(),
        daemon_review,
        publish_mode,
        &format!("zone {name}"),
    )?;
    let listen_tsig_names: Vec<String> = z.listen.tsig.iter().map(|s| normalize_name(s)).collect();
    let transfer_tls_names: Vec<String> = z
        .listen
        .transfer_tls_names
        .iter()
        .map(|s| normalize_name(s))
        .collect();
    let transfer_auth = parse_transfer_auth(&z.listen, &format!("zone {name}"))?;
    let allow_transfer =
        enrich_transfer_acl(allow_transfer_base, &listen_tsig_names, &transfer_tls_names);

    let key_backend = {
        let raw = z.keys.backend.trim().to_ascii_lowercase();
        let raw = if raw.is_empty() {
            "files".to_string()
        } else {
            raw
        };
        if !matches!(
            raw.as_str(),
            "files" | "file" | "disk" | "database" | "db" | "redb"
        ) {
            bail!("zone {name}: keys.backend must be files or database");
        }
        if matches!(raw.as_str(), "file" | "disk") {
            "files".into()
        } else if matches!(raw.as_str(), "db" | "redb") {
            "database".into()
        } else {
            raw
        }
    };
    let keys_db = if key_backend == "database" {
        Some(
            z.keys
                .store_path
                .clone()
                .map(|p| abs(base, p))
                .or_else(|| paths.keys_db.clone())
                .or_else(|| paths.data_root.as_ref().map(|r| r.join("keys.redb")))
                .with_context(|| {
                    format!(
                        "zone {name}: keys.backend=database requires keys.store_path, \
                         paths.keys_db, or paths.data_root"
                    )
                })?,
        )
    } else {
        z.keys.store_path.clone().map(|p| abs(base, p))
    };
    let keys_kek_file = z.keys.kek_file.clone().map(|p| abs(base, p));
    let keys_kek_tpm = z.keys.kek_tpm.clone().map(|p| abs(base, p));
    let keys_kek_tpm_server = z.keys.kek_tpm_server.clone();
    if keys_kek_file.is_some() && keys_kek_tpm.is_some() {
        bail!("zone {name}: use only one of keys.kek_file or keys.kek_tpm");
    }
    if keys_kek_tpm.is_some() && key_backend != "database" {
        bail!("zone {name}: keys.kek_tpm requires keys.backend=database");
    }

    let resolved = ResolvedZone {
        name: name.to_string(),
        data_dir,
        key_dir,
        key_backend,
        keys_db,
        keys_kek_file,
        keys_kek_tpm,
        keys_kek_tpm_server,
        bootstrap,
        rebootstrap: z.rebootstrap,
        denial,
        nsec3_iterations: z.denial.iterations,
        nsec3_salt: z.denial.salt.clone(),
        nsec_ttl: if z.denial.ttl == 0 {
            default_nsec_ttl()
        } else {
            z.denial.ttl
        },
        journal: z.signing.journal.max(1),
        inception_offset_secs: resign.inception_offset_secs,
        expiration_offset_secs: resign.expiration_offset_secs,
        resign_window_secs: resign.window_secs,
        resign_interval_secs: resign.interval_secs,
        resign_examine_budget: resign.examine_budget,
        resign_limit: resign.resign_limit,
        resign_enabled: resign.enabled,
        mtl_batch: resolve_mtl_batch(&z.signing, name)?,
        publish_mode,
        publish_interval_secs,
        serial_policy,
        zonemd,
        zonemd_scheme,
        zonemd_ttl,
        listen_tsig_names,
        tsig_required: z.listen.tsig_required,
        transfer_auth,
        transfer_tls_names,
        upstreams: upstreams_from_ingress(&z.ingress, base),
        refresh_secs: z.ingress.refresh_secs,
        ingress_dnssec,
        notify_peers: notify_peers_from_egress(&z.egress),
        notify_opts: notify_opts_from_egress(&z.egress, base, &format!("zone {name}"))?,
        ddns: z.egress.ddns.clone(),
        ddns_tsig: z.egress.ddns_tsig.as_ref().map(|s| normalize_name(s)),
        allow_transfer,
        allow_query: None,
        allow_update,
        allow_notify,
        allow_update_sig0: z
            .acl
            .allow_update_sig0
            .iter()
            .map(|s| normalize_name(s))
            .collect(),
        transfer_sig0_keys: z
            .listen
            .transfer_sig0_keys
            .iter()
            .map(|s| normalize_name(s))
            .collect(),
        allow_gss_principals: z.acl.allow_gss_principals.clone(),
        props_fingerprint: 0,
        from_catalog,
        hooks: z.hooks.clone().or_else(|| daemon_hooks.cloned()),
        review,
        parent_ds: z
            .parent_ds
            .resolve()
            .with_context(|| format!("zone {name}: parent_ds"))?,
        dnskey_evidence: z
            .dnskey_evidence
            .resolve()
            .with_context(|| format!("zone {name}: dnskey_evidence"))?,
        dsync: z
            .dsync
            .resolve()
            .with_context(|| format!("zone {name}: dsync"))?,
        apex_txt: resolve_apex_txt(&z.apex_txt, &format!("zone {name}"))?,
        provide_zoneversion: z.provide_zoneversion,
        provide_backend_version: z.provide_backend_version,
        backend_version_rr: z.backend_version_rr,
        rollover_strategy: resolve_rollover_section(&z.rollover, &format!("zone {name}"))?,
        multi_signer: resolve_multi_signer(&z.multi_signer, base, &format!("zone {name}"))?,
        offline_ksk: resolve_offline_ksk(&z.offline_ksk, base, &format!("zone {name}"))?,
        signals: z.signals.clone().normalize(),
        sign_alg: resolve_sign_alg_opts(&z.signing, &format!("zone {name}"))?,
        jitter: z.signing.jitter,
        dnskey_ttl: if z.signing.dnskey_ttl == 0 {
            default_dnskey_ttl()
        } else {
            z.signing.dnskey_ttl
        },
        cds_ttl: z.signing.cds_ttl,
        cds_digests: crate::crypto::ds::parse_cds_digest_list(&z.signing.cds_digest_types)
            .with_context(|| format!("zone {name}: signing.cds_digest_types"))?,
    };
    validate_ingress_dnssec(&resolved, &format!("zone {name}"))?;
    Ok(resolved)
}

fn validate_ingress_dnssec(z: &ResolvedZone, ctx: &str) -> Result<()> {
    if !z.ingress_dnssec.is_unsign() {
        return Ok(());
    }
    if z.multi_signer.is_active() {
        bail!("{ctx}: ingress.dnssec=unsign is incompatible with multi_signer");
    }
    if z.offline_ksk.enabled {
        bail!("{ctx}: ingress.dnssec=unsign is incompatible with offline_ksk");
    }
    if z.zonemd.is_some() {
        bail!("{ctx}: ingress.dnssec=unsign is incompatible with signing.zonemd");
    }
    Ok(())
}

fn resolve_sign_alg_opts(
    signing: &SigningSection,
    ctx: &str,
) -> Result<crate::crypto::multi_alg::SignAlgOpts> {
    use crate::crypto::multi_alg::{parse_algorithm_list, SignAlgOpts, SignCoverage};
    let coverage = match signing
        .multi_alg_policy
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "all" | "rfc4035" => SignCoverage::All,
        "multi-alg-rules" | "multi_alg_rules" | "draft" => SignCoverage::MultiAlgRules,
        other => {
            bail!("{ctx}: unknown signing.multi_alg_policy {other:?} (want all|multi-alg-rules)")
        }
    };
    let mut opts = SignAlgOpts {
        coverage,
        rrsig_algorithms: None,
        ds_algorithms: None,
    };
    if !signing.rrsig_algorithms.trim().is_empty() {
        opts.rrsig_algorithms = Some(
            parse_algorithm_list(&signing.rrsig_algorithms)
                .with_context(|| format!("{ctx} signing.rrsig_algorithms"))?,
        );
        if opts.coverage == SignCoverage::All {
            opts.coverage = SignCoverage::MultiAlgRules;
        }
    }
    if !signing.ds_algorithms.trim().is_empty() {
        opts.ds_algorithms = Some(
            parse_algorithm_list(&signing.ds_algorithms)
                .with_context(|| format!("{ctx} signing.ds_algorithms"))?,
        );
    }
    Ok(opts)
}

fn resolve_offline_ksk(
    section: &OfflineKskSection,
    base: &Path,
    ctx: &str,
) -> Result<ResolvedOfflineKsk> {
    let skr_path = section.skr_path.as_ref().map(|p| abs(base, p.clone()));
    if section.enabled {
        // Soft check: path existence is validated at key reload / serve start.
        let _ = ctx;
    } else if skr_path.is_some() {
        // Path alone must not enable the mode.
    }
    Ok(ResolvedOfflineKsk {
        enabled: section.enabled,
        skr_path,
        warn_before_secs: section.warn_before_secs.unwrap_or(21 * 86400),
        min_coverage_secs: section.min_coverage_secs.unwrap_or(0),
    })
}

fn resolve_multi_signer(
    section: &MultiSignerSection,
    base: &Path,
    ctx: &str,
) -> Result<ResolvedMultiSigner> {
    let mut toml_peers = Vec::new();
    for (i, ent) in section.peer_dnskeys.iter().enumerate() {
        let peer = match (&ent.path, &ent.presentation) {
            (Some(path), None) => {
                let path = abs(base, path.clone());
                crate::crypto::peer_dnskey::PeerDnskey::from_key_file(
                    &path,
                    ent.provider.clone(),
                    crate::crypto::peer_dnskey::PeerDnskeyOrigin::Toml,
                )
                .with_context(|| format!("{ctx}: multi_signer.peer_dnskeys[{i}]"))?
            }
            (None, Some(pres)) => crate::crypto::peer_dnskey::PeerDnskey::from_rdata_presentation(
                pres,
                ent.provider.clone(),
                crate::crypto::peer_dnskey::PeerDnskeyOrigin::Toml,
            )
            .with_context(|| format!("{ctx}: multi_signer.peer_dnskeys[{i}]"))?,
            (Some(_), Some(_)) => {
                bail!("{ctx}: multi_signer.peer_dnskeys[{i}]: set path or presentation, not both")
            }
            (None, None) => {
                bail!("{ctx}: multi_signer.peer_dnskeys[{i}]: need path or presentation")
            }
        };
        toml_peers.push(peer);
    }
    if let Some(scope) = &section.cds_poll_scope {
        match scope.as_str() {
            "owned" | "off" => {}
            other => bail!("{ctx}: multi_signer.cds_poll_scope unknown value {other:?}"),
        }
    }
    let peer_nameservers: Vec<String> = section
        .peer_nameservers
        .iter()
        .map(|s| normalize_name(s))
        .collect();
    let mut toml_ns = Vec::new();
    for (i, ent) in section.local_ns.iter().enumerate() {
        let ns = crate::inline::peer_ns::PeerNs {
            name: ent.name.clone(),
            provider: ent
                .provider
                .clone()
                .unwrap_or_else(|| crate::inline::peer_ns::LOCAL_PROVIDER.into()),
            a: ent.a.clone(),
            aaaa: ent.aaaa.clone(),
            ttl: ent.ttl.unwrap_or(3600),
            origin: crate::inline::peer_ns::PeerNsOrigin::Toml,
        }
        .normalize()
        .with_context(|| format!("{ctx}: multi_signer.local_ns[{i}]"))?;
        toml_ns.push(ns);
    }
    for (i, ent) in section.peer_ns.iter().enumerate() {
        let provider = ent.provider.clone().ok_or_else(|| {
            anyhow::anyhow!("{ctx}: multi_signer.peer_ns[{i}]: provider label required")
        })?;
        let ns = crate::inline::peer_ns::PeerNs {
            name: ent.name.clone(),
            provider,
            a: ent.a.clone(),
            aaaa: ent.aaaa.clone(),
            ttl: ent.ttl.unwrap_or(3600),
            origin: crate::inline::peer_ns::PeerNsOrigin::Toml,
        }
        .normalize()
        .with_context(|| format!("{ctx}: multi_signer.peer_ns[{i}]"))?;
        toml_ns.push(ns);
    }
    // Legacy shorthand only participates when ns_merge is explicitly on
    // (or structured local_ns/peer_ns already imply merge). Otherwise
    // peer_nameservers stays forward-compat metadata and does not own apex NS.
    let structured_ns = !section.local_ns.is_empty() || !section.peer_ns.is_empty();
    let ns_merge = section.ns_merge || structured_ns;
    if ns_merge {
        for (i, host) in peer_nameservers.iter().enumerate() {
            let ns = crate::inline::peer_ns::PeerNs {
                name: host.clone(),
                provider: "peer".into(),
                a: Vec::new(),
                aaaa: Vec::new(),
                ttl: 3600,
                origin: crate::inline::peer_ns::PeerNsOrigin::Toml,
            }
            .normalize()
            .with_context(|| format!("{ctx}: multi_signer.peer_nameservers[{i}]"))?;
            toml_ns.push(ns);
        }
    }
    Ok(ResolvedMultiSigner {
        enabled: section.enabled || !toml_peers.is_empty() || ns_merge,
        ns_merge,
        peer_nameservers,
        cds_poll_scope: section.cds_poll_scope.clone(),
        toml_peers,
        toml_ns,
        step_timeout: section
            .step_timeout
            .unwrap_or(crate::inline::multi_signer_recipe::DEFAULT_STEP_TIMEOUT_SECS),
        peer_poll_timeout_ms: section.peer_poll_timeout_ms,
        csync_ttl: if section.csync_ttl == 0 {
            default_dnskey_ttl()
        } else {
            section.csync_ttl
        },
    })
}

fn resolve_rollover_section(
    sec: &RolloverSection,
    ctx: &str,
) -> Result<crate::crypto::rollover::RolloverStrategy> {
    use crate::crypto::rollover::{
        GatePoliciesPatch, GatePolicy, RollCheck, RolloverMethod, RolloverStrategy,
        RolloverStrategyPatch,
    };

    let preset = sec.strategy.as_deref().unwrap_or("manual");
    let mut strategy = RolloverStrategy::from_preset(preset)
        .with_context(|| format!("{ctx}: rollover.strategy"))?;

    let mut patch = RolloverStrategyPatch {
        preset: None,
        auto_advance: sec.auto_advance,
        timing: None,
        zsk_interval_secs: sec.zsk_interval_secs,
        ksk_interval_secs: sec.ksk_interval_secs,
        method_zsk: None,
        method_ksk: None,
        gates: None,
        checks: None,
        resign_percent: sec.resign_percent,
        purge_deleted_keys: sec.purge_deleted_keys,
        history_max: sec.history_max,
        mint_policy: None,
        min_spare_zsk: sec.min_spare_zsk,
        min_spare_ksk: sec.min_spare_ksk,
    };
    if let Some(ref m) = sec.mint_policy {
        patch.mint_policy = Some(crate::crypto::rollover::MintPolicy::parse(m).ok_or_else(
            || {
                anyhow::anyhow!(
                    "{ctx}: unknown rollover.mint_policy={m} \
                     (always_mint|prefer_spare|require_spare)"
                )
            },
        )?);
    }

    if let Some(ref m) = sec.method_zsk {
        patch.method_zsk = Some(
            RolloverMethod::parse(m)
                .ok_or_else(|| anyhow::anyhow!("{ctx}: unknown rollover.method_zsk={m}"))?,
        );
    }
    if let Some(ref m) = sec.method_ksk {
        patch.method_ksk = Some(
            RolloverMethod::parse(m)
                .ok_or_else(|| anyhow::anyhow!("{ctx}: unknown rollover.method_ksk={m}"))?,
        );
    }
    if let Some(ref t) = sec.timing {
        let mut base = strategy.timing.clone().unwrap_or_default();
        if let Some(v) = t.ttl_dnskey {
            base.ttl_dnskey = v;
        }
        if let Some(v) = t.ttl_ds {
            base.ttl_ds = v;
        }
        if let Some(v) = t.ttl_data {
            base.ttl_data = v;
        }
        if let Some(v) = t.signature_validity {
            base.signature_validity = v;
        }
        if let Some(v) = t.propagation_delay {
            base.propagation_delay = v;
        }
        if let Some(v) = t.publish_safety {
            base.publish_safety = v;
        }
        if let Some(v) = t.retire_safety {
            base.retire_safety = v;
        }
        if let Some(v) = t.parent_registration_delay {
            base.parent_registration_delay = v;
        }
        patch.timing = Some(base);
    }
    if let Some(ref g) = sec.gates {
        let parse_gate = |label: &str, v: &Option<String>| -> Result<Option<GatePolicy>> {
            match v {
                None => Ok(None),
                Some(s) => GatePolicy::parse(s)
                    .map(Some)
                    .ok_or_else(|| anyhow::anyhow!("{ctx}: rollover.gates.{label}={s}")),
            }
        };
        patch.gates = Some(GatePoliciesPatch {
            start: parse_gate("start", &g.start)?,
            propagation: parse_gate("propagation", &g.propagation)?,
            resign: parse_gate("resign", &g.resign)?,
            parent_ds: parse_gate("parent_ds", &g.parent_ds)?,
            parent_ds_remove: parse_gate("parent_ds_remove", &g.parent_ds_remove)?,
            trust_anchor: parse_gate("trust_anchor", &g.trust_anchor)?,
            remove_old: parse_gate("remove_old", &g.remove_old)?,
            skr: parse_gate("skr", &g.skr)?,
        });
    }
    if let Some(ref checks) = sec.checks {
        let mut out = Vec::new();
        for c in checks {
            out.push(
                RollCheck::parse(c)
                    .ok_or_else(|| anyhow::anyhow!("{ctx}: unknown rollover.checks entry {c}"))?,
            );
        }
        patch.checks = Some(out);
    }

    let has_patch = patch.auto_advance.is_some()
        || patch.timing.is_some()
        || patch.zsk_interval_secs.is_some()
        || patch.ksk_interval_secs.is_some()
        || patch.method_zsk.is_some()
        || patch.method_ksk.is_some()
        || patch.gates.is_some()
        || patch.checks.is_some()
        || patch.resign_percent.is_some()
        || patch.purge_deleted_keys.is_some()
        || patch.history_max.is_some()
        || patch.mint_policy.is_some()
        || patch.min_spare_zsk.is_some()
        || patch.min_spare_ksk.is_some();
    patch
        .validate_methods()
        .with_context(|| format!("{ctx}: rollover"))?;
    if has_patch {
        strategy.merge_patch(&patch);
        // Keep the preset name when only intervals/timing were overlaid on a named preset.
        if sec.strategy.is_some() {
            strategy.preset = sec.strategy.clone();
        }
    }
    Ok(strategy)
}

fn resolve_apex_txt(
    sections: &[ApexTxtSection],
    ctx: &str,
) -> Result<Vec<crate::apex_txt::ApexTxtRule>> {
    let mut out = Vec::with_capacity(sections.len());
    for (i, s) in sections.iter().enumerate() {
        out.push(
            crate::apex_txt::ApexTxtRule::new(&s.match_pat, &s.template, s.ttl)
                .with_context(|| format!("{ctx} apex_txt[{i}]"))?,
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

fn resolve_mtl_batch(s: &SigningSection, ctx: &str) -> Result<usize> {
    ensure!(s.mtl_batch >= 1, "{ctx}: signing.mtl_batch must be >= 1");
    Ok(s.mtl_batch)
}

fn resolve_serial_policy(
    s: &SigningSection,
    ctx: &str,
    publish_mode: PublishMode,
) -> Result<crate::serial::SerialPolicy> {
    let policy = crate::serial::SerialPolicy::parse_config(&s.serial_policy).ok_or_else(|| {
        anyhow::anyhow!(
            "{ctx}: unknown signing.serial_policy {:?} (want keep|increment|unixtime|yyyymmdd)",
            s.serial_policy
        )
    })?;
    if policy == crate::serial::SerialPolicy::Unixtime && publish_mode == PublishMode::Stream {
        eprintln!(
            "warning: {ctx}: signing.serial_policy=unixtime with publish_mode=stream can \
             advance the SOA ahead of wall clock under bursts (last+1 fallback); highly \
             recommend publish_mode=periodic with a short publish_interval (e.g. 1s)"
        );
    }
    Ok(policy)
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
) -> Result<(
    Option<crate::cli::ZonemdHash>,
    crate::cli::ZonemdScheme,
    Option<u32>,
)> {
    let hash = parse_zonemd_hash(&s.zonemd).with_context(|| format!("{ctx} signing.zonemd"))?;
    let scheme = parse_zonemd_scheme(&s.zonemd_scheme)
        .with_context(|| format!("{ctx} signing.zonemd_scheme"))?;
    if hash.is_some() && mode != PublishMode::Periodic && scheme == crate::cli::ZonemdScheme::Simple
    {
        bail!(
            "{ctx}: signing.zonemd with scheme=simple requires publish_mode=periodic \
             (SIMPLE ZONEMD is computed only at coalesced publish time; use \
             zonemd_scheme=merkle3 for stream mode)"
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
    if !s.zonemd_scheme.trim().is_empty() && hash.is_none() {
        bail!("{ctx}: signing.zonemd_scheme set without signing.zonemd");
    }
    Ok((hash, scheme, ttl))
}

fn parse_zonemd_hash(s: &str) -> Result<Option<crate::cli::ZonemdHash>> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "none" | "off" | "false" => Ok(None),
        "sha384" => Ok(Some(crate::cli::ZonemdHash::Sha384)),
        "sha512" => Ok(Some(crate::cli::ZonemdHash::Sha512)),
        other => bail!("unknown zonemd {other} (want sha384|sha512)"),
    }
}

fn parse_zonemd_scheme(s: &str) -> Result<crate::cli::ZonemdScheme> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "simple" => Ok(crate::cli::ZonemdScheme::Simple),
        "merkle3" | "merkle" => Ok(crate::cli::ZonemdScheme::Merkle3),
        other => bail!("unknown zonemd_scheme {other} (want simple|merkle3)"),
    }
}

fn resolve_template(
    t: &TemplateSection,
    daemon_resign_interval: u64,
    base: &Path,
) -> Result<ResolvedTemplate> {
    let name = t.name.trim();
    let denial = parse_denial(&t.denial.mode, name)?;
    let resign = resolve_resign_fields(&t.signing, name, daemon_resign_interval)?;
    let (publish_mode, publish_interval_secs) = resolve_publish_fields(&t.signing, name)?;
    let serial_policy = resolve_serial_policy(&t.signing, name, publish_mode)?;
    let (zonemd, zonemd_scheme, zonemd_ttl) =
        resolve_zonemd_fields(&t.signing, name, publish_mode)?;
    let (allow_update, allow_notify, allow_transfer_base) =
        resolve_zone_acls(&t.acl, &format!("template {name}"))?;
    let listen_tsig_names: Vec<String> = t.listen.tsig.iter().map(|s| normalize_name(s)).collect();
    let transfer_tls_names: Vec<String> = t
        .listen
        .transfer_tls_names
        .iter()
        .map(|s| normalize_name(s))
        .collect();
    let transfer_auth = parse_transfer_auth(&t.listen, &format!("template {name}"))?;
    let allow_transfer =
        enrich_transfer_acl(allow_transfer_base, &listen_tsig_names, &transfer_tls_names);
    Ok(ResolvedTemplate {
        name: name.to_string(),
        denial,
        nsec3_iterations: t.denial.iterations,
        nsec3_salt: t.denial.salt.clone(),
        nsec_ttl: if t.denial.ttl == 0 {
            default_nsec_ttl()
        } else {
            t.denial.ttl
        },
        journal: t.signing.journal.max(1),
        inception_offset_secs: resign.inception_offset_secs,
        expiration_offset_secs: resign.expiration_offset_secs,
        resign_window_secs: resign.window_secs,
        resign_interval_secs: resign.interval_secs,
        resign_examine_budget: resign.examine_budget,
        resign_limit: resign.resign_limit,
        resign_enabled: resign.enabled,
        mtl_batch: resolve_mtl_batch(&t.signing, &format!("template {name}"))?,
        publish_mode,
        publish_interval_secs,
        serial_policy,
        zonemd,
        zonemd_scheme,
        zonemd_ttl,
        listen_tsig_names,
        tsig_required: t.listen.tsig_required,
        transfer_auth,
        transfer_tls_names,
        allow_transfer,
        upstreams: upstreams_from_ingress(&t.ingress, base),
        refresh_secs: t.ingress.refresh_secs,
        ingress_dnssec: resolve_ingress_dnssec(&t.ingress, &format!("template {name}"))?,
        notify_peers: notify_peers_from_egress(&t.egress),
        notify_opts: notify_opts_from_egress(&t.egress, base, &format!("template {name}"))?,
        ddns: t.egress.ddns.clone(),
        notify_tsig: t.egress.notify_tsig.as_ref().map(|s| normalize_name(s)),
        ddns_tsig: t.egress.ddns_tsig.as_ref().map(|s| normalize_name(s)),
        allow_update,
        allow_notify,
        allow_update_sig0: t
            .acl
            .allow_update_sig0
            .iter()
            .map(|s| normalize_name(s))
            .collect(),
        transfer_sig0_keys: t
            .listen
            .transfer_sig0_keys
            .iter()
            .map(|s| normalize_name(s))
            .collect(),
        allow_gss_principals: t.acl.allow_gss_principals.clone(),
        apex_txt: resolve_apex_txt(&t.apex_txt, &format!("template {name}"))?,
        provide_zoneversion: t.provide_zoneversion,
        provide_backend_version: t.provide_backend_version,
        backend_version_rr: t.backend_version_rr,
        rollover_strategy: resolve_rollover_section(&t.rollover, &format!("template {name}"))?,
        sign_alg: resolve_sign_alg_opts(&t.signing, &format!("template {name}"))?,
        jitter: t.signing.jitter,
        dnskey_ttl: if t.signing.dnskey_ttl == 0 {
            default_dnskey_ttl()
        } else {
            t.signing.dnskey_ttl
        },
        cds_ttl: t.signing.cds_ttl,
        cds_digests: crate::crypto::ds::parse_cds_digest_list(&t.signing.cds_digest_types)
            .with_context(|| format!("template {name}: signing.cds_digest_types"))?,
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
        keys: ZoneKeysSection::default(),
        bootstrap: c.bootstrap.clone(),
        rebootstrap: c.rebootstrap,
        denial: DenialSection {
            mode: c.denial.mode.clone(),
            iterations: c.denial.iterations,
            salt: c.denial.salt.clone(),
            ttl: c.denial.ttl,
        },
        signing: SigningSection {
            journal: c.signing.journal,
            inception: c.signing.inception.clone(),
            expiration: c.signing.expiration.clone(),
            refresh: c.signing.refresh.clone(),
            resign_interval_secs: c.signing.resign_interval_secs,
            budget: c.signing.budget,
            resign_limit: c.signing.resign_limit,
            mtl_batch: c.signing.mtl_batch,
            resign: c.signing.resign,
            publish_mode: c.signing.publish_mode.clone(),
            publish_interval: c.signing.publish_interval.clone(),
            serial_policy: c.signing.serial_policy.clone(),
            zonemd: c.signing.zonemd.clone(),
            zonemd_scheme: c.signing.zonemd_scheme.clone(),
            zonemd_ttl: c.signing.zonemd_ttl.clone(),
            multi_alg_policy: c.signing.multi_alg_policy.clone(),
            rrsig_algorithms: c.signing.rrsig_algorithms.clone(),
            ds_algorithms: c.signing.ds_algorithms.clone(),
            jitter: c.signing.jitter,
            dnskey_ttl: c.signing.dnskey_ttl,
            cds_ttl: c.signing.cds_ttl,
            cds_digest_types: c.signing.cds_digest_types.clone(),
        },
        listen: ZoneListenSection {
            tsig: c.listen.tsig.clone(),
            tsig_required: c.listen.tsig_required,
            transfer_auth: c.listen.transfer_auth.clone(),
            transfer_tls_names: c.listen.transfer_tls_names.clone(),
            transfer_sig0_keys: c.listen.transfer_sig0_keys.clone(),
        },
        ingress: IngressSection {
            upstream: c.ingress.upstream.clone(),
            upstream_tsig: c.ingress.upstream_tsig.clone(),
            upstream_sig0_key: c.ingress.upstream_sig0_key.clone(),
            upstream_gss: c.ingress.upstream_gss,
            refresh_secs: c.ingress.refresh_secs,
            dnssec: c.ingress.dnssec.clone(),
            upstream_tls: c.ingress.upstream_tls,
            upstream_tls_server_name: c.ingress.upstream_tls_server_name.clone(),
            upstream_tls_ca: c.ingress.upstream_tls_ca.clone(),
            upstream_tls_insecure: c.ingress.upstream_tls_insecure,
            upstream_tls_cert: c.ingress.upstream_tls_cert.clone(),
            upstream_tls_key: c.ingress.upstream_tls_key.clone(),
        },
        egress: EgressSection {
            notify: c.egress.notify.clone(),
            ddns: c.egress.ddns.clone(),
            notify_tsig: c.egress.notify_tsig.clone(),
            ddns_tsig: c.egress.ddns_tsig.clone(),
            notify_transport: c.egress.notify_transport.clone(),
            notify_wait_ack: c.egress.notify_wait_ack,
            notify_tls: c.egress.notify_tls,
            notify_tls_server_name: c.egress.notify_tls_server_name.clone(),
            notify_tls_ca: c.egress.notify_tls_ca.clone(),
            notify_tls_insecure: c.egress.notify_tls_insecure,
            notify_tls_cert: c.egress.notify_tls_cert.clone(),
            notify_tls_key: c.egress.notify_tls_key.clone(),
            notify_gss: c.egress.notify_gss,
        },
        acl: c.acl.clone(),
        hooks: c.hooks.clone(),
        review: c.review.clone(),
        parent_ds: c.parent_ds.clone(),
        dnskey_evidence: c.dnskey_evidence.clone(),
        dsync: c.dsync.clone(),
        apex_txt: Vec::new(),
        provide_zoneversion: true,
        provide_backend_version: false,
        backend_version_rr: true,
        rollover: RolloverSection::default(),
        multi_signer: MultiSignerSection::default(),
        offline_ksk: OfflineKskSection::default(),
        signals: crate::inline::signals::SignalsConfig::default(),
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
        "nsec3optout" | "nsec3-optout" | "nsec3-opt-out" => Ok(DenialMode::Nsec3OptOut),
        other => bail!("{ctx}: unknown denial mode {other}"),
    }
}

fn resolve_daemon_quic(
    section: Option<DaemonQuicSection>,
    tls: Option<&ResolvedTls>,
) -> Result<Option<ResolvedQuic>> {
    let Some(section) = section else {
        return Ok(None);
    };
    if section.listen.trim().is_empty() {
        return Ok(None);
    }
    let tls = tls.context(
        "daemon.quic requires [daemon.tls] certificate material (cert_file/key_file or pem_file)",
    )?;
    // Validate DoQ ALPN / TLS 1.3 config loads with the shared material.
    crate::inline::tls::build_quic_server_config(&tls.material, &tls.server_opts)
        .context("daemon.quic: failed to build QUIC TLS config from daemon.tls material")?;
    Ok(Some(ResolvedQuic {
        listen: section.listen,
        material: tls.material.clone(),
        server_opts: tls.server_opts.clone(),
    }))
}

fn resolve_daemon_tls(
    section: Option<DaemonTlsSection>,
    data_root: Option<&PathBuf>,
    base: &Path,
) -> Result<Option<ResolvedTls>> {
    let Some(section) = section else {
        return Ok(None);
    };
    if section.listen.trim().is_empty() {
        return Ok(None);
    }
    let cert_file = section.cert_file.map(|p| abs(base, p));
    let key_file = section.key_file.map(|p| abs(base, p));
    let pem_file = section.pem_file.map(|p| abs(base, p));
    let material = crate::inline::tls::material_from_paths(cert_file, key_file, pem_file)
        .context("daemon.tls")?;

    let client_auth = match &section.client_auth {
        None => crate::inline::tls::ClientAuthMode::None,
        Some(s) => {
            crate::inline::tls::ClientAuthMode::parse(s).context("daemon.tls.client_auth")?
        }
    };
    let client_ca_file = section.client_ca_file.map(|p| abs(base, p));
    if client_auth != crate::inline::tls::ClientAuthMode::None && client_ca_file.is_none() {
        bail!("daemon.tls.client_ca_file required when client_auth is set");
    }
    let server_opts = crate::inline::tls::ServerTlsOpts {
        client_auth,
        client_ca_file,
    };

    let acme = match section.acme {
        Some(a) if a.enabled => {
            let domain = a
                .domain
                .filter(|s| !s.trim().is_empty())
                .context("daemon.tls.acme.domain required when enabled")?;
            let (cert_file, key_file) = crate::inline::acme::require_separate_material(&material)?;
            let storage_dir = match a.storage_dir {
                Some(p) if !p.as_os_str().is_empty() => abs(base, p),
                _ => match data_root {
                    Some(root) => abs(base, root.join("tls/acme")),
                    None => abs(base, PathBuf::from("tls/acme")),
                },
            };
            Some(crate::inline::acme::AcmeConfig {
                domain,
                email: a.email.filter(|s| !s.trim().is_empty()),
                directory: if a.directory.trim().is_empty() {
                    default_acme_directory()
                } else {
                    a.directory
                },
                listen: if a.listen.trim().is_empty() {
                    default_acme_listen()
                } else {
                    a.listen
                },
                storage_dir,
                cert_file,
                key_file,
            })
        }
        _ => None,
    };

    // When ACME is enabled and certs are not yet present, skip readability check
    // (ACME will issue before/at start). Otherwise require loadable material.
    if acme.is_none()
        || matches!(
            &material,
            crate::inline::tls::TlsMaterial::Separate {
                cert_file,
                key_file
            } if cert_file.is_file() && key_file.is_file()
        )
    {
        crate::inline::tls::build_server_config(&material, &server_opts)
            .context("daemon.tls: failed to load certificate material")?;
    }

    Ok(Some(ResolvedTls {
        listen: section.listen,
        material,
        server_opts,
        acme,
    }))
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
        if let Some(p) = s.tls_client_cert.take() {
            s.tls_client_cert = Some(abs(base, p));
        }
        if let Some(p) = s.tls_client_key.take() {
            s.tls_client_key = Some(abs(base, p));
        }
    }
    for s in &mut cfg.tpm {
        if let Some(p) = s.pin_file.take() {
            s.pin_file = Some(abs(base, p));
        }
    }
    if cfg.pkcs11.is_empty() && cfg.kmip.is_empty() && cfg.tpm.is_empty() {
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
        let nsec3 = if self.denial.is_nsec3() {
            let salt = if self.nsec3_salt.is_empty() || self.nsec3_salt == "-" {
                Vec::new()
            } else {
                hex::decode(&self.nsec3_salt).context("nsec3 salt")?
            };
            Some(crate::denial::nsec3::Nsec3Params {
                hash_alg: 1,
                flags: if self.denial.opt_out() { 1 } else { 0 },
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
            nsec_ttl: if self.nsec_ttl == 0 {
                default_nsec_ttl()
            } else {
                self.nsec_ttl
            },
            inception: (now + self.inception_offset_secs) as u32,
            expiration: (now + self.expiration_offset_secs) as u32,
            sign_alg: self.sign_alg.clone(),
            jitter: self.jitter,
            dnskey_ttl: if self.dnskey_ttl == 0 {
                3600
            } else {
                self.dnskey_ttl
            },
            cds_ttl: self.cds_ttl,
            cds_digests: self.cds_digests.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn hostname_targets_are_accepted_with_warning() {
        use crate::inline::dns_target::{
            clear_test_lookup, install_test_lookup, set_test_clock_ms, test_lock, HostLookup,
            LookupAnswer, LookupFail,
        };
        use std::sync::Arc;

        struct OnceLookup;
        impl HostLookup for OnceLookup {
            fn lookup_a_aaaa(&self, _host: &str) -> Result<LookupAnswer, LookupFail> {
                Ok(LookupAnswer {
                    addrs: vec!["192.0.2.53".parse().unwrap()],
                    ttl_secs: 60,
                })
            }
        }

        let _g = test_lock();
        set_test_clock_ms(1);
        install_test_lookup(Arc::new(OnceLookup));
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "dGVzdHNlY3JldHRlc3RzZWNyZXQ=").unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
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
upstream = "primary.example.net:53"
upstream_tsig = "xfer.example.com."
[zones.egress]
notify = ["notify.example.net:53"]
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let cfg = load_file(&cfg_path).expect("hostname targets must not refuse start");
        clear_test_lookup();
        assert_eq!(
            cfg.hostname_target_dnssec,
            crate::inline::dns_target::HostnameTargetDnssec::Off
        );
        assert_eq!(cfg.zones[0].upstreams[0].addr, "primary.example.net:53");
        assert_eq!(cfg.zones[0].notify_peers[0].addr, "notify.example.net:53");
        assert!(crate::inline::dns_target::spec_is_hostname(
            "primary.example.net:53",
            53
        ));
        assert!(!crate::inline::dns_target::spec_is_hostname(
            "192.0.2.53:53",
            53
        ));
    }

    #[test]
    fn parse_minimal_config() {
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "dGVzdHNlY3JldHRlc3RzZWNyZXQ=").unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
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
        assert_eq!(
            r.zones[0].serial_policy,
            crate::serial::SerialPolicy::Increment
        );
        assert_eq!(r.transfer_sample_cap, 3600);
    }

    fn write_zone_cfg(dir: &TempDir, extra: &str) -> std::path::PathBuf {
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
{extra}
"#
            ),
        )
        .unwrap();
        cfg_path
    }

    #[test]
    fn kek_tpm_requires_database_backend() {
        let dir = TempDir::new().unwrap();
        let cfg_path = write_zone_cfg(
            &dir,
            r#"
[zones.keys]
kek_tpm = "keys.kek.tpm"
"#,
        );
        let err = load_file(&cfg_path).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("keys.backend=database"), "{msg}");
    }

    #[test]
    fn kek_tpm_and_kek_file_are_exclusive() {
        let dir = TempDir::new().unwrap();
        let cfg_path = write_zone_cfg(
            &dir,
            r#"
[paths]
data_root = "data"
[zones.keys]
backend = "database"
kek_file = "keys.kek"
kek_tpm = "keys.kek.tpm"
"#,
        );
        let err = load_file(&cfg_path).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("kek_file or keys.kek_tpm"), "{msg}");
    }

    #[test]
    fn kek_tpm_requires_hsm_tpm() {
        let dir = TempDir::new().unwrap();
        let cfg_path = write_zone_cfg(
            &dir,
            r#"
[paths]
data_root = "data"
[zones.keys]
backend = "database"
kek_tpm = "keys.kek.tpm"
"#,
        );
        let err = load_file(&cfg_path).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("[[hsm.tpm]]"), "{msg}");
    }

    #[test]
    fn control_listen_loopback_auto_mints_token_file() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
listen = "127.0.0.1:5353"
control_listen = "127.0.0.1:9101"
[paths]
data_root = "data"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert!(!r.control_token.is_empty());
        assert!(r.control_token_auto_minted);
        let path = r.control_token_path.expect("token path");
        assert!(path.ends_with("control/break-glass.token"));
        assert!(path.is_file());
        let again = load_file(&cfg_path).unwrap();
        assert!(!again.control_token_auto_minted);
        assert_eq!(again.control_token, r.control_token);
    }

    #[test]
    fn control_listen_non_loopback_without_token_fails() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
listen = "127.0.0.1:5353"
control_listen = "0.0.0.0:9101"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let err = load_file(&cfg_path).unwrap_err();
        assert!(err.to_string().contains("control token is empty"), "{err}");
    }

    #[test]
    fn parse_serial_policy_and_short_periodic() {
        let dir = TempDir::new().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, "dGVzdHNlY3JldHRlc3RzZWNyZXQ=").unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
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
[zones.signing]
publish_mode = "periodic"
publish_interval = "1s"
serial_policy = "unixtime"
[zones.ingress]
upstream = "192.0.2.53:53"
upstream_tsig = "xfer.example.com."
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].publish_mode, PublishMode::Periodic);
        assert_eq!(r.zones[0].publish_interval_secs, 1);
        assert_eq!(
            r.zones[0].serial_policy,
            crate::serial::SerialPolicy::Unixtime
        );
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"##,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].apex_txt.len(), 1);
        assert_eq!(r.zones[0].apex_txt[0].render(99), "#Unsigned_Serial: 99");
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
    fn resolve_lab_fast_rollover_section() {
        let sec = RolloverSection {
            strategy: Some("lab_fast".into()),
            zsk_interval_secs: Some(10),
            ksk_interval_secs: Some(30),
            method_zsk: Some("zsk_pre_publication".into()),
            method_ksk: Some("ksk_double_ds".into()),
            mint_policy: Some("require_spare".into()),
            min_spare_zsk: Some(3),
            ..Default::default()
        };
        let s = resolve_rollover_section(&sec, "test").unwrap();
        assert!(s.auto_advance);
        assert_eq!(s.zsk_interval_secs, Some(10));
        assert_eq!(
            s.mint_policy,
            crate::crypto::rollover::MintPolicy::RequireSpare
        );
        assert_eq!(s.min_spare_zsk, 3);
        assert_eq!(s.ksk_interval_secs, Some(30));
        assert_eq!(s.preset.as_deref(), Some("lab_fast"));
        assert_eq!(s.history_max, 10);
    }

    #[test]
    fn resolve_rollover_history_max() {
        let sec = RolloverSection {
            strategy: Some("manual".into()),
            history_max: Some(3),
            ..Default::default()
        };
        let s = resolve_rollover_section(&sec, "test").unwrap();
        assert_eq!(s.history_max, 3);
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        assert!(load_file(&cfg_path).is_err());
    }

    #[test]
    fn reject_stream_with_simple_zonemd() {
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
    fn notify_tls_rejects_udp_transport() {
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
[zones.egress]
notify = ["192.0.2.54:53"]
notify_transport = "udp"
notify_tls = true
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let err = load_file(&cfg_path).unwrap_err().to_string();
        assert!(
            err.contains("notify_tls") && err.contains("tcp"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn review_tls_requires_daemon_tls() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
review_listen = "127.0.0.1:4541"
review_tls = true
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let err = load_file(&cfg_path).unwrap_err().to_string();
        assert!(
            err.contains("review_tls") && err.contains("daemon.tls"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn allow_stream_with_merkle3_zonemd() {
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
zonemd_scheme = "merkle3"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].zonemd, Some(crate::cli::ZonemdHash::Sha384));
        assert_eq!(r.zones[0].zonemd_scheme, crate::cli::ZonemdScheme::Merkle3);
        assert_eq!(r.zones[0].publish_mode, PublishMode::Stream);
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.memory_limit, Some(512 * 1024 * 1024));
    }

    #[test]
    fn parse_mtl_batch_default_and_override() {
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].mtl_batch, 512);

        fs::write(
            &cfg_path,
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.signing]
mtl_batch = 64
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].mtl_batch, 64);
    }

    #[test]
    fn parse_mtl_batch_zero_refused() {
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
mtl_batch = 0
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let err = load_file(&cfg_path).unwrap_err().to_string();
        assert!(err.contains("mtl_batch"), "unexpected error: {err}");
    }

    #[test]
    fn parse_operator_tunables_defaults_and_override() {
        let raw: FileConfig = toml::from_str(
            r#"
version = 1
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
"#,
        )
        .unwrap();
        assert_eq!(raw.daemon.edns_udp_size, 1232);
        assert_eq!(raw.daemon.udp_recv_bytes, 4096);
        assert_eq!(raw.daemon.axfr_msg_max, 12_000);
        assert_eq!(raw.daemon.transfer_history_cap, 512);
        assert_eq!(raw.daemon.transfer_history_per_zone, 8);
        assert_eq!(raw.daemon.transfer_stall_secs, 10);
        assert_eq!(raw.daemon.xfr_connect_timeout_secs, 30);
        assert_eq!(raw.daemon.tsig_fudge_secs, 300);

        let raw: FileConfig = toml::from_str(
            r#"
version = 1
[daemon]
edns_udp_size = 1400
udp_recv_bytes = 8192
axfr_msg_max = 16000
transfer_history_cap = 64
transfer_history_per_zone = 4
transfer_stall_secs = 20
xfr_connect_timeout_secs = 15
tsig_fudge_secs = 120
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.signing]
jitter = 30
dnskey_ttl = 300
cds_ttl = 60
[zones.signals]
ttl = 120
"#,
        )
        .unwrap();
        assert_eq!(raw.daemon.edns_udp_size, 1400);
        assert_eq!(raw.daemon.udp_recv_bytes, 8192);
        assert_eq!(raw.daemon.axfr_msg_max, 16_000);
        assert_eq!(raw.daemon.transfer_history_cap, 64);
        assert_eq!(raw.daemon.transfer_history_per_zone, 4);
        assert_eq!(raw.daemon.transfer_stall_secs, 20);
        assert_eq!(raw.daemon.xfr_connect_timeout_secs, 15);
        assert_eq!(raw.daemon.tsig_fudge_secs, 120);
        assert_eq!(raw.zones[0].signing.jitter, 30);
        assert_eq!(raw.zones[0].signing.dnskey_ttl, 300);
        assert_eq!(raw.zones[0].signing.cds_ttl, 60);
        assert_eq!(raw.zones[0].signals.ttl, 120);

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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[zones.signing]
jitter = 30
dnskey_ttl = 300
cds_ttl = 60
[zones.signals]
ttl = 120
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones[0].jitter, 30);
        assert_eq!(r.zones[0].dnskey_ttl, 300);
        assert_eq!(r.zones[0].cds_ttl, 60);
        assert_eq!(r.zones[0].signals.ttl, 120);
    }

    #[test]
    fn parse_transfer_sample_cap_override() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
transfer_sample_cap = 120
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.transfer_sample_cap, 120);
    }

    #[test]
    fn parse_transfer_sample_cap_zero_refused() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
transfer_sample_cap = 0
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let err = load_file(&cfg_path).unwrap_err().to_string();
        assert!(
            err.contains("transfer_sample_cap"),
            "unexpected error: {err}"
        );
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
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[zones]]
name = "b.example."
enabled = true
[zones.denial]
mode = "nsec3"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[templates]]
name = "unsigned-sec"
[templates.denial]
mode = "nsec"
[templates.ingress]
upstream = "192.0.2.53:53"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "cat-a.example."
template = "signed-sec"
key_dir = "keys/cat-a"
bootstrap = "cat-a.zone"
[catalogs.groups]
"unsigned" = "unsigned-sec"
[catalogs.ingress]
upstream = "192.0.2.1:53"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "cat-b.example."
template = "unsigned-sec"
key_dir = "keys/cat-b"
bootstrap = "cat-b.zone"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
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
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "catalog.example."
template = "sec"
[catalogs.xfr_properties]
enabled = true
allow_override = false
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                secret.display()
            ),
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert!(r.catalogs[0].xfr_properties);
        assert!(!r.catalogs[0].allow_xfr_override);
    }

    #[test]
    fn parent_ds_evidence_requires_servers_or_bootstrap() {
        let dir = TempDir::new().unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(
            &zone,
            "$ORIGIN example.com.\n@ 60 IN SOA ns. host. 1 1 1 1 1\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "{}"
[[zones]]
name = "example.com."
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.parent_ds]
require_parent_evidence = true
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                dir.path().display()
            ),
        )
        .unwrap();
        let err = format!("{:#}", load_file(&cfg_path).unwrap_err());
        assert!(
            err.contains("servers or bootstrap"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn parent_ds_auto_ack_loads_and_needs_servers() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("example.com.zone"),
            "$ORIGIN example.com.\n@ 60 IN SOA ns. host. 1 1 1 1 1\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        let write = |section: &str| {
            fs::write(
                &cfg_path,
                format!(
                    r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "{}"
[[zones]]
name = "example.com."
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.parent_ds]
{section}
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                    dir.path().display()
                ),
            )
            .unwrap();
        };
        write("auto_ack = true");
        let err = format!("{:#}", load_file(&cfg_path).unwrap_err());
        assert!(
            err.contains("servers or bootstrap"),
            "unexpected err: {err}"
        );

        write("auto_ack = true\nauto_ack_interval_secs = 0\nservers = [\"127.0.0.1:53\"]");
        let cfg = load_file(&cfg_path).unwrap();
        let pd = cfg.zones[0].parent_ds.as_ref().expect("parent_ds enabled");
        assert!(pd.auto_ack);
        assert_eq!(pd.auto_ack_interval_secs, 1);
    }

    #[test]
    fn parent_ds_not_bogus_requires_resolvers() {
        let dir = TempDir::new().unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(
            &zone,
            "$ORIGIN example.com.\n@ 60 IN SOA ns. host. 1 1 1 1 1\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "{}"
[[zones]]
name = "example.com."
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.parent_ds]
servers = ["192.0.2.53:53"]
validation = "not_bogus"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                dir.path().display()
            ),
        )
        .unwrap();
        let err = format!("{:#}", load_file(&cfg_path).unwrap_err());
        assert!(err.contains("requires resolvers"), "unexpected err: {err}");
    }

    #[test]
    fn parent_ds_full_section_loads() {
        use crate::inline::parent_ds::ParentDsValidation;
        let dir = TempDir::new().unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(
            &zone,
            "$ORIGIN example.com.\n@ 60 IN SOA ns. host. 1 1 1 1 1\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "{}"
[[zones]]
name = "example.com."
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.parent_ds]
servers = ["192.0.2.53:53"]
bootstrap = ["192.0.2.1:53"]
parent_zone = "com."
require_parent_evidence = true
require_aa = false
validation = "not_bogus"
resolvers = ["192.0.2.53:53"]
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                dir.path().display()
            ),
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        let p = r.zones[0].parent_ds.as_ref().unwrap();
        assert!(p.require_parent_evidence);
        assert!(!p.require_aa);
        assert_eq!(p.validation, ParentDsValidation::NotBogus);
        assert_eq!(p.resolvers, vec!["192.0.2.53:53".to_string()]);
        assert_eq!(p.parent_zone.as_deref(), Some("com."));
    }

    #[test]
    fn dsync_section_loads() {
        let dir = TempDir::new().unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(
            &zone,
            "$ORIGIN example.com.\n@ 60 IN SOA ns. host. 1 1 1 1 1\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "{}"
[[zones]]
name = "example.com."
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.dsync]
notify = true
parent_zone = "com."
resolvers = ["192.0.2.53:53"]
endpoints = ["203.0.113.9:5359"]
delay_ms = 100
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                dir.path().display()
            ),
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        let d = r.zones[0].dsync.as_ref().unwrap();
        assert!(d.notify);
        assert_eq!(d.parent_zone.as_deref(), Some("com."));
        assert_eq!(d.resolvers, vec!["192.0.2.53:53".to_string()]);
        assert_eq!(d.endpoints, vec!["203.0.113.9:5359".to_string()]);
        assert_eq!(d.delay_ms, 100);
    }

    #[test]
    fn dsync_notify_requires_resolvers_or_endpoints() {
        let dir = TempDir::new().unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(
            &zone,
            "$ORIGIN example.com.\n@ 60 IN SOA ns. host. 1 1 1 1 1\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[paths]
keys_root = "keys"
zones_root = "{}"
[[zones]]
name = "example.com."
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.dsync]
notify = true
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                dir.path().display()
            ),
        )
        .unwrap();
        let err = format!("{:#}", load_file(&cfg_path).unwrap_err());
        assert!(
            err.contains("resolvers or endpoints"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn dnskey_evidence_defaults_require_on() {
        let dir = TempDir::new().unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(
            &zone,
            "example.com. 3600 SOA ns.example.com. a.example.com. 1 2 3 4 5\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[daemon]
listen = "127.0.0.1:5353"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "{}"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                zone.display()
            ),
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        let d = &r.zones[0].dnskey_evidence;
        assert!(d.require_dnskey_evidence);
        assert!(d.servers.is_empty());
        assert!(d.bootstrap.is_empty());
    }

    #[test]
    fn dnskey_evidence_section_loads() {
        let dir = TempDir::new().unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(
            &zone,
            "example.com. 3600 SOA ns.example.com. a.example.com. 1 2 3 4 5\n",
        )
        .unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
version = 1
[daemon]
listen = "127.0.0.1:5353"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "{}"
[zones.denial]
mode = "nsec"
[zones.dnskey_evidence]
servers = ["192.0.2.53:53"]
bootstrap = ["192.0.2.1:53"]
require_dnskey_evidence = true
require_aa = true
timeout_ms = 2500
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
                zone.display()
            ),
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        let d = &r.zones[0].dnskey_evidence;
        assert!(d.require_dnskey_evidence);
        assert!(d.require_aa);
        assert_eq!(d.timeout_ms, 2500);
        assert_eq!(d.servers, vec!["192.0.2.53:53".to_string()]);
        assert_eq!(d.bootstrap, vec!["192.0.2.1:53".to_string()]);
    }

    #[test]
    fn unsign_zone_skips_keys_root() {
        use crate::inline::dnssec_mode::DnssecMode;
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("cfg.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[paths]
keys_root = "keys"
data_root = "data"
[[zones]]
name = "bindsigned.example."
[zones.denial]
mode = "nsec"
[zones.signing]
resign = false
[zones.ingress]
upstream = "192.0.2.53:53"
dnssec = "unsign"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let r = load_file(&cfg_path).unwrap();
        assert_eq!(r.zones.len(), 1);
        assert!(r.zones[0].ingress_dnssec.is_unsign());
        assert_eq!(r.zones[0].ingress_dnssec, DnssecMode::Unsign);
        assert!(
            r.zones[0].key_dir.as_os_str().is_empty(),
            "unsign must not invent key_dir from keys_root: {:?}",
            r.zones[0].key_dir
        );
    }

    #[test]
    fn allow_transfer_is_required() {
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
[zones.denial]
mode = "nsec"
"#,
        )
        .unwrap();
        let err = format!("{:#}", load_file(&cfg_path).unwrap_err());
        assert!(
            err.contains("allow_transfer is required"),
            "expected required allow_transfer, got: {err}"
        );
    }

    #[test]
    fn allow_transfer_default_route_cidrs_are_unrestricted() {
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
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let cfg = load_file(&cfg_path).unwrap();
        assert_eq!(cfg.zones[0].allow_transfer, TransferAcl::Unrestricted);
    }
}
