//! Process-wide operator tunables.
//!
//! Defaults match the historical hardcoded values. Daemon TOML, CLI flags, and
//! the parent-agent binary call [`configure`] at start (and on soft reload for
//! live-applied knobs). Call sites read the current values through the getters.

use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

macro_rules! atomic_u64 {
    ($name:ident, $default:expr) => {
        static $name: AtomicU64 = AtomicU64::new($default);
    };
}
macro_rules! atomic_usize {
    ($name:ident, $default:expr) => {
        static $name: AtomicUsize = AtomicUsize::new($default);
    };
}
macro_rules! atomic_u32 {
    ($name:ident, $default:expr) => {
        static $name: AtomicU32 = AtomicU32::new($default);
    };
}
macro_rules! atomic_u16 {
    ($name:ident, $default:expr) => {
        static $name: AtomicU16 = AtomicU16::new($default);
    };
}

atomic_u64!(XFR_CONNECT_TIMEOUT_SECS, 30);
atomic_u64!(XFR_IO_TIMEOUT_SECS, 30);
atomic_u64!(NOTIFY_TIMEOUT_SECS, 2);
atomic_u64!(DDNS_CONNECT_TIMEOUT_SECS, 0);
atomic_u64!(DDNS_IO_TIMEOUT_SECS, 10);
atomic_u64!(GSS_CONNECT_TIMEOUT_SECS, 0);
atomic_u64!(HOSTNAME_QUERY_TIMEOUT_SECS, 2);
atomic_u32!(HOSTNAME_QUERY_ATTEMPTS, 2);
atomic_u32!(HOSTNAME_MIN_REFRESH_SECS, 5);
atomic_u32!(HOSTNAME_FAILURE_RETRY_SECS, 5);
atomic_u64!(SIGNALS_QUERY_TIMEOUT_SECS, 5);
atomic_u16!(TSIG_FUDGE_SECS, 300);
atomic_u32!(SIG0_FUDGE_SECS, 300);
atomic_u16!(GSS_FUDGE_SECS, 300);
atomic_u32!(GSS_CONTEXT_TTL_SECS, 3600);
atomic_u16!(EDNS_UDP_SIZE, 1232);
atomic_usize!(UDP_RECV_BYTES, 4096);
atomic_usize!(AXFR_MSG_MAX, 12_000);
atomic_usize!(XFR_RAM_RECORD_CAP, 10_000_000);
atomic_usize!(XFR_SPOOL_RECORD_CAP, 250_000_000);
atomic_usize!(TRANSFER_HISTORY_CAP, 512);
atomic_usize!(TRANSFER_HISTORY_PER_ZONE, 8);
atomic_u64!(TRANSFER_STALL_SECS, 10);
atomic_u64!(REVIEW_IDLE_SECS, 30);
atomic_u64!(QUIC_IDLE_SECS, 0);
atomic_u64!(SHUTDOWN_DRAIN_SECS, 0);
atomic_usize!(BULK_MEMORY, 1 << 30);
atomic_usize!(SIGN_BATCH_OWNERS, 4096);
atomic_usize!(SIGN_BATCH_BYTES, 8 << 20);
atomic_usize!(SIGN_BATCH_TASKS, 512);
atomic_usize!(SEGMENT_OWNERS, 8192);
atomic_usize!(SEGMENT_BYTES, 16 << 20);
atomic_u64!(PARENT_EVIDENCE_PROBE_MIN_SECS, 5);
atomic_usize!(MAX_ZONEFILE_TEXT, 512 * 1024);
atomic_usize!(MAX_INCLUDE_DEPTH, 16);
atomic_usize!(VERIFY_MAX_LINE, 320 << 10);
atomic_u64!(VERIFY_MAX_ERRORS, 100);
atomic_u64!(ACME_RENEW_BEFORE_SECS, 30 * 24 * 3600);
atomic_u64!(ACME_RENEW_POLL_SECS, 24 * 3600);
atomic_u64!(OTLP_CONNECT_TIMEOUT_SECS, 2);
atomic_u64!(OTLP_TIMEOUT_SECS, 5);
atomic_u64!(PARENT_AGENT_CONNECT_CAP_SECS, 10);
atomic_u64!(PARENT_AGENT_RECHECK_SECS, 3600);
atomic_u64!(PARENT_AGENT_RETRY_MAX_SECS, 6 * 3600);
atomic_u64!(PARENT_AGENT_HOOK_SKEW_SECS, 300);
atomic_u64!(PARENT_AGENT_DSYNC_TIMEOUT_SECS, 2);
atomic_u64!(PARENT_AGENT_REPORT_BACKOFF_MAX_SECS, 24 * 3600);
atomic_u64!(MULTI_SIGNER_PEER_POLL_CAP_MS, 1000);

/// Snapshot of every process-wide tunable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tune {
    pub xfr_connect_timeout_secs: u64,
    pub xfr_io_timeout_secs: u64,
    pub notify_timeout_secs: u64,
    /// `0` keeps the OS `TcpStream::connect` default (historical DDNS behaviour).
    pub ddns_connect_timeout_secs: u64,
    pub ddns_io_timeout_secs: u64,
    /// `0` keeps the OS connect default (historical GSS behaviour).
    pub gss_connect_timeout_secs: u64,
    pub hostname_query_timeout_secs: u64,
    pub hostname_query_attempts: u32,
    pub hostname_min_refresh_secs: u32,
    pub hostname_failure_retry_secs: u32,
    pub signals_query_timeout_secs: u64,
    pub tsig_fudge_secs: u16,
    pub sig0_fudge_secs: u32,
    pub gss_fudge_secs: u16,
    pub gss_context_ttl_secs: u32,
    pub edns_udp_size: u16,
    pub udp_recv_bytes: usize,
    pub axfr_msg_max: usize,
    pub xfr_ram_record_cap: usize,
    pub xfr_spool_record_cap: usize,
    pub transfer_history_cap: usize,
    pub transfer_history_per_zone: usize,
    pub transfer_stall_secs: u64,
    pub review_idle_secs: u64,
    /// `0` means follow TCP idle.
    pub quic_idle_secs: u64,
    /// `0` means `max(2 × tcp_idle, 60)`.
    pub shutdown_drain_secs: u64,
    pub bulk_memory: usize,
    pub sign_batch_owners: usize,
    pub sign_batch_bytes: usize,
    pub sign_batch_tasks: usize,
    pub segment_owners: usize,
    pub segment_bytes: usize,
    pub parent_evidence_probe_min_secs: u64,
    pub max_zonefile_text: usize,
    pub max_include_depth: usize,
    pub verify_max_line: usize,
    pub verify_max_errors: u64,
    pub acme_renew_before_secs: u64,
    pub acme_renew_poll_secs: u64,
    pub otlp_connect_timeout_secs: u64,
    pub otlp_timeout_secs: u64,
    pub parent_agent_connect_cap_secs: u64,
    pub parent_agent_recheck_secs: u64,
    pub parent_agent_retry_max_secs: u64,
    pub parent_agent_hook_skew_secs: u64,
    pub parent_agent_dsync_timeout_secs: u64,
    pub parent_agent_report_backoff_max_secs: u64,
    pub multi_signer_peer_poll_cap_ms: u64,
}

impl Default for Tune {
    fn default() -> Self {
        Self {
            xfr_connect_timeout_secs: 30,
            xfr_io_timeout_secs: 30,
            notify_timeout_secs: 2,
            ddns_connect_timeout_secs: 0,
            ddns_io_timeout_secs: 10,
            gss_connect_timeout_secs: 0,
            hostname_query_timeout_secs: 2,
            hostname_query_attempts: 2,
            hostname_min_refresh_secs: 5,
            hostname_failure_retry_secs: 5,
            signals_query_timeout_secs: 5,
            tsig_fudge_secs: 300,
            sig0_fudge_secs: 300,
            gss_fudge_secs: 300,
            gss_context_ttl_secs: 3600,
            edns_udp_size: 1232,
            udp_recv_bytes: 4096,
            axfr_msg_max: 12_000,
            xfr_ram_record_cap: 10_000_000,
            xfr_spool_record_cap: 250_000_000,
            transfer_history_cap: 512,
            transfer_history_per_zone: 8,
            transfer_stall_secs: 10,
            review_idle_secs: 30,
            quic_idle_secs: 0,
            shutdown_drain_secs: 0,
            bulk_memory: 1 << 30,
            sign_batch_owners: 4096,
            sign_batch_bytes: 8 << 20,
            sign_batch_tasks: 512,
            segment_owners: 8192,
            segment_bytes: 16 << 20,
            parent_evidence_probe_min_secs: 5,
            max_zonefile_text: 512 * 1024,
            max_include_depth: 16,
            verify_max_line: 320 << 10,
            verify_max_errors: 100,
            acme_renew_before_secs: 30 * 24 * 3600,
            acme_renew_poll_secs: 24 * 3600,
            otlp_connect_timeout_secs: 2,
            otlp_timeout_secs: 5,
            parent_agent_connect_cap_secs: 10,
            parent_agent_recheck_secs: 3600,
            parent_agent_retry_max_secs: 6 * 3600,
            parent_agent_hook_skew_secs: 300,
            parent_agent_dsync_timeout_secs: 2,
            parent_agent_report_backoff_max_secs: 24 * 3600,
            multi_signer_peer_poll_cap_ms: 1000,
        }
    }
}

/// Install `tune` as the process-wide values. Zero timeouts that must be
/// positive are clamped to 1 except the documented `0` sentinels.
pub fn configure(tune: &Tune) {
    XFR_CONNECT_TIMEOUT_SECS.store(tune.xfr_connect_timeout_secs.max(1), Ordering::Relaxed);
    XFR_IO_TIMEOUT_SECS.store(tune.xfr_io_timeout_secs.max(1), Ordering::Relaxed);
    NOTIFY_TIMEOUT_SECS.store(tune.notify_timeout_secs.max(1), Ordering::Relaxed);
    DDNS_CONNECT_TIMEOUT_SECS.store(tune.ddns_connect_timeout_secs, Ordering::Relaxed);
    DDNS_IO_TIMEOUT_SECS.store(tune.ddns_io_timeout_secs.max(1), Ordering::Relaxed);
    GSS_CONNECT_TIMEOUT_SECS.store(tune.gss_connect_timeout_secs, Ordering::Relaxed);
    HOSTNAME_QUERY_TIMEOUT_SECS.store(tune.hostname_query_timeout_secs.max(1), Ordering::Relaxed);
    HOSTNAME_QUERY_ATTEMPTS.store(tune.hostname_query_attempts.max(1), Ordering::Relaxed);
    HOSTNAME_MIN_REFRESH_SECS.store(tune.hostname_min_refresh_secs.max(1), Ordering::Relaxed);
    HOSTNAME_FAILURE_RETRY_SECS.store(tune.hostname_failure_retry_secs.max(1), Ordering::Relaxed);
    SIGNALS_QUERY_TIMEOUT_SECS.store(tune.signals_query_timeout_secs.max(1), Ordering::Relaxed);
    TSIG_FUDGE_SECS.store(tune.tsig_fudge_secs.max(1), Ordering::Relaxed);
    SIG0_FUDGE_SECS.store(tune.sig0_fudge_secs.max(1), Ordering::Relaxed);
    GSS_FUDGE_SECS.store(tune.gss_fudge_secs.max(1), Ordering::Relaxed);
    GSS_CONTEXT_TTL_SECS.store(tune.gss_context_ttl_secs.max(1), Ordering::Relaxed);
    EDNS_UDP_SIZE.store(tune.edns_udp_size.clamp(512, 65535), Ordering::Relaxed);
    UDP_RECV_BYTES.store(tune.udp_recv_bytes.clamp(512, 65535), Ordering::Relaxed);
    AXFR_MSG_MAX.store(tune.axfr_msg_max.clamp(512, 65535), Ordering::Relaxed);
    XFR_RAM_RECORD_CAP.store(tune.xfr_ram_record_cap.max(1), Ordering::Relaxed);
    XFR_SPOOL_RECORD_CAP.store(tune.xfr_spool_record_cap.max(1), Ordering::Relaxed);
    TRANSFER_HISTORY_CAP.store(tune.transfer_history_cap.max(1), Ordering::Relaxed);
    TRANSFER_HISTORY_PER_ZONE.store(tune.transfer_history_per_zone.max(1), Ordering::Relaxed);
    TRANSFER_STALL_SECS.store(tune.transfer_stall_secs.max(1), Ordering::Relaxed);
    REVIEW_IDLE_SECS.store(tune.review_idle_secs.max(1), Ordering::Relaxed);
    QUIC_IDLE_SECS.store(tune.quic_idle_secs, Ordering::Relaxed);
    SHUTDOWN_DRAIN_SECS.store(tune.shutdown_drain_secs, Ordering::Relaxed);
    BULK_MEMORY.store(tune.bulk_memory.max(32 << 20), Ordering::Relaxed);
    SIGN_BATCH_OWNERS.store(tune.sign_batch_owners.max(1), Ordering::Relaxed);
    SIGN_BATCH_BYTES.store(tune.sign_batch_bytes.max(1), Ordering::Relaxed);
    SIGN_BATCH_TASKS.store(tune.sign_batch_tasks.max(1), Ordering::Relaxed);
    SEGMENT_OWNERS.store(tune.segment_owners.max(1), Ordering::Relaxed);
    SEGMENT_BYTES.store(tune.segment_bytes.max(1), Ordering::Relaxed);
    PARENT_EVIDENCE_PROBE_MIN_SECS.store(tune.parent_evidence_probe_min_secs, Ordering::Relaxed);
    MAX_ZONEFILE_TEXT.store(tune.max_zonefile_text.max(1024), Ordering::Relaxed);
    MAX_INCLUDE_DEPTH.store(tune.max_include_depth.max(1), Ordering::Relaxed);
    VERIFY_MAX_LINE.store(tune.verify_max_line.max(1024), Ordering::Relaxed);
    VERIFY_MAX_ERRORS.store(tune.verify_max_errors.max(1), Ordering::Relaxed);
    ACME_RENEW_BEFORE_SECS.store(tune.acme_renew_before_secs.max(1), Ordering::Relaxed);
    ACME_RENEW_POLL_SECS.store(tune.acme_renew_poll_secs.max(1), Ordering::Relaxed);
    OTLP_CONNECT_TIMEOUT_SECS.store(tune.otlp_connect_timeout_secs.max(1), Ordering::Relaxed);
    OTLP_TIMEOUT_SECS.store(tune.otlp_timeout_secs.max(1), Ordering::Relaxed);
    PARENT_AGENT_CONNECT_CAP_SECS
        .store(tune.parent_agent_connect_cap_secs.max(1), Ordering::Relaxed);
    PARENT_AGENT_RECHECK_SECS.store(tune.parent_agent_recheck_secs.max(1), Ordering::Relaxed);
    PARENT_AGENT_RETRY_MAX_SECS.store(tune.parent_agent_retry_max_secs.max(1), Ordering::Relaxed);
    PARENT_AGENT_HOOK_SKEW_SECS.store(tune.parent_agent_hook_skew_secs.max(1), Ordering::Relaxed);
    PARENT_AGENT_DSYNC_TIMEOUT_SECS.store(
        tune.parent_agent_dsync_timeout_secs.max(1),
        Ordering::Relaxed,
    );
    PARENT_AGENT_REPORT_BACKOFF_MAX_SECS.store(
        tune.parent_agent_report_backoff_max_secs.max(1),
        Ordering::Relaxed,
    );
    MULTI_SIGNER_PEER_POLL_CAP_MS
        .store(tune.multi_signer_peer_poll_cap_ms.max(1), Ordering::Relaxed);
}

pub fn snapshot() -> Tune {
    Tune {
        xfr_connect_timeout_secs: xfr_connect_timeout_secs(),
        xfr_io_timeout_secs: xfr_io_timeout_secs(),
        notify_timeout_secs: notify_timeout_secs(),
        ddns_connect_timeout_secs: ddns_connect_timeout_secs(),
        ddns_io_timeout_secs: ddns_io_timeout_secs(),
        gss_connect_timeout_secs: gss_connect_timeout_secs(),
        hostname_query_timeout_secs: hostname_query_timeout_secs(),
        hostname_query_attempts: hostname_query_attempts(),
        hostname_min_refresh_secs: hostname_min_refresh_secs(),
        hostname_failure_retry_secs: hostname_failure_retry_secs(),
        signals_query_timeout_secs: signals_query_timeout_secs(),
        tsig_fudge_secs: tsig_fudge_secs(),
        sig0_fudge_secs: sig0_fudge_secs(),
        gss_fudge_secs: gss_fudge_secs(),
        gss_context_ttl_secs: gss_context_ttl_secs(),
        edns_udp_size: edns_udp_size(),
        udp_recv_bytes: udp_recv_bytes(),
        axfr_msg_max: axfr_msg_max(),
        xfr_ram_record_cap: xfr_ram_record_cap(),
        xfr_spool_record_cap: xfr_spool_record_cap(),
        transfer_history_cap: transfer_history_cap(),
        transfer_history_per_zone: transfer_history_per_zone(),
        transfer_stall_secs: transfer_stall_secs(),
        review_idle_secs: review_idle_secs(),
        quic_idle_secs: quic_idle_secs(),
        shutdown_drain_secs: shutdown_drain_secs(),
        bulk_memory: bulk_memory(),
        sign_batch_owners: sign_batch_owners(),
        sign_batch_bytes: sign_batch_bytes(),
        sign_batch_tasks: sign_batch_tasks(),
        segment_owners: segment_owners(),
        segment_bytes: segment_bytes(),
        parent_evidence_probe_min_secs: parent_evidence_probe_min_secs(),
        max_zonefile_text: max_zonefile_text(),
        max_include_depth: max_include_depth(),
        verify_max_line: verify_max_line(),
        verify_max_errors: verify_max_errors(),
        acme_renew_before_secs: acme_renew_before_secs(),
        acme_renew_poll_secs: acme_renew_poll_secs(),
        otlp_connect_timeout_secs: otlp_connect_timeout_secs(),
        otlp_timeout_secs: otlp_timeout_secs(),
        parent_agent_connect_cap_secs: parent_agent_connect_cap_secs(),
        parent_agent_recheck_secs: parent_agent_recheck_secs(),
        parent_agent_retry_max_secs: parent_agent_retry_max_secs(),
        parent_agent_hook_skew_secs: parent_agent_hook_skew_secs_u64(),
        parent_agent_dsync_timeout_secs: parent_agent_dsync_timeout_secs(),
        parent_agent_report_backoff_max_secs: parent_agent_report_backoff_max_secs(),
        multi_signer_peer_poll_cap_ms: multi_signer_peer_poll_cap_ms(),
    }
}

fn dur(secs: u64) -> Duration {
    Duration::from_secs(secs.max(1))
}

pub fn xfr_connect_timeout() -> Duration {
    dur(XFR_CONNECT_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn xfr_connect_timeout_secs() -> u64 {
    XFR_CONNECT_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn xfr_io_timeout() -> Duration {
    dur(XFR_IO_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn xfr_io_timeout_secs() -> u64 {
    XFR_IO_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn notify_timeout() -> Duration {
    dur(NOTIFY_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn notify_timeout_secs() -> u64 {
    NOTIFY_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn ddns_connect_timeout_secs() -> u64 {
    DDNS_CONNECT_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn ddns_io_timeout() -> Duration {
    dur(DDNS_IO_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn ddns_io_timeout_secs() -> u64 {
    DDNS_IO_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn gss_connect_timeout_secs() -> u64 {
    GSS_CONNECT_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn hostname_query_timeout() -> Duration {
    dur(HOSTNAME_QUERY_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn hostname_query_timeout_secs() -> u64 {
    HOSTNAME_QUERY_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn hostname_query_attempts() -> u32 {
    HOSTNAME_QUERY_ATTEMPTS.load(Ordering::Relaxed)
}
pub fn hostname_min_refresh_secs() -> u32 {
    HOSTNAME_MIN_REFRESH_SECS.load(Ordering::Relaxed)
}
pub fn hostname_failure_retry_secs() -> u32 {
    HOSTNAME_FAILURE_RETRY_SECS.load(Ordering::Relaxed)
}
pub fn signals_query_timeout() -> Duration {
    dur(SIGNALS_QUERY_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn signals_query_timeout_secs() -> u64 {
    SIGNALS_QUERY_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn tsig_fudge_secs() -> u16 {
    TSIG_FUDGE_SECS.load(Ordering::Relaxed)
}
pub fn sig0_fudge_secs() -> u32 {
    SIG0_FUDGE_SECS.load(Ordering::Relaxed)
}
pub fn gss_fudge_secs() -> u16 {
    GSS_FUDGE_SECS.load(Ordering::Relaxed)
}
pub fn gss_context_ttl_secs() -> u32 {
    GSS_CONTEXT_TTL_SECS.load(Ordering::Relaxed)
}
pub fn edns_udp_size() -> u16 {
    EDNS_UDP_SIZE.load(Ordering::Relaxed)
}
pub fn udp_recv_bytes() -> usize {
    UDP_RECV_BYTES.load(Ordering::Relaxed)
}
pub fn axfr_msg_max() -> usize {
    AXFR_MSG_MAX.load(Ordering::Relaxed)
}
pub fn xfr_ram_record_cap() -> usize {
    XFR_RAM_RECORD_CAP.load(Ordering::Relaxed)
}
pub fn xfr_spool_record_cap() -> usize {
    XFR_SPOOL_RECORD_CAP.load(Ordering::Relaxed)
}
pub fn transfer_history_cap() -> usize {
    TRANSFER_HISTORY_CAP.load(Ordering::Relaxed)
}
pub fn transfer_history_per_zone() -> usize {
    TRANSFER_HISTORY_PER_ZONE.load(Ordering::Relaxed)
}
pub fn transfer_stall() -> Duration {
    dur(TRANSFER_STALL_SECS.load(Ordering::Relaxed))
}
pub fn transfer_stall_secs() -> u64 {
    TRANSFER_STALL_SECS.load(Ordering::Relaxed)
}
pub fn review_idle() -> Duration {
    dur(REVIEW_IDLE_SECS.load(Ordering::Relaxed))
}
pub fn review_idle_secs() -> u64 {
    REVIEW_IDLE_SECS.load(Ordering::Relaxed)
}
pub fn quic_idle_secs() -> u64 {
    QUIC_IDLE_SECS.load(Ordering::Relaxed)
}
pub fn shutdown_drain_secs() -> u64 {
    SHUTDOWN_DRAIN_SECS.load(Ordering::Relaxed)
}
pub fn bulk_memory() -> usize {
    BULK_MEMORY.load(Ordering::Relaxed)
}
pub fn sign_batch_owners() -> usize {
    SIGN_BATCH_OWNERS.load(Ordering::Relaxed)
}
pub fn sign_batch_bytes() -> usize {
    SIGN_BATCH_BYTES.load(Ordering::Relaxed)
}
pub fn sign_batch_tasks() -> usize {
    SIGN_BATCH_TASKS.load(Ordering::Relaxed)
}
pub fn segment_owners() -> usize {
    SEGMENT_OWNERS.load(Ordering::Relaxed)
}
pub fn segment_bytes() -> usize {
    SEGMENT_BYTES.load(Ordering::Relaxed)
}
pub fn parent_evidence_probe_min_secs() -> u64 {
    PARENT_EVIDENCE_PROBE_MIN_SECS.load(Ordering::Relaxed)
}
pub fn max_zonefile_text() -> usize {
    MAX_ZONEFILE_TEXT.load(Ordering::Relaxed)
}
pub fn max_include_depth() -> usize {
    MAX_INCLUDE_DEPTH.load(Ordering::Relaxed)
}
pub fn verify_max_line() -> usize {
    VERIFY_MAX_LINE.load(Ordering::Relaxed)
}
pub fn verify_max_errors() -> u64 {
    VERIFY_MAX_ERRORS.load(Ordering::Relaxed)
}
pub fn acme_renew_before_secs() -> u64 {
    ACME_RENEW_BEFORE_SECS.load(Ordering::Relaxed)
}
pub fn acme_renew_poll_secs() -> u64 {
    ACME_RENEW_POLL_SECS.load(Ordering::Relaxed)
}
pub fn otlp_connect_timeout() -> Duration {
    dur(OTLP_CONNECT_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn otlp_connect_timeout_secs() -> u64 {
    OTLP_CONNECT_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn otlp_timeout() -> Duration {
    dur(OTLP_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn otlp_timeout_secs() -> u64 {
    OTLP_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn parent_agent_connect_cap() -> Duration {
    dur(PARENT_AGENT_CONNECT_CAP_SECS.load(Ordering::Relaxed))
}
pub fn parent_agent_connect_cap_secs() -> u64 {
    PARENT_AGENT_CONNECT_CAP_SECS.load(Ordering::Relaxed)
}
pub fn parent_agent_recheck() -> Duration {
    dur(PARENT_AGENT_RECHECK_SECS.load(Ordering::Relaxed))
}
pub fn parent_agent_recheck_secs() -> u64 {
    PARENT_AGENT_RECHECK_SECS.load(Ordering::Relaxed)
}
pub fn parent_agent_retry_max() -> Duration {
    dur(PARENT_AGENT_RETRY_MAX_SECS.load(Ordering::Relaxed))
}
pub fn parent_agent_retry_max_secs() -> u64 {
    PARENT_AGENT_RETRY_MAX_SECS.load(Ordering::Relaxed)
}
pub fn parent_agent_hook_skew_secs() -> i64 {
    PARENT_AGENT_HOOK_SKEW_SECS.load(Ordering::Relaxed) as i64
}
pub fn parent_agent_hook_skew_secs_u64() -> u64 {
    PARENT_AGENT_HOOK_SKEW_SECS.load(Ordering::Relaxed)
}
pub fn parent_agent_dsync_timeout() -> Duration {
    dur(PARENT_AGENT_DSYNC_TIMEOUT_SECS.load(Ordering::Relaxed))
}
pub fn parent_agent_dsync_timeout_secs() -> u64 {
    PARENT_AGENT_DSYNC_TIMEOUT_SECS.load(Ordering::Relaxed)
}
pub fn parent_agent_report_backoff_max() -> Duration {
    dur(PARENT_AGENT_REPORT_BACKOFF_MAX_SECS.load(Ordering::Relaxed))
}
pub fn parent_agent_report_backoff_max_secs() -> u64 {
    PARENT_AGENT_REPORT_BACKOFF_MAX_SECS.load(Ordering::Relaxed)
}
pub fn multi_signer_peer_poll_cap_ms() -> u64 {
    MULTI_SIGNER_PEER_POLL_CAP_MS.load(Ordering::Relaxed)
}

/// Effective QUIC idle: configured value, or `tcp_idle` when unset (`0`).
pub fn quic_idle(tcp_idle: Duration) -> Duration {
    let secs = quic_idle_secs();
    if secs == 0 {
        tcp_idle
    } else {
        Duration::from_secs(secs.max(1))
    }
}

/// Effective SIGTERM drain budget.
pub fn shutdown_drain(tcp_idle_secs: u64) -> Duration {
    let configured = shutdown_drain_secs();
    if configured == 0 {
        Duration::from_secs(tcp_idle_secs.max(1).saturating_mul(2).max(60))
    } else {
        Duration::from_secs(configured.max(1))
    }
}
