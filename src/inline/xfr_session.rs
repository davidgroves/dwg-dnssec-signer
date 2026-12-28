//! In-memory AXFR/IXFR session registry for the control Transfers panel.

use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use utoipa::ToSchema;

/// Default 1 Hz samples kept per connection: about one hour.
pub const DEFAULT_TRANSFER_SAMPLE_CAP: usize = 3600;

fn completed_cap() -> usize {
    crate::tune::transfer_history_cap()
}
fn per_zone_cap() -> usize {
    crate::tune::transfer_history_per_zone()
}
fn stall_after() -> Duration {
    crate::tune::transfer_stall()
}
const SAMPLE_EVERY: Duration = Duration::from_secs(1);

/// Transfer direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum XfrDirection {
    In,
    Out,
}

impl XfrDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}

/// Wire transfer type after fallback resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum XfrKind {
    Axfr,
    Ixfr,
}

impl XfrKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Axfr => "axfr",
            Self::Ixfr => "ixfr",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "axfr" => Some(Self::Axfr),
            "ixfr" => Some(Self::Ixfr),
            _ => None,
        }
    }
}

/// DNS transport for a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum XfrTransport {
    #[default]
    Tcp,
    Xot,
    Doq,
}

impl XfrTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Xot => "xot",
            Self::Doq => "doq",
        }
    }
}

/// Live session phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum XfrPhase {
    Authorize,
    Snapshot,
    Streaming,
    SoaProbe,
    Fetching,
    Applying,
    Signing,
    Done,
}

impl XfrPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::Snapshot => "snapshot",
            Self::Streaming => "streaming",
            Self::SoaProbe => "soa_probe",
            Self::Fetching => "fetching",
            Self::Applying => "applying",
            Self::Signing => "signing",
            Self::Done => "done",
        }
    }

    fn stallable(self) -> bool {
        matches!(self, Self::Streaming | Self::Fetching)
    }
}

/// Kernel / QUIC path sample. Missing fields stay omitted.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct PathStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_rtt_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwnd: Option<u64>,
    /// Linux `tcpi_snd_mss`. TCP `cwnd` is in packets of this size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mss: Option<u64>,
    /// Linux `tcpi_snd_wscale`: shift applied to the peer's receive window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snd_wscale: Option<u64>,
    /// Linux `tcpi_rcv_wscale`: shift this host uses on its advertised window.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcv_wscale: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_rate_bps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_retrans: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_retrans: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lost: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notsent_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rwnd_limited_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lost_packets: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_packets: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lost_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion_events: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_mtu: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_tx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp_rx_bytes: Option<u64>,
    /// `tcp` or `quic`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Linux `TCP_CONGESTION` name (`cubic`, `bbr`, …). Omitted on macOS TCP
    /// and on DoQ (QUIC congestion control is userspace, not this sockopt).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
}

/// One 1 Hz application + path sample.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct XfrSample {
    pub t_ms: u64,
    pub records: u64,
    pub bytes: u64,
    pub bytes_per_sec: u64,
    pub records_per_sec: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathStats>,
}

/// List / history row. Incoming sessions never include `percent`.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TransferSummary {
    pub id: String,
    pub direction: XfrDirection,
    pub zone: String,
    pub kind: XfrKind,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ixfr_fallback: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    pub transport: XfrTransport,
    /// Linux TCP congestion-control algorithm for this session, when sampled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsig_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_id: Option<String>,
    pub phase: XfrPhase,
    pub records: u64,
    pub bytes: u64,
    pub messages: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_owner: Option<String>,
    pub bytes_per_sec: u64,
    pub records_per_sec: u64,
    pub elapsed_ms: u64,
    pub last_progress_ms: u64,
    pub stalled: bool,
    pub live: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_from: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_to: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Outbound only, and only when the local total is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied: Option<u64>,
    pub started_unix_ms: u64,
    /// Wall-clock end. Omitted while the transfer is still live.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_unix_ms: Option<u64>,
}

/// Detail payload including the live sample ring.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct TransferDetail {
    #[serde(flatten)]
    pub summary: TransferSummary,
    pub samples: Vec<XfrSample>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_io_ms: Option<u64>,
}

/// Companion facts for the Transfers panel / zone strip.
#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct ZoneTransferFacts {
    pub zone: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_notify_in_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_notify_in_peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_notify_out_unix_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_notify_out_peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_notify_out_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_in_outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_in_kind: Option<XfrKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_out_peer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_out_serial: Option<u32>,
    pub axfr_fallback_recent: u64,
    pub live: Vec<TransferSummary>,
    pub peers: Vec<PeerServeLag>,
    #[serde(default)]
    pub journal_depth: usize,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct PeerServeLag {
    pub peer: String,
    pub serial: u32,
    pub published_serial: u32,
}

#[derive(Clone, Debug, Default, Serialize, ToSchema)]
pub struct TransferList {
    pub live_in: usize,
    pub live_out: usize,
    pub stalled: usize,
    pub transfers: Vec<TransferSummary>,
    pub zones: Vec<ZoneTransferFacts>,
    /// Live DNS TCP/TLS/QUIC connections.
    #[serde(default)]
    pub connections: usize,
    /// Live outbound AXFR slots used (`axfr_inflight`).
    #[serde(default)]
    pub axfr_inflight: usize,
}

#[derive(Clone, Debug, Default)]
pub struct TransferFilter {
    pub live: Option<bool>,
    pub direction: Option<XfrDirection>,
    pub zone: Option<String>,
    pub outcome: Option<String>,
    pub kind: Option<XfrKind>,
}

/// Socket / QUIC handle used to sample path stats.
pub enum PathProbe {
    Tcp(TcpStream),
    Quic(quinn::Connection),
    /// Clone or sample is unavailable; path stats are skipped.
    Unavailable,
}

impl Clone for PathProbe {
    fn clone(&self) -> Self {
        match self {
            Self::Tcp(s) => s.try_clone().map(Self::Tcp).unwrap_or(Self::Unavailable),
            Self::Quic(c) => Self::Quic(c.clone()),
            Self::Unavailable => Self::Unavailable,
        }
    }
}

impl std::fmt::Debug for PathProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(_) => f.write_str("PathProbe::Tcp"),
            Self::Quic(_) => f.write_str("PathProbe::Quic"),
            Self::Unavailable => f.write_str("PathProbe::Unavailable"),
        }
    }
}

impl PathProbe {
    pub fn from_tcp(stream: &TcpStream) -> Option<Self> {
        stream.try_clone().ok().map(Self::Tcp)
    }

    fn sample(&self) -> Option<PathStats> {
        match self {
            Self::Tcp(s) => sample_tcp(s),
            Self::Quic(c) => Some(sample_quic(c)),
            Self::Unavailable => None,
        }
    }

    /// Abort the peer socket so a stalled outbound transfer unblocks.
    pub fn shutdown_transfer(&self) {
        match self {
            Self::Tcp(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Self::Quic(c) => {
                c.close(0u32.into(), b"cancelled");
            }
            Self::Unavailable => {}
        }
    }
}

/// Start parameters for a new session.
#[derive(Clone, Debug)]
pub struct StartXfr {
    pub direction: XfrDirection,
    pub zone: String,
    pub kind: XfrKind,
    pub source: Option<String>,
    pub catalog: Option<String>,
    pub peer: Option<String>,
    pub transport: XfrTransport,
    pub tsig_key: Option<String>,
    pub tls_id: Option<String>,
    pub serial_from: Option<u32>,
    pub serial_to: Option<u32>,
    pub path: Option<PathProbe>,
}

struct LiveSession {
    id: u64,
    start: StartXfr,
    started: Instant,
    started_unix_ms: u64,
    last_progress: Instant,
    last_sample: Instant,
    phase: XfrPhase,
    kind: XfrKind,
    ixfr_fallback: bool,
    records: u64,
    bytes: u64,
    messages: u64,
    applied: u64,
    current_owner: Option<String>,
    records_total: Option<u64>,
    serial_from: Option<u32>,
    serial_to: Option<u32>,
    reason: Option<String>,
    blocked_io: Duration,
    samples: VecDeque<XfrSample>,
    last_sample_bytes: u64,
    last_sample_records: u64,
    last_path: Option<PathStats>,
    bytes_per_sec: u64,
    records_per_sec: u64,
    cancelled: Arc<AtomicBool>,
}

/// Result of an operator cancel request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelTransfer {
    Cancelled,
    NotFound,
    NotLive,
    Inbound,
}

struct CompletedSession {
    summary: TransferSummary,
    samples: Vec<XfrSample>,
    path: Option<PathStats>,
    blocked_io_ms: u64,
}

#[derive(Default)]
struct ZoneFactsMut {
    last_notify_in_unix_ms: Option<u64>,
    last_notify_in_peer: Option<String>,
    last_notify_out_unix_ms: Option<u64>,
    last_notify_out_peer: Option<String>,
    last_notify_out_outcome: Option<String>,
    last_in_outcome: Option<String>,
    last_in_kind: Option<XfrKind>,
    last_out_peer: Option<String>,
    last_out_serial: Option<u32>,
    last_axfr_records: Option<(u32, u64)>,
    axfr_fallback_recent: u64,
    peers: HashMap<String, u32>,
}

struct Inner {
    live: HashMap<u64, LiveSession>,
    completed: VecDeque<CompletedSession>,
    per_zone_done: HashMap<String, VecDeque<u64>>,
    facts: HashMap<String, ZoneFactsMut>,
}

static GLOBAL: std::sync::OnceLock<Mutex<Option<Arc<XfrRegistry>>>> = std::sync::OnceLock::new();

/// Remember the process registry so NOTIFY helpers can record companion facts.
pub fn install_global(reg: Arc<XfrRegistry>) {
    let slot = GLOBAL.get_or_init(|| Mutex::new(None));
    *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(reg);
}

pub fn global() -> Option<Arc<XfrRegistry>> {
    GLOBAL
        .get()
        .and_then(|m| m.lock().unwrap_or_else(|p| p.into_inner()).clone())
}

/// Daemon-wide transfer registry. Clone the [`Arc`] onto DNS threads.
pub struct XfrRegistry {
    next_id: AtomicU64,
    sample_cap: AtomicUsize,
    inner: Mutex<Inner>,
}

impl Default for XfrRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl XfrRegistry {
    pub fn new() -> Self {
        Self::with_sample_cap(DEFAULT_TRANSFER_SAMPLE_CAP)
    }

    pub fn with_sample_cap(cap: usize) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            sample_cap: AtomicUsize::new(cap.max(1)),
            inner: Mutex::new(Inner {
                live: HashMap::new(),
                completed: VecDeque::new(),
                per_zone_done: HashMap::new(),
                facts: HashMap::new(),
            }),
        }
    }

    /// Update the per-connection sample cap and drop samples above the new limit.
    pub fn set_sample_cap(&self, cap: usize) {
        let cap = cap.max(1);
        self.sample_cap.store(cap, Ordering::Relaxed);
        let mut g = self.lock();
        for s in g.live.values_mut() {
            trim_samples(&mut s.samples, cap);
        }
        for c in &mut g.completed {
            if c.samples.len() > cap {
                let drop = c.samples.len() - cap;
                c.samples.drain(..drop);
            }
        }
    }

    fn sample_cap(&self) -> usize {
        self.sample_cap.load(Ordering::Relaxed).max(1)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn start(self: &Arc<Self>, start: StartXfr) -> XfrHandle {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let zone = start.zone.clone();
        let records_total = if start.direction == XfrDirection::Out && start.kind == XfrKind::Axfr {
            self.lock()
                .facts
                .get(&zone)
                .and_then(|f| f.last_axfr_records)
                .filter(|(serial, _)| start.serial_to == Some(*serial))
                .map(|(_, n)| n)
        } else {
            None
        };
        let session = LiveSession {
            id,
            kind: start.kind,
            serial_from: start.serial_from,
            serial_to: start.serial_to,
            start,
            started: now,
            started_unix_ms: unix_ms(),
            last_progress: now,
            last_sample: now,
            phase: XfrPhase::Authorize,
            ixfr_fallback: false,
            records: 0,
            bytes: 0,
            messages: 0,
            applied: 0,
            current_owner: None,
            records_total,
            reason: None,
            blocked_io: Duration::ZERO,
            samples: VecDeque::new(),
            last_sample_bytes: 0,
            last_sample_records: 0,
            last_path: None,
            bytes_per_sec: 0,
            records_per_sec: 0,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        self.lock().live.insert(id, session);
        self.refresh_inflight_gauges();
        XfrHandle {
            registry: Arc::clone(self),
            id,
            finished: false,
        }
    }

    /// Cache signed RR count for outbound AXFR percent (publish / load).
    pub fn note_signed_rrs(&self, zone: &str, serial: u32, n: u64) {
        let mut g = self.lock();
        g.facts
            .entry(zone.to_string())
            .or_default()
            .last_axfr_records = Some((serial, n));
    }

    pub fn forget_signed_rrs(&self, zone: &str) {
        let mut g = self.lock();
        if let Some(f) = g.facts.get_mut(zone) {
            f.last_axfr_records = None;
        }
    }

    pub fn record_notify_in(&self, zone: &str, peer: Option<&str>) {
        let mut g = self.lock();
        let f = g.facts.entry(zone.to_string()).or_default();
        f.last_notify_in_unix_ms = Some(unix_ms());
        f.last_notify_in_peer = peer.map(str::to_string);
    }

    pub fn record_notify_out(&self, zone: &str, peer: &str, outcome: &str) {
        let mut g = self.lock();
        let f = g.facts.entry(zone.to_string()).or_default();
        f.last_notify_out_unix_ms = Some(unix_ms());
        f.last_notify_out_peer = Some(peer.to_string());
        f.last_notify_out_outcome = Some(outcome.to_string());
    }

    pub fn sample_live(&self) {
        let probes: Vec<(u64, Option<PathProbe>)> = {
            let g = self.lock();
            g.live
                .iter()
                .map(|(id, s)| (*id, s.start.path.clone()))
                .collect()
        };
        let now = Instant::now();
        let mut sampled: Vec<(u64, Option<PathStats>)> = Vec::new();
        for (id, probe) in probes {
            sampled.push((id, probe.and_then(|p| p.sample())));
        }
        let mut g = self.lock();
        for (id, path) in sampled {
            let Some(s) = g.live.get_mut(&id) else {
                continue;
            };
            if now.duration_since(s.last_sample) < SAMPLE_EVERY && !s.samples.is_empty() {
                if path.is_some() {
                    s.last_path = path;
                }
                continue;
            }
            let dt = now.duration_since(s.last_sample).as_secs_f64().max(0.001);
            let db = s.bytes.saturating_sub(s.last_sample_bytes);
            let dr = s.records.saturating_sub(s.last_sample_records);
            s.bytes_per_sec = (db as f64 / dt) as u64;
            s.records_per_sec = (dr as f64 / dt) as u64;
            s.last_sample_bytes = s.bytes;
            s.last_sample_records = s.records;
            s.last_sample = now;
            if path.is_some() {
                s.last_path = path.clone();
            }
            s.samples.push_back(XfrSample {
                t_ms: now.duration_since(s.started).as_millis() as u64,
                records: s.records,
                bytes: s.bytes,
                bytes_per_sec: s.bytes_per_sec,
                records_per_sec: s.records_per_sec,
                path: s.last_path.clone(),
            });
            trim_samples(&mut s.samples, self.sample_cap());
        }
    }

    pub fn list(&self, filter: &TransferFilter) -> TransferList {
        self.sample_live();
        let g = self.lock();
        let mut transfers = Vec::new();
        let mut live_in = 0usize;
        let mut live_out = 0usize;
        let mut stalled = 0usize;
        for s in g.live.values() {
            // SOA-only refresh probes are not transfers.
            if is_soa_probe(s) {
                continue;
            }
            let row = summarize_live(s);
            if row.direction == XfrDirection::In {
                live_in += 1;
            } else {
                live_out += 1;
            }
            if row.stalled {
                stalled += 1;
            }
            if matches_filter(&row, filter) {
                transfers.push(row);
            }
        }
        for c in g.completed.iter().rev() {
            if matches_filter(&c.summary, filter) {
                transfers.push(c.summary.clone());
            }
        }
        transfers.sort_by_key(|a| std::cmp::Reverse(a.started_unix_ms));
        let mut zones = Vec::new();
        for (zone, f) in &g.facts {
            if filter.zone.as_ref().is_some_and(|z| !apex_eq(z, zone)) {
                continue;
            }
            zones.push(facts_view(zone, f, &g));
        }
        TransferList {
            live_in,
            live_out,
            stalled,
            transfers,
            zones,
            connections: 0,
            axfr_inflight: 0,
        }
    }

    /// Look up zone + direction for auth before cancel.
    pub fn live_zone_direction(&self, id: u64) -> Option<(String, XfrDirection)> {
        let g = self.lock();
        g.live
            .get(&id)
            .map(|s| (s.start.zone.clone(), s.start.direction))
    }

    /// Mark a live outbound session cancelled and shut down its socket.
    pub fn cancel_outbound(&self, id: u64) -> CancelTransfer {
        let path = {
            let g = self.lock();
            let Some(s) = g.live.get(&id) else {
                return if g
                    .completed
                    .iter()
                    .any(|c| c.summary.id.parse::<u64>().ok() == Some(id))
                {
                    CancelTransfer::NotLive
                } else {
                    CancelTransfer::NotFound
                };
            };
            if s.start.direction != XfrDirection::Out {
                return CancelTransfer::Inbound;
            }
            s.cancelled.store(true, Ordering::SeqCst);
            s.start.path.clone()
        };
        if let Some(path) = path {
            path.shutdown_transfer();
        }
        CancelTransfer::Cancelled
    }

    pub fn get(&self, id: u64) -> Option<TransferDetail> {
        self.sample_live();
        let g = self.lock();
        if let Some(s) = g.live.get(&id) {
            return Some(TransferDetail {
                summary: summarize_live(s),
                samples: s.samples.iter().cloned().collect(),
                path: s.last_path.clone(),
                blocked_io_ms: Some(s.blocked_io.as_millis() as u64),
            });
        }
        g.completed
            .iter()
            .find(|c| c.summary.id == id.to_string())
            .map(|c| TransferDetail {
                summary: c.summary.clone(),
                samples: c.samples.clone(),
                path: c.path.clone(),
                blocked_io_ms: Some(c.blocked_io_ms),
            })
    }

    pub fn zone_facts(&self, zone: &str, published_serial: u32) -> ZoneTransferFacts {
        self.sample_live();
        let g = self.lock();
        let empty = ZoneFactsMut::default();
        let f = g
            .facts
            .iter()
            .find(|(k, _)| apex_eq(k, zone))
            .map(|(_, v)| v)
            .unwrap_or(&empty);
        let mut view = facts_view(zone, f, &g);
        for p in &mut view.peers {
            p.published_serial = published_serial;
        }
        view
    }

    fn discard_session(&self, id: u64) {
        self.lock().live.remove(&id);
        self.refresh_inflight_gauges();
    }

    /// Remember an inbound SOA check that did not become a transfer.
    pub fn note_inbound_check(&self, zone: &str, kind: XfrKind, outcome: &str) {
        let mut g = self.lock();
        let f = g.facts.entry(zone.to_string()).or_default();
        f.last_in_outcome = Some(outcome.to_string());
        f.last_in_kind = Some(kind);
    }

    fn finish_session(&self, id: u64, outcome: &str, error: Option<String>) {
        let mut g = self.lock();
        let Some(mut s) = g.live.remove(&id) else {
            return;
        };
        s.phase = XfrPhase::Done;
        if let Some(path) = s.start.path.as_ref().and_then(|p| p.sample()) {
            s.last_path = Some(path);
        }
        let elapsed = s.started.elapsed();
        if elapsed.as_secs_f64() > 0.0 {
            s.bytes_per_sec = (s.bytes as f64 / elapsed.as_secs_f64()) as u64;
            s.records_per_sec = (s.records as f64 / elapsed.as_secs_f64()) as u64;
        }
        let mut summary = summarize_live(&s);
        summary.live = false;
        summary.phase = XfrPhase::Done;
        summary.outcome = Some(outcome.to_string());
        summary.error = error;
        summary.stalled = false;
        summary.ended_unix_ms = Some(unix_ms());
        summary.percent = outbound_percent(&s);
        if s.start.direction == XfrDirection::Out
            && s.kind == XfrKind::Axfr
            && outcome == "ok"
            && s.records > 0
        {
            if let Some(serial) = s.serial_to.or(s.start.serial_to) {
                g.facts
                    .entry(s.start.zone.clone())
                    .or_default()
                    .last_axfr_records = Some((serial, s.records));
            }
        }
        if s.ixfr_fallback {
            g.facts
                .entry(s.start.zone.clone())
                .or_default()
                .axfr_fallback_recent += 1;
        }
        if s.start.direction == XfrDirection::In && (outcome == "ok" || outcome == "unchanged") {
            let f = g.facts.entry(s.start.zone.clone()).or_default();
            f.last_in_outcome = Some(outcome.to_string());
            f.last_in_kind = Some(s.kind);
        }
        if s.start.direction == XfrDirection::Out && outcome == "ok" {
            if let (Some(peer), Some(serial)) =
                (s.start.peer.clone(), s.serial_to.or(s.start.serial_to))
            {
                let f = g.facts.entry(s.start.zone.clone()).or_default();
                f.last_out_peer = Some(peer.clone());
                f.last_out_serial = Some(serial);
                f.peers.insert(peer, serial);
            }
        }
        if let Some(m) = crate::inline::observe::metrics() {
            m.record_xfr_bytes(s.start.direction.as_str(), s.kind.as_str(), s.bytes);
            m.record_xfr_duration(
                s.start.direction.as_str(),
                s.kind.as_str(),
                elapsed.as_secs_f64(),
            );
        }
        let zone = s.start.zone.clone();
        let completed = CompletedSession {
            samples: s.samples.iter().cloned().collect(),
            path: s.last_path.clone(),
            blocked_io_ms: s.blocked_io.as_millis() as u64,
            summary,
        };
        g.completed.push_back(completed);
        let mut evicted = Vec::new();
        {
            let done = g.per_zone_done.entry(zone).or_default();
            done.push_back(id);
            while done.len() > per_zone_cap() {
                if let Some(old) = done.pop_front() {
                    evicted.push(old);
                }
            }
        }
        if !evicted.is_empty() {
            g.completed
                .retain(|c| !evicted.iter().any(|old| c.summary.id == old.to_string()));
        }
        while g.completed.len() > completed_cap() {
            if let Some(old) = g.completed.pop_front() {
                if let Ok(oid) = old.summary.id.parse::<u64>() {
                    for q in g.per_zone_done.values_mut() {
                        q.retain(|x| *x != oid);
                    }
                }
            }
        }
        drop(g);
        self.refresh_inflight_gauges();
    }

    fn refresh_inflight_gauges(&self) {
        let Some(m) = crate::inline::observe::metrics() else {
            return;
        };
        let g = self.lock();
        let mut inn = 0i64;
        let mut out = 0i64;
        for s in g.live.values() {
            if is_soa_probe(s) {
                continue;
            }
            match s.start.direction {
                XfrDirection::In => inn += 1,
                XfrDirection::Out => out += 1,
            }
        }
        drop(g);
        m.set_xfr_inflight("in", inn);
        m.set_xfr_inflight("out", out);
    }
}

/// Handle for one live transfer. Drop finishes as `error` if still open.
pub struct XfrHandle {
    registry: Arc<XfrRegistry>,
    id: u64,
    finished: bool,
}

impl XfrHandle {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn records(&self) -> u64 {
        self.with_live(|s| s.records).unwrap_or(0)
    }

    pub fn bytes(&self) -> u64 {
        self.with_live(|s| s.bytes).unwrap_or(0)
    }

    fn with_live<R>(&self, f: impl FnOnce(&mut LiveSession) -> R) -> Option<R> {
        let mut g = self.registry.lock();
        g.live.get_mut(&self.id).map(f)
    }

    pub fn set_phase(&self, phase: XfrPhase) {
        self.with_live(|s| {
            s.phase = phase;
        });
    }

    pub fn set_kind(&self, kind: XfrKind, fallback: bool) {
        self.with_live(|s| {
            s.kind = kind;
            s.ixfr_fallback = fallback;
            if fallback {
                s.reason = Some("ixfr_fallback".into());
            }
        });
    }

    pub fn set_reason(&self, reason: impl Into<String>) {
        self.with_live(|s| {
            s.reason = Some(reason.into());
        });
    }

    pub fn set_peer(&self, peer: impl Into<String>) {
        self.with_live(|s| {
            s.start.peer = Some(peer.into());
        });
    }

    pub fn set_path(&self, path: PathProbe) {
        self.with_live(|s| {
            s.start.path = Some(path);
        });
    }

    pub fn set_transport(&self, transport: XfrTransport) {
        self.with_live(|s| {
            s.start.transport = transport;
        });
    }

    pub fn set_tsig(&self, name: Option<String>) {
        self.with_live(|s| {
            s.start.tsig_key = name;
        });
    }

    pub fn set_serials(&self, from: Option<u32>, to: Option<u32>) {
        self.with_live(|s| {
            if from.is_some() {
                s.serial_from = from;
            }
            if to.is_some() {
                s.serial_to = to;
            }
        });
    }

    pub fn set_records_total(&self, n: u64) {
        self.with_live(|s| {
            s.records_total = Some(n);
        });
    }

    pub fn add_progress(&self, records: u64, bytes: u64, messages: u64, owner: Option<&str>) {
        self.with_live(|s| {
            s.records = s.records.saturating_add(records);
            s.bytes = s.bytes.saturating_add(bytes);
            s.messages = s.messages.saturating_add(messages);
            if let Some(o) = owner {
                s.current_owner = Some(o.to_string());
            }
            s.last_progress = Instant::now();
        });
    }

    pub fn add_applied(&self, n: u64, owner: Option<&str>) {
        self.with_live(|s| {
            s.applied = s.applied.saturating_add(n);
            if let Some(o) = owner {
                s.current_owner = Some(o.to_string());
            }
            s.last_progress = Instant::now();
        });
    }

    pub fn add_blocked_io(&self, d: Duration) {
        self.with_live(|s| {
            s.blocked_io += d;
        });
    }

    pub fn finish(mut self, outcome: &str, error: Option<String>) {
        self.finished = true;
        self.registry.finish_session(self.id, outcome, error);
    }

    /// Drop a live session without writing it to transfer history.
    pub fn discard(mut self) {
        self.finished = true;
        self.registry.discard_session(self.id);
    }

    pub fn is_cancelled(&self) -> bool {
        self.with_live(|s| s.cancelled.load(Ordering::Relaxed))
            .unwrap_or(false)
    }

    pub fn phase(&self) -> Option<XfrPhase> {
        self.with_live(|s| s.phase)
    }

    pub fn kind(&self) -> Option<XfrKind> {
        self.with_live(|s| s.kind)
    }
}

impl Drop for XfrHandle {
    fn drop(&mut self) {
        if !self.finished {
            let cancelled = self.is_cancelled();
            self.registry.finish_session(
                self.id,
                if cancelled { "cancelled" } else { "error" },
                Some(if cancelled {
                    "cancelled by operator".into()
                } else {
                    "transfer ended without finish".into()
                }),
            );
            self.finished = true;
        }
    }
}

fn is_soa_probe(s: &LiveSession) -> bool {
    s.start.direction == XfrDirection::In && s.phase == XfrPhase::SoaProbe
}

fn summarize_live(s: &LiveSession) -> TransferSummary {
    let now = Instant::now();
    let last_progress_ms = now.duration_since(s.last_progress).as_millis() as u64;
    let stalled = s.phase.stallable() && now.duration_since(s.last_progress) >= stall_after();
    TransferSummary {
        id: s.id.to_string(),
        direction: s.start.direction,
        zone: s.start.zone.clone(),
        kind: s.kind,
        ixfr_fallback: s.ixfr_fallback,
        source: s.start.source.clone(),
        catalog: s.start.catalog.clone(),
        peer: s.start.peer.clone(),
        transport: s.start.transport,
        congestion_control: s
            .last_path
            .as_ref()
            .and_then(|p| p.congestion_control.clone()),
        tsig_key: s.start.tsig_key.clone(),
        tls_id: s.start.tls_id.clone(),
        phase: s.phase,
        records: s.records,
        bytes: s.bytes,
        messages: s.messages,
        current_owner: s.current_owner.clone(),
        bytes_per_sec: s.bytes_per_sec,
        records_per_sec: s.records_per_sec,
        elapsed_ms: now.duration_since(s.started).as_millis() as u64,
        last_progress_ms,
        stalled,
        live: true,
        outcome: None,
        serial_from: s.serial_from,
        serial_to: s.serial_to,
        reason: s.reason.clone(),
        error: None,
        percent: outbound_percent(s),
        records_total: if s.start.direction == XfrDirection::Out {
            s.records_total
        } else {
            None
        },
        applied: if s.start.direction == XfrDirection::In && s.applied > 0 {
            Some(s.applied)
        } else {
            None
        },
        started_unix_ms: s.started_unix_ms,
        ended_unix_ms: None,
    }
}

fn outbound_percent(s: &LiveSession) -> Option<u8> {
    if s.start.direction != XfrDirection::Out {
        return None;
    }
    let total = s.records_total.filter(|n| *n > 0)?;
    let pct = ((s.records.min(total) as f64 / total as f64) * 100.0).round() as u8;
    Some(pct.min(100))
}

fn matches_filter(row: &TransferSummary, filter: &TransferFilter) -> bool {
    if let Some(live) = filter.live {
        if row.live != live {
            return false;
        }
    }
    if let Some(d) = filter.direction {
        if row.direction != d {
            return false;
        }
    }
    if let Some(z) = &filter.zone {
        if !apex_eq(z, &row.zone) {
            return false;
        }
    }
    if let Some(o) = &filter.outcome {
        if row.outcome.as_deref() != Some(o.as_str()) {
            return false;
        }
    }
    if let Some(k) = filter.kind {
        if row.kind != k {
            return false;
        }
    }
    true
}

fn facts_view(zone: &str, f: &ZoneFactsMut, inner: &Inner) -> ZoneTransferFacts {
    let live = inner
        .live
        .values()
        .filter(|s| apex_eq(&s.start.zone, zone))
        .map(summarize_live)
        .collect();
    let peers = f
        .peers
        .iter()
        .map(|(peer, serial)| PeerServeLag {
            peer: peer.clone(),
            serial: *serial,
            published_serial: 0,
        })
        .collect();
    ZoneTransferFacts {
        zone: zone.to_string(),
        last_notify_in_unix_ms: f.last_notify_in_unix_ms,
        last_notify_in_peer: f.last_notify_in_peer.clone(),
        last_notify_out_unix_ms: f.last_notify_out_unix_ms,
        last_notify_out_peer: f.last_notify_out_peer.clone(),
        last_notify_out_outcome: f.last_notify_out_outcome.clone(),
        last_in_outcome: f.last_in_outcome.clone(),
        last_in_kind: f.last_in_kind,
        last_out_peer: f.last_out_peer.clone(),
        last_out_serial: f.last_out_serial,
        axfr_fallback_recent: f.axfr_fallback_recent,
        live,
        peers,
        journal_depth: 0,
    }
}

fn apex_eq(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn trim_samples(samples: &mut VecDeque<XfrSample>, cap: usize) {
    while samples.len() > cap {
        samples.pop_front();
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn sample_quic(conn: &quinn::Connection) -> PathStats {
    let st = conn.stats();
    PathStats {
        rtt_us: Some(st.path.rtt.as_micros() as u64),
        min_rtt_us: Some(st.path.min_rtt.as_micros() as u64),
        cwnd: Some(st.path.cwnd),
        lost_packets: Some(st.path.lost_packets),
        sent_packets: Some(st.path.sent_packets),
        lost_bytes: Some(st.path.lost_bytes),
        congestion_events: Some(st.path.congestion_events),
        current_mtu: Some(u64::from(st.path.current_mtu)),
        udp_tx_bytes: Some(st.udp_tx.bytes),
        udp_rx_bytes: Some(st.udp_rx.bytes),
        source: Some("quic".into()),
        ..PathStats::default()
    }
}

#[cfg(target_os = "linux")]
fn sample_tcp(stream: &TcpStream) -> Option<PathStats> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let info = unsafe { info.assume_init() };
    // libc packs the 4-bit Linux fields into one byte: snd in the low nibble.
    let wscale = info.tcpi_snd_rcv_wscale;
    Some(PathStats {
        rtt_us: Some(u64::from(info.tcpi_rtt)),
        min_rtt_us: Some(u64::from(info.tcpi_min_rtt)),
        cwnd: Some(u64::from(info.tcpi_snd_cwnd)),
        mss: Some(u64::from(info.tcpi_snd_mss)),
        snd_wscale: Some(u64::from(wscale & 0x0f)),
        rcv_wscale: Some(u64::from(wscale >> 4)),
        delivery_rate_bps: Some(info.tcpi_delivery_rate),
        total_retrans: Some(u64::from(info.tcpi_total_retrans)),
        bytes_retrans: Some(info.tcpi_bytes_retrans),
        lost: Some(u64::from(info.tcpi_lost)),
        notsent_bytes: Some(u64::from(info.tcpi_notsent_bytes)),
        rwnd_limited_us: Some(info.tcpi_rwnd_limited),
        source: Some("tcp".into()),
        congestion_control: tcp_congestion(fd),
        ..PathStats::default()
    })
}

#[cfg(target_os = "linux")]
fn tcp_congestion(fd: std::os::unix::io::RawFd) -> Option<String> {
    // Linux TCP_CA_NAME_MAX is 16 bytes including the trailing NUL.
    let mut buf = [0u8; 16];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let n = (len as usize).min(buf.len());
    let name = std::str::from_utf8(&buf[..n])
        .ok()?
        .trim_end_matches('\0')
        .trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

#[cfg(not(target_os = "linux"))]
fn sample_tcp(_stream: &TcpStream) -> Option<PathStats> {
    None
}

pub fn parse_id(id: &str) -> Option<u64> {
    id.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start_out(reg: &Arc<XfrRegistry>, kind: XfrKind) -> XfrHandle {
        reg.start(StartXfr {
            direction: XfrDirection::Out,
            zone: "example.com.".into(),
            kind,
            source: None,
            catalog: None,
            peer: Some("192.0.2.1:53".into()),
            transport: XfrTransport::Tcp,
            tsig_key: None,
            tls_id: None,
            serial_from: None,
            serial_to: Some(7),
            path: None,
        })
    }

    #[test]
    fn inbound_never_exposes_percent() {
        let reg = Arc::new(XfrRegistry::new());
        let h = reg.start(StartXfr {
            direction: XfrDirection::In,
            zone: "example.com.".into(),
            kind: XfrKind::Axfr,
            source: None,
            catalog: None,
            peer: Some("192.0.2.53:53".into()),
            transport: XfrTransport::Tcp,
            tsig_key: None,
            tls_id: None,
            serial_from: Some(1),
            serial_to: None,
            path: None,
        });
        h.set_records_total(100);
        h.add_progress(10, 200, 1, Some("www.example.com."));
        let list = reg.list(&TransferFilter::default());
        assert_eq!(list.transfers.len(), 1);
        assert!(list.transfers[0].percent.is_none());
        assert!(list.transfers[0].records_total.is_none());
        h.finish("ok", None);
        let done = reg.list(&TransferFilter {
            live: Some(false),
            ..TransferFilter::default()
        });
        assert!(done.transfers[0].percent.is_none());
        assert!(done.transfers[0].ended_unix_ms.is_some());
    }

    #[test]
    fn live_session_has_start_and_no_end() {
        let reg = Arc::new(XfrRegistry::new());
        let h = start_out(&reg, XfrKind::Axfr);
        let live = reg.get(h.id()).expect("live session");
        assert!(live.summary.started_unix_ms > 0);
        assert!(live.summary.ended_unix_ms.is_none());
        h.finish("ok", None);
        let done = reg
            .get(live.summary.id.parse().unwrap())
            .expect("completed");
        let ended = done.summary.ended_unix_ms.expect("ended timestamp");
        assert!(ended >= done.summary.started_unix_ms);
    }

    #[test]
    fn soa_only_refresh_is_not_listed() {
        let reg = Arc::new(XfrRegistry::new());
        let h = reg.start(StartXfr {
            direction: XfrDirection::In,
            zone: "example.com.".into(),
            kind: XfrKind::Ixfr,
            source: None,
            catalog: None,
            peer: Some("192.0.2.53:53".into()),
            transport: XfrTransport::Tcp,
            tsig_key: None,
            tls_id: None,
            serial_from: Some(1),
            serial_to: Some(1),
            path: None,
        });
        h.set_phase(XfrPhase::SoaProbe);
        let live = reg.list(&TransferFilter::default());
        assert!(
            live.transfers.is_empty(),
            "SOA probe should stay off the transfer list: {:?}",
            live.transfers
        );
        assert_eq!(live.live_in, 0);
        h.discard();
        let done = reg.list(&TransferFilter::default());
        assert!(done.transfers.is_empty());
    }

    #[test]
    fn type_filter_and_fallback_counts_as_axfr() {
        let reg = Arc::new(XfrRegistry::new());
        let ixfr = start_out(&reg, XfrKind::Ixfr);
        ixfr.finish("ok", None);
        let fb = start_out(&reg, XfrKind::Ixfr);
        fb.set_kind(XfrKind::Axfr, true);
        fb.finish("ok", None);
        let axfr = reg.list(&TransferFilter {
            kind: Some(XfrKind::Axfr),
            ..TransferFilter::default()
        });
        assert_eq!(axfr.transfers.len(), 1);
        assert!(axfr.transfers[0].ixfr_fallback);
        let ixfrs = reg.list(&TransferFilter {
            kind: Some(XfrKind::Ixfr),
            ..TransferFilter::default()
        });
        assert_eq!(ixfrs.transfers.len(), 1);
        assert!(!ixfrs.transfers[0].ixfr_fallback);
    }

    #[test]
    fn sample_ring_keeps_last_hour_at_1hz() {
        let cap = DEFAULT_TRANSFER_SAMPLE_CAP;
        let mut samples = VecDeque::new();
        for i in 0..(cap + 25) {
            samples.push_back(XfrSample {
                t_ms: i as u64 * 1000,
                records: i as u64,
                bytes: i as u64,
                bytes_per_sec: 1,
                records_per_sec: 1,
                path: None,
            });
            trim_samples(&mut samples, cap);
        }
        assert_eq!(samples.len(), cap);
        assert_eq!(samples.front().map(|s| s.t_ms), Some(25_000));
        assert_eq!(
            samples.back().map(|s| s.t_ms),
            Some((cap as u64 + 24) * 1000)
        );
    }

    #[test]
    fn sample_cap_change_trims_completed_history() {
        let reg = Arc::new(XfrRegistry::with_sample_cap(4));
        let h = start_out(&reg, XfrKind::Axfr);
        {
            let mut g = reg.lock();
            let s = g.live.get_mut(&h.id()).unwrap();
            for i in 0..4 {
                s.samples.push_back(XfrSample {
                    t_ms: i * 1000,
                    records: i,
                    bytes: i,
                    bytes_per_sec: 1,
                    records_per_sec: 1,
                    path: None,
                });
            }
        }
        h.finish("ok", None);
        reg.set_sample_cap(2);
        let done = reg.get(1).expect("completed");
        assert_eq!(done.samples.len(), 2);
        assert_eq!(done.samples[0].t_ms, 2000);
        assert_eq!(done.samples[1].t_ms, 3000);
    }

    #[test]
    fn sample_live_honours_registry_cap() {
        let reg = Arc::new(XfrRegistry::with_sample_cap(2));
        let h = start_out(&reg, XfrKind::Axfr);
        for _ in 0..4 {
            {
                let mut g = reg.lock();
                let s = g.live.get_mut(&h.id()).unwrap();
                s.last_sample = Instant::now() - SAMPLE_EVERY;
            }
            reg.sample_live();
        }
        let live = reg.get(h.id()).expect("live");
        assert_eq!(live.samples.len(), 2);
        h.finish("ok", None);
    }

    #[test]
    fn completed_ring_is_bounded() {
        let reg = Arc::new(XfrRegistry::new());
        for _ in 0..(per_zone_cap() + 3) {
            start_out(&reg, XfrKind::Axfr).finish("ok", None);
        }
        let list = reg.list(&TransferFilter {
            live: Some(false),
            zone: Some("example.com.".into()),
            ..TransferFilter::default()
        });
        assert!(list.transfers.len() <= per_zone_cap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tcp_session_reports_congestion_control() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let probe = PathProbe::from_tcp(&client).expect("clone tcp for path stats");
        let reg = Arc::new(XfrRegistry::new());
        let h = reg.start(StartXfr {
            direction: XfrDirection::Out,
            zone: "example.com.".into(),
            kind: XfrKind::Axfr,
            source: None,
            catalog: None,
            peer: Some(addr.to_string()),
            transport: XfrTransport::Tcp,
            tsig_key: None,
            tls_id: None,
            serial_from: None,
            serial_to: Some(1),
            path: Some(probe),
        });
        let id = h.id();
        let live = reg.get(id).expect("live session");
        let cc = live
            .path
            .as_ref()
            .and_then(|p| p.congestion_control.as_deref())
            .or(live.summary.congestion_control.as_deref());
        assert!(
            cc.is_some_and(|n| !n.is_empty()),
            "expected TCP_CONGESTION name, got {:?}",
            live.summary.congestion_control
        );
        let path = live.path.as_ref().expect("tcp path sample");
        assert!(
            path.cwnd.is_some_and(|n| n > 0),
            "expected cwnd, got {:?}",
            path.cwnd
        );
        assert!(
            path.mss.is_some_and(|n| n > 0),
            "expected MSS, got {:?}",
            path.mss
        );
        assert!(
            path.snd_wscale.is_some_and(|n| n <= 14),
            "expected snd_wscale 0–14, got {:?}",
            path.snd_wscale
        );
        assert!(
            path.rcv_wscale.is_some_and(|n| n <= 14),
            "expected rcv_wscale 0–14, got {:?}",
            path.rcv_wscale
        );
        h.finish("ok", None);
        let done = reg.get(id).expect("completed session");
        assert!(
            done.summary
                .congestion_control
                .as_deref()
                .is_some_and(|n| !n.is_empty()),
            "completed session should keep congestion control: {:?}",
            done.summary.congestion_control
        );
    }
}
