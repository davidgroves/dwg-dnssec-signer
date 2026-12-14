//! TCP/UDP DNS listener: multi-zone AXFR/IXFR out, UPDATE in, NOTIFY ↔ refresh.

use crate::inline::apply::{apply_rr_delta_with, bump_soa_serial, ApplyOpts, UnsignedDelta};
use crate::inline::client::{patch_soa_serial, soa_serial_from_rdata};
use crate::inline::config::{PublishMode, ResolvedPaths, ResolvedTemplate};
use crate::inline::dnsmsg::{
    build_error, build_response, ixfr_messages, parse_message, AxfrBatcher, Question,
    CLASS_IN, OPCODE_NOTIFY, OPCODE_QUERY, OPCODE_UPDATE, QTYPE_AXFR, QTYPE_IXFR, QTYPE_SOA,
    RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_NXRRSET,
    RCODE_REFUSED, RCODE_SERVFAIL, RCODE_YXDOMAIN, RCODE_YXRRSET, TYPE_ANY,
};
use crate::inline::diff::SignedDiff;
use crate::inline::egress;
use crate::inline::ingress;
use crate::inline::journal::DiffJournal;
use crate::inline::loader;
use crate::inline::notify;
use crate::inline::observe::{
    emit_lifecycle, metrics as observe_metrics, WideEvent, EVENT_DAEMON_START, EVENT_DNS_REQUEST,
    EVENT_ZONE_PUBLISH, EVENT_ZONE_REFRESH, EVENT_ZONE_RESIGN,
};
use crate::inline::publish::{
    published_serial, refresh_published_store, MutationKind, PendingPublish, PublishPolicy,
    PublishedKind, PublishedView,
};
use crate::mem::{check_rss, current_rss, RssWatchdog};
use crate::inline::resign::{self, ResignPolicy};
use crate::inline::state::InlineZone;
use crate::name::SortKey;
use crate::rr::types::RrType;
use serde_json::json;
use crate::inline::tsig::{
    error_tsig, sign_response, verify_inbound, TsigContext, TsigKey, TsigKeyStore, VerifyOutcome,
};
use crate::inline::view::{
    for_each_published_signed_rr, for_each_signed_rr, soa_rr, soa_rr_from_published,
    soa_rr_from_store, WireRr,
};
use crate::rr::types;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Parameters for a queued upstream refresh (timer / NOTIFY / control API).
#[derive(Clone, Copy, Debug, Default)]
pub struct RefreshRequest {
    /// Skip "same serial" / "upstream behind" short-circuits.
    pub force: bool,
    /// Skip IXFR and pull a full AXFR.
    pub axfr: bool,
}

/// How a zone entered [`ServeState::zones`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZoneRole {
    Static,
    Catalog,
    CatalogMember { catalog: String },
}

/// Per-member tracking inside a catalog consumer.
#[derive(Clone, Debug)]
pub struct MemberInfo {
    pub label: String,
    pub template: String,
    /// Catalog XFR properties fingerprint (0 when feature off).
    pub props_fingerprint: u64,
}

/// Runtime policy for one catalog zone.
#[derive(Clone, Debug)]
pub struct CatalogRuntime {
    pub default_template: String,
    pub groups: HashMap<String, String>,
    pub members: HashMap<String, MemberInfo>,
    pub xfr_properties: bool,
    pub allow_xfr_override: bool,
}

/// Resolved upstream with optional TSIG key material.
#[derive(Clone, Debug)]
pub struct RuntimeUpstream {
    pub addr: String,
    pub tsig: Option<TsigKey>,
}

/// Outbound NOTIFY peer with optional per-target TSIG.
#[derive(Clone, Debug)]
pub struct RuntimeNotifyPeer {
    pub addr: String,
    pub tsig: Option<TsigKey>,
}

/// UPDATE class NONE (delete this RR).
const CLASS_NONE: u16 = 254;
/// UPDATE class ANY (delete RRset / name; also used in prerequisites).
const CLASS_ANY: u16 = 255;

/// Per-zone runtime. Catalogs insert/remove [`ZoneRole::CatalogMember`] entries.
pub struct ZoneRuntime {
    pub zone: InlineZone,
    /// Directory of BIND `K*` key pairs for this zone.
    pub key_dir: PathBuf,
    /// Durable redb directory when set; `None` = memory store. Used by soft config reload.
    pub data_dir: Option<PathBuf>,
    /// Parental / lifecycle hooks for this zone (from `[hooks]` / zone override).
    pub hooks: Option<crate::crypto::rollover::HookConfig>,
    /// Optional signer-side parent DS observer config.
    pub parent_ds: Option<crate::inline::parent_ds::ParentDsConfig>,
    /// Secondary-visible journal in stream mode; unused when [`Self::published`] is set.
    pub journal: DiffJournal,
    pub upstreams: Vec<RuntimeUpstream>,
    pub refresh_secs: u64,
    pub notify_peers: Vec<RuntimeNotifyPeer>,
    pub ddns_peers: Vec<String>,
    /// Fallback TSIG for DDNS / legacy single-key NOTIFY.
    pub egress_tsig: Option<TsigKey>,
    pub allow_transfer: crate::inline::config::TransferAcl,
    pub allow_query: Option<crate::inline::acl::AclPolicy>,
    /// Peer IP ACL for DNS UPDATE (default: loopback).
    pub allow_update: crate::inline::acl::PeerAcl,
    /// Peer IP ACL for inbound NOTIFY (default: any).
    pub allow_notify: crate::inline::acl::PeerAcl,
    /// Set by `serve_tcp` for zones with upstream; leave `None` at construction.
    pub refresh_tx: Option<std::sync::mpsc::SyncSender<RefreshRequest>>,
    pub role: ZoneRole,
    pub resign: ResignPolicy,
    /// Sharded RRSIG sweep cursor (last examined key).
    pub resign_cursor: Option<(SortKey, RrType)>,
    /// Cursor for keyset-mismatch resign sweeps during rollover.
    pub keyset_cursor: Option<(SortKey, RrType)>,
    pub resign_last_tick: Option<Instant>,
    pub publish: PublishPolicy,
    /// Frozen secondary view when `publish.mode == Periodic`.
    pub published: Option<PublishedView>,
    pub pending: PendingPublish,
    /// Apex ZONEMD hash algorithm; only valid with periodic publish.
    pub zonemd: Option<crate::cli::ZonemdHash>,
    /// Explicit ZONEMD TTL; `None` = SOA TTL at publish time.
    pub zonemd_ttl: Option<u32>,
    /// Signer-owned apex TXT annotation rules.
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
}

impl ZoneRuntime {
    pub fn has_upstream(&self) -> bool {
        !self.upstreams.is_empty()
    }

    pub fn apex(&self) -> &str {
        &self.zone.cfg.apex
    }

    /// SOA serial visible to secondaries (published snapshot in periodic mode).
    pub fn published_serial(&self) -> u32 {
        match &self.published {
            Some(p) => published_serial(p, self.zone.store.as_ref()).unwrap_or(0),
            None => self.zone.soa_serial(),
        }
    }

    pub(crate) fn serve_journal(&self) -> &DiffJournal {
        match &self.published {
            Some(p) => &p.journal,
            None => &self.journal,
        }
    }

    pub fn serve_journal_len(&self) -> usize {
        self.serve_journal().len()
    }

    fn serve_soa(&self) -> Result<WireRr> {
        match &self.published {
            Some(p) => {
                let apex_key = self.zone.apex_key()?;
                match p.kind {
                    PublishedKind::Memory => {
                        let store = p
                            .memory_store()
                            .context("periodic memory publish missing store")?;
                        soa_rr_from_store(store, &apex_key)
                    }
                    PublishedKind::Durable => {
                        let redb = self
                            .zone
                            .store
                            .as_redb()
                            .context("durable publish requires redb")?;
                        soa_rr_from_published(redb, &apex_key)
                    }
                }
            }
            None => soa_rr(&self.zone),
        }
    }

    fn request_refresh(&self) {
        self.queue_refresh(RefreshRequest::default());
    }

    /// Queue an upstream refresh (NOTIFY / control API). No-op without upstream.
    /// Bounded channel: on overflow, drop the request (timer / next NOTIFY retries).
    pub fn queue_refresh(&self, req: RefreshRequest) {
        if let Some(tx) = &self.refresh_tx {
            match tx.try_send(req) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {
                    let mut ev = WideEvent::new("zone.refresh_queue_full");
                    ev.set_str("zone", self.apex());
                    ev.warn("refresh queue full; dropping request");
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {}
            }
        }
    }

    /// Send outbound NOTIFY to configured peers (best-effort).
    pub fn notify_now(&self) {
        self.announce_notify_unchecked();
    }

    /// Route a working-zone mutation through stream or periodic publish.
    pub fn after_mutation(&mut self, kind: MutationKind) {
        match self.publish.mode {
            PublishMode::Stream => match kind {
                MutationKind::Diff(diff) => {
                    if let Some(m) = observe_metrics() {
                        m.set_soa_serial(self.apex(), diff.to_serial);
                        m.set_rss_bytes(current_rss() as i64);
                    }
                    self.push_ddns_unchecked(&diff);
                    self.journal.push(diff);
                    if let Some(m) = observe_metrics() {
                        m.set_journal_depth(self.apex(), self.journal.len());
                    }
                    let _ = self.zone.store.save_journal(&self.journal);
                    self.announce_notify_unchecked();
                }
                MutationKind::IngressReplace => {
                    self.journal.clear();
                    let _ = self.zone.store.save_journal(&self.journal);
                    if let Some(m) = observe_metrics() {
                        m.set_soa_serial(self.apex(), self.zone.soa_serial());
                        m.set_journal_depth(self.apex(), 0);
                    }
                    self.announce_notify_unchecked();
                }
            },
            PublishMode::Periodic => {
                match kind {
                    MutationKind::Diff(diff) => self.pending.note_diff(diff),
                    MutationKind::IngressReplace => self.pending.note_ingress_replace(),
                }
                if let Some(m) = observe_metrics() {
                    m.set_working_soa_serial(self.apex(), self.zone.soa_serial());
                    m.set_publish_dirty(self.apex(), self.pending.dirty);
                    m.set_soa_serial(self.apex(), self.published_serial());
                }
            }
        }
    }

    /// Coalesce pending changes into one published serial (periodic mode).
    ///
    /// When [`Self::zonemd`] is set, hashes the working zone (single-threaded)
    /// under the serve lock before refreshing the published view — the publish
    /// schedule stretches for the duration.
    pub fn publish_now(&mut self) -> Result<bool> {
        if !self.publish.is_periodic() || !self.pending.dirty {
            return Ok(false);
        }
        if self.published.is_none() {
            bail!("periodic publish missing published view");
        }
        let start = Instant::now();
        let from = self.published_serial();
        let (mut changes, journal_reset) = self.pending.take_for_publish();
        let restore_pending = |pending: &mut PendingPublish,
                               changes: Vec<crate::inline::diff::RrChange>,
                               journal_reset: bool| {
            pending.dirty = true;
            if pending.dirty_since.is_none() {
                pending.dirty_since = Some(Instant::now());
            }
            pending.changes = changes;
            pending.journal_reset = journal_reset;
        };

        if !journal_reset && self.zone.soa_serial() == from {
            let to = from.wrapping_add(1);
            let mut bump = SignedDiff {
                from_serial: from,
                to_serial: to,
                changes: Vec::new(),
            };
            self.zone.begin_write()?;
            match bump_soa_serial(&mut self.zone, &mut bump, to).and_then(|_| {
                crate::inline::sign_queue::flush_signatures(&mut self.zone, &mut bump)?;
                self.zone.set_soa_serial(to)?;
                Ok(())
            }) {
                Ok(()) => self.zone.commit_write()?,
                Err(e) => {
                    self.zone.abort_write();
                    restore_pending(&mut self.pending, changes, journal_reset);
                    return Err(e);
                }
            }
            changes.extend(bump.changes);
        }

        let to = self.zone.soa_serial();
        let mut zonemd_ms = 0u64;
        if let Some(hash) = self.zonemd {
            let mut zdiff = SignedDiff {
                from_serial: from,
                to_serial: to,
                changes: Vec::new(),
            };
            self.zone.begin_write()?;
            let zonemd_ttl = self.zonemd_ttl;
            match crate::inline::zonemd::apply_zonemd_at_publish(
                &mut self.zone,
                &mut zdiff,
                hash,
                zonemd_ttl,
            ) {
                Ok(elapsed) => {
                    self.zone.commit_write()?;
                    zonemd_ms = elapsed.as_millis() as u64;
                    changes.extend(zdiff.changes);
                    if let Some(m) = observe_metrics() {
                        m.record_zonemd(self.apex(), elapsed.as_secs_f64());
                    }
                }
                Err(e) => {
                    self.zone.abort_write();
                    restore_pending(&mut self.pending, changes, journal_reset);
                    return Err(e);
                }
            }
        }

        {
            let published = self.published.as_mut().unwrap();
            if let Err(e) = refresh_published_store(published, self.zone.store.as_mut()) {
                restore_pending(&mut self.pending, changes, journal_reset);
                return Err(e);
            }
        }
        let published = self.published.as_mut().unwrap();

        let diff = if journal_reset {
            published.journal.clear();
            None
        } else {
            let d = SignedDiff {
                from_serial: from,
                to_serial: to,
                changes,
            };
            published.journal.push(d.clone());
            Some(d)
        };
        let journal_depth = published.journal.len();
        let _ = self.zone.store.save_journal(&published.journal);

        if let Some(ref d) = diff {
            self.push_ddns_unchecked(d);
        }
        self.announce_notify_unchecked();

        let duration_ms = start.elapsed().as_millis() as u64;
        let interval_ms = self.publish.interval_secs.saturating_mul(1000);
        let mut ev = WideEvent::new(EVENT_ZONE_PUBLISH);
        ev.set_str("zone", self.apex());
        ev.set_str("mode", "periodic");
        ev.set_u64("serial_from", u64::from(from));
        ev.set_u64("serial_to", u64::from(to));
        ev.set_u64(
            "rr_changes",
            diff.as_ref().map(|d| d.changes.len() as u64).unwrap_or(0),
        );
        ev.set_bool("journal_reset", journal_reset);
        ev.set_u64("duration_ms", duration_ms);
        if self.zonemd.is_some() {
            ev.set_u64("zonemd_ms", zonemd_ms);
        }
        if interval_ms > 0 && duration_ms > interval_ms {
            ev.warn(format!(
                "publish took {duration_ms}ms (> publish_interval {interval_ms}ms); \
                 schedule stretches — ZONEMD/publish hold the serve lock and do not overlap"
            ));
        }

        if let Some(m) = observe_metrics() {
            m.set_soa_serial(self.apex(), to);
            m.set_working_soa_serial(self.apex(), to);
            m.set_publish_dirty(self.apex(), false);
            m.set_journal_depth(self.apex(), journal_depth);
            m.record_publish(self.apex());
        }
        Ok(true)
    }

    /// Guard used when a caller incorrectly stream-publishes under periodic mode.
    #[allow(dead_code)]
    fn warn_stream_while_periodic(&self, what: &str) {
        let mut ev = WideEvent::new("publish.stream_while_periodic");
        ev.set_str("zone", self.apex());
        ev.set_str("action", what);
        ev.warn(format!(
            "stream {what} attempted while publish_mode=periodic; deferred to publish timer"
        ));
        if let Some(m) = observe_metrics() {
            m.record_publish_guard_warning(self.apex());
        }
    }

    /// Prefer [`Self::after_mutation`] / [`Self::publish_now`]. Warns under periodic mode.
    #[allow(dead_code)]
    fn announce_notify(&self) {
        if self.publish.is_periodic() {
            self.warn_stream_while_periodic("notify");
            return;
        }
        self.announce_notify_unchecked();
    }

    fn announce_notify_unchecked(&self) {
        if self.notify_peers.is_empty() {
            return;
        }
        let soa = match self.serve_soa() {
            Ok(s) => s,
            Err(e) => {
                let mut ev = WideEvent::new("notify.out");
                ev.set_str("zone", self.apex());
                ev.error(format!("no SOA: {e:#}"));
                return;
            }
        };
        for peer in &self.notify_peers {
            let addrs = match notify::parse_peers(std::slice::from_ref(&peer.addr)) {
                Ok(a) => a,
                Err(e) => {
                    let mut ev = WideEvent::new("notify.out");
                    ev.set_str("zone", self.apex());
                    ev.set_str("peer", &peer.addr);
                    ev.error(format!("{e:#}"));
                    continue;
                }
            };
            let tsig = peer.tsig.as_ref().or(self.egress_tsig.as_ref());
            if let Err(e) = notify::send_notify(self.apex(), &soa, &addrs, tsig) {
                let mut ev = WideEvent::new("notify.out");
                ev.set_str("zone", self.apex());
                ev.set_str("peer", &peer.addr);
                ev.error(format!("{e:#}"));
                if let Some(m) = observe_metrics() {
                    m.record_notify_out(self.apex(), "error");
                }
            } else if let Some(m) = observe_metrics() {
                m.record_notify_out(self.apex(), "ok");
            }
        }
    }

    /// Prefer [`Self::after_mutation`] / [`Self::publish_now`]. Warns under periodic mode.
    #[allow(dead_code)]
    fn push_ddns(&self, diff: &SignedDiff) {
        if self.publish.is_periodic() {
            self.warn_stream_while_periodic("ddns");
            return;
        }
        self.push_ddns_unchecked(diff);
    }

    fn push_ddns_unchecked(&self, diff: &SignedDiff) {
        if self.ddns_peers.is_empty() {
            return;
        }
        match self.serve_soa() {
            Ok(soa) => egress::push_update_peers(
                self.apex(),
                &soa,
                diff,
                &self.ddns_peers,
                self.egress_tsig.as_ref(),
            ),
            Err(e) => {
                let mut ev = WideEvent::new("ddns.out");
                ev.set_str("zone", self.apex());
                ev.error(format!("no SOA: {e:#}"));
            }
        }
    }
}

/// Multi-zone daemon state (QNAME demux). Catalogs manage member zones dynamically.
pub struct ServeState {
    pub zones: BTreeMap<String, ZoneRuntime>,
    /// Keys accepted on the listen socket (transfers, UPDATE, NOTIFY).
    pub tsig: TsigKeyStore,
    pub tsig_required: bool,
    pub templates: HashMap<String, ResolvedTemplate>,
    pub catalogs: BTreeMap<String, CatalogRuntime>,
    pub paths: ResolvedPaths,
    /// Peak RSS cap when set.
    pub memory_limit: Option<usize>,
    /// In-flight AXFR count (bounded under a memory limit).
    axfr_inflight: Arc<AtomicUsize>,
    /// Cleared when the TCP accept loop exits; used to stop refresh threads.
    running: Option<Arc<AtomicBool>>,
}

impl ServeState {
    pub fn empty(tsig: TsigKeyStore) -> Self {
        Self {
            zones: BTreeMap::new(),
            tsig,
            tsig_required: false,
            templates: HashMap::new(),
            catalogs: BTreeMap::new(),
            paths: ResolvedPaths::default(),
            memory_limit: None,
            axfr_inflight: Arc::new(AtomicUsize::new(0)),
            running: None,
        }
    }

    /// Single-zone helper (tests / CLI without TOML).
    pub fn new(zone: InlineZone, journal_cap: usize) -> Self {
        let apex = zone.cfg.apex.clone();
        let mut st = Self::empty(TsigKeyStore::new());
        st.zones.insert(
            apex,
            ZoneRuntime {
                zone,
                key_dir: PathBuf::new(),
                data_dir: None,
                hooks: None,
                parent_ds: None,
                journal: DiffJournal::new(journal_cap),
                upstreams: Vec::new(),
                refresh_secs: 0,
                notify_peers: Vec::new(),
                ddns_peers: Vec::new(),
                egress_tsig: None,
                allow_transfer: crate::inline::config::TransferAcl::Unrestricted,
                allow_query: None,
                allow_update: crate::inline::acl::PeerAcl::loopback(),
                allow_notify: crate::inline::acl::PeerAcl::Any,
                refresh_tx: None,
                role: ZoneRole::Static,
                resign: ResignPolicy::default(),
                resign_cursor: None,
                keyset_cursor: None,
                resign_last_tick: None,
                publish: PublishPolicy::stream(),
                published: None,
                pending: PendingPublish::default(),
                zonemd: None,
                zonemd_ttl: None,
                apex_txt: Vec::new(),
            },
        );
        st
    }

    pub fn insert_zone(&mut self, rt: ZoneRuntime) -> Result<()> {
        let apex = InlineZone::normalize_owner(rt.apex());
        if self.zones.contains_key(&apex) {
            bail!("zone {apex} already loaded");
        }
        self.zones.insert(apex, rt);
        Ok(())
    }

    pub fn remove_zone(&mut self, name: &str) -> Option<ZoneRuntime> {
        self.zones.remove(&InlineZone::normalize_owner(name))
    }

    pub fn get(&self, name: &str) -> Option<&ZoneRuntime> {
        self.zones.get(&InlineZone::normalize_owner(name))
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut ZoneRuntime> {
        self.zones.get_mut(&InlineZone::normalize_owner(name))
    }

    /// Longest-match zone for a query name (walk parent labels toward the root).
    pub fn zone_for_qname(&self, qname: &str) -> Option<&ZoneRuntime> {
        let mut name = InlineZone::normalize_owner(qname);
        loop {
            if let Some(rt) = self.zones.get(&name) {
                return Some(rt);
            }
            if name == "." || name.is_empty() {
                return None;
            }
            match name.find('.') {
                Some(i) => {
                    let rest = &name[i + 1..];
                    name = if rest.is_empty() {
                        ".".to_string()
                    } else {
                        rest.to_string()
                    };
                }
                None => return None,
            }
        }
    }

    pub fn zone_names(&self) -> impl Iterator<Item = &str> {
        self.zones.keys().map(|s| s.as_str())
    }
}

pub struct ServeOptions {
    pub listen: String,
    pub listen_udp: bool,
    /// Peak RSS cap; `None` = uncapped.
    pub memory_limit: Option<usize>,
    /// Max concurrent TCP DNS connections; `0` = unlimited.
    pub max_connections: usize,
    /// TCP read/write idle timeout.
    pub tcp_idle: Duration,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:5353".into(),
            listen_udp: true,
            memory_limit: None,
            max_connections: 256,
            tcp_idle: Duration::from_secs(60),
        }
    }
}

fn lock_state(state: &Mutex<ServeState>) -> std::sync::MutexGuard<'_, ServeState> {
    // Recover from a poisoned mutex so one panicking handler cannot take down serve.
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Accept TCP/UDP until SIGTERM/SIGINT (Unix) or accept loop exit.
pub fn serve_tcp(opts: ServeOptions, state: Arc<Mutex<ServeState>>) -> Result<()> {
    let running = Arc::new(AtomicBool::new(true));
    install_shutdown_handler(Arc::clone(&running));
    let _watchdog = opts.memory_limit.map(RssWatchdog::start);
    let conn_count = Arc::new(AtomicUsize::new(0));
    {
        let mut st = lock_state(&state);
        st.running = Some(Arc::clone(&running));
        st.memory_limit = opts.memory_limit;
        if let Some(limit) = opts.memory_limit {
            check_rss(limit).context("RSS over memory_limit at serve start")?;
            if let Some(m) = observe_metrics() {
                m.set_rss_limit(limit as i64);
                m.set_rss_bytes(current_rss() as i64);
            }
        }
        refresh_zone_gauges(&st);
        let zone_names: Vec<_> = st.zone_names().map(|s| s.to_string()).collect();
        emit_lifecycle(
            EVENT_DAEMON_START,
            &[
                ("zones", json!(st.zones.len())),
                ("catalogs", json!(st.catalogs.len())),
                ("zone_names", json!(zone_names)),
                ("tsig_required", json!(st.tsig_required)),
                ("listen", json!(opts.listen)),
                ("listen_udp", json!(opts.listen_udp)),
                (
                    "memory_limit",
                    json!(opts.memory_limit.map(|n| n as u64)),
                ),
                ("max_connections", json!(opts.max_connections as u64)),
                ("tcp_idle_secs", json!(opts.tcp_idle.as_secs())),
            ],
        );
        let apexes: Vec<_> = st
            .zones
            .iter()
            .filter(|(_, z)| z.has_upstream() && z.refresh_tx.is_none())
            .map(|(a, _)| a.clone())
            .collect();
        for apex in apexes {
            arm_refresh_locked(&mut st, &state, &apex);
        }
        // Always start maintainer loops so soft config reload can enable resign /
        // periodic publish on zones that were idle at boot without respawning.
        {
            let st_arc = Arc::clone(&state);
            let run = Arc::clone(&running);
            thread::spawn(move || resign_maintainer_loop(st_arc, run));
        }
        {
            let st_arc = Arc::clone(&state);
            let run = Arc::clone(&running);
            thread::spawn(move || publish_maintainer_loop(st_arc, run));
        }
    }

    if opts.listen_udp {
        let st = Arc::clone(&state);
        let listen = opts.listen.clone();
        let run = Arc::clone(&running);
        thread::spawn(move || {
            if let Err(e) = serve_udp(&listen, st, run) {
                let mut ev = WideEvent::new("daemon.udp_stop");
                ev.error(format!("{e:#}"));
            }
        });
    }

    let listener = TcpListener::bind(&opts.listen).context("bind TCP")?;
    listener
        .set_nonblocking(true)
        .context("set TCP listener nonblocking")?;
    while running.load(Ordering::Relaxed) {
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                let mut ev = WideEvent::new("daemon.accept_error");
                ev.error(format!("{e}"));
                continue;
            }
        };
        if let Err(e) = stream.set_nonblocking(false) {
            let mut ev = WideEvent::new("daemon.connection_error");
            ev.error(format!("set blocking: {e}"));
            continue;
        }
        if opts.max_connections > 0
            && conn_count.load(Ordering::Relaxed) >= opts.max_connections
        {
            let mut ev = WideEvent::new("daemon.connection_refused");
            ev.warn("max_connections reached");
            drop(stream);
            continue;
        }
        conn_count.fetch_add(1, Ordering::Relaxed);
        let st = Arc::clone(&state);
        let idle = opts.tcp_idle;
        let counter = Arc::clone(&conn_count);
        thread::spawn(move || {
            let _guard = ConnCountGuard(counter);
            if let Err(e) = handle_connection(stream, st, idle) {
                let mut ev = WideEvent::new("daemon.connection_error");
                ev.error(format!("{e:#}"));
            }
        });
    }
    emit_lifecycle("daemon.stop", &[]);
    Ok(())
}

struct ConnCountGuard(Arc<AtomicUsize>);

impl Drop for ConnCountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn install_shutdown_handler(running: Arc<AtomicBool>) {
    #[cfg(unix)]
    {
        use std::sync::atomic::AtomicBool as StdAtomicBool;
        static TERM: StdAtomicBool = StdAtomicBool::new(false);

        // SAFETY: handler only stores an AtomicBool (async-signal-safe).
        unsafe extern "C" fn on_term(_: libc::c_int) {
            TERM.store(true, Ordering::SeqCst);
        }
        unsafe {
            libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, on_term as *const () as libc::sighandler_t);
        }
        thread::Builder::new()
            .name("sigterm-watch".into())
            .spawn(move || loop {
                thread::sleep(Duration::from_millis(200));
                if TERM.swap(false, Ordering::SeqCst) {
                    emit_lifecycle("daemon.shutdown_signal", &[]);
                    running.store(false, Ordering::Relaxed);
                    break;
                }
                if !running.load(Ordering::Relaxed) {
                    break;
                }
            })
            .ok();
    }
    #[cfg(not(unix))]
    {
        let _ = running;
    }
}

fn refresh_zone_gauges(st: &ServeState) {
    let Some(m) = observe_metrics() else {
        return;
    };
    let mut static_n = 0i64;
    let mut catalog_n = 0i64;
    let mut member_n = 0i64;
    for z in st.zones.values() {
        match &z.role {
            ZoneRole::Static => static_n += 1,
            ZoneRole::Catalog => catalog_n += 1,
            ZoneRole::CatalogMember { .. } => member_n += 1,
        }
        m.set_soa_serial(z.apex(), z.published_serial());
        m.set_working_soa_serial(z.apex(), z.zone.soa_serial());
        m.set_unsigned_soa_serial(z.apex(), z.zone.unsigned_soa_serial());
        m.set_publish_dirty(z.apex(), z.pending.dirty);
        m.set_journal_depth(z.apex(), z.serve_journal().len());
    }
    m.set_zones("static", static_n);
    m.set_zones("catalog", catalog_n);
    m.set_zones("member", member_n);
    for (cat, rt) in &st.catalogs {
        m.set_catalog_members(cat, rt.members.len() as i64);
    }
}

fn serve_udp(listen: &str, state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) -> Result<()> {
    let sock = UdpSocket::bind(listen).context("bind UDP")?;
    sock.set_read_timeout(Some(Duration::from_secs(1))).ok();
    let mut buf = [0u8; 4096];
    while running.load(Ordering::Relaxed) {
        let (n, peer) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let msg = &buf[..n];
        match process_message(msg, &state, Some(peer)) {
            Ok(replies) => {
                for r in replies {
                    if let Err(e) = sock.send_to(&r, peer) {
                        let mut ev = WideEvent::new("daemon.udp_reply_error");
                        ev.set_str("peer", peer.to_string());
                        ev.error(format!("{e}"));
                    }
                }
            }
            Err(e) => {
                let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
                ev.set_str("peer", peer.to_string());
                ev.error(format!("{e:#}"));
            }
        }
    }
    Ok(())
}

/// Start a refresh thread for `apex` if it has upstream and none is running.
pub fn arm_refresh(state: &Arc<Mutex<ServeState>>, apex: &str) {
    let mut st = lock_state(state);
    arm_refresh_locked(&mut st, state, apex);
}

fn resign_maintainer_loop(state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) {
    let tick = Duration::from_secs(1);
    while running.load(Ordering::Relaxed) {
        thread::sleep(tick);
        let apexes: Vec<String> = {
            let st = lock_state(&state);
            st.zones
                .iter()
                .filter(|(_, z)| z.resign.enabled)
                .map(|(a, _)| a.clone())
                .collect()
        };
        for apex in apexes {
            if !running.load(Ordering::Relaxed) {
                break;
            }
            if let Err(e) = do_resign_zone(&state, &apex) {
                let mut ev = WideEvent::new(EVENT_ZONE_RESIGN);
                ev.set_str("zone", &apex);
                ev.error(format!("{e:#}"));
            }
        }
    }
}

fn publish_maintainer_loop(state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) {
    let tick = Duration::from_secs(1);
    while running.load(Ordering::Relaxed) {
        thread::sleep(tick);
        let apexes: Vec<String> = {
            let st = lock_state(&state);
            st.zones
                .iter()
                .filter(|(_, z)| z.publish.is_periodic() && z.pending.dirty)
                .map(|(a, _)| a.clone())
                .collect()
        };
        for apex in apexes {
            if !running.load(Ordering::Relaxed) {
                break;
            }
            let mut st = lock_state(&state);
            let Some(rt) = st.zones.get_mut(&apex) else {
                continue;
            };
            let interval = Duration::from_secs(rt.publish.interval_secs.max(1));
            if !rt.pending.publish_due(interval) {
                continue;
            }
            if let Err(e) = rt.publish_now() {
                let mut ev = WideEvent::new(EVENT_ZONE_PUBLISH);
                ev.set_str("zone", &apex);
                ev.error(format!("{e:#}"));
            }
        }
    }
}

fn do_resign_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<()> {
    let mut st = lock_state(state);
    let Some(rt) = st.zones.get_mut(apex) else {
        return Ok(());
    };
    if !rt.resign.enabled {
        return Ok(());
    }
    let interval = Duration::from_secs(rt.resign.interval_secs.max(1));
    if let Some(last) = rt.resign_last_tick {
        if last.elapsed() < interval {
            return Ok(());
        }
    }
    let mut ev = WideEvent::new(EVENT_ZONE_RESIGN);
    ev.set_str("zone", apex);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    // Rebuild SigningPlan when a key timing boundary is reached.
    if !rt.key_dir.as_os_str().is_empty() {
        if let Some(wake) = crate::inline::keys::next_key_wake(&rt.zone.keys, now) {
            if wake <= now {
                let key_dir = rt.key_dir.clone();
                let _ = crate::inline::rollover_api::zone_reload_keys(
                    &mut rt.zone,
                    &key_dir,
                    now,
                    crate::inline::keys::ApexDnssecPolicy::default(),
                );
            }
        }
    }
    let policy = rt.resign.clone();
    let start = std::time::Instant::now();
    let bump = rt.publish.bump_serial_on_mutate();
    let (diff, stats) =
        resign::resign_shard(&mut rt.zone, &policy, &mut rt.resign_cursor, now, bump)?;
    rt.resign_last_tick = Some(Instant::now());
    ev.set_u64("examined", stats.examined as u64);
    ev.set_u64("resigned", stats.resigned as u64);
    ev.set_bool("wrapped", stats.wrapped);
    ev.set_u64("serial", u64::from(rt.published_serial()));
    if let Some(m) = observe_metrics() {
        m.record_resign(
            apex,
            stats.examined as u64,
            stats.resigned as u64,
            start.elapsed().as_secs_f64(),
        );
    }
    if let Some(diff) = diff {
        rt.after_mutation(MutationKind::Diff(diff));
    }

    // During an active rollover, also sweep RRsets whose signer set is stale.
    if !rt.key_dir.as_os_str().is_empty() {
        if let Ok(Some(roll)) = crate::crypto::rollover::load_roll_state(&rt.key_dir) {
            if !roll.phase.is_terminal() {
                let key_dir = rt.key_dir.clone();
                let (ks_diff, ks_stats) = crate::inline::rollover_api::zone_keyset_sweep(
                    &mut rt.zone,
                    &key_dir,
                    &mut rt.keyset_cursor,
                    policy.examine_budget,
                    policy.resign_limit,
                    now,
                    bump,
                )?;
                ev.set_u64("keyset_examined", ks_stats.examined as u64);
                ev.set_u64("keyset_resigned", ks_stats.resigned as u64);
                ev.set_u64("keyset_mismatched", ks_stats.mismatched as u64);
                if let Some(diff) = ks_diff {
                    rt.after_mutation(MutationKind::Diff(diff));
                }
            }
        }
    }
    Ok(())
}

fn arm_refresh_locked(st: &mut ServeState, state: &Arc<Mutex<ServeState>>, apex: &str) {
    let Some(rt) = st.zones.get_mut(apex) else {
        return;
    };
    if !rt.has_upstream() || rt.refresh_tx.is_some() {
        return;
    }
    let Some(run) = st.running.clone() else {
        return;
    };
    let interval = rt.refresh_secs;
    // Bound the refresh queue so NOTIFY floods cannot grow without limit.
    let (tx, rx) = mpsc::sync_channel::<RefreshRequest>(8);
    rt.refresh_tx = Some(tx);
    let upstream_summary = rt
        .upstreams
        .iter()
        .map(|u| u.addr.as_str())
        .collect::<Vec<_>>()
        .join(",");
    emit_lifecycle(
        "zone.refresh_armed",
        &[
            ("zone", json!(apex)),
            ("upstream", json!(upstream_summary)),
            ("refresh_secs", json!(interval)),
        ],
    );
    let st_arc = Arc::clone(state);
    let apex_c = apex.to_string();
    thread::spawn(move || loop {
        if !run.load(Ordering::Relaxed) {
            break;
        }
        match rx.recv_timeout(if interval == 0 {
            Duration::from_secs(3600)
        } else {
            Duration::from_secs(interval.max(1))
        }) {
                    Ok(req) => {
                        if let Err(e) = do_refresh_zone(&st_arc, &apex_c, req) {
                            let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
                            ev.set_str("zone", &apex_c);
                            ev.error(format!("{e:#}"));
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if let Err(e) = do_refresh_zone(&st_arc, &apex_c, RefreshRequest::default())
                        {
                            let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
                            ev.set_str("zone", &apex_c);
                            ev.error(format!("{e:#}"));
                        }
                    }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    });
}

fn do_refresh_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    req: RefreshRequest,
) -> Result<()> {
    let mut st = lock_state(state);
    let Some(rt) = st.get_mut(apex) else {
        return Ok(());
    };
    if !rt.has_upstream() {
        return Ok(());
    }
    let upstream_owned = rt.upstreams.clone();
    let upstream_summary = upstream_owned
        .iter()
        .map(|u| u.addr.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
    ev.set_str("zone", apex);
    ev.set_str("upstream", &upstream_summary);
    ev.set_bool("force", req.force);
    ev.set_bool("axfr", req.axfr);
    let is_catalog = matches!(rt.role, ZoneRole::Catalog);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let tries: Vec<ingress::UpstreamTry<'_>> = upstream_owned
        .iter()
        .map(|u| ingress::UpstreamTry {
            addr: u.addr.as_str(),
            tsig: u.tsig.as_ref(),
        })
        .collect();
    let apex_txt = rt.apex_txt.clone();
    let outcome = match ingress::refresh_from_upstreams(
        &mut rt.zone,
        &tries,
        now,
        req.force,
        req.axfr,
        &apex_txt,
    ) {
        Ok(o) => o,
        Err(e) => {
            if let Some(m) = observe_metrics() {
                m.record_xfr_in(apex, "ixfr", "error");
            }
            return Err(e);
        }
    };
    let changed = outcome.changed();
    ev.set_bool("changed", changed);
    ev.set_u64("serial", u64::from(rt.zone.soa_serial()));
    match outcome {
        ingress::RefreshOutcome::Unchanged => {
            if let Some(m) = observe_metrics() {
                m.record_xfr_in(apex, "xfr", "unchanged");
            }
        }
        ingress::RefreshOutcome::Incremental(diff) => {
            if let Some(m) = observe_metrics() {
                m.record_xfr_in(apex, "ixfr", "ok");
            }
            // Keep outbound IXFR history so slightly-behind secondaries can catch up.
            rt.after_mutation(MutationKind::Diff(diff));
        }
        ingress::RefreshOutcome::Replaced => {
            if let Some(m) = observe_metrics() {
                m.record_xfr_in(apex, "axfr", "ok");
            }
            // Full reload: journal cannot describe the jump — secondaries AXFR.
            rt.after_mutation(MutationKind::IngressReplace);
        }
    }
    if is_catalog
        && (changed
            || st
                .catalogs
                .get(apex)
                .map(|c| c.members.is_empty())
                .unwrap_or(false))
    {
        let added = loader::sync_catalog_members(&mut st, apex, now)?;
        refresh_zone_gauges(&st);
        drop(st);
        for m in added {
            arm_refresh(state, &m);
        }
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    state: Arc<Mutex<ServeState>>,
    idle: Duration,
) -> Result<()> {
    stream
        .set_read_timeout(Some(idle))
        .context("set read timeout")?;
    stream
        .set_write_timeout(Some(idle))
        .context("set write timeout")?;
    loop {
        let msg = match read_tcp_msg(&mut stream) {
            Ok(m) => m,
            Err(e) if is_eof(&e) || is_timeout(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        let peer = stream.peer_addr().ok();
        // Stream AXFR one TCP message at a time (avoids buffering the whole zone).
        if stream_axfr_if_requested(&msg, &state, peer, &mut stream)? {
            continue;
        }
        let replies = process_message(&msg, &state, peer)?;
        for r in replies {
            write_tcp_msg(&mut stream, &r)?;
        }
    }
}

/// Returns `Ok(true)` when the request was an AXFR (handled, including errors).
fn stream_axfr_if_requested(
    buf: &[u8],
    state: &Arc<Mutex<ServeState>>,
    peer: Option<std::net::SocketAddr>,
    stream: &mut TcpStream,
) -> Result<bool> {
    let opcode_peek = if buf.len() >= 3 {
        (buf[2] >> 3) & 0x0f
    } else {
        return Ok(false);
    };
    if opcode_peek != OPCODE_QUERY {
        return Ok(false);
    }

    let (tsig_store, required, primary) = {
        let st = lock_state(state);
        (
            st.tsig.clone(),
            st.tsig_required,
            st.tsig.primary().cloned(),
        )
    };
    let id = if buf.len() >= 2 {
        u16::from_be_bytes([buf[0], buf[1]])
    } else {
        0
    };
    let (stripped, outcome) = verify_inbound(buf, &tsig_store, required)?;
    let ctx = match outcome {
        VerifyOutcome::Signed(ctx) => Some(ctx),
        VerifyOutcome::Unsigned => None,
        VerifyOutcome::Failed(fail) => {
            write_tcp_msg(stream, &error_tsig(id, OPCODE_QUERY, fail, primary.as_ref())?)?;
            return Ok(true);
        }
    };
    let parsed = match parse_message(&stripped) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let Some(q) = parsed.questions.first() else {
        return Ok(false);
    };
    if q.qtype != QTYPE_AXFR {
        return Ok(false);
    }

    let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
    if let Some(p) = peer {
        ev.set_str("peer", p.to_string());
    }
    ev.set_str("qname", &q.name);
    ev.set_str("zone", &q.name);
    ev.set_str("qtype_name", "AXFR");
    ev.set_str("opcode", "QUERY");
    ev.set_bool("tsig", ctx.is_some());

    let tsig_key = ctx.as_ref().map(|c| c.key.name.as_str());
    let peer_ip = peer.map(|p| p.ip());

    // Hold the lock only while emitting; each message is written immediately.
    let result = (|| -> Result<()> {
        let st = lock_state(state);
        let memory_limit = st.memory_limit;
        let axfr_inflight = Arc::clone(&st.axfr_inflight);
        let Some(rt) = st.zone_for_qname(&q.name) else {
            write_tcp_msg(
                stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_NOTAUTH, Some(q))?,
            )?;
            return Ok(());
        };
        if let Some(ip) = peer_ip {
            if !rt.allow_transfer.allows(ip, tsig_key) {
                ev.set_str("acl", "allow_transfer_deny");
                if let Some(m) = observe_metrics() {
                    m.record_xfr_out(rt.apex(), "axfr", "refused");
                }
                let mut reply = build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(q))?;
                if let Some(ctx) = &ctx {
                    reply = sign_replies(vec![reply], ctx)?.into_iter().next().unwrap();
                }
                write_tcp_msg(stream, &reply)?;
                return Ok(());
            }
        } else if !matches!(
            rt.allow_transfer,
            crate::inline::config::TransferAcl::Unrestricted
        ) {
            write_tcp_msg(
                stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(q))?,
            )?;
            return Ok(());
        }
        if let Some(limit) = memory_limit {
            if let Err(e) = check_rss(limit) {
                let mut we = WideEvent::new("memory.limit_exceeded");
                we.set_str("zone", rt.apex());
                we.set_str("op", "axfr");
                we.error(format!("{e:#}"));
                if let Some(m) = observe_metrics() {
                    m.record_xfr_out(rt.apex(), "axfr", "error");
                }
                write_tcp_msg(
                    stream,
                    &build_error(parsed.id, OPCODE_QUERY, RCODE_SERVFAIL, Some(q))?,
                )?;
                return Ok(());
            }
            if axfr_inflight
                .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                if let Some(m) = observe_metrics() {
                    m.record_xfr_out(rt.apex(), "axfr", "busy");
                }
                write_tcp_msg(
                    stream,
                    &build_error(parsed.id, OPCODE_QUERY, RCODE_SERVFAIL, Some(q))?,
                )?;
                return Ok(());
            }
        } else {
            axfr_inflight.fetch_add(1, Ordering::Relaxed);
        }

        let mut prior = ctx.as_ref().map(|c| c.request_mac.clone());
        let mut continued = false;
        let emit_result = full_axfr_emit(parsed.id, q, rt, &mut |msg| {
            let out = if let (Some(ctx), Some(p)) = (ctx.as_ref(), prior.as_mut()) {
                let (signed, mac) = sign_response(msg, ctx, p, continued)?;
                *p = mac;
                continued = true;
                signed
            } else {
                msg
            };
            write_tcp_msg(stream, &out)
        });
        axfr_inflight.fetch_sub(1, Ordering::SeqCst);
        emit_result?;
        if let Some(m) = observe_metrics() {
            m.record_xfr_out(rt.apex(), "axfr", "ok");
            if let Some(limit) = memory_limit {
                m.set_rss_limit(limit as i64);
                m.set_rss_bytes(current_rss() as i64);
            }
        }
        Ok(())
    })();

    match result {
        Ok(()) => {
            ev.set_str("rcode", "NOERROR");
            record_dns_metrics(&ev, &q.name, "QUERY", "NOERROR");
            Ok(true)
        }
        Err(e) => {
            ev.error(format!("{e:#}"));
            record_dns_metrics(&ev, &q.name, "QUERY", "SERVFAIL");
            Err(e)
        }
    }
}

fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            matches!(
                io.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
        } else {
            false
        }
    })
}

fn is_eof(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            )
        } else {
            false
        }
    })
}

fn read_tcp_msg(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).context("read len")?;
    let len = u16::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).context("read body")?;
    Ok(buf)
}

fn write_tcp_msg(stream: &mut TcpStream, msg: &[u8]) -> Result<()> {
    if msg.len() > u16::MAX as usize {
        anyhow::bail!("DNS message too large for TCP framing");
    }
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()?;
    Ok(())
}

fn process_message(
    buf: &[u8],
    state: &Arc<Mutex<ServeState>>,
    peer: Option<std::net::SocketAddr>,
) -> Result<Vec<Vec<u8>>> {
    let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
    if let Some(p) = peer {
        ev.set_str("peer", p.to_string());
    }
    ev.set_u64("request_bytes", buf.len() as u64);

    let (tsig_store, required, primary) = {
        let st = lock_state(state);
        (
            st.tsig.clone(),
            st.tsig_required,
            st.tsig.primary().cloned(),
        )
    };

    let id = if buf.len() >= 2 {
        u16::from_be_bytes([buf[0], buf[1]])
    } else {
        0
    };
    let opcode_peek = if buf.len() >= 3 {
        (buf[2] >> 3) & 0x0f
    } else {
        OPCODE_QUERY
    };
    ev.set_str("opcode", opcode_name(opcode_peek));

    let (stripped, outcome) = verify_inbound(buf, &tsig_store, required)?;
    let ctx = match outcome {
        VerifyOutcome::Signed(ctx) => {
            ev.set_bool("tsig", true);
            Some(ctx)
        }
        VerifyOutcome::Unsigned => {
            ev.set_bool("tsig", false);
            None
        }
        VerifyOutcome::Failed(fail) => {
            ev.error(format!("tsig failed: {fail:?}"));
            ev.set_str("rcode", "BADKEY");
            record_dns_metrics(&ev, "", opcode_name(opcode_peek), "BADKEY");
            return Ok(vec![error_tsig(id, opcode_peek, fail, primary.as_ref())?]);
        }
    };

    let parsed = match parse_message(&stripped) {
        Ok(p) => p,
        Err(e) => {
            ev.error(format!("parse: {e:#}"));
            ev.set_str("rcode", rcode_name(RCODE_FORMERR));
            record_dns_metrics(&ev, "", "QUERY", rcode_name(RCODE_FORMERR));
            return Ok(vec![build_error(0, OPCODE_QUERY, RCODE_FORMERR, None)?]);
        }
    };
    let q = parsed.questions.first().cloned();
    if let Some(ref question) = q {
        ev.set_str("qname", &question.name);
        ev.set_str("zone", &question.name);
        ev.set_u64("qtype", u64::from(question.qtype));
    }
    ev.set_str("opcode", opcode_name(parsed.opcode));

    let tsig_key_name = ctx.as_ref().map(|c| c.key.name.as_str());
    let (mut replies, rcode_hint) = match parsed.opcode {
        OPCODE_QUERY => {
            let (r, hint) =
                handle_query_traced(&parsed, q.as_ref(), state, &mut ev, peer, tsig_key_name)?;
            (r, hint)
        }
        OPCODE_UPDATE => {
            let (r, hint) =
                handle_update_traced(&parsed, q.as_ref(), state, &mut ev, peer)?;
            (r, hint)
        }
        OPCODE_NOTIFY => {
            let (r, hint) =
                handle_notify_traced(&parsed, q.as_ref(), state, &mut ev, peer)?;
            (r, hint)
        }
        _ => {
            let r = vec![build_error(
                parsed.id,
                parsed.opcode,
                RCODE_NOTIMP,
                q.as_ref(),
            )?];
            (r, RCODE_NOTIMP)
        }
    };

    if let Some(ctx) = ctx {
        replies = sign_replies(replies, &ctx)?;
    }

    let rcode = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(rcode_hint);
    ev.set_str("rcode", rcode_name(rcode));
    let zone = ev
        .fields()
        .get("zone")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    record_dns_metrics(&ev, &zone, opcode_name(parsed.opcode), rcode_name(rcode));
    // WideEvent Drop emits.
    Ok(replies)
}

fn record_dns_metrics(ev: &WideEvent, zone: &str, opcode: &str, rcode: &str) {
    if let Some(m) = observe_metrics() {
        m.record_dns(
            zone,
            opcode,
            rcode,
            ev.outcome(),
            ev.duration_ms() / 1000.0,
        );
    }
}

fn opcode_name(op: u8) -> &'static str {
    match op {
        OPCODE_QUERY => "QUERY",
        OPCODE_NOTIFY => "NOTIFY",
        OPCODE_UPDATE => "UPDATE",
        _ => "OTHER",
    }
}

fn rcode_name(rc: u8) -> &'static str {
    match rc {
        RCODE_NOERROR => "NOERROR",
        RCODE_FORMERR => "FORMERR",
        RCODE_SERVFAIL => "SERVFAIL",
        RCODE_NXDOMAIN => "NXDOMAIN",
        RCODE_NOTIMP => "NOTIMP",
        RCODE_REFUSED => "REFUSED",
        RCODE_YXDOMAIN => "YXDOMAIN",
        RCODE_YXRRSET => "YXRRSET",
        RCODE_NXRRSET => "NXRRSET",
        RCODE_NOTAUTH => "NOTAUTH",
        _ => "OTHER",
    }
}

fn sign_replies(replies: Vec<Vec<u8>>, ctx: &TsigContext) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(replies.len());
    let mut prior = ctx.request_mac.clone();
    let mut continued = false;
    for msg in replies {
        let (signed, mac) = sign_response(msg, ctx, &prior, continued)?;
        prior = mac;
        continued = true;
        out.push(signed);
    }
    Ok(out)
}

fn handle_query_traced(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
    tsig_key: Option<&str>,
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_query(parsed, q, state, ev, peer, tsig_key)?;
    let rc = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(RCODE_NOERROR);
    Ok((replies, rc))
}

fn handle_update_traced(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_update(parsed, q, state, ev, peer)?;
    let rc = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(RCODE_NOERROR);
    Ok((replies, rc))
}

fn handle_notify_traced(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_notify(parsed, q, state, ev, peer)?;
    let rc = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(RCODE_NOERROR);
    Ok((replies, rc))
}

fn handle_query(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
    tsig_key: Option<&str>,
) -> Result<Vec<Vec<u8>>> {
    let Some(q) = q else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_QUERY,
            RCODE_FORMERR,
            None,
        )?]);
    };
    let st = lock_state(state);
    let memory_limit = st.memory_limit;
    let axfr_inflight = Arc::clone(&st.axfr_inflight);
    let Some(rt) = st.zone_for_qname(&q.name) else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_QUERY,
            RCODE_NOTAUTH,
            Some(q),
        )?]);
    };
    ev.set_str("zone", rt.apex());
    let peer_ip = peer.map(|p| p.ip());
    match q.qtype {
        QTYPE_SOA => {
            ev.set_str("qtype_name", "SOA");
            if let (Some(acl), Some(ip)) = (&rt.allow_query, peer_ip) {
                if !acl.allows(ip, tsig_key) {
                    ev.set_str("acl", "allow_query_deny");
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_REFUSED,
                        Some(q),
                    )?]);
                }
            }
            let soa = rt.serve_soa()?;
            Ok(vec![build_response(
                parsed.id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                Some(q),
                &[soa],
            )?])
        }
        QTYPE_AXFR => {
            ev.set_str("qtype_name", "AXFR");
            if let Some(ip) = peer_ip {
                if !rt.allow_transfer.allows(ip, tsig_key) {
                    ev.set_str("acl", "allow_transfer_deny");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "refused");
                    }
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_REFUSED,
                        Some(q),
                    )?]);
                }
            } else if !matches!(
                rt.allow_transfer,
                crate::inline::config::TransferAcl::Unrestricted
            ) {
                return Ok(vec![build_error(
                    parsed.id,
                    OPCODE_QUERY,
                    RCODE_REFUSED,
                    Some(q),
                )?]);
            }
            if let Some(limit) = memory_limit {
                if let Err(e) = check_rss(limit) {
                    let mut we = WideEvent::new("memory.limit_exceeded");
                    we.set_str("zone", rt.apex());
                    we.set_str("op", "axfr");
                    we.error(format!("{e:#}"));
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "error");
                    }
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_SERVFAIL,
                        Some(q),
                    )?]);
                }
                // Serialize heavy AXFRs under a memory cap.
                if axfr_inflight
                    .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    ev.set_str("axfr", "busy");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "busy");
                    }
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_SERVFAIL,
                        Some(q),
                    )?]);
                }
            } else {
                axfr_inflight.fetch_add(1, Ordering::Relaxed);
            }
            let out = full_axfr_stream(parsed.id, q, rt);
            axfr_inflight.fetch_sub(1, Ordering::SeqCst);
            match out {
                Ok(msgs) => {
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "ok");
                        if let Some(limit) = memory_limit {
                            m.set_rss_limit(limit as i64);
                            m.set_rss_bytes(current_rss() as i64);
                        }
                    }
                    Ok(msgs)
                }
                Err(e) => {
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "error");
                    }
                    Err(e)
                }
            }
        }
        QTYPE_IXFR => {
            ev.set_str("qtype_name", "IXFR");
            if let Some(ip) = peer_ip {
                if !rt.allow_transfer.allows(ip, tsig_key) {
                    ev.set_str("acl", "allow_transfer_deny");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "ixfr", "refused");
                    }
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_REFUSED,
                        Some(q),
                    )?]);
                }
            } else if !matches!(
                rt.allow_transfer,
                crate::inline::config::TransferAcl::Unrestricted
            ) {
                return Ok(vec![build_error(
                    parsed.id,
                    OPCODE_QUERY,
                    RCODE_REFUSED,
                    Some(q),
                )?]);
            }
            handle_ixfr(parsed, q, rt, ev)
        }
        _ => Ok(vec![build_error(
            parsed.id,
            OPCODE_QUERY,
            RCODE_REFUSED,
            Some(q),
        )?]),
    }
}

/// Build AXFR as a `Vec` (IXFR fallback / small tests). Prefer [`full_axfr_emit`]
/// on the hot path so peak RAM stays one message.
fn full_axfr_stream(id: u16, q: &Question, rt: &ZoneRuntime) -> Result<Vec<Vec<u8>>> {
    let mut msgs = Vec::new();
    full_axfr_emit(id, q, rt, &mut |msg| {
        msgs.push(msg);
        Ok(())
    })?;
    Ok(msgs)
}

/// Emit AXFR TCP messages one at a time (no giant intermediate buffer).
fn full_axfr_emit(
    id: u16,
    q: &Question,
    rt: &ZoneRuntime,
    emit: &mut dyn FnMut(Vec<u8>) -> Result<()>,
) -> Result<()> {
    let soa = rt.serve_soa()?;
    let denial = rt.zone.cfg.denial;
    let nsec3 = rt.zone.cfg.nsec3.clone();
    let mut batcher = AxfrBatcher::new(id, q, &soa)?;

    let mut on_rr = |rr: WireRr| -> Result<bool> {
        if names_equal(&rr.owner, &soa.owner) && rr.rtype == types::T_SOA {
            return Ok(true);
        }
        if let Some(msg) = batcher.push(&rr)? {
            emit(msg)?;
        }
        Ok(true)
    };

    match &rt.published {
        Some(p) if p.is_durable() => {
            let redb = rt
                .zone
                .store
                .as_redb()
                .context("durable published AXFR requires redb")?;
            for_each_published_signed_rr(redb, denial, nsec3.as_ref(), &mut on_rr)?;
        }
        Some(p) => {
            let store = p
                .memory_store()
                .context("memory published AXFR missing store")?;
            for_each_signed_rr(store, denial, nsec3.as_ref(), &mut on_rr)?;
        }
        None => {
            for_each_signed_rr(rt.zone.store.as_ref(), denial, nsec3.as_ref(), &mut on_rr)?;
        }
    }
    for msg in batcher.finish()? {
        emit(msg)?;
    }
    Ok(())
}

fn handle_ixfr(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: &Question,
    rt: &ZoneRuntime,
    ev: &mut WideEvent,
) -> Result<Vec<Vec<u8>>> {
    let client_serial = parsed
        .authority
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .map(|r| soa_serial_from_rdata(&r.rdata))
        .transpose()?
        .unwrap_or(0);
    let current = rt.published_serial();
    let soa = rt.serve_soa()?;
    ev.set_u64("client_serial", u64::from(client_serial));
    ev.set_u64("server_serial", u64::from(current));

    if client_serial == current {
        if let Some(m) = observe_metrics() {
            m.record_xfr_out(rt.apex(), "ixfr", "ok");
        }
        return Ok(vec![build_response(
            parsed.id,
            OPCODE_QUERY,
            RCODE_NOERROR,
            Some(q),
            &[soa],
        )?]);
    }

    match rt.serve_journal().ixfr_from(client_serial) {
        Some(diffs) => {
            let base = soa.clone();
            let soa_for = |serial: u32| -> Result<WireRr> {
                let mut rr = base.clone();
                rr.rdata = patch_soa_serial(&base.rdata, serial)?;
                Ok(rr)
            };
            if let Some(m) = observe_metrics() {
                m.record_xfr_out(rt.apex(), "ixfr", "ok");
            }
            ev.set_str("xfr", "ixfr");
            ixfr_messages(parsed.id, q, &soa, client_serial, &diffs, &soa_for)
        }
        None => {
            ev.set_str("xfr", "axfr_fallback");
            if let Some(m) = observe_metrics() {
                m.record_xfr_out(rt.apex(), "axfr", "ok");
            }
            full_axfr_stream(parsed.id, q, rt)
        }
    }
}

fn handle_notify(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
) -> Result<Vec<Vec<u8>>> {
    let st = lock_state(state);
    let Some(q) = q else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_NOTIFY,
            RCODE_FORMERR,
            None,
        )?]);
    };
    let Some(rt) = st.get(&q.name) else {
        if let Some(m) = observe_metrics() {
            m.record_notify_in(&q.name, "notauth");
        }
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_NOTIFY,
            RCODE_NOTAUTH,
            Some(q),
        )?]);
    };
    if let Some(addr) = peer {
        if !rt.allow_notify.allows(addr.ip()) {
            ev.set_str("acl", "allow_notify_deny");
            if let Some(m) = observe_metrics() {
                m.record_notify_in(rt.apex(), "refused");
            }
            return Ok(vec![build_error(
                parsed.id,
                OPCODE_NOTIFY,
                RCODE_REFUSED,
                Some(q),
            )?]);
        }
    }
    if rt.has_upstream() {
        rt.request_refresh();
        ev.set_bool("refresh_queued", true);
    }
    if let Some(m) = observe_metrics() {
        m.record_notify_in(rt.apex(), "ok");
    }
    Ok(vec![build_response(
        parsed.id,
        OPCODE_NOTIFY,
        RCODE_NOERROR,
        Some(q),
        &[],
    )?])
}

fn handle_update(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
) -> Result<Vec<Vec<u8>>> {
    let Some(q) = q else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_FORMERR,
            None,
        )?]);
    };
    if q.qtype != QTYPE_SOA {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_FORMERR,
            Some(q),
        )?]);
    }

    let mut st = lock_state(state);
    let Some(rt) = st.get_mut(&q.name) else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_NOTAUTH,
            Some(q),
        )?]);
    };

    if let Some(addr) = peer {
        if !rt.allow_update.allows(addr.ip()) {
            ev.set_str("acl", "allow_update_deny");
            return Ok(vec![build_error(
                parsed.id,
                OPCODE_UPDATE,
                RCODE_REFUSED,
                Some(q),
            )?]);
        }
    } else if !matches!(rt.allow_update, crate::inline::acl::PeerAcl::Any) {
        // No peer address (should not happen for TCP) → refuse unless open.
        ev.set_str("acl", "allow_update_no_peer");
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_REFUSED,
            Some(q),
        )?]);
    }

    if let Some(rcode) = check_prerequisites(&rt.zone, &parsed.answers) {
        return Ok(vec![build_error(parsed.id, OPCODE_UPDATE, rcode, Some(q))?]);
    }

    let mut deltas = Vec::new();
    for rr in &parsed.authority {
        // Daemon owns apex DNSKEY/CDS/CDNSKEY/ZONEMD and configured apex TXT.
        if types::is_dnssec_meta(rr.rtype)
            || rr.rtype == types::T_SOA
            || matches!(
                rr.rtype,
                types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY | types::T_ZONEMD
            )
            || crate::inline::apex_txt::update_targets_owned(
                rt.apex(),
                &rr.owner,
                rr.rtype,
                &rr.rdata,
                &rt.apex_txt,
            )
        {
            continue;
        }
        match rr.class {
            CLASS_IN => {
                if rr.rdata.is_empty() {
                    continue;
                }
                deltas.push(UnsignedDelta::add(
                    rr.owner.clone(),
                    rr.rtype,
                    rr.ttl.max(1),
                    rr.rdata.clone(),
                ));
            }
            CLASS_NONE => {
                if rr.rdata.is_empty() {
                    continue;
                }
                deltas.push(UnsignedDelta::delete_rr(
                    rr.owner.clone(),
                    rr.rtype,
                    rr.rdata.clone(),
                ));
            }
            CLASS_ANY => {
                if !rr.rdata.is_empty() {
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_UPDATE,
                        RCODE_FORMERR,
                        Some(q),
                    )?]);
                }
                if rr.rtype == TYPE_ANY {
                    deltas.push(UnsignedDelta::delete_name(rr.owner.clone()));
                } else {
                    deltas.push(UnsignedDelta::delete_rrset(rr.owner.clone(), rr.rtype));
                }
            }
            _ => {
                return Ok(vec![build_error(
                    parsed.id,
                    OPCODE_UPDATE,
                    RCODE_FORMERR,
                    Some(q),
                )?]);
            }
        }
    }

    if deltas.is_empty() {
        return Ok(vec![build_response(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_NOERROR,
            Some(q),
            &[],
        )?]);
    }

    let opts = ApplyOpts {
        bump_serial: rt.publish.bump_serial_on_mutate(),
        max_batch: Some(256),
    };
    match apply_rr_delta_with(&mut rt.zone, &deltas, opts) {
        Ok(diff) => {
            ev.set_u64("serial_from", u64::from(diff.from_serial));
            ev.set_u64("serial_to", u64::from(rt.published_serial()));
            ev.set_u64("rr_changes", diff.changes.len() as u64);
            if let Some(m) = observe_metrics() {
                m.record_update_rr_changes(rt.apex(), diff.changes.len() as f64);
            }
            rt.after_mutation(MutationKind::Diff(diff));
            Ok(vec![build_response(
                parsed.id,
                OPCODE_UPDATE,
                RCODE_NOERROR,
                Some(q),
                &[],
            )?])
        }
        Err(e) => {
            ev.error(format!("{e:#}"));
            Ok(vec![build_error(
                parsed.id,
                OPCODE_UPDATE,
                RCODE_SERVFAIL,
                Some(q),
            )?])
        }
    }
}

/// RFC 2136 §3.2 prerequisites. Returns an RCODE on failure.
fn check_prerequisites(
    zone: &InlineZone,
    prereqs: &[crate::inline::dnsmsg::ParsedRr],
) -> Option<u8> {
    for rr in prereqs {
        let owner = InlineZone::normalize_owner(&rr.owner);
        let Ok(key) = zone.owner_key(&owner) else {
            return Some(RCODE_FORMERR);
        };
        let entry = zone.store.get_data(&key).ok().flatten();
        match rr.class {
            CLASS_ANY => {
                if !rr.rdata.is_empty() {
                    return Some(RCODE_FORMERR);
                }
                if rr.rtype == TYPE_ANY {
                    if entry.is_none() {
                        return Some(RCODE_NXDOMAIN);
                    }
                } else {
                    let exists = entry
                        .as_ref()
                        .map(|e| e.records.iter().any(|r| r.rtype == rr.rtype))
                        .unwrap_or(false);
                    if !exists {
                        return Some(RCODE_NXRRSET);
                    }
                }
            }
            CLASS_NONE => {
                if !rr.rdata.is_empty() {
                    return Some(RCODE_FORMERR);
                }
                if rr.rtype == TYPE_ANY {
                    if entry.is_some() {
                        return Some(RCODE_YXDOMAIN);
                    }
                } else {
                    let exists = entry
                        .as_ref()
                        .map(|e| e.records.iter().any(|r| r.rtype == rr.rtype))
                        .unwrap_or(false);
                    if exists {
                        return Some(RCODE_YXRRSET);
                    }
                }
            }
            CLASS_IN => {
                let exists = entry
                    .as_ref()
                    .map(|e| {
                        e.records
                            .iter()
                            .any(|r| r.rtype == rr.rtype && r.rdata == rr.rdata)
                    })
                    .unwrap_or(false);
                if !exists {
                    return Some(RCODE_NXRRSET);
                }
            }
            _ => return Some(RCODE_FORMERR),
        }
    }
    None
}

fn names_equal(a: &str, b: &str) -> bool {
    let na = InlineZone::normalize_owner(a);
    let nb = InlineZone::normalize_owner(b);
    na == nb
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::dnsmsg::{
        build_response, encode_name, parse_message, Question, CLASS_IN, OPCODE_QUERY,
        OPCODE_UPDATE, QTYPE_AXFR, QTYPE_SOA, RCODE_NOERROR,
    };
    use crate::inline::state::{DenialMode, InlineConfig};
    use crate::inline::store::ZoneStore;
    use crate::name::wire::to_wire_name;
    use crate::rr::types::T_A;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use tempfile::TempDir;

    fn setup() -> (TempDir, Arc<Mutex<ServeState>>) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let zpath = dir.path().join("zone");
        fs::write(
            &zpath,
            "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
",
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        (dir, Arc::new(Mutex::new(ServeState::new(zone, 16))))
    }

    fn tcp_exchange(addr: &str, req: &[u8]) -> Vec<u8> {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&(req.len() as u16).to_be_bytes()).unwrap();
        s.write_all(req).unwrap();
        s.flush().unwrap();
        let mut lenb = [0u8; 2];
        s.read_exact(&mut lenb).unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        s.read_exact(&mut body).unwrap();
        body
    }

    #[test]
    fn tcp_soa_axfr_and_update() {
        let (_dir, state) = setup();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st = Arc::clone(&state);
        thread::spawn(move || {
            for _ in 0..8 {
                if let Ok((stream, _)) = listener.accept() {
                    let st = Arc::clone(&st);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, st, Duration::from_secs(60));
                    });
                }
            }
        });
        thread::sleep(Duration::from_millis(50));
        let addr = addr.to_string();

        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(1, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let resp = tcp_exchange(&addr, &req);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.answers.len(), 1);
        assert_eq!(p.answers[0].rtype, QTYPE_SOA);

        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_AXFR,
            qclass: CLASS_IN,
        };
        let mut req = build_response(2, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&(req.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&req).unwrap();
        let mut lenb = [0u8; 2];
        s.read_exact(&mut lenb).unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        s.read_exact(&mut body).unwrap();
        let p = parse_message(&body).unwrap();
        assert!(p.answers.len() >= 2);
        assert_eq!(p.answers[0].rtype, QTYPE_SOA);
        assert_eq!(p.answers.last().unwrap().rtype, QTYPE_SOA);

        let mut update = Vec::new();
        update.extend_from_slice(&3u16.to_be_bytes());
        let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
        update.extend_from_slice(&flags.to_be_bytes());
        update.extend_from_slice(&1u16.to_be_bytes());
        update.extend_from_slice(&0u16.to_be_bytes());
        update.extend_from_slice(&1u16.to_be_bytes());
        update.extend_from_slice(&0u16.to_be_bytes());
        update.extend(encode_name("example.com.").unwrap());
        update.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        update.extend_from_slice(&CLASS_IN.to_be_bytes());
        update.extend(to_wire_name("new.example.com.").unwrap());
        update.extend_from_slice(&T_A.to_be_bytes());
        update.extend_from_slice(&CLASS_IN.to_be_bytes());
        update.extend_from_slice(&300u32.to_be_bytes());
        update.extend_from_slice(&4u16.to_be_bytes());
        update.extend_from_slice(&[198, 51, 100, 50]);
        let resp = tcp_exchange(&addr, &update);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
        assert_eq!(
            state
                .lock()
                .unwrap()
                .get("example.com.")
                .unwrap()
                .zone
                .soa_serial(),
            2
        );

        // IXFR from serial 1 should succeed from journal.
        let mut ixfr = Vec::new();
        ixfr.extend_from_slice(&4u16.to_be_bytes());
        ixfr.extend_from_slice(&0u16.to_be_bytes()); // flags query
        ixfr.extend_from_slice(&1u16.to_be_bytes()); // qd
        ixfr.extend_from_slice(&0u16.to_be_bytes());
        ixfr.extend_from_slice(&1u16.to_be_bytes()); // ns = client SOA
        ixfr.extend_from_slice(&0u16.to_be_bytes());
        ixfr.extend(encode_name("example.com.").unwrap());
        ixfr.extend_from_slice(&QTYPE_IXFR.to_be_bytes());
        ixfr.extend_from_slice(&CLASS_IN.to_be_bytes());
        let guard = state.lock().unwrap();
        let soa_rr = crate::inline::view::soa_rr(&guard.get("example.com.").unwrap().zone).unwrap();
        drop(guard);
        let old = crate::inline::client::patch_soa_serial(&soa_rr.rdata, 1).unwrap();
        ixfr.extend(to_wire_name("example.com.").unwrap());
        ixfr.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        ixfr.extend_from_slice(&CLASS_IN.to_be_bytes());
        ixfr.extend_from_slice(&3600u32.to_be_bytes());
        ixfr.extend_from_slice(&(old.len() as u16).to_be_bytes());
        ixfr.extend_from_slice(&old);
        let resp = tcp_exchange(&addr, &ixfr);
        let p = parse_message(&resp).unwrap();
        assert!(p.answers.len() > 1, "IXFR should return incremental RRs");
        assert_eq!(p.answers[0].rtype, QTYPE_SOA);

        // CLASS ANY delete RRset for the A we just added.
        let mut del = Vec::new();
        del.extend_from_slice(&5u16.to_be_bytes());
        let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
        del.extend_from_slice(&flags.to_be_bytes());
        del.extend_from_slice(&1u16.to_be_bytes());
        del.extend_from_slice(&0u16.to_be_bytes());
        del.extend_from_slice(&1u16.to_be_bytes());
        del.extend_from_slice(&0u16.to_be_bytes());
        del.extend(encode_name("example.com.").unwrap());
        del.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        del.extend_from_slice(&CLASS_IN.to_be_bytes());
        del.extend(to_wire_name("new.example.com.").unwrap());
        del.extend_from_slice(&T_A.to_be_bytes());
        del.extend_from_slice(&CLASS_ANY.to_be_bytes());
        del.extend_from_slice(&0u32.to_be_bytes());
        del.extend_from_slice(&0u16.to_be_bytes());
        let resp = tcp_exchange(&addr, &del);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
        assert_eq!(
            state
                .lock()
                .unwrap()
                .get("example.com.")
                .unwrap()
                .zone
                .soa_serial(),
            3
        );
    }

    #[test]
    fn update_prereq_yxrrset() {
        let (_dir, state) = setup();
        let st = state.lock().unwrap();
        let zone = &st.get("example.com.").unwrap().zone;
        let prereq = crate::inline::dnsmsg::ParsedRr {
            owner: "nosuch.example.com.".into(),
            rtype: T_A,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[prereq]), Some(RCODE_NXRRSET));
        let prereq_ok = crate::inline::dnsmsg::ParsedRr {
            owner: "ns.example.com.".into(),
            rtype: T_A,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[prereq_ok]), None);
    }

    #[test]
    fn notauth_for_unknown_zone() {
        let (_dir, state) = setup();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let st = Arc::clone(&state);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_connection(stream, st, Duration::from_secs(60));
            }
        });
        thread::sleep(Duration::from_millis(50));
        let q = Question {
            name: "other.example.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(9, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let resp = tcp_exchange(&addr, &req);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.flags & 0x0f, RCODE_NOTAUTH as u16);
    }

    fn enable_periodic(state: &Arc<Mutex<ServeState>>, interval_secs: u64) {
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        let view = PublishedView::from_memory(rt.zone.store.as_ref(), 16).unwrap();
        rt.publish = PublishPolicy::periodic(interval_secs);
        rt.published = Some(view);
        rt.pending = PendingPublish::default();
    }

    #[test]
    fn periodic_coalesces_updates_until_publish_now() {
        let (_dir, state) = setup();
        enable_periodic(&state, 60);
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        let published0 = rt.published_serial();
        assert_eq!(published0, rt.zone.soa_serial());

        let d1 = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "a.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 10],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d1));
        let d2 = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "b.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 11],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d2));

        assert!(rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0);
        assert_eq!(rt.zone.soa_serial(), published0);
        assert!(rt.serve_journal().ixfr_from(published0).is_none());

        assert!(rt.publish_now().unwrap());
        assert!(!rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0.wrapping_add(1));
        assert_eq!(rt.zone.soa_serial(), published0.wrapping_add(1));
        let diffs = rt.serve_journal().ixfr_from(published0).unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].to_serial, published0.wrapping_add(1));
        assert!(diffs[0].changes.len() > 2);
    }

    #[test]
    fn periodic_stream_guard_skips_notify() {
        let (_dir, state) = setup();
        enable_periodic(&state, 60);
        let st = state.lock().unwrap();
        let rt = st.get("example.com.").unwrap();
        // Must not panic; under periodic this warns and returns without sending.
        rt.announce_notify();
        rt.push_ddns(&SignedDiff::default());
    }

    #[test]
    fn periodic_ingress_replace_clears_journal_on_publish() {
        let (_dir, state) = setup();
        enable_periodic(&state, 60);
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        let published0 = rt.published_serial();
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "c.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 12],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d));
        assert!(rt.publish_now().unwrap());
        assert_eq!(rt.serve_journal().len(), 1);

        rt.after_mutation(MutationKind::IngressReplace);
        assert!(rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0.wrapping_add(1));
        assert!(rt.publish_now().unwrap());
        assert_eq!(rt.serve_journal().len(), 0);
        assert_eq!(rt.published_serial(), rt.zone.soa_serial());
    }

    #[test]
    fn stream_ingress_ixfr_appends_journal() {
        let (_dir, state) = setup();
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        assert_eq!(rt.serve_journal().len(), 0);
        let from = rt.zone.soa_serial();
        let diff = crate::inline::ingress::apply_upstream_ixfr(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "via-ixfr.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 70],
            )],
            from.wrapping_add(3),
            &[],
        )
        .unwrap();
        assert_eq!(diff.from_serial, from);
        assert_eq!(diff.to_serial, from.wrapping_add(3));
        rt.after_mutation(MutationKind::Diff(diff));
        assert_eq!(rt.serve_journal().len(), 1);
        assert!(rt.serve_journal().ixfr_from(from).is_some());

        // Full replace still clears.
        rt.after_mutation(MutationKind::IngressReplace);
        assert_eq!(rt.serve_journal().len(), 0);
    }

    fn enable_periodic_zonemd(state: &Arc<Mutex<ServeState>>, interval_secs: u64) {
        enable_periodic(state, interval_secs);
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        rt.zonemd = Some(crate::cli::ZonemdHash::Sha384);
        rt.zonemd_ttl = None;
    }

    fn assert_store_zonemd_consistent(
        store: &dyn ZoneStore,
        apex: &str,
        denial: DenialMode,
        nsec3: Option<&crate::denial::nsec3::Nsec3Params>,
        hash: crate::cli::ZonemdHash,
    ) {
        use crate::inline::zonemd::feed_canonical_signed_rrs;
        use crate::output::ZonemdHasher;
        use crate::rr::types::T_ZONEMD;

        let apex_key = crate::name::encode_sort_key(apex, apex).unwrap();
        let data = store.get_data(&apex_key).unwrap().expect("apex");
        let zonemd = data
            .records
            .iter()
            .find(|r| r.rtype == T_ZONEMD)
            .expect("apex ZONEMD missing");
        let serial = store.soa_serial().unwrap();
        let mut hasher = ZonemdHasher::new(hash, apex);
        hasher.set_serial(serial);
        feed_canonical_signed_rrs(store, apex, denial, nsec3, &mut hasher).unwrap();
        let (_, _, _, digest) = hasher.finish();
        let expect = ZonemdHasher::rdata(serial, hash, &digest);
        assert_eq!(
            zonemd.rdata, expect,
            "stored ZONEMD digest does not match recomputed digest"
        );
    }

    fn verify_published_zonemd(rt: &ZoneRuntime) {
        let hash = rt.zonemd.expect("zonemd enabled");
        let store: &dyn ZoneStore = match rt.published.as_ref().unwrap().store.as_ref() {
            Some(mem) => mem,
            None => panic!("expected memory published view in test"),
        };
        assert_store_zonemd_consistent(
            store,
            rt.apex(),
            rt.zone.cfg.denial,
            rt.zone.cfg.nsec3.as_ref(),
            hash,
        );
    }

    #[test]
    fn periodic_zonemd_nsec_verifies_and_ixfr_carries_digest() {
        let (_dir, state) = setup();
        enable_periodic_zonemd(&state, 60);
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        let published0 = rt.published_serial();

        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "z.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 99],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d));
        assert!(rt.publish_now().unwrap());
        verify_published_zonemd(rt);

        let diffs = rt.serve_journal().ixfr_from(published0).unwrap();
        assert_eq!(diffs.len(), 1);
        let has_zonemd = diffs[0]
            .changes
            .iter()
            .any(|c| c.rtype == crate::rr::types::T_ZONEMD);
        assert!(has_zonemd, "IXFR should carry ZONEMD add/delete");

        let digest1 = {
            let store = rt.published.as_ref().unwrap().store.as_ref().unwrap();
            let apex = store
                .get_data(&rt.zone.apex_key().unwrap())
                .unwrap()
                .unwrap();
            apex.records
                .iter()
                .find(|r| r.rtype == crate::rr::types::T_ZONEMD)
                .unwrap()
                .rdata
                .clone()
        };

        let d2 = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "z2.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 100],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d2));
        assert!(rt.publish_now().unwrap());
        verify_published_zonemd(rt);

        let digest2 = {
            let store = rt.published.as_ref().unwrap().store.as_ref().unwrap();
            let apex = store
                .get_data(&rt.zone.apex_key().unwrap())
                .unwrap()
                .unwrap();
            apex.records
                .iter()
                .find(|r| r.rtype == crate::rr::types::T_ZONEMD)
                .unwrap()
                .rdata
                .clone()
        };
        assert_ne!(digest1, digest2, "digest must change after data update");
    }

    #[test]
    fn periodic_zonemd_nsec3_verifies() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec3,
            nsec3: Some(crate::denial::nsec3::Nsec3Params {
                hash_alg: 1,
                flags: 1,
                iterations: 0,
                salt: Vec::new(),
                apex: "example.com.".into(),
            }),
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let zpath = dir.path().join("zone");
        fs::write(
            &zpath,
            "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
child.example.com. 3600 IN NS ns.child.example.com.
",
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        let state = Arc::new(Mutex::new(ServeState::new(zone, 16)));
        enable_periodic_zonemd(&state, 60);
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "www.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 50],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d));
        assert!(rt.publish_now().unwrap());
        verify_published_zonemd(rt);
    }

    #[test]
    fn update_strips_client_zonemd() {
        use crate::rr::types::T_ZONEMD;
        let (_dir, state) = setup();
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        let before = rt.zone.soa_serial();
        // Simulate apply path skipping ZONEMD (UPDATE handler filters type).
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "example.com.",
                T_ZONEMD,
                3600,
                vec![0u8; 54],
            )],
            ApplyOpts {
                bump_serial: true,
                max_batch: Some(256),
            },
        )
        .unwrap();
        // apply skips ZONEMD entirely — serial still bumps via other path only if changes applied.
        // With only ZONEMD delta skipped, no owner touch → still bumps SOA in apply.
        let _ = d;
        let apex = rt.zone.store.get_data(&rt.zone.apex_key().unwrap()).unwrap().unwrap();
        assert!(
            !apex.records.iter().any(|r| r.rtype == T_ZONEMD),
            "client ZONEMD must not land in working store"
        );
        assert!(rt.zone.soa_serial() >= before);
    }

    #[test]
    fn periodic_zonemd_durable_redb() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
        };
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = crate::inline::store::RedbStore::open(&data_dir.join("zone.redb")).unwrap();
        let mut zone = InlineZone::with_store(cfg, keys_loaded, now, Box::new(store)).unwrap();
        let zpath = dir.path().join("zone");
        fs::write(
            &zpath,
            "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
",
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        let state = Arc::new(Mutex::new(ServeState::new(zone, 16)));
        {
            let mut st = state.lock().unwrap();
            let rt = st.get_mut("example.com.").unwrap();
            crate::inline::publish::ensure_durable_seed(rt.zone.store.as_mut()).unwrap();
            rt.publish = PublishPolicy::periodic(60);
            rt.published = Some(PublishedView::durable(16));
            rt.pending = PendingPublish::default();
            rt.zonemd = Some(crate::cli::ZonemdHash::Sha384);
        }
        let mut st = state.lock().unwrap();
        let rt = st.get_mut("example.com.").unwrap();
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "r.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 77],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d));
        assert!(rt.publish_now().unwrap());
        assert_store_zonemd_consistent(
            rt.zone.store.as_ref(),
            rt.apex(),
            rt.zone.cfg.denial,
            rt.zone.cfg.nsec3.as_ref(),
            crate::cli::ZonemdHash::Sha384,
        );
    }
}
