//! TCP/UDP DNS listener: multi-zone AXFR/IXFR out, UPDATE in, NOTIFY ↔ refresh.

use crate::inline::apply::{apply_rr_delta, UnsignedDelta};
use crate::inline::client::{patch_soa_serial, soa_serial_from_rdata};
use crate::inline::config::{ResolvedPaths, ResolvedTemplate};
use crate::inline::dnsmsg::{
    axfr_messages, build_error, build_response, ixfr_messages, parse_message, Question, CLASS_IN,
    OPCODE_NOTIFY, OPCODE_QUERY, OPCODE_UPDATE, QTYPE_AXFR, QTYPE_IXFR, QTYPE_SOA, RCODE_FORMERR,
    RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_NXRRSET, RCODE_REFUSED,
    RCODE_SERVFAIL, RCODE_YXDOMAIN, RCODE_YXRRSET, TYPE_ANY,
};
use crate::inline::diff::SignedDiff;
use crate::inline::egress;
use crate::inline::ingress;
use crate::inline::journal::DiffJournal;
use crate::inline::loader;
use crate::inline::notify;
use crate::inline::observe::{
    emit_lifecycle, metrics as observe_metrics, WideEvent, EVENT_DAEMON_START, EVENT_DNS_REQUEST,
    EVENT_ZONE_REFRESH, EVENT_ZONE_RESIGN,
};
use crate::inline::resign::{self, ResignPolicy};
use crate::inline::state::InlineZone;
use crate::name::SortKey;
use crate::rr::types::RrType;
use serde_json::json;
use crate::inline::tsig::{
    error_tsig, sign_response, verify_inbound, TsigContext, TsigKey, TsigKeyStore, VerifyOutcome,
};
use crate::inline::view::{signed_rrs, soa_rr, WireRr};
use crate::rr::types;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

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
}

/// Runtime policy for one catalog zone.
#[derive(Clone, Debug)]
pub struct CatalogRuntime {
    pub default_template: String,
    pub groups: HashMap<String, String>,
    pub members: HashMap<String, MemberInfo>,
}

/// UPDATE class NONE (delete this RR).
const CLASS_NONE: u16 = 254;
/// UPDATE class ANY (delete RRset / name; also used in prerequisites).
const CLASS_ANY: u16 = 255;

/// Per-zone runtime. Catalogs insert/remove [`ZoneRole::CatalogMember`] entries.
pub struct ZoneRuntime {
    pub zone: InlineZone,
    pub journal: DiffJournal,
    pub upstream: Option<String>,
    pub refresh_secs: u64,
    pub upstream_tsig: Option<TsigKey>,
    pub notify_peers: Vec<String>,
    pub ddns_peers: Vec<String>,
    pub egress_tsig: Option<TsigKey>,
    /// Set by `serve_tcp` for zones with upstream; leave `None` at construction.
    pub refresh_tx: Option<Sender<()>>,
    pub role: ZoneRole,
    pub resign: ResignPolicy,
    /// Sharded RRSIG sweep cursor (last examined key).
    pub resign_cursor: Option<(SortKey, RrType)>,
    pub resign_last_tick: Option<std::time::Instant>,
}

impl ZoneRuntime {
    pub fn apex(&self) -> &str {
        &self.zone.cfg.apex
    }

    fn request_refresh(&self) {
        if let Some(tx) = &self.refresh_tx {
            let _ = tx.send(());
        }
    }

    fn announce_notify(&self) {
        if self.notify_peers.is_empty() {
            return;
        }
        let Ok(peers) = notify::parse_peers(&self.notify_peers) else {
            let mut ev = WideEvent::new("notify.out");
            ev.set_str("zone", self.apex());
            ev.error("bad NOTIFY peer list");
            return;
        };
        match soa_rr(&self.zone) {
            Ok(soa) => {
                if let Err(e) =
                    notify::send_notify(self.apex(), &soa, &peers, self.egress_tsig.as_ref())
                {
                    let mut ev = WideEvent::new("notify.out");
                    ev.set_str("zone", self.apex());
                    ev.error(format!("{e:#}"));
                    if let Some(m) = observe_metrics() {
                        m.record_notify_out(self.apex(), "error");
                    }
                } else if let Some(m) = observe_metrics() {
                    m.record_notify_out(self.apex(), "ok");
                }
            }
            Err(e) => {
                let mut ev = WideEvent::new("notify.out");
                ev.set_str("zone", self.apex());
                ev.error(format!("no SOA: {e:#}"));
            }
        }
    }

    fn push_ddns(&self, diff: &SignedDiff) {
        if self.ddns_peers.is_empty() {
            return;
        }
        match soa_rr(&self.zone) {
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
                journal: DiffJournal::new(journal_cap),
                upstream: None,
                refresh_secs: 0,
                upstream_tsig: None,
                notify_peers: Vec::new(),
                ddns_peers: Vec::new(),
                egress_tsig: None,
                refresh_tx: None,
                role: ZoneRole::Static,
                resign: ResignPolicy::default(),
                resign_cursor: None,
                resign_last_tick: None,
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

    pub fn zone_names(&self) -> impl Iterator<Item = &str> {
        self.zones.keys().map(|s| s.as_str())
    }
}

pub struct ServeOptions {
    pub listen: String,
    pub listen_udp: bool,
}

/// Accept TCP/UDP forever; demux by question name across [`ServeState::zones`].
pub fn serve_tcp(opts: ServeOptions, state: Arc<Mutex<ServeState>>) -> Result<()> {
    let running = Arc::new(AtomicBool::new(true));
    {
        let mut st = state.lock().expect("poison");
        st.running = Some(Arc::clone(&running));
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
            ],
        );
        let apexes: Vec<_> = st
            .zones
            .iter()
            .filter(|(_, z)| z.upstream.is_some() && z.refresh_tx.is_none())
            .map(|(a, _)| a.clone())
            .collect();
        for apex in apexes {
            arm_refresh_locked(&mut st, &state, &apex);
        }
        let any_resign = st.zones.values().any(|z| z.resign.enabled);
        if any_resign {
            let st_arc = Arc::clone(&state);
            let run = Arc::clone(&running);
            thread::spawn(move || resign_maintainer_loop(st_arc, run));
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
    for conn in listener.incoming() {
        let stream = match conn {
            Ok(s) => s,
            Err(e) => {
                let mut ev = WideEvent::new("daemon.accept_error");
                ev.error(format!("{e}"));
                continue;
            }
        };
        let st = Arc::clone(&state);
        thread::spawn(move || {
            if let Err(e) = handle_connection(stream, st) {
                let mut ev = WideEvent::new("daemon.connection_error");
                ev.error(format!("{e:#}"));
            }
        });
    }
    running.store(false, Ordering::Relaxed);
    Ok(())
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
        m.set_soa_serial(z.apex(), z.zone.soa_serial());
        m.set_journal_depth(z.apex(), z.journal.len());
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
        match process_message(msg, &state, Some(&peer.to_string())) {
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
    let mut st = state.lock().expect("poison");
    arm_refresh_locked(&mut st, state, apex);
}

fn resign_maintainer_loop(state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) {
    let tick = Duration::from_secs(1);
    while running.load(Ordering::Relaxed) {
        thread::sleep(tick);
        let apexes: Vec<String> = {
            let st = state.lock().expect("poison");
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

fn do_resign_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<()> {
    let mut st = state.lock().expect("poison");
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
    let policy = rt.resign.clone();
    let start = std::time::Instant::now();
    let (diff, stats) =
        resign::resign_shard(&mut rt.zone, &policy, &mut rt.resign_cursor, now)?;
    rt.resign_last_tick = Some(std::time::Instant::now());
    ev.set_u64("examined", stats.examined as u64);
    ev.set_u64("resigned", stats.resigned as u64);
    ev.set_bool("wrapped", stats.wrapped);
    ev.set_u64("serial", u64::from(rt.zone.soa_serial()));
    if let Some(m) = observe_metrics() {
        m.record_resign(
            apex,
            stats.examined as u64,
            stats.resigned as u64,
            start.elapsed().as_secs_f64(),
        );
        m.set_soa_serial(apex, rt.zone.soa_serial());
    }
    if let Some(diff) = diff {
        rt.push_ddns(&diff);
        rt.journal.push(diff);
        if let Some(m) = observe_metrics() {
            m.set_journal_depth(apex, rt.journal.len());
        }
        let _ = rt.zone.store.save_journal(&rt.journal);
        rt.announce_notify();
    }
    Ok(())
}

fn arm_refresh_locked(st: &mut ServeState, state: &Arc<Mutex<ServeState>>, apex: &str) {
    let Some(rt) = st.zones.get_mut(apex) else {
        return;
    };
    if rt.upstream.is_none() || rt.refresh_tx.is_some() {
        return;
    }
    let Some(run) = st.running.clone() else {
        return;
    };
    let interval = rt.refresh_secs;
    let (tx, rx) = mpsc::channel::<()>();
    rt.refresh_tx = Some(tx);
    emit_lifecycle(
        "zone.refresh_armed",
        &[
            ("zone", json!(apex)),
            ("upstream", json!(rt.upstream.as_deref().unwrap_or("-"))),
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
                    Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {
                        if let Err(e) = do_refresh_zone(&st_arc, &apex_c) {
                            let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
                            ev.set_str("zone", &apex_c);
                            ev.error(format!("{e:#}"));
                        }
                    }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    });
}

fn do_refresh_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<()> {
    let mut st = state.lock().expect("poison");
    let Some(rt) = st.get_mut(apex) else {
        return Ok(());
    };
    let Some(upstream) = rt.upstream.clone() else {
        return Ok(());
    };
    let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
    ev.set_str("zone", apex);
    ev.set_str("upstream", &upstream);
    let is_catalog = matches!(rt.role, ZoneRole::Catalog);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let tsig = rt.upstream_tsig.clone();
    let changed = match ingress::refresh_from_upstream(
        &mut rt.zone,
        upstream.as_str(),
        now,
        false,
        tsig.as_ref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            if let Some(m) = observe_metrics() {
                m.record_xfr_in(apex, "ixfr", "error");
            }
            return Err(e);
        }
    };
    ev.set_bool("changed", changed);
    ev.set_u64("serial", u64::from(rt.zone.soa_serial()));
    if changed {
        rt.journal.clear();
        let _ = rt.zone.store.save_journal(&rt.journal);
        if let Some(m) = observe_metrics() {
            m.record_xfr_in(apex, "xfr", "ok");
            m.set_soa_serial(apex, rt.zone.soa_serial());
            m.set_journal_depth(apex, 0);
        }
        rt.announce_notify();
    } else if let Some(m) = observe_metrics() {
        m.record_xfr_in(apex, "xfr", "unchanged");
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

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<ServeState>>) -> Result<()> {
    loop {
        let msg = match read_tcp_msg(&mut stream) {
            Ok(m) => m,
            Err(e) if is_eof(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        let peer = stream.peer_addr().ok().map(|a| a.to_string());
        let replies = process_message(&msg, &state, peer.as_deref())?;
        for r in replies {
            write_tcp_msg(&mut stream, &r)?;
        }
    }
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
    peer: Option<&str>,
) -> Result<Vec<Vec<u8>>> {
    let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
    if let Some(p) = peer {
        ev.set_str("peer", p);
    }
    ev.set_u64("request_bytes", buf.len() as u64);

    let (tsig_store, required, primary) = {
        let st = state.lock().expect("poison");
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

    let (mut replies, rcode_hint) = match parsed.opcode {
        OPCODE_QUERY => {
            let (r, hint) = handle_query_traced(&parsed, q.as_ref(), state, &mut ev)?;
            (r, hint)
        }
        OPCODE_UPDATE => {
            let (r, hint) = handle_update_traced(&parsed, q.as_ref(), state, &mut ev)?;
            (r, hint)
        }
        OPCODE_NOTIFY => {
            let (r, hint) = handle_notify_traced(&parsed, q.as_ref(), state, &mut ev)?;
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
    for msg in replies {
        let (signed, mac) = sign_response(msg, ctx, &prior)?;
        prior = mac;
        out.push(signed);
    }
    Ok(out)
}

fn handle_query_traced(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_query(parsed, q, state, ev)?;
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
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_update(parsed, q, state, ev)?;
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
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_notify(parsed, q, state, ev)?;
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
) -> Result<Vec<Vec<u8>>> {
    let Some(q) = q else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_QUERY,
            RCODE_FORMERR,
            None,
        )?]);
    };
    let st = state.lock().expect("serve state poisoned");
    let Some(rt) = st.get(&q.name) else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_QUERY,
            RCODE_NOTAUTH,
            Some(q),
        )?]);
    };
    match q.qtype {
        QTYPE_SOA => {
            ev.set_str("qtype_name", "SOA");
            let soa = soa_rr(&rt.zone)?;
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
            let out = full_axfr(parsed.id, q, rt)?;
            if let Some(m) = observe_metrics() {
                m.record_xfr_out(rt.apex(), "axfr", "ok");
            }
            Ok(out)
        }
        QTYPE_IXFR => {
            ev.set_str("qtype_name", "IXFR");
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

fn full_axfr(id: u16, q: &Question, rt: &ZoneRuntime) -> Result<Vec<Vec<u8>>> {
    let soa = soa_rr(&rt.zone)?;
    let mut rest = signed_rrs(&rt.zone)?;
    rest.retain(|rr| !(names_equal(&rr.owner, &soa.owner) && rr.rtype == types::T_SOA));
    axfr_messages(id, q, &soa, &rest)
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
    let current = rt.zone.soa_serial();
    let soa = soa_rr(&rt.zone)?;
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

    match rt.journal.ixfr_from(client_serial) {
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
            full_axfr(parsed.id, q, rt)
        }
    }
}

fn handle_notify(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
) -> Result<Vec<Vec<u8>>> {
    let st = state.lock().expect("poison");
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
    if rt.upstream.is_some() {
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

    let mut st = state.lock().expect("serve state poisoned");
    let Some(rt) = st.get_mut(&q.name) else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_NOTAUTH,
            Some(q),
        )?]);
    };

    if let Some(rcode) = check_prerequisites(&rt.zone, &parsed.answers) {
        return Ok(vec![build_error(parsed.id, OPCODE_UPDATE, rcode, Some(q))?]);
    }

    let mut deltas = Vec::new();
    for rr in &parsed.authority {
        if types::is_dnssec_meta(rr.rtype) || rr.rtype == types::T_SOA {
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

    match apply_rr_delta(&mut rt.zone, &deltas) {
        Ok(diff) => {
            ev.set_u64("serial_from", u64::from(diff.from_serial));
            ev.set_u64("serial_to", u64::from(diff.to_serial));
            ev.set_u64("rr_changes", diff.changes.len() as u64);
            if let Some(m) = observe_metrics() {
                m.record_update_rr_changes(rt.apex(), diff.changes.len() as f64);
                m.set_soa_serial(rt.apex(), diff.to_serial);
            }
            rt.push_ddns(&diff);
            rt.journal.push(diff);
            if let Some(m) = observe_metrics() {
                m.set_journal_depth(rt.apex(), rt.journal.len());
            }
            let _ = rt.zone.store.save_journal(&rt.journal);
            rt.announce_notify();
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
                        let _ = handle_connection(stream, st);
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
                let _ = handle_connection(stream, st);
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
}
