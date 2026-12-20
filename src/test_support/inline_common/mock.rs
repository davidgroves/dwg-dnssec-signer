use crate::inline::client::{patch_soa_serial, soa_serial_from_rdata};
use crate::inline::dnsmsg::{
    axfr_messages, build_error, build_response, parse_message, ParsedRr, Question, OPCODE_QUERY,
    OPCODE_UPDATE, QTYPE_AXFR, QTYPE_IXFR, QTYPE_SOA, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP,
    RCODE_REFUSED,
};
use crate::inline::tsig::{self, TsigKey, TsigKeyStore, VerifyOutcome};
use crate::inline::view::WireRr;
use crate::rr::types::T_SOA;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::normalize_apex;

#[derive(Clone, Debug)]
pub enum IxfrMode {
    /// Serve real incremental diffs when possible; else AXFR.
    Normal,
    /// Always answer IXFR with AXFR-shaped data.
    ForceAxfr,
    /// Refuse IXFR with NOTIMP (triggers client AXFR fallback).
    Refuse,
    /// Return REFUSED on IXFR.
    Refused,
}

#[derive(Clone, Debug)]
struct ZoneData {
    apex: String,
    serial: u32,
    /// All unsigned zone RRs including current SOA.
    rrs: Vec<WireRr>,
    /// Incremental history: from_serial -> (to_serial, deletes, adds) contiguous from prior.
    deltas: Vec<IxfrDelta>,
}

#[derive(Clone, Debug)]
struct IxfrDelta {
    from_serial: u32,
    to_serial: u32,
    deletes: Vec<WireRr>,
    adds: Vec<WireRr>,
}

#[derive(Clone)]
struct MockState {
    zones: HashMap<String, ZoneData>,
    tsig: Option<TsigKey>,
    tsig_required: bool,
    ixfr_mode: IxfrMode,
}

struct XfrStall {
    hold: Mutex<bool>,
    waiting: Mutex<bool>,
    cv: Condvar,
}

impl XfrStall {
    fn new() -> Self {
        Self {
            hold: Mutex::new(false),
            waiting: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn wait_if_held(&self) {
        let mut hold = self.hold.lock().unwrap();
        if !*hold {
            return;
        }
        *self.waiting.lock().unwrap() = true;
        while *hold {
            hold = self.cv.wait(hold).unwrap();
        }
        *self.waiting.lock().unwrap() = false;
    }

    fn release(&self) {
        *self.hold.lock().unwrap() = false;
        self.cv.notify_all();
    }
}

/// Scriptable unsigned primary for ingress tests.
pub struct MockPrimary {
    pub addr: String,
    state: Arc<Mutex<MockState>>,
    stall: Arc<XfrStall>,
    _join: Option<JoinHandle<()>>,
    stop: Arc<Mutex<bool>>,
}

impl Drop for MockPrimary {
    fn drop(&mut self) {
        self.stall.release();
        if let Ok(mut s) = self.stop.lock() {
            *s = true;
        }
        // Best-effort wake by connecting.
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self._join.take() {
            let _ = j.join();
        }
    }
}

impl MockPrimary {
    pub fn start() -> Self {
        Self::start_with(None, false, IxfrMode::Normal)
    }

    pub fn start_with_tsig(key: TsigKey) -> Self {
        Self::start_with(Some(key), true, IxfrMode::Normal)
    }

    pub fn start_with(tsig: Option<TsigKey>, tsig_required: bool, ixfr_mode: IxfrMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(false).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let state = Arc::new(Mutex::new(MockState {
            zones: HashMap::new(),
            tsig,
            tsig_required,
            ixfr_mode,
        }));
        let stop = Arc::new(Mutex::new(false));
        let stall = Arc::new(XfrStall::new());
        let state_c = Arc::clone(&state);
        let stop_c = Arc::clone(&stop);
        let stall_c = Arc::clone(&stall);
        let join = thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            loop {
                if *stop_c.lock().unwrap() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state_c);
                        let stall = Arc::clone(&stall_c);
                        thread::spawn(move || handle_client(stream, st, stall));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            stall,
            _join: Some(join),
            stop,
        }
    }

    /// Pause the next AXFR/IXFR response until [`Self::release_xfr`].
    pub fn hold_xfr(&self) {
        *self.stall.hold.lock().unwrap() = true;
    }

    pub fn release_xfr(&self) {
        self.stall.release();
    }

    /// True once a client is blocked in an AXFR/IXFR response.
    pub fn xfr_is_held(&self) -> bool {
        *self.stall.waiting.lock().unwrap()
    }

    pub fn wait_xfr_held(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.xfr_is_held() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("MockPrimary XFR was not held within {timeout:?}");
    }

    pub fn set_ixfr_mode(&self, mode: IxfrMode) {
        self.state.lock().unwrap().ixfr_mode = mode;
    }

    pub fn load_zone(&self, apex: &str, rrs: Vec<WireRr>) {
        let apex = normalize_apex(apex);
        let serial = rrs
            .iter()
            .find(|r| r.rtype == T_SOA)
            .and_then(|r| soa_serial_from_rdata(&r.rdata).ok())
            .unwrap_or(1);
        self.state.lock().unwrap().zones.insert(
            apex.clone(),
            ZoneData {
                apex,
                serial,
                rrs,
                deltas: Vec::new(),
            },
        );
    }

    pub fn serial(&self, apex: &str) -> u32 {
        let apex = normalize_apex(apex);
        self.state.lock().unwrap().zones[&apex].serial
    }

    /// Replace zone contents and record an IXFR-able delta from the previous serial.
    pub fn bump(&self, apex: &str, new_serial: u32, deletes: Vec<WireRr>, adds: Vec<WireRr>) {
        let apex = normalize_apex(apex);
        let mut st = self.state.lock().unwrap();
        let z = st.zones.get_mut(&apex).expect("zone loaded");
        let from = z.serial;
        // Apply to current RR set: remove matching deletes, append adds, replace SOA serial.
        z.rrs.retain(|r| {
            if r.rtype == T_SOA {
                return false;
            }
            !deletes
                .iter()
                .any(|d| d.owner == r.owner && d.rtype == r.rtype && d.rdata == r.rdata)
        });
        for a in &adds {
            if a.rtype != T_SOA {
                z.rrs.push(a.clone());
            }
        }
        let mname = format!("ns.{apex}");
        let rname = format!("admin.{apex}");
        let soa = WireRr {
            owner: apex.clone(),
            rtype: T_SOA,
            ttl: 3600,
            rdata: super::soa_rdata(&mname, &rname, new_serial),
        };
        z.rrs.insert(0, soa);
        z.deltas.push(IxfrDelta {
            from_serial: from,
            to_serial: new_serial,
            deletes,
            adds,
        });
        z.serial = new_serial;
    }

    /// Replace entire zone (clears IXFR history) — next IXFR falls back to AXFR.
    pub fn replace_zone(&self, apex: &str, rrs: Vec<WireRr>) {
        let apex = normalize_apex(apex);
        let serial = rrs
            .iter()
            .find(|r| r.rtype == T_SOA)
            .and_then(|r| soa_serial_from_rdata(&r.rdata).ok())
            .unwrap_or(1);
        self.state.lock().unwrap().zones.insert(
            apex.clone(),
            ZoneData {
                apex,
                serial,
                rrs,
                deltas: Vec::new(),
            },
        );
    }
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<MockState>>, stall: Arc<XfrStall>) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    loop {
        let mut lenb = [0u8; 2];
        if stream.read_exact(&mut lenb).is_err() {
            break;
        }
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        if stream.read_exact(&mut body).is_err() {
            break;
        }

        let st = state.lock().unwrap().clone();
        let mut store = TsigKeyStore::default();
        if let Some(k) = &st.tsig {
            store.insert(k.clone());
        }
        let (stripped, outcome) = match tsig::verify_inbound(&body, &store, st.tsig_required) {
            Ok(v) => v,
            Err(_) => break,
        };
        let ctx = match outcome {
            VerifyOutcome::Failed(f) => {
                let id = u16::from_be_bytes([body[0], body[1]]);
                let reply = tsig::error_tsig(id, OPCODE_QUERY, f, st.tsig.as_ref()).unwrap();
                let _ = write_msg(&mut stream, &reply);
                continue;
            }
            VerifyOutcome::Signed(c) => Some(c),
            VerifyOutcome::Unsigned => None,
        };

        let parsed = match parse_message(&stripped) {
            Ok(p) => p,
            Err(_) => break,
        };
        let q = match parsed.questions.first() {
            Some(q) => q.clone(),
            None => break,
        };
        let apex = normalize_apex(&q.name);
        let zone = match st.zones.get(&apex) {
            Some(z) => z.clone(),
            None => {
                let reply = build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q)).unwrap();
                let reply = sign_replies(vec![reply], ctx.as_ref());
                for m in reply {
                    let _ = write_msg(&mut stream, &m);
                }
                continue;
            }
        };

        let replies = match q.qtype {
            QTYPE_SOA => {
                let soa = zone.rrs.iter().find(|r| r.rtype == T_SOA).unwrap().clone();
                vec![
                    build_response(parsed.id, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[soa])
                        .unwrap(),
                ]
            }
            QTYPE_AXFR => {
                stall.wait_if_held();
                build_axfr(parsed.id, &q, &zone)
            }
            QTYPE_IXFR => {
                stall.wait_if_held();
                build_ixfr(parsed.id, &q, &zone, &parsed, &st.ixfr_mode)
            }
            _ => vec![build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q)).unwrap()],
        };
        let replies = sign_replies(replies, ctx.as_ref());
        for m in replies {
            if write_msg(&mut stream, &m).is_err() {
                break;
            }
        }
    }
}

fn build_axfr(id: u16, q: &Question, zone: &ZoneData) -> Vec<Vec<u8>> {
    let soa = zone.rrs.iter().find(|r| r.rtype == T_SOA).unwrap().clone();
    let rest: Vec<_> = zone
        .rrs
        .iter()
        .filter(|r| r.rtype != T_SOA)
        .cloned()
        .collect();
    axfr_messages(id, q, &soa, &rest).unwrap()
}

fn build_ixfr(
    id: u16,
    q: &Question,
    zone: &ZoneData,
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    mode: &IxfrMode,
) -> Vec<Vec<u8>> {
    match mode {
        IxfrMode::Refuse => {
            return vec![build_error(id, OPCODE_QUERY, RCODE_NOTIMP, Some(q)).unwrap()];
        }
        IxfrMode::Refused => {
            return vec![build_error(id, OPCODE_QUERY, RCODE_REFUSED, Some(q)).unwrap()];
        }
        IxfrMode::ForceAxfr => return build_axfr(id, q, zone),
        IxfrMode::Normal => {}
    }

    let client_serial = parsed
        .authority
        .iter()
        .find(|r| r.rtype == T_SOA)
        .and_then(|r| soa_serial_from_rdata(&r.rdata).ok())
        .unwrap_or(0);

    if client_serial == zone.serial {
        let soa = zone.rrs.iter().find(|r| r.rtype == T_SOA).unwrap().clone();
        return vec![build_response(id, OPCODE_QUERY, RCODE_NOERROR, Some(q), &[soa]).unwrap()];
    }

    // Find contiguous deltas from client_serial.
    let start = zone
        .deltas
        .iter()
        .position(|d| d.from_serial == client_serial);
    let Some(start) = start else {
        return build_axfr(id, q, zone);
    };
    let diffs = &zone.deltas[start..];
    // Ensure chain reaches current serial.
    if diffs.last().map(|d| d.to_serial) != Some(zone.serial) {
        return build_axfr(id, q, zone);
    }

    let current_soa = zone.rrs.iter().find(|r| r.rtype == T_SOA).unwrap().clone();
    let mut answers = vec![current_soa.clone()];
    for d in diffs {
        let old_soa = WireRr {
            owner: zone.apex.clone(),
            rtype: T_SOA,
            ttl: 3600,
            rdata: patch_soa_serial(&current_soa.rdata, d.from_serial).unwrap(),
        };
        let new_soa = WireRr {
            owner: zone.apex.clone(),
            rtype: T_SOA,
            ttl: 3600,
            rdata: patch_soa_serial(&current_soa.rdata, d.to_serial).unwrap(),
        };
        answers.push(old_soa);
        answers.extend(d.deletes.clone());
        answers.push(new_soa);
        answers.extend(d.adds.clone());
    }
    answers.push(current_soa);
    // Pack into one message (tests use small zones).
    vec![build_response(id, OPCODE_QUERY, RCODE_NOERROR, Some(q), &answers).unwrap()]
}

fn sign_replies(msgs: Vec<Vec<u8>>, ctx: Option<&tsig::TsigContext>) -> Vec<Vec<u8>> {
    let Some(ctx) = ctx else {
        return msgs;
    };
    let mut out = Vec::new();
    let mut prior = ctx.request_mac.clone();
    let mut continued = false;
    for m in msgs {
        let (signed, mac) = tsig::sign_response(m, ctx, &prior, continued).unwrap();
        prior = mac;
        continued = true;
        out.push(signed);
    }
    out
}

fn write_msg(stream: &mut TcpStream, msg: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()?;
    Ok(())
}

/// One RFC 2136 UPDATE captured by [`MockUpdatePeer`].
#[derive(Clone, Debug)]
pub struct RecordedUpdate {
    pub zone: String,
    pub opcode: u8,
    pub prereq_count: usize,
    pub updates: Vec<ParsedRr>,
}

struct MockUpdateState {
    tsig: Option<TsigKey>,
    tsig_required: bool,
    recorded: Vec<RecordedUpdate>,
}

/// TCP peer that accepts RFC 2136 UPDATE, replies NOERROR, and records the body.
pub struct MockUpdatePeer {
    pub addr: String,
    state: Arc<Mutex<MockUpdateState>>,
    stop: Arc<Mutex<bool>>,
    _join: Option<JoinHandle<()>>,
}

impl Drop for MockUpdatePeer {
    fn drop(&mut self) {
        if let Ok(mut s) = self.stop.lock() {
            *s = true;
        }
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self._join.take() {
            let _ = j.join();
        }
    }
}

impl MockUpdatePeer {
    pub fn start() -> Self {
        Self::start_with(None, false)
    }

    pub fn start_with_tsig(key: TsigKey) -> Self {
        Self::start_with(Some(key), true)
    }

    pub fn start_with(tsig: Option<TsigKey>, tsig_required: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let state = Arc::new(Mutex::new(MockUpdateState {
            tsig,
            tsig_required,
            recorded: Vec::new(),
        }));
        let stop = Arc::new(Mutex::new(false));
        let state_c = Arc::clone(&state);
        let stop_c = Arc::clone(&stop);
        let join = thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            loop {
                if *stop_c.lock().unwrap() {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state_c);
                        thread::spawn(move || handle_update_client(stream, st));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            stop,
            _join: Some(join),
        }
    }

    pub fn updates(&self) -> Vec<RecordedUpdate> {
        self.state.lock().unwrap().recorded.clone()
    }
}

fn handle_update_client(mut stream: TcpStream, state: Arc<Mutex<MockUpdateState>>) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    loop {
        let mut lenb = [0u8; 2];
        if stream.read_exact(&mut lenb).is_err() {
            break;
        }
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        if stream.read_exact(&mut body).is_err() {
            break;
        }

        let (tsig, tsig_required) = {
            let st = state.lock().unwrap();
            (st.tsig.clone(), st.tsig_required)
        };
        let mut store = TsigKeyStore::default();
        if let Some(k) = &tsig {
            store.insert(k.clone());
        }
        let (stripped, outcome) = match tsig::verify_inbound(&body, &store, tsig_required) {
            Ok(v) => v,
            Err(_) => break,
        };
        let ctx = match outcome {
            VerifyOutcome::Failed(f) => {
                let id = u16::from_be_bytes([body[0], body[1]]);
                let reply = tsig::error_tsig(id, OPCODE_UPDATE, f, tsig.as_ref()).unwrap();
                let _ = write_msg(&mut stream, &reply);
                continue;
            }
            VerifyOutcome::Signed(c) => Some(c),
            VerifyOutcome::Unsigned => None,
        };

        let parsed = match parse_message(&stripped) {
            Ok(p) => p,
            Err(_) => break,
        };
        let q = parsed.questions.first().cloned();
        let reply = if parsed.opcode != OPCODE_UPDATE {
            build_response(parsed.id, parsed.opcode, RCODE_REFUSED, q.as_ref(), &[]).unwrap()
        } else if q.as_ref().map(|q| q.qtype) != Some(QTYPE_SOA) {
            build_response(parsed.id, OPCODE_UPDATE, RCODE_FORMERR, q.as_ref(), &[]).unwrap()
        } else {
            let zone = q
                .as_ref()
                .map(|q| normalize_apex(&q.name))
                .unwrap_or_default();
            state.lock().unwrap().recorded.push(RecordedUpdate {
                zone,
                opcode: parsed.opcode,
                prereq_count: parsed.answers.len(),
                updates: parsed.authority.clone(),
            });
            build_response(parsed.id, OPCODE_UPDATE, RCODE_NOERROR, q.as_ref(), &[]).unwrap()
        };
        let replies = sign_replies(vec![reply], ctx.as_ref());
        for m in replies {
            if write_msg(&mut stream, &m).is_err() {
                break;
            }
        }
    }
}
