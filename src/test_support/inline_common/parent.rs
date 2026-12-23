//! In-process parent authoritative (TCP) for parent-DS roll E2E.
//!
//! Serves SOA/NS for the parent zone (MNAME `ns.<zone>` → 127.0.0.1), DS for
//! children, and referrals (NS + glue) for delegations added with
//! [`TestParent::delegate`]. Accepts RFC 2136 UPDATE for DS / NS / A / AAAA
//! (add = CLASS IN, delete specific RDATA = CLASS NONE, delete RRset =
//! CLASS ANY) and checks "RRset exists (value dependent)" / "RRset does not
//! exist" prerequisites. No BIND required.

use crate::inline::dnsmsg::{
    encode_rr, parse_message, ParsedMessage, Question, CLASS_IN, OPCODE_QUERY, OPCODE_UPDATE,
    QTYPE_SOA, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP, RCODE_NXRRSET,
    RCODE_REFUSED, RCODE_YXRRSET,
};
use crate::inline::view::WireRr;
use crate::name::wire::{from_wire_name, to_wire_name};
use crate::rr::types::{T_A, T_AAAA, T_DS, T_NS, T_SOA};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CLASS_NONE: u16 = 254;
const CLASS_ANY_: u16 = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParentUpdateKind {
    /// CLASS IN
    Add,
    /// CLASS NONE with RDATA
    DeleteSpecific,
    /// CLASS ANY (whole RRset)
    DeleteRrset,
}

#[derive(Clone, Debug)]
pub struct ParentUpdateRecord {
    pub owner: String,
    pub rtype: u16,
    pub kind: ParentUpdateKind,
    pub rdata: Vec<u8>,
}

type Store = BTreeMap<(String, u16), Vec<Vec<u8>>>;

struct Shared {
    zone: String,
    rrs: Mutex<Store>,
    log: Mutex<Vec<ParentUpdateRecord>>,
    /// UPDATEs refused because a prerequisite failed.
    prereq_failures: Mutex<u32>,
    hold: AtomicBool,
    stop: AtomicBool,
}

pub struct TestParent {
    pub addr: String,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for TestParent {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn norm(n: &str) -> String {
    let mut s = n.trim().to_ascii_lowercase();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

fn under(name: &str, apex: &str) -> bool {
    name == apex || name.ends_with(&format!(".{apex}"))
}

impl TestParent {
    pub fn start(zone: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let shared = Arc::new(Shared {
            zone: norm(zone),
            rrs: Mutex::new(BTreeMap::new()),
            log: Mutex::new(Vec::new()),
            prereq_failures: Mutex::new(0),
            hold: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });
        let sh = Arc::clone(&shared);
        let thread = thread::spawn(move || {
            while !sh.stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((s, _)) => {
                        let sh2 = Arc::clone(&sh);
                        thread::spawn(move || handle_conn(s, sh2));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Self {
            addr,
            shared,
            thread: Some(thread),
        }
    }

    /// Replace the DS RDATA set at `owner`.
    pub fn set_ds(&self, owner: &str, rdatas: Vec<Vec<u8>>) {
        self.set_rrset(owner, T_DS, rdatas);
    }

    pub fn ds_at(&self, owner: &str) -> Vec<Vec<u8>> {
        self.rrset(owner, T_DS)
    }

    /// Replace any RRset (e.g. delegation NS or glue A).
    pub fn set_rrset(&self, owner: &str, rtype: u16, rdatas: Vec<Vec<u8>>) {
        self.shared
            .rrs
            .lock()
            .unwrap()
            .insert((norm(owner), rtype), rdatas);
    }

    pub fn rrset(&self, owner: &str, rtype: u16) -> Vec<Vec<u8>> {
        self.shared
            .rrs
            .lock()
            .unwrap()
            .get(&(norm(owner), rtype))
            .cloned()
            .unwrap_or_default()
    }

    /// Delegate `child` to `(nameserver, IPv4)` pairs; in-bailiwick names get glue.
    pub fn delegate(&self, child: &str, servers: &[(&str, [u8; 4])]) {
        let child = norm(child);
        let ns: Vec<Vec<u8>> = servers
            .iter()
            .map(|(n, _)| to_wire_name(&norm(n)).unwrap())
            .collect();
        self.set_rrset(&child, T_NS, ns);
        for (n, ip) in servers {
            if under(&norm(n), &child) {
                self.set_rrset(n, T_A, vec![ip.to_vec()]);
            }
        }
    }

    pub fn updates(&self) -> Vec<ParentUpdateRecord> {
        self.shared.log.lock().unwrap().clone()
    }

    pub fn prereq_failures(&self) -> u32 {
        *self.shared.prereq_failures.lock().unwrap()
    }

    /// While held, UPDATE messages block (parent "operator" has not acted yet).
    pub fn hold_updates(&self, hold: bool) {
        self.shared.hold.store(hold, Ordering::SeqCst);
    }
}

fn handle_conn(mut s: TcpStream, sh: Arc<Shared>) {
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    loop {
        let mut lenb = [0u8; 2];
        if s.read_exact(&mut lenb).is_err() {
            return;
        }
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        if s.read_exact(&mut body).is_err() {
            return;
        }
        let Some(resp) = respond(&body, &sh) else {
            return;
        };
        if s.write_all(&(resp.len() as u16).to_be_bytes()).is_err() || s.write_all(&resp).is_err() {
            return;
        }
        let _ = s.flush();
    }
}

fn respond(req: &[u8], sh: &Shared) -> Option<Vec<u8>> {
    let p = parse_message(req).ok()?;
    match p.opcode {
        OPCODE_QUERY => Some(answer_query(&p, sh)),
        OPCODE_UPDATE => Some(apply_update(&p, sh)),
        op => Some(message(p.id, op, RCODE_NOTIMP, None, false, &[], &[], &[])),
    }
}

/// Response with explicit sections and AA bit.
#[allow(clippy::too_many_arguments)]
pub fn message(
    id: u16,
    opcode: u8,
    rcode: u8,
    q: Option<&Question>,
    aa: bool,
    answers: &[WireRr],
    authority: &[WireRr],
    additional: &[WireRr],
) -> Vec<u8> {
    let mut flags: u16 = 0x8000 | ((u16::from(opcode) & 0x0f) << 11) | (u16::from(rcode) & 0x0f);
    if aa {
        flags |= 0x0400;
    }
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&flags.to_be_bytes());
    for n in [
        u16::from(q.is_some()),
        answers.len() as u16,
        authority.len() as u16,
        additional.len() as u16,
    ] {
        msg.extend_from_slice(&n.to_be_bytes());
    }
    if let Some(q) = q {
        msg.extend(to_wire_name(&q.name).unwrap());
        msg.extend_from_slice(&q.qtype.to_be_bytes());
        msg.extend_from_slice(&q.qclass.to_be_bytes());
    }
    for rr in answers.iter().chain(authority).chain(additional) {
        msg.extend(encode_rr(rr).unwrap());
    }
    msg
}

fn rrs_of(store: &Store, owner: &str, rtype: u16) -> Vec<WireRr> {
    store
        .get(&(owner.to_string(), rtype))
        .into_iter()
        .flatten()
        .map(|rd| WireRr {
            owner: owner.to_string(),
            rtype,
            ttl: 3600,
            rdata: rd.clone(),
        })
        .collect()
}

fn answer_query(p: &ParsedMessage, sh: &Shared) -> Vec<u8> {
    let Some(q) = p.questions.first() else {
        return message(
            p.id,
            OPCODE_QUERY,
            RCODE_FORMERR,
            None,
            false,
            &[],
            &[],
            &[],
        );
    };
    let name = norm(&q.name);
    if !under(&name, &sh.zone) {
        return message(
            p.id,
            OPCODE_QUERY,
            RCODE_REFUSED,
            Some(q),
            false,
            &[],
            &[],
            &[],
        );
    }
    let store = sh.rrs.lock().unwrap();
    let mname = format!("ns.{}", sh.zone);
    let auth = |answers: Vec<WireRr>| {
        message(
            p.id,
            OPCODE_QUERY,
            RCODE_NOERROR,
            Some(q),
            true,
            &answers,
            &[],
            &[],
        )
    };
    if q.qtype == T_DS {
        return auth(rrs_of(&store, &name, T_DS));
    }
    if name == sh.zone && q.qtype == QTYPE_SOA {
        let mut rd = to_wire_name(&mname).unwrap();
        rd.extend(to_wire_name(&format!("hostmaster.{}", sh.zone)).unwrap());
        for v in [1u32, 7200, 3600, 1_209_600, 3600] {
            rd.extend_from_slice(&v.to_be_bytes());
        }
        return auth(vec![WireRr {
            owner: sh.zone.clone(),
            rtype: T_SOA,
            ttl: 3600,
            rdata: rd,
        }]);
    }
    if name == sh.zone && q.qtype == T_NS {
        return auth(vec![WireRr {
            owner: sh.zone.clone(),
            rtype: T_NS,
            ttl: 3600,
            rdata: to_wire_name(&mname).unwrap(),
        }]);
    }
    if name == mname && q.qtype == T_A {
        return auth(vec![WireRr {
            owner: mname,
            rtype: T_A,
            ttl: 3600,
            rdata: vec![127, 0, 0, 1],
        }]);
    }
    // Referral for names at or below a delegation.
    let cut = store
        .keys()
        .filter(|(o, t)| *t == T_NS && under(&name, o) && *o != sh.zone)
        .map(|(o, _)| o.clone())
        .max_by_key(String::len);
    if let Some(cut) = cut {
        let ns = rrs_of(&store, &cut, T_NS);
        let mut glue = Vec::new();
        for rr in &ns {
            if let Ok((n, _)) = from_wire_name(&rr.rdata) {
                let n = norm(&n);
                if under(&n, &cut) {
                    glue.extend(rrs_of(&store, &n, T_A));
                    glue.extend(rrs_of(&store, &n, T_AAAA));
                }
            }
        }
        return message(
            p.id,
            OPCODE_QUERY,
            RCODE_NOERROR,
            Some(q),
            false,
            &[],
            &ns,
            &glue,
        );
    }
    auth(rrs_of(&store, &name, q.qtype))
}

/// RFC 2136 §3.2 prerequisite check (value-dependent exists / not exists).
fn prereq_rcode(p: &ParsedMessage, store: &Store) -> Option<u8> {
    let mut exact: BTreeMap<(String, u16), Vec<Vec<u8>>> = BTreeMap::new();
    for rr in &p.answers {
        let key = (norm(&rr.owner), rr.rtype);
        match rr.class {
            CLASS_IN => exact.entry(key).or_default().push(rr.rdata.clone()),
            CLASS_NONE if rr.rdata.is_empty() => {
                if store.get(&key).is_some_and(|v| !v.is_empty()) {
                    return Some(RCODE_YXRRSET);
                }
            }
            _ => return Some(RCODE_FORMERR),
        }
    }
    for (key, mut want) in exact {
        let mut have = store.get(&key).cloned().unwrap_or_default();
        want.sort();
        have.sort();
        if want != have {
            return Some(RCODE_NXRRSET);
        }
    }
    None
}

fn apply_update(p: &ParsedMessage, sh: &Shared) -> Vec<u8> {
    let reply = |rcode: u8, q: Option<&Question>| {
        message(p.id, OPCODE_UPDATE, rcode, q, false, &[], &[], &[])
    };
    let Some(q) = p.questions.first() else {
        return reply(RCODE_FORMERR, None);
    };
    if q.qtype != QTYPE_SOA || q.qclass != CLASS_IN || norm(&q.name) != sh.zone {
        return reply(RCODE_NOTAUTH, Some(q));
    }
    // Validate before any mutation.
    for rr in &p.authority {
        let owner = norm(&rr.owner);
        let in_zone = owner.ends_with(&format!(".{}", sh.zone));
        if !in_zone || !matches!(rr.rtype, T_DS | T_NS | T_A | T_AAAA) {
            return reply(RCODE_REFUSED, Some(q));
        }
        match rr.class {
            CLASS_IN | CLASS_NONE | CLASS_ANY_ => {}
            _ => return reply(RCODE_FORMERR, Some(q)),
        }
    }
    // Simulate a slow parent operator.
    let t0 = Instant::now();
    while sh.hold.load(Ordering::SeqCst) && t0.elapsed() < Duration::from_secs(30) {
        thread::sleep(Duration::from_millis(20));
    }
    let mut store = sh.rrs.lock().unwrap();
    if let Some(rc) = prereq_rcode(p, &store) {
        *sh.prereq_failures.lock().unwrap() += 1;
        return reply(rc, Some(q));
    }
    let mut log = sh.log.lock().unwrap();
    for rr in &p.authority {
        let owner = norm(&rr.owner);
        let set = store.entry((owner.clone(), rr.rtype)).or_default();
        let kind = match rr.class {
            CLASS_IN => {
                if !set.contains(&rr.rdata) {
                    set.push(rr.rdata.clone());
                }
                ParentUpdateKind::Add
            }
            CLASS_NONE => {
                set.retain(|r| r != &rr.rdata);
                ParentUpdateKind::DeleteSpecific
            }
            _ => {
                set.clear();
                ParentUpdateKind::DeleteRrset
            }
        };
        log.push(ParentUpdateRecord {
            owner,
            rtype: rr.rtype,
            kind,
            rdata: if rr.class == CLASS_ANY_ {
                Vec::new()
            } else {
                rr.rdata.clone()
            },
        });
    }
    reply(RCODE_NOERROR, Some(q))
}
