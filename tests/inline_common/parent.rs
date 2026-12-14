//! In-process parent authoritative (TCP) for parent-DS roll E2E.
//!
//! Serves SOA/NS for the parent zone and DS for children; accepts RFC 2136
//! UPDATE for DS (add = CLASS IN, delete specific RDATA = CLASS NONE,
//! delete RRset = CLASS ANY). No BIND required.

use dwg_dnssec_signer::inline::dnsmsg::{
    build_response, parse_message, Question, CLASS_IN, OPCODE_QUERY, OPCODE_UPDATE,
    QTYPE_SOA, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP, RCODE_REFUSED,
};
use dwg_dnssec_signer::inline::view::WireRr;
use dwg_dnssec_signer::name::wire::to_wire_name;
use dwg_dnssec_signer::rr::types::{T_DS, T_NS, T_SOA};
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
    pub kind: ParentUpdateKind,
    pub rdata: Vec<u8>,
}

struct Shared {
    zone: String,
    ds: Mutex<BTreeMap<String, Vec<Vec<u8>>>>,
    log: Mutex<Vec<ParentUpdateRecord>>,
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

impl TestParent {
    pub fn start(zone: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let shared = Arc::new(Shared {
            zone: norm(zone),
            ds: Mutex::new(BTreeMap::new()),
            log: Mutex::new(Vec::new()),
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
        self.shared.ds.lock().unwrap().insert(norm(owner), rdatas);
    }

    pub fn ds_at(&self, owner: &str) -> Vec<Vec<u8>> {
        self.shared
            .ds
            .lock()
            .unwrap()
            .get(&norm(owner))
            .cloned()
            .unwrap_or_default()
    }

    pub fn updates(&self) -> Vec<ParentUpdateRecord> {
        self.shared.log.lock().unwrap().clone()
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
        op => Some(build_response(p.id, op, RCODE_NOTIMP, None, &[]).ok()?),
    }
}

fn answer_query(p: &dwg_dnssec_signer::inline::dnsmsg::ParsedMessage, sh: &Shared) -> Vec<u8> {
    let Some(q) = p.questions.first() else {
        return build_response(p.id, OPCODE_QUERY, RCODE_FORMERR, None, &[]).unwrap();
    };
    let name = norm(&q.name);
    if !(name == sh.zone || name.ends_with(&format!(".{}", sh.zone))) {
        return build_response(p.id, OPCODE_QUERY, RCODE_REFUSED, Some(q), &[]).unwrap();
    }
    let mut answers = Vec::new();
    if q.qtype == T_DS {
        if let Some(list) = sh.ds.lock().unwrap().get(&name) {
            for rd in list {
                answers.push(WireRr {
                    owner: name.clone(),
                    rtype: T_DS,
                    ttl: 3600,
                    rdata: rd.clone(),
                });
            }
        }
    } else if name == sh.zone && q.qtype == QTYPE_SOA {
        let mut rd = to_wire_name(&format!("ns.{}", sh.zone)).unwrap();
        rd.extend(to_wire_name(&format!("hostmaster.{}", sh.zone)).unwrap());
        for v in [1u32, 7200, 3600, 1_209_600, 3600] {
            rd.extend_from_slice(&v.to_be_bytes());
        }
        answers.push(WireRr {
            owner: sh.zone.clone(),
            rtype: T_SOA,
            ttl: 3600,
            rdata: rd,
        });
    } else if name == sh.zone && q.qtype == T_NS {
        answers.push(WireRr {
            owner: sh.zone.clone(),
            rtype: T_NS,
            ttl: 3600,
            rdata: to_wire_name(&format!("ns.{}", sh.zone)).unwrap(),
        });
    }
    build_response(p.id, OPCODE_QUERY, RCODE_NOERROR, Some(q), &answers).unwrap()
}

fn apply_update(p: &dwg_dnssec_signer::inline::dnsmsg::ParsedMessage, sh: &Shared) -> Vec<u8> {
    let reply = |rcode: u8, q: Option<&Question>| {
        build_response(p.id, OPCODE_UPDATE, rcode, q, &[]).unwrap()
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
        if !in_zone || rr.rtype != T_DS {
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
    let mut ds = sh.ds.lock().unwrap();
    let mut log = sh.log.lock().unwrap();
    for rr in &p.authority {
        let owner = norm(&rr.owner);
        let set = ds.entry(owner.clone()).or_default();
        match rr.class {
            CLASS_IN => {
                if !set.contains(&rr.rdata) {
                    set.push(rr.rdata.clone());
                }
                log.push(ParentUpdateRecord {
                    owner,
                    kind: ParentUpdateKind::Add,
                    rdata: rr.rdata.clone(),
                });
            }
            CLASS_NONE => {
                set.retain(|r| r != &rr.rdata);
                log.push(ParentUpdateRecord {
                    owner,
                    kind: ParentUpdateKind::DeleteSpecific,
                    rdata: rr.rdata.clone(),
                });
            }
            _ => {
                set.clear();
                log.push(ParentUpdateRecord {
                    owner,
                    kind: ParentUpdateKind::DeleteRrset,
                    rdata: Vec::new(),
                });
            }
        }
    }
    reply(RCODE_NOERROR, Some(q))
}
