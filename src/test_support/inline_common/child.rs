//! In-process child authoritative (TCP) for parental-agent tests.
//!
//! Serves a fixed RR list (RRSIGs included) for one zone with AA set: each
//! answer carries the RRset for `(qname, qtype)` plus the RRSIGs covering it.

use super::parent::message;
use crate::inline::dnsmsg::{
    parse_message, OPCODE_QUERY, RCODE_FORMERR, RCODE_NOERROR, RCODE_REFUSED,
};
use crate::inline::view::WireRr;
use crate::rr::types::T_RRSIG;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

struct Shared {
    zone: String,
    rrs: Mutex<Vec<WireRr>>,
    stop: AtomicBool,
}

pub struct TestChild {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for TestChild {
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

impl TestChild {
    /// Bind `bind` (e.g. `127.0.0.1:0`) and serve `zone`.
    pub fn start(bind: &str, zone: &str) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let shared = Arc::new(Shared {
            zone: norm(zone),
            rrs: Mutex::new(Vec::new()),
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
        Ok(Self {
            addr,
            shared,
            thread: Some(thread),
        })
    }

    /// Replace everything this server publishes.
    pub fn set_rrs(&self, rrs: Vec<WireRr>) {
        *self.shared.rrs.lock().unwrap() = rrs;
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
        let resp = answer(&body, &sh);
        if s.write_all(&(resp.len() as u16).to_be_bytes()).is_err() || s.write_all(&resp).is_err() {
            return;
        }
        let _ = s.flush();
    }
}

fn answer(req: &[u8], sh: &Shared) -> Vec<u8> {
    let Ok(p) = parse_message(req) else {
        return message(0, OPCODE_QUERY, RCODE_FORMERR, None, false, &[], &[], &[]);
    };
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
    if !(name == sh.zone || name.ends_with(&format!(".{}", sh.zone))) {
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
    let rrs = sh.rrs.lock().unwrap();
    let answers: Vec<WireRr> = rrs
        .iter()
        .filter(|rr| norm(&rr.owner) == name)
        .filter(|rr| {
            rr.rtype == q.qtype
                || (rr.rtype == T_RRSIG
                    && rr.rdata.len() >= 2
                    && rr.rdata[0..2] == q.qtype.to_be_bytes())
        })
        .cloned()
        .collect();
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
}
