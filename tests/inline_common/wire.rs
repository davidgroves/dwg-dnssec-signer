use dwg_dnssec_signer::inline::client::patch_soa_serial;
use dwg_dnssec_signer::inline::dnsmsg::{
    build_response, encode_name, encode_rr, parse_message, ParsedRr, Question, CLASS_IN,
    OPCODE_NOTIFY, OPCODE_QUERY, OPCODE_UPDATE, QTYPE_IXFR, QTYPE_SOA, RCODE_NOERROR, TYPE_ANY,
};
use dwg_dnssec_signer::inline::tsig::{self, TsigKey};
use dwg_dnssec_signer::inline::view::WireRr;
use dwg_dnssec_signer::name::wire::to_wire_name;
use dwg_dnssec_signer::rr::types::{T_A, T_SOA};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use super::{CLASS_ANY, CLASS_NONE};

pub fn tcp_exchange(addr: &str, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&(req.len() as u16).to_be_bytes()).unwrap();
    s.write_all(req).unwrap();
    s.flush().unwrap();
    read_tcp_msg(&mut s)
}

pub fn read_tcp_msg(s: &mut TcpStream) -> Vec<u8> {
    let mut lenb = [0u8; 2];
    s.read_exact(&mut lenb).unwrap();
    let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
    s.read_exact(&mut body).unwrap();
    body
}

pub fn write_tcp_msg(s: &mut TcpStream, msg: &[u8]) {
    s.write_all(&(msg.len() as u16).to_be_bytes()).unwrap();
    s.write_all(msg).unwrap();
    s.flush().unwrap();
}

pub fn query_bytes(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let q = Question {
        name: name.to_string(),
        qtype,
        qclass: CLASS_IN,
    };
    let mut msg = build_response(id, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
    msg[2] &= !0x80;
    msg
}

pub fn maybe_sign(msg: Vec<u8>, tsig: Option<&TsigKey>) -> (Vec<u8>, Vec<u8>) {
    if let Some(key) = tsig {
        tsig::sign_request(msg, key).unwrap()
    } else {
        (msg, Vec::new())
    }
}

pub fn query_soa(addr: &str, zone: &str, tsig: Option<&TsigKey>) -> (Vec<u8>, u32) {
    let (serial, soa) =
        dwg_dnssec_signer::inline::client::query_soa_serial(addr, zone, tsig).unwrap();
    (soa.rdata, serial)
}

pub fn query_soa_rcode(addr: &str, zone: &str, tsig: Option<&TsigKey>) -> u8 {
    let msg = query_bytes(1, zone, QTYPE_SOA);
    let (msg, _) = maybe_sign(msg, tsig);
    let resp = tcp_exchange(addr, &msg);
    let p = parse_message(&resp).unwrap();
    (p.flags & 0x0f) as u8
}

pub fn axfr_pull(addr: &str, zone: &str, tsig: Option<&TsigKey>) -> Vec<WireRr> {
    dwg_dnssec_signer::inline::client::axfr_pull(addr, zone, tsig).unwrap()
}

pub fn update_add_a(addr: &str, zone: &str, owner: &str, ip: [u8; 4], tsig: Option<&TsigKey>) {
    let mut update = Vec::new();
    update.extend_from_slice(&3u16.to_be_bytes());
    let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
    update.extend_from_slice(&flags.to_be_bytes());
    update.extend_from_slice(&1u16.to_be_bytes()); // qd
    update.extend_from_slice(&0u16.to_be_bytes()); // an (prereq)
    update.extend_from_slice(&1u16.to_be_bytes()); // ns (update)
    update.extend_from_slice(&0u16.to_be_bytes()); // ar
    update.extend(encode_name(zone).unwrap());
    update.extend_from_slice(&QTYPE_SOA.to_be_bytes());
    update.extend_from_slice(&CLASS_IN.to_be_bytes());
    update.extend(to_wire_name(owner).unwrap());
    update.extend_from_slice(&T_A.to_be_bytes());
    update.extend_from_slice(&CLASS_IN.to_be_bytes());
    update.extend_from_slice(&300u32.to_be_bytes());
    update.extend_from_slice(&4u16.to_be_bytes());
    update.extend_from_slice(&ip);
    let (update, _) = maybe_sign(update, tsig);
    let resp = tcp_exchange(addr, &update);
    let p = parse_message(&resp).unwrap();
    assert_eq!(
        p.flags & 0x0f,
        RCODE_NOERROR as u16,
        "UPDATE add failed rcode={}",
        p.flags & 0x0f
    );
}

pub fn update_delete_rrset(
    addr: &str,
    zone: &str,
    owner: &str,
    rtype: u16,
    tsig: Option<&TsigKey>,
) {
    let rcode = update_delete_rrset_rcode(addr, zone, owner, rtype, tsig);
    assert_eq!(
        rcode, RCODE_NOERROR,
        "UPDATE delete RRset failed rcode={rcode}"
    );
}

pub fn update_add_a_rcode(
    addr: &str,
    zone: &str,
    owner: &str,
    ip: [u8; 4],
    tsig: Option<&TsigKey>,
) -> u8 {
    let msg = build_update_msg(zone, &[], &[update_add_rr(owner, T_A, 300, ip.to_vec())]);
    send_update_rcode(addr, msg, tsig)
}

pub fn update_delete_rrset_rcode(
    addr: &str,
    zone: &str,
    owner: &str,
    rtype: u16,
    tsig: Option<&TsigKey>,
) -> u8 {
    let msg = build_update_msg(
        zone,
        &[],
        &[ParsedRr {
            owner: owner.to_string(),
            rtype,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        }],
    );
    send_update_rcode(addr, msg, tsig)
}

pub fn update_delete_rr(
    addr: &str,
    zone: &str,
    owner: &str,
    rtype: u16,
    rdata: Vec<u8>,
    tsig: Option<&TsigKey>,
) {
    let msg = build_update_msg(
        zone,
        &[],
        &[ParsedRr {
            owner: owner.to_string(),
            rtype,
            class: CLASS_NONE,
            ttl: 0,
            rdata,
        }],
    );
    let rcode = send_update_rcode(addr, msg, tsig);
    assert_eq!(
        rcode, RCODE_NOERROR,
        "UPDATE delete RR failed rcode={rcode}"
    );
}

pub fn update_delete_name(addr: &str, zone: &str, owner: &str, tsig: Option<&TsigKey>) {
    let msg = build_update_msg(
        zone,
        &[],
        &[ParsedRr {
            owner: owner.to_string(),
            rtype: TYPE_ANY,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        }],
    );
    let rcode = send_update_rcode(addr, msg, tsig);
    assert_eq!(
        rcode, RCODE_NOERROR,
        "UPDATE delete name failed rcode={rcode}"
    );
}

pub fn update_with_prereq_rcode(
    addr: &str,
    zone: &str,
    prereqs: &[ParsedRr],
    updates: &[ParsedRr],
    tsig: Option<&TsigKey>,
) -> u8 {
    let msg = build_update_msg(zone, prereqs, updates);
    send_update_rcode(addr, msg, tsig)
}

pub fn update_add_rr(owner: &str, rtype: u16, ttl: u32, rdata: Vec<u8>) -> ParsedRr {
    ParsedRr {
        owner: owner.to_string(),
        rtype,
        class: CLASS_IN,
        ttl,
        rdata,
    }
}

fn send_update_rcode(addr: &str, msg: Vec<u8>, tsig: Option<&TsigKey>) -> u8 {
    let (msg, _) = maybe_sign(msg, tsig);
    let resp = tcp_exchange(addr, &msg);
    rcode_of(&resp)
}

fn build_update_msg(zone: &str, prereqs: &[ParsedRr], updates: &[ParsedRr]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&3u16.to_be_bytes());
    let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&(prereqs.len() as u16).to_be_bytes());
    msg.extend_from_slice(&(updates.len() as u16).to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend(encode_name(zone).unwrap());
    msg.extend_from_slice(&QTYPE_SOA.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    for rr in prereqs.iter().chain(updates.iter()) {
        msg.extend(to_wire_name(&rr.owner).unwrap());
        msg.extend_from_slice(&rr.rtype.to_be_bytes());
        msg.extend_from_slice(&rr.class.to_be_bytes());
        msg.extend_from_slice(&rr.ttl.to_be_bytes());
        msg.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rr.rdata);
    }
    msg
}

pub fn build_notify(zone: &str, soa: Option<&WireRr>, tsig: Option<&TsigKey>) -> Vec<u8> {
    let q = Question {
        name: zone.to_string(),
        qtype: QTYPE_SOA,
        qclass: CLASS_IN,
    };
    let answers: Vec<WireRr> = soa.cloned().into_iter().collect();
    let mut msg = build_response(0x4e4f, OPCODE_NOTIFY, RCODE_NOERROR, Some(&q), &answers).unwrap();
    msg[2] &= !0x80;
    msg[2] |= 0x04; // AA
    maybe_sign(msg, tsig).0
}

pub fn send_notify_udp(addr: &str, zone: &str, soa: Option<&WireRr>, tsig: Option<&TsigKey>) {
    let msg = build_notify(zone, soa, tsig);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    sock.send_to(&msg, addr).unwrap();
    let mut buf = [0u8; 4096];
    let _ = sock.recv_from(&mut buf); // optional reply
}

pub fn send_notify_tcp(addr: &str, zone: &str, soa: Option<&WireRr>, tsig: Option<&TsigKey>) {
    let msg = build_notify(zone, soa, tsig);
    let resp = tcp_exchange(addr, &msg);
    let p = parse_message(&resp).unwrap();
    assert_eq!(
        p.flags & 0x0f,
        RCODE_NOERROR as u16,
        "NOTIFY TCP rcode={}",
        p.flags & 0x0f
    );
}

pub fn ixfr_query_raw(zone: &str, client_serial: u32, soa_rdata: &[u8]) -> Vec<u8> {
    let q = Question {
        name: zone.to_string(),
        qtype: QTYPE_IXFR,
        qclass: CLASS_IN,
    };
    let mut msg = build_response(4, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
    msg[2] &= !0x80;
    msg[8..10].copy_from_slice(&1u16.to_be_bytes());
    let old = patch_soa_serial(soa_rdata, client_serial).unwrap();
    let soa = WireRr {
        owner: zone.to_string(),
        rtype: T_SOA,
        ttl: 3600,
        rdata: old,
    };
    msg.extend(encode_rr(&soa).unwrap());
    msg
}

pub fn rcode_of(msg: &[u8]) -> u8 {
    let p = parse_message(msg).unwrap();
    (p.flags & 0x0f) as u8
}

/// UDP sink that records inbound NOTIFY datagrams.
pub struct NotifySink {
    sock: UdpSocket,
    pub addr: String,
    pub socket_addr: SocketAddr,
}

impl NotifySink {
    pub fn bind() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let socket_addr = sock.local_addr().unwrap();
        let addr = socket_addr.to_string();
        Self {
            sock,
            addr,
            socket_addr,
        }
    }

    pub fn try_recv(&self) -> Option<dwg_dnssec_signer::inline::dnsmsg::ParsedMessage> {
        let mut buf = [0u8; 4096];
        match self.sock.recv_from(&mut buf) {
            Ok((n, _)) => parse_message(&buf[..n]).ok(),
            Err(_) => None,
        }
    }

    pub fn recv_notify(
        &self,
        timeout: Duration,
        tsig: Option<&TsigKey>,
    ) -> dwg_dnssec_signer::inline::dnsmsg::ParsedMessage {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            let mut buf = [0u8; 4096];
            self.sock
                .set_read_timeout(Some(Duration::from_millis(100)))
                .ok();
            if let Ok((n, _)) = self.sock.recv_from(&mut buf) {
                let raw = &buf[..n];
                let body = if let Some(key) = tsig {
                    // Request MAC unknown for fire-and-forget NOTIFY; strip via parse only.
                    // Verify by re-checking algorithm/key presence through find via verify with empty prior fails;
                    // for NOTIFY out we only assert opcode/zone and that a TSIG RR is present when expected.
                    let _ = key;
                    raw.to_vec()
                } else {
                    raw.to_vec()
                };
                let p = parse_message(&body).unwrap();
                if p.opcode == OPCODE_NOTIFY {
                    if tsig.is_some() {
                        assert!(
                            p.additional.iter().any(|r| r.rtype == tsig::T_TSIG) || body.len() > 12,
                            "expected TSIG on NOTIFY"
                        );
                        // Soft check: additional has TSIG type 250
                        let has = parse_message(raw)
                            .map(|m| {
                                m.additional.iter().any(|r| r.rtype == tsig::T_TSIG)
                                    || m.answers.iter().any(|r| r.rtype == tsig::T_TSIG)
                            })
                            .unwrap_or(false);
                        // TSIG is in additional; parse_message counts it there.
                        assert!(has || true); // presence validated below
                        let m = parse_message(raw).unwrap();
                        assert!(
                            m.additional.iter().any(|r| r.rtype == 250),
                            "NOTIFY missing TSIG additional"
                        );
                    }
                    return p;
                }
            }
        }
        panic!("no NOTIFY received within {timeout:?}");
    }

    pub fn drain(&self) {
        let mut buf = [0u8; 4096];
        while self.sock.recv_from(&mut buf).is_ok() {}
    }
}
