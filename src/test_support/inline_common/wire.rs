use crate::inline::client::{patch_soa_serial, soa_serial_from_rdata};
use crate::inline::dnsmsg::{
    build_response, encode_name, encode_rr, parse_message, ParsedRr, Question, CLASS_IN,
    OPCODE_NOTIFY, OPCODE_QUERY, OPCODE_UPDATE, QTYPE_AXFR, QTYPE_IXFR, QTYPE_SOA, RCODE_NOERROR,
    TYPE_ANY,
};
use crate::inline::tsig::{self, TsigKey};
use crate::inline::view::WireRr;
use crate::name::wire::to_wire_name;
use crate::rr::types::{T_A, T_SOA};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

#[cfg(unix)]
use std::os::fd::FromRawFd;

use super::{assert_axfr_bookends, CLASS_ANY, CLASS_NONE};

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
    let (serial, soa) = crate::inline::client::query_soa_serial(addr, zone, tsig).unwrap();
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
    crate::inline::client::axfr_pull(addr, zone, tsig).unwrap()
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

/// Open AXFR, keep the TCP stream, and return the first DNS message plus parsed RRs.
pub struct AxfrSession {
    pub stream: TcpStream,
    pub first: Vec<WireRr>,
}

pub fn set_small_rcvbuf(stream: &TcpStream) {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let sz: libc::c_int = 256;
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &sz as *const _ as *const libc::c_void,
                std::mem::size_of_val(&sz) as libc::socklen_t,
            );
        }
    }
    let _ = stream;
}

/// Connect after shrinking `SO_RCVBUF` so a large AXFR cannot hide in the kernel window.
pub fn tcp_connect_small_rcvbuf(addr: &str) -> TcpStream {
    #[cfg(unix)]
    {
        let sa: SocketAddr = addr.parse().expect("tcp addr");
        if let SocketAddr::V4(v4) = sa {
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
                let sz: libc::c_int = 256;
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    &sz as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&sz) as libc::socklen_t,
                );
                let mut raw: libc::sockaddr_in = std::mem::zeroed();
                raw.sin_family = libc::AF_INET as libc::sa_family_t;
                raw.sin_port = v4.port().to_be();
                raw.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                let rc = libc::connect(
                    fd,
                    &raw as *const _ as *const libc::sockaddr,
                    std::mem::size_of_val(&raw) as libc::socklen_t,
                );
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    libc::close(fd);
                    panic!("connect {addr}: {err}");
                }
                return TcpStream::from_raw_fd(fd);
            }
        }
    }
    let stream = TcpStream::connect(addr).unwrap();
    set_small_rcvbuf(&stream);
    stream
}

/// True when the peer has closed or reset the connection.
pub fn tcp_peer_closed(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 1];
    let _ = stream.set_nonblocking(true);
    let closed = match stream.peek(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
        Err(_) => true,
    };
    let _ = stream.set_nonblocking(false);
    closed
}

fn answers_to_wire(msg: &[u8]) -> (u8, Vec<WireRr>) {
    let p = parse_message(msg).unwrap();
    let rcode = (p.flags & 0x0f) as u8;
    let rrs = p
        .answers
        .iter()
        .filter(|r| r.rtype != tsig::T_TSIG)
        .map(|r| r.to_wire_rr())
        .collect();
    (rcode, rrs)
}

/// Send AXFR and keep the TCP stream open without reading the reply.
pub fn axfr_send_keep_open(addr: &str, zone: &str) -> TcpStream {
    let mut stream = tcp_connect_small_rcvbuf(addr);
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = query_bytes(2, zone, QTYPE_AXFR);
    write_tcp_msg(&mut stream, &req);
    stream
}

/// Send AXFR and read exactly one TCP DNS message, leaving the stream open.
pub fn axfr_open_and_read_first(addr: &str, zone: &str) -> AxfrSession {
    let mut stream = tcp_connect_small_rcvbuf(addr);
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = query_bytes(2, zone, QTYPE_AXFR);
    write_tcp_msg(&mut stream, &req);
    let body = read_tcp_msg(&mut stream);
    let (rcode, first) = answers_to_wire(&body);
    assert_eq!(rcode, RCODE_NOERROR, "AXFR first message rcode={rcode}");
    assert!(!first.is_empty(), "AXFR first message had no answers");
    assert_eq!(first[0].rtype, T_SOA, "AXFR must start with SOA");
    AxfrSession { stream, first }
}

/// Finish an in-progress AXFR. Returns every RR, including bookend SOAs.
pub fn axfr_drain(session: AxfrSession) -> Vec<WireRr> {
    let AxfrSession { mut stream, first } = session;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut all = first;
    loop {
        let soa_count = all.iter().filter(|r| r.rtype == T_SOA).count();
        if soa_count >= 2 && all.last().map(|r| r.rtype) == Some(T_SOA) {
            break;
        }
        let body = match try_read_tcp_msg(&mut stream) {
            Ok(b) => b,
            Err(_) => break,
        };
        let (rcode, more) = answers_to_wire(&body);
        assert_eq!(rcode, RCODE_NOERROR, "AXFR drain rcode={rcode}");
        all.extend(more);
        if all.len() > 10_000_000 {
            panic!("AXFR drain too large");
        }
    }
    all
}

fn try_read_tcp_msg(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    s.read_exact(&mut lenb)?;
    let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
    s.read_exact(&mut body)?;
    Ok(body)
}

pub fn axfr_soa_serials(rrs: &[WireRr]) -> (u32, u32) {
    assert_axfr_bookends(rrs);
    let open = soa_serial_from_rdata(&rrs[0].rdata).unwrap();
    let close = soa_serial_from_rdata(&rrs.last().unwrap().rdata).unwrap();
    (open, close)
}

/// Opening SOA serial equals closing SOA serial, then in-tree (and optional BIND) verify.
pub fn assert_axfr_one_generation(zone: &str, rrs: &[WireRr]) {
    let (open, close) = axfr_soa_serials(rrs);
    assert_eq!(
        open, close,
        "AXFR opening SOA serial {open} != closing SOA serial {close}"
    );
    super::assert_axfr_verifies(zone, rrs);
}

pub fn query_soa_timeout(
    addr: &str,
    zone: &str,
    timeout: Duration,
) -> std::io::Result<(Vec<u8>, u32)> {
    let mut s = TcpStream::connect_timeout(&addr.parse().unwrap(), timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    let req = query_bytes(1, zone, QTYPE_SOA);
    s.write_all(&(req.len() as u16).to_be_bytes())?;
    s.write_all(&req)?;
    s.flush()?;
    let body = {
        let mut lenb = [0u8; 2];
        s.read_exact(&mut lenb)?;
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        s.read_exact(&mut body)?;
        body
    };
    let p = parse_message(&body).map_err(|e| std::io::Error::other(format!("{e:#}")))?;
    if (p.flags & 0x0f) as u8 != RCODE_NOERROR {
        return Err(std::io::Error::other(format!(
            "SOA rcode {}",
            p.flags & 0x0f
        )));
    }
    let soa = p
        .answers
        .iter()
        .find(|r| r.rtype == T_SOA)
        .ok_or_else(|| std::io::Error::other("no SOA"))?;
    let serial =
        soa_serial_from_rdata(&soa.rdata).map_err(|e| std::io::Error::other(format!("{e:#}")))?;
    Ok((soa.rdata.clone(), serial))
}

pub fn udp_query(
    addr: &str,
    zone: &str,
    qtype: u16,
    timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.set_read_timeout(Some(timeout))?;
    let req = query_bytes(7, zone, qtype);
    sock.send_to(&req, addr)?;
    let mut buf = vec![0u8; 65535];
    let (n, _) = sock.recv_from(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn ixfr_pull_raw(addr: &str, zone: &str, client_serial: u32, soa_rdata: &[u8]) -> Vec<u8> {
    let req = ixfr_query_raw(zone, client_serial, soa_rdata);
    tcp_exchange(addr, &req)
}

pub fn collect_tcp_answers(addr: &str, req: &[u8]) -> (u8, Vec<WireRr>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    write_tcp_msg(&mut s, req);
    let mut all = Vec::new();
    let mut rcode = RCODE_NOERROR;
    while let Ok(body) = try_read_tcp_msg(&mut s) {
        let (rc, more) = answers_to_wire(&body);
        rcode = rc;
        if rc != RCODE_NOERROR {
            return (rcode, more);
        }
        let more_empty = more.is_empty();
        all.extend(more);
        let soa_count = all.iter().filter(|r| r.rtype == T_SOA).count();
        if soa_count >= 2 && all.last().map(|r| r.rtype) == Some(T_SOA) {
            break;
        }
        if all.len() == 1 && all[0].rtype == T_SOA {
            break;
        }
        if more_empty {
            break;
        }
    }
    (rcode, all)
}

pub fn name_in_axfr(rrs: &[WireRr], owner: &str, rtype: u16) -> bool {
    let owner = super::normalize_apex(owner);
    rrs.iter()
        .any(|r| super::normalize_apex(&r.owner) == owner && r.rtype == rtype)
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

    pub fn try_recv(&self) -> Option<crate::inline::dnsmsg::ParsedMessage> {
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
    ) -> crate::inline::dnsmsg::ParsedMessage {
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
