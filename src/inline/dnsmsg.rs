//! Minimal DNS message codec for TCP AXFR / UPDATE (no compression on output).
//!
//! On input, domain names in RDATA are expanded to uncompressed wire form so
//! BIND (and other servers) that use message compression in SOA/NS/etc. work.

use crate::inline::view::WireRr;
use crate::name::wire::to_wire_name;
use crate::rr::types;
use anyhow::{bail, ensure, Context, Result};

pub const CLASS_IN: u16 = 1;
pub const OPCODE_QUERY: u8 = 0;
pub const OPCODE_NOTIFY: u8 = 4;
pub const OPCODE_UPDATE: u8 = 5;
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;
pub const RCODE_YXDOMAIN: u8 = 6;
pub const RCODE_YXRRSET: u8 = 7;
pub const RCODE_NXRRSET: u8 = 8;
pub const RCODE_NOTAUTH: u8 = 9;
/// RFC 2136 / IXFR-ish: no zone
pub const QTYPE_AXFR: u16 = 252;
pub const QTYPE_IXFR: u16 = 251;
pub const QTYPE_SOA: u16 = 6;
pub const TYPE_ANY: u16 = 255;
pub const TYPE_NONE: u16 = 254; // UPDATE delete RRset / name
/// EDNS0 OPT RR type (RFC 6891).
pub const TYPE_OPT: u16 = 41;
/// Extended DNS Error option code (RFC 8914).
pub const EDNS_OPTION_EDE: u16 = 15;
/// ZONEVERSION option code (RFC 9660).
pub const EDNS_OPTION_ZONEVERSION: u16 = 19;
/// Report-Channel option code (RFC 9567).
pub const EDNS_OPTION_REPORT_CHANNEL: u16 = 18;
/// edns-tcp-keepalive option code (RFC 7828).
pub const EDNS_OPTION_TCP_KEEPALIVE: u16 = 11;
/// Padding option code (RFC 7830).
pub const EDNS_OPTION_PADDING: u16 = 12;
/// EDE INFO-CODE 14 — Not Ready (RFC 8914 §4.15).
pub const EDE_NOT_READY: u16 = 14;
/// EXTRA-TEXT when a second outbound transfer is refused.
pub const EDE_XFR_IN_PROGRESS_TEXT: &str = "outgoing transfer in progress";
/// EDE INFO-CODE 18 — Prohibited (RFC 8914 §4.19).
pub const EDE_PROHIBITED: u16 = 18;
/// EXTRA-TEXT for block-mode XFR refusals.
pub const EDE_ZONE_BLOCKED_TEXT: &str = "Zone Blocked By Administrator";
/// Default UDP payload size advertised in response OPT RRs (RFC 9715).
pub const EDNS_UDP_PAYLOAD: u16 = 1232;

/// Current advertised EDNS UDP payload (`[daemon].edns_udp_size`).
pub fn edns_udp_payload() -> u16 {
    crate::tune::edns_udp_size()
}
/// ZONEVERSION TYPE 0 — SOA-SERIAL (RFC 9660).
pub const ZONEVERSION_TYPE_SOA_SERIAL: u8 = 0;
/// ZONEVERSION TYPE for BACKEND-SERIAL (Private Use; see [`crate::backend_version`]).
pub const ZONEVERSION_TYPE_BACKEND_SERIAL: u8 =
    crate::backend_version::ZONEVERSION_TYPE_BACKEND_SERIAL;

#[derive(Clone, Debug)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Clone, Debug)]
pub struct ParsedRr {
    pub owner: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl ParsedRr {
    pub fn to_wire_rr(&self) -> WireRr {
        WireRr {
            owner: self.owner.clone(),
            rtype: self.rtype,
            ttl: self.ttl,
            rdata: self.rdata.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedMessage {
    pub id: u16,
    pub opcode: u8,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<ParsedRr>,
    pub authority: Vec<ParsedRr>,
    pub additional: Vec<ParsedRr>,
}

pub fn parse_message(buf: &[u8]) -> Result<ParsedMessage> {
    ensure!(buf.len() >= 12, "DNS header truncated");
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let opcode = ((flags >> 11) & 0x0f) as u8;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let ar = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    let mut i = 12;
    let mut questions = Vec::with_capacity(qd);
    for _ in 0..qd {
        let (name, n) = read_name(buf, i)?;
        i = n;
        ensure!(i + 4 <= buf.len(), "question truncated");
        let qtype = u16::from_be_bytes([buf[i], buf[i + 1]]);
        let qclass = u16::from_be_bytes([buf[i + 2], buf[i + 3]]);
        i += 4;
        questions.push(Question {
            name,
            qtype,
            qclass,
        });
    }
    let mut answers = Vec::with_capacity(an);
    for _ in 0..an {
        let (rr, n) = read_rr(buf, i)?;
        i = n;
        answers.push(rr);
    }
    let mut authority = Vec::with_capacity(ns);
    for _ in 0..ns {
        let (rr, n) = read_rr(buf, i)?;
        i = n;
        authority.push(rr);
    }
    let mut additional = Vec::with_capacity(ar);
    for _ in 0..ar {
        let (rr, n) = read_rr(buf, i)?;
        i = n;
        additional.push(rr);
    }
    let _ = i;
    Ok(ParsedMessage {
        id,
        opcode,
        flags,
        questions,
        answers,
        authority,
        additional,
    })
}

pub fn skip_name(buf: &[u8], i: usize) -> Result<usize> {
    Ok(read_name(buf, i)?.1)
}

fn read_name(buf: &[u8], mut i: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = i;
    let mut hops = 0;
    loop {
        ensure!(i < buf.len(), "name truncated");
        let len = buf[i];
        if len & 0xc0 == 0xc0 {
            ensure!(i + 1 < buf.len(), "pointer truncated");
            let off = (((len as usize) & 0x3f) << 8) | buf[i + 1] as usize;
            if !jumped {
                end = i + 2;
                jumped = true;
            }
            i = off;
            hops += 1;
            ensure!(hops < 32, "name pointer loop");
            continue;
        }
        i += 1;
        if len == 0 {
            if !jumped {
                end = i;
            }
            break;
        }
        let n = len as usize;
        ensure!(i + n <= buf.len(), "label truncated");
        labels.push(
            std::str::from_utf8(&buf[i..i + n])
                .context("label utf8")?
                .to_ascii_lowercase(),
        );
        i += n;
        if !jumped {
            end = i;
        }
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((name, end))
}

fn read_rr(buf: &[u8], i: usize) -> Result<(ParsedRr, usize)> {
    let (owner, mut j) = read_name(buf, i)?;
    ensure!(j + 10 <= buf.len(), "RR header truncated");
    let rtype = u16::from_be_bytes([buf[j], buf[j + 1]]);
    let class = u16::from_be_bytes([buf[j + 2], buf[j + 3]]);
    let ttl = u32::from_be_bytes([buf[j + 4], buf[j + 5], buf[j + 6], buf[j + 7]]);
    let rdlen = u16::from_be_bytes([buf[j + 8], buf[j + 9]]) as usize;
    j += 10;
    ensure!(j + rdlen <= buf.len(), "RDATA truncated");
    let rdata = expand_rdata(buf, rtype, j, rdlen)?;
    j += rdlen;
    Ok((
        ParsedRr {
            owner,
            rtype,
            class,
            ttl,
            rdata,
        },
        j,
    ))
}

/// Expand compression pointers in name-bearing RDATA to uncompressed wire names.
fn expand_rdata(buf: &[u8], rtype: u16, rdstart: usize, rdlen: usize) -> Result<Vec<u8>> {
    let end = rdstart + rdlen;
    if rdlen == 0 {
        // RFC 2136 prerequisites / RRset deletes carry empty RDATA.
        return Ok(Vec::new());
    }
    match rtype {
        types::T_NS | types::T_CNAME | types::T_PTR | types::T_DNAME => {
            let (wire, pos) = name_to_uncompressed_wire(buf, rdstart)?;
            ensure!(pos <= end, "name past RDATA");
            Ok(wire)
        }
        types::T_MX => {
            ensure!(rdstart + 2 <= end, "short MX");
            let mut out = buf[rdstart..rdstart + 2].to_vec();
            let (wire, pos) = name_to_uncompressed_wire(buf, rdstart + 2)?;
            ensure!(pos <= end, "MX name past RDATA");
            out.extend_from_slice(&wire);
            Ok(out)
        }
        types::T_SRV => {
            ensure!(rdstart + 6 <= end, "short SRV");
            let mut out = buf[rdstart..rdstart + 6].to_vec();
            let (wire, pos) = name_to_uncompressed_wire(buf, rdstart + 6)?;
            ensure!(pos <= end, "SRV name past RDATA");
            out.extend_from_slice(&wire);
            Ok(out)
        }
        types::T_SOA => {
            let (mname, after_m) = name_to_uncompressed_wire(buf, rdstart)?;
            let (rname, after_r) = name_to_uncompressed_wire(buf, after_m)?;
            ensure!(after_r + 20 <= end, "short SOA timers");
            let mut out = mname;
            out.extend_from_slice(&rname);
            out.extend_from_slice(&buf[after_r..after_r + 20]);
            Ok(out)
        }
        types::T_NSEC => {
            let (next, after) = name_to_uncompressed_wire(buf, rdstart)?;
            ensure!(after <= end, "NSEC next past RDATA");
            let mut out = next;
            out.extend_from_slice(&buf[after..end]);
            Ok(out)
        }
        // RFC 9859: RRtype(2) + Scheme(1) + Port(2) + Target(name)
        types::T_DSYNC => {
            ensure!(rdstart + 5 <= end, "short DSYNC");
            let mut out = buf[rdstart..rdstart + 5].to_vec();
            let (wire, pos) = name_to_uncompressed_wire(buf, rdstart + 5)?;
            ensure!(pos <= end, "DSYNC target past RDATA");
            out.extend_from_slice(&wire);
            Ok(out)
        }
        _ => Ok(buf[rdstart..end].to_vec()),
    }
}

/// Decode a (possibly compressed) name at `i` into uncompressed wire bytes.
/// Returns `(wire, next_offset)` where `next_offset` is past this name occurrence
/// in the message (2 bytes if it was a pointer).
fn name_to_uncompressed_wire(buf: &[u8], i: usize) -> Result<(Vec<u8>, usize)> {
    let (name, end) = read_name(buf, i)?;
    Ok((to_wire_name(&name)?, end))
}

pub fn encode_rr(rr: &WireRr) -> Result<Vec<u8>> {
    let mut out = to_wire_name(&rr.owner)?;
    out.extend_from_slice(&rr.rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rr.rdata);
    Ok(out)
}

pub fn encode_name(name: &str) -> Result<Vec<u8>> {
    to_wire_name(name)
}

/// Build a response with answer RRs (single message; caller splits AXFR).
pub fn build_response(
    id: u16,
    opcode: u8,
    rcode: u8,
    question: Option<&Question>,
    answers: &[WireRr],
) -> Result<Vec<u8>> {
    let mut flags: u16 = 0x8000; // QR
    flags |= (u16::from(opcode) & 0x0f) << 11;
    flags |= u16::from(rcode) & 0x0f;
    // AA for successful zone answers
    if rcode == RCODE_NOERROR {
        flags |= 0x0400;
    }
    let mut body = Vec::new();
    let qd = if let Some(q) = question {
        body.extend(encode_name(&q.name)?);
        body.extend_from_slice(&q.qtype.to_be_bytes());
        body.extend_from_slice(&q.qclass.to_be_bytes());
        1u16
    } else {
        0
    };
    for rr in answers {
        body.extend(encode_rr(rr)?);
    }
    let an = answers.len() as u16;
    let mut msg = Vec::with_capacity(12 + body.len());
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&qd.to_be_bytes());
    msg.extend_from_slice(&an.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&body);
    Ok(msg)
}

pub fn build_error(id: u16, opcode: u8, rcode: u8, question: Option<&Question>) -> Result<Vec<u8>> {
    build_response(id, opcode, rcode, question, &[])
}

/// True when the parsed message carries an EDNS OPT RR in additional.
pub fn has_edns(parsed: &ParsedMessage) -> bool {
    parsed.additional.iter().any(|rr| rr.rtype == TYPE_OPT)
}

/// Build an error response, attaching an EDE OPT when `ede` is `Some`.
///
/// Callers should pass `ede` only when the query had EDNS (see [`has_edns`]).
pub fn build_error_with_ede(
    id: u16,
    opcode: u8,
    rcode: u8,
    question: Option<&Question>,
    ede: Option<(u16, &str)>,
) -> Result<Vec<u8>> {
    let mut msg = build_error(id, opcode, rcode, question)?;
    if let Some((info_code, extra_text)) = ede {
        append_opt_ede(&mut msg, info_code, extra_text)?;
    }
    Ok(msg)
}

/// One ZONEVERSION OPTION-DATA payload (RFC 9660 §2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneversionData {
    pub labelcount: u8,
    pub typ: u8,
    pub version: Vec<u8>,
}

impl ZoneversionData {
    pub fn soa_serial(labelcount: u8, serial: u32) -> Self {
        Self {
            labelcount,
            typ: ZONEVERSION_TYPE_SOA_SERIAL,
            version: serial.to_be_bytes().to_vec(),
        }
    }

    pub fn backend_serial(labelcount: u8, text: &str) -> Self {
        Self {
            labelcount,
            typ: ZONEVERSION_TYPE_BACKEND_SERIAL,
            version: text.as_bytes().to_vec(),
        }
    }

    fn option_data_len(&self) -> usize {
        2 + self.version.len()
    }

    fn write_option_data(&self, out: &mut Vec<u8>) {
        out.push(self.labelcount);
        out.push(self.typ);
        out.extend_from_slice(&self.version);
    }
}

/// Options carried in a response OPT RR.
#[derive(Clone, Debug, Default)]
pub struct OptOptions {
    pub ede: Option<(u16, String)>,
    pub zoneversions: Vec<ZoneversionData>,
}

impl OptOptions {
    pub fn is_empty(&self) -> bool {
        self.ede.is_none() && self.zoneversions.is_empty()
    }
}

/// Append a single OPT RR carrying one Extended DNS Error option.
pub fn append_opt_ede(msg: &mut Vec<u8>, info_code: u16, extra_text: &str) -> Result<()> {
    append_opt(
        msg,
        &OptOptions {
            ede: Some((info_code, extra_text.to_string())),
            zoneversions: Vec::new(),
        },
    )
}

/// Append a single OPT RR with the given EDNS options (before TSIG).
pub fn append_opt(msg: &mut Vec<u8>, opts: &OptOptions) -> Result<()> {
    if opts.is_empty() {
        return Ok(());
    }
    ensure!(msg.len() >= 12, "DNS header truncated");

    let mut rdata = Vec::new();
    if let Some((info_code, extra_text)) = &opts.ede {
        let extra = extra_text.as_bytes();
        ensure!(extra.len() <= 0xffff - 2, "EDE EXTRA-TEXT too long");
        rdata.extend_from_slice(&EDNS_OPTION_EDE.to_be_bytes());
        rdata.extend_from_slice(&((2 + extra.len()) as u16).to_be_bytes());
        rdata.extend_from_slice(&info_code.to_be_bytes());
        rdata.extend_from_slice(extra);
    }
    for zv in &opts.zoneversions {
        let olen = zv.option_data_len();
        ensure!(olen <= 0xffff, "ZONEVERSION OPTION-DATA too long");
        rdata.extend_from_slice(&EDNS_OPTION_ZONEVERSION.to_be_bytes());
        rdata.extend_from_slice(&(olen as u16).to_be_bytes());
        zv.write_option_data(&mut rdata);
    }
    ensure!(rdata.len() <= 0xffff, "OPT RDATA too long");

    msg.push(0); // root
    msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&edns_udp_payload().to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes()); // TTL
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&rdata);

    let ar = u16::from_be_bytes([msg[10], msg[11]]).saturating_add(1);
    msg[10] = (ar >> 8) as u8;
    msg[11] = (ar & 0xff) as u8;
    Ok(())
}

/// True when the query OPT carries an empty ZONEVERSION option (RFC 9660 request).
pub fn query_requests_zoneversion(parsed: &ParsedMessage) -> bool {
    let Some(opt) = parsed.additional.iter().find(|rr| rr.rtype == TYPE_OPT) else {
        return false;
    };
    let mut i = 0usize;
    while i + 4 <= opt.rdata.len() {
        let code = u16::from_be_bytes([opt.rdata[i], opt.rdata[i + 1]]);
        let len = u16::from_be_bytes([opt.rdata[i + 2], opt.rdata[i + 3]]) as usize;
        i += 4;
        if i + len > opt.rdata.len() {
            return false;
        }
        if code == EDNS_OPTION_ZONEVERSION && len == 0 {
            return true;
        }
        i += len;
    }
    false
}

/// Parse all ZONEVERSION option payloads from a message's OPT RR.
pub fn parse_zoneversions(parsed: &ParsedMessage) -> Vec<ZoneversionData> {
    let Some(opt) = parsed.additional.iter().find(|rr| rr.rtype == TYPE_OPT) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 <= opt.rdata.len() {
        let code = u16::from_be_bytes([opt.rdata[i], opt.rdata[i + 1]]);
        let len = u16::from_be_bytes([opt.rdata[i + 2], opt.rdata[i + 3]]) as usize;
        i += 4;
        if i + len > opt.rdata.len() {
            break;
        }
        if code == EDNS_OPTION_ZONEVERSION && len >= 2 {
            out.push(ZoneversionData {
                labelcount: opt.rdata[i],
                typ: opt.rdata[i + 1],
                version: opt.rdata[i + 2..i + len].to_vec(),
            });
        }
        i += len;
    }
    out
}

/// Append an empty ZONEVERSION option to a query message (for tests / clients).
pub fn append_opt_zoneversion_request(msg: &mut Vec<u8>) -> Result<()> {
    ensure!(msg.len() >= 12, "DNS header truncated");
    // Root + OPT + CLASS + TTL + RDLEN(4) + option code + length 0
    msg.push(0);
    msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&edns_udp_payload().to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&EDNS_OPTION_ZONEVERSION.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    let ar = u16::from_be_bytes([msg[10], msg[11]]).saturating_add(1);
    msg[10] = (ar >> 8) as u8;
    msg[11] = (ar & 0xff) as u8;
    Ok(())
}

/// Append an OPT RR carrying an RFC 9567 Report-Channel agent domain.
pub fn append_opt_report_channel(msg: &mut Vec<u8>, agent_domain: &str) -> Result<()> {
    ensure!(msg.len() >= 12, "DNS header truncated");
    let wire = to_wire_name(agent_domain)?;
    ensure!(
        wire != [0],
        "Report-Channel agent domain must not be the root"
    );
    ensure!(wire.len() <= 0xffff, "Report-Channel agent domain too long");
    let rdlen = 4 + wire.len();
    msg.push(0);
    msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&edns_udp_payload().to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&(rdlen as u16).to_be_bytes());
    msg.extend_from_slice(&EDNS_OPTION_REPORT_CHANNEL.to_be_bytes());
    msg.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    msg.extend_from_slice(&wire);
    let ar = u16::from_be_bytes([msg[10], msg[11]]).saturating_add(1);
    msg[10] = (ar >> 8) as u8;
    msg[11] = (ar & 0xff) as u8;
    Ok(())
}

/// Parse the RFC 9567 Report-Channel agent domain from a message OPT RR.
pub fn parse_report_channel(parsed: &ParsedMessage) -> Option<String> {
    let opt = parsed.additional.iter().find(|rr| rr.rtype == TYPE_OPT)?;
    let mut i = 0usize;
    while i + 4 <= opt.rdata.len() {
        let code = u16::from_be_bytes([opt.rdata[i], opt.rdata[i + 1]]);
        let len = u16::from_be_bytes([opt.rdata[i + 2], opt.rdata[i + 3]]) as usize;
        i += 4;
        if i + len > opt.rdata.len() {
            return None;
        }
        if code == EDNS_OPTION_REPORT_CHANNEL {
            if len == 0 {
                return None;
            }
            let (name, n) = crate::name::wire::from_wire_name(&opt.rdata[i..i + len]).ok()?;
            if n != len || name == "." {
                return None;
            }
            return Some(name);
        }
        i += len;
    }
    None
}

/// True when the message OPT carries an edns-tcp-keepalive option.
pub fn query_requests_tcp_keepalive(parsed: &ParsedMessage) -> bool {
    opt_option(parsed, EDNS_OPTION_TCP_KEEPALIVE).is_some()
}

/// Server timeout from an edns-tcp-keepalive option, in 100 ms units.
pub fn parse_tcp_keepalive_timeout(parsed: &ParsedMessage) -> Option<u16> {
    let data = opt_option(parsed, EDNS_OPTION_TCP_KEEPALIVE)?;
    if data.len() == 2 {
        Some(u16::from_be_bytes([data[0], data[1]]))
    } else {
        None
    }
}

fn opt_option(parsed: &ParsedMessage, want: u16) -> Option<Vec<u8>> {
    let opt = parsed.additional.iter().find(|rr| rr.rtype == TYPE_OPT)?;
    let mut i = 0usize;
    while i + 4 <= opt.rdata.len() {
        let code = u16::from_be_bytes([opt.rdata[i], opt.rdata[i + 1]]);
        let len = u16::from_be_bytes([opt.rdata[i + 2], opt.rdata[i + 3]]) as usize;
        i += 4;
        if i + len > opt.rdata.len() {
            return None;
        }
        if code == want {
            return Some(opt.rdata[i..i + len].to_vec());
        }
        i += len;
    }
    None
}

/// Append an EDNS option, creating an OPT RR when the message has none.
/// Call before TSIG so the MAC covers the option.
pub fn append_edns_option(msg: &mut Vec<u8>, code: u16, data: &[u8]) -> Result<()> {
    ensure!(msg.len() >= 12, "DNS header truncated");
    ensure!(data.len() <= 0xffff, "EDNS option too long");
    if let Some((rdlen_at, rdata_at, rdlen)) = find_opt_rdata(msg)? {
        let new_rdlen = rdlen + 4 + data.len();
        ensure!(new_rdlen <= 0xffff, "OPT RDATA too long");
        msg[rdlen_at] = (new_rdlen >> 8) as u8;
        msg[rdlen_at + 1] = (new_rdlen & 0xff) as u8;
        let insert_at = rdata_at + rdlen;
        let mut opt = Vec::with_capacity(4 + data.len());
        opt.extend_from_slice(&code.to_be_bytes());
        opt.extend_from_slice(&(data.len() as u16).to_be_bytes());
        opt.extend_from_slice(data);
        msg.splice(insert_at..insert_at, opt);
        return Ok(());
    }
    let rdlen = 4 + data.len();
    msg.push(0);
    msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&edns_udp_payload().to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&(rdlen as u16).to_be_bytes());
    msg.extend_from_slice(&code.to_be_bytes());
    msg.extend_from_slice(&(data.len() as u16).to_be_bytes());
    msg.extend_from_slice(data);
    let ar = u16::from_be_bytes([msg[10], msg[11]]).saturating_add(1);
    msg[10] = (ar >> 8) as u8;
    msg[11] = (ar & 0xff) as u8;
    Ok(())
}

/// Client query form of edns-tcp-keepalive (OPTION-LENGTH 0).
pub fn append_tcp_keepalive_query(msg: &mut Vec<u8>) -> Result<()> {
    append_edns_option(msg, EDNS_OPTION_TCP_KEEPALIVE, &[])
}

/// Server response form: timeout in 100 ms units.
pub fn append_tcp_keepalive_response(msg: &mut Vec<u8>, timeout_units: u16) -> Result<()> {
    append_edns_option(msg, EDNS_OPTION_TCP_KEEPALIVE, &timeout_units.to_be_bytes())
}

/// Pad `msg` with RFC 7830 padding so its length is a multiple of `block`.
pub fn pad_message_to_block(msg: &mut Vec<u8>, block: usize) -> Result<()> {
    pad_message_to_block_trailer(msg, block, 0)
}

/// Pad so `msg` plus a following trailer (for example a TSIG RR) is a multiple of `block`.
pub fn pad_message_to_block_trailer(msg: &mut Vec<u8>, block: usize, trailer: usize) -> Result<()> {
    if block <= 1 || (msg.len() + trailer).is_multiple_of(block) {
        return Ok(());
    }
    let has_opt = find_opt_rdata(msg)?.is_some();
    let overhead = if has_opt { 4 } else { 11 + 4 };
    let mut pad = (block - (msg.len() + trailer + overhead) % block) % block;
    // One extra block if the first guess still misses (can happen when pad=0
    // but overhead itself is not a multiple).
    if !(msg.len() + trailer + overhead + pad).is_multiple_of(block) {
        pad += block;
    }
    append_edns_option(msg, EDNS_OPTION_PADDING, &vec![0u8; pad])?;
    ensure!(
        (msg.len() + trailer).is_multiple_of(block),
        "padding failed to reach block {block} (len {} trailer {trailer})",
        msg.len()
    );
    Ok(())
}

/// Locate OPT RDATA in a wire message: `(rdlen_offset, rdata_offset, rdlen)`.
fn find_opt_rdata(msg: &[u8]) -> Result<Option<(usize, usize, usize)>> {
    ensure!(msg.len() >= 12, "DNS header truncated");
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;
    let mut i = 12usize;
    for _ in 0..qd {
        i = skip_name(msg, i)?;
        ensure!(i + 4 <= msg.len(), "question truncated");
        i += 4;
    }
    for _ in 0..(an + ns + ar) {
        i = skip_name(msg, i)?;
        ensure!(i + 10 <= msg.len(), "RR header truncated");
        let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
        let rdlen_at = i + 8;
        i += 10;
        ensure!(i + rdlen <= msg.len(), "RDATA truncated");
        if rtype == TYPE_OPT {
            return Ok(Some((rdlen_at, i, rdlen)));
        }
        i += rdlen;
    }
    Ok(None)
}

/// Parse the first EDE option from a message's OPT RR, if present.
pub fn parse_ede(parsed: &ParsedMessage) -> Option<(u16, String)> {
    let opt = parsed.additional.iter().find(|rr| rr.rtype == TYPE_OPT)?;
    let mut i = 0usize;
    while i + 4 <= opt.rdata.len() {
        let code = u16::from_be_bytes([opt.rdata[i], opt.rdata[i + 1]]);
        let len = u16::from_be_bytes([opt.rdata[i + 2], opt.rdata[i + 3]]) as usize;
        i += 4;
        if i + len > opt.rdata.len() {
            return None;
        }
        if code == EDNS_OPTION_EDE {
            if len < 2 {
                return None;
            }
            let info = u16::from_be_bytes([opt.rdata[i], opt.rdata[i + 1]]);
            let text = String::from_utf8_lossy(&opt.rdata[i + 2..i + len]).into_owned();
            return Some((info, text));
        }
        i += len;
    }
    None
}

fn axfr_msg_max() -> usize {
    crate::tune::axfr_msg_max()
}

/// AXFR: SOA + `rest` (no SOA) + SOA, split across TCP DNS messages.
pub fn axfr_messages(
    id: u16,
    question: &Question,
    soa: &WireRr,
    rest: &[WireRr],
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut batcher = AxfrBatcher::new(id, question, soa)?;
    for rr in rest {
        if let Some(msg) = batcher.push(rr)? {
            out.push(msg);
        }
    }
    out.extend(batcher.finish()?);
    if out.is_empty() {
        bail!("empty AXFR");
    }
    Ok(out)
}

/// Incremental AXFR message builder (streaming; does not require a full RR vec).
pub struct AxfrBatcher<'a> {
    id: u16,
    question: &'a Question,
    soa: &'a WireRr,
    batch: Vec<WireRr>,
    size: usize,
    started: bool,
}

impl<'a> AxfrBatcher<'a> {
    pub fn new(id: u16, question: &'a Question, soa: &'a WireRr) -> Result<Self> {
        let size = encode_rr(soa)?.len();
        Ok(Self {
            id,
            question,
            soa,
            batch: vec![soa.clone()],
            size,
            started: true,
        })
    }

    /// Push one non-SOA RR. Returns a completed TCP DNS message when a batch fills.
    pub fn push(&mut self, rr: &WireRr) -> Result<Option<Vec<u8>>> {
        let enc = encode_rr(rr)?;
        let mut flushed = None;
        if self.size + enc.len() > axfr_msg_max() && self.batch.len() > 1 {
            flushed = Some(build_response(
                self.id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                Some(self.question),
                &self.batch,
            )?);
            self.batch.clear();
            self.size = 0;
        }
        self.size += enc.len();
        self.batch.push(rr.clone());
        Ok(flushed)
    }

    /// Emit trailing SOA and any remaining batch.
    pub fn finish(mut self) -> Result<Vec<Vec<u8>>> {
        let mut msgs = Vec::new();
        let enc = encode_rr(self.soa)?;
        if self.size + enc.len() > axfr_msg_max() && !self.batch.is_empty() {
            msgs.push(build_response(
                self.id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                Some(self.question),
                &self.batch,
            )?);
            self.batch.clear();
        }
        self.batch.push(self.soa.clone());
        msgs.push(build_response(
            self.id,
            OPCODE_QUERY,
            RCODE_NOERROR,
            Some(self.question),
            &self.batch,
        )?);
        let _ = self.started;
        Ok(msgs)
    }
}

/// RFC 1995 IXFR answer: new SOA, then per-diff (old SOA, deletes, new SOA, adds), final new SOA.
pub fn ixfr_messages(
    id: u16,
    question: &Question,
    current_soa: &WireRr,
    client_serial: u32,
    diffs: &[&crate::inline::diff::SignedDiff],
    soa_for_serial: &dyn Fn(u32) -> Result<WireRr>,
) -> Result<Vec<Vec<u8>>> {
    use crate::inline::view::WireRr as W;
    let mut answers: Vec<W> = Vec::new();
    answers.push(current_soa.clone());
    for d in diffs {
        answers.push(soa_for_serial(d.from_serial)?);
        // Journals written before coalesce still need BIND-applicable IXFR:
        // deletes are applied first, so intermediate RRSIGs from a same-serial
        // rewrite must cancel before they hit the wire.
        let changes = crate::inline::diff::coalesce_changes(&d.changes);
        for ch in &changes {
            // SOA serial is carried by the IXFR framing SOAs only; emitting the
            // zone's SOA change RRs here duplicates them and breaks consumers
            // (Knot: "such record already exists") and RFC 1995 sectioning.
            if !ch.add && ch.rtype != crate::rr::types::T_SOA {
                answers.push(W {
                    owner: ch.owner.clone(),
                    rtype: ch.rtype,
                    ttl: ch.ttl,
                    rdata: ch.rdata.clone(),
                });
            }
        }
        answers.push(soa_for_serial(d.to_serial)?);
        for ch in &changes {
            if ch.add && ch.rtype != crate::rr::types::T_SOA {
                answers.push(W {
                    owner: ch.owner.clone(),
                    rtype: ch.rtype,
                    ttl: ch.ttl.max(1),
                    rdata: ch.rdata.clone(),
                });
            }
        }
    }
    answers.push(current_soa.clone());
    let _ = client_serial;

    // Pack into TCP-sized messages (first message includes question).
    let max = axfr_msg_max();
    let mut msgs = Vec::new();
    let mut batch = Vec::new();
    let mut size = 0usize;
    for rr in answers {
        let enc = encode_rr(&rr)?;
        if size + enc.len() > max && !batch.is_empty() {
            msgs.push(build_response(
                id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                if msgs.is_empty() {
                    Some(question)
                } else {
                    None
                },
                &batch,
            )?);
            batch.clear();
            size = 0;
        }
        size += enc.len();
        batch.push(rr);
    }
    if !batch.is_empty() {
        msgs.push(build_response(
            id,
            OPCODE_QUERY,
            RCODE_NOERROR,
            if msgs.is_empty() {
                Some(question)
            } else {
                None
            },
            &batch,
        )?);
    }
    Ok(msgs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::client::soa_serial_from_rdata;

    #[test]
    fn round_trip_question() {
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_AXFR,
            qclass: CLASS_IN,
        };
        let msg = build_response(0x1234, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        let p = parse_message(&msg).unwrap();
        assert_eq!(p.id, 0x1234);
        assert_eq!(p.questions[0].name, "example.com.");
        assert_eq!(p.questions[0].qtype, QTYPE_AXFR);
    }

    #[test]
    fn ede_opt_round_trips() {
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_AXFR,
            qclass: CLASS_IN,
        };
        let msg = build_error_with_ede(
            0x42,
            OPCODE_QUERY,
            RCODE_REFUSED,
            Some(&q),
            Some((EDE_PROHIBITED, EDE_ZONE_BLOCKED_TEXT)),
        )
        .unwrap();
        let p = parse_message(&msg).unwrap();
        assert_eq!(p.flags & 0x0f, RCODE_REFUSED as u16);
        assert!(has_edns(&p));
        let (code, text) = parse_ede(&p).expect("EDE present");
        assert_eq!(code, EDE_PROHIBITED);
        assert_eq!(text, EDE_ZONE_BLOCKED_TEXT);
    }

    #[test]
    fn report_channel_opt_round_trips() {
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut msg = build_response(1, OPCODE_NOTIFY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        append_opt_report_channel(&mut msg, "errors.ns1.example.net.").unwrap();
        let p = parse_message(&msg).unwrap();
        assert_eq!(
            parse_report_channel(&p).as_deref(),
            Some("errors.ns1.example.net.")
        );
    }

    #[test]
    fn tcp_keepalive_and_padding_round_trip() {
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(1, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        append_tcp_keepalive_query(&mut req).unwrap();
        let p = parse_message(&req).unwrap();
        assert!(query_requests_tcp_keepalive(&p));
        assert_eq!(parse_tcp_keepalive_timeout(&p), None);

        let mut resp = build_response(1, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        append_tcp_keepalive_response(&mut resp, 600).unwrap();
        let p = parse_message(&resp).unwrap();
        assert_eq!(parse_tcp_keepalive_timeout(&p), Some(600));

        let mut padded = resp.clone();
        pad_message_to_block(&mut padded, 468).unwrap();
        assert_eq!(padded.len() % 468, 0);
        let p = parse_message(&padded).unwrap();
        assert!(opt_option(&p, EDNS_OPTION_PADDING).is_some());
        assert_eq!(parse_tcp_keepalive_timeout(&p), Some(600));

        let mut with_trailer = resp.clone();
        pad_message_to_block_trailer(&mut with_trailer, 468, 80).unwrap();
        assert_eq!((with_trailer.len() + 80) % 468, 0);
    }

    #[test]
    fn zoneversion_opt_round_trips() {
        let q = Question {
            name: "www.example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut msg = build_response(1, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        append_opt(
            &mut msg,
            &OptOptions {
                ede: None,
                zoneversions: vec![
                    ZoneversionData::soa_serial(2, 42),
                    ZoneversionData::backend_serial(2, "7"),
                ],
            },
        )
        .unwrap();
        let p = parse_message(&msg).unwrap();
        let zvs = parse_zoneversions(&p);
        assert_eq!(zvs.len(), 2);
        assert_eq!(zvs[0], ZoneversionData::soa_serial(2, 42));
        assert_eq!(zvs[1], ZoneversionData::backend_serial(2, "7"));
        assert_eq!(zvs[0].version, 42u32.to_be_bytes());
    }

    #[test]
    fn empty_zoneversion_request_detected() {
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut msg = build_response(1, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        // Clear QR so it looks like a query; detection only cares about OPT.
        msg[2] &= !0x80;
        assert!(!query_requests_zoneversion(&parse_message(&msg).unwrap()));
        append_opt_zoneversion_request(&mut msg).unwrap();
        assert!(query_requests_zoneversion(&parse_message(&msg).unwrap()));
    }

    #[test]
    fn expands_compressed_soa_rdata() {
        // Hand-built answer: question example.com. + SOA with MNAME/RNAME
        // compressed to the QNAME (offset 12).
        let mut msg = Vec::new();
        msg.extend_from_slice(&0xabcd_u16.to_be_bytes()); // id
        msg.extend_from_slice(&0x8400_u16.to_be_bytes()); // QR AA
        msg.extend_from_slice(&1u16.to_be_bytes()); // qd
        msg.extend_from_slice(&1u16.to_be_bytes()); // an
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        // QNAME example.com.
        msg.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        msg.extend_from_slice(&types::T_SOA.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        // owner pointer to QNAME
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&types::T_SOA.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        msg.extend_from_slice(&3600u32.to_be_bytes());
        // RDATA: ptr, ptr, serial=42, rest timers
        let mut rdata = vec![0xc0, 0x0c, 0xc0, 0x0c];
        rdata.extend_from_slice(&42u32.to_be_bytes());
        rdata.extend_from_slice(&7200u32.to_be_bytes());
        rdata.extend_from_slice(&3600u32.to_be_bytes());
        rdata.extend_from_slice(&1_209_600u32.to_be_bytes());
        rdata.extend_from_slice(&3600u32.to_be_bytes());
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);

        let p = parse_message(&msg).unwrap();
        let soa = &p.answers[0];
        assert_eq!(soa.rtype, types::T_SOA);
        assert_eq!(soa_serial_from_rdata(&soa.rdata).unwrap(), 42);
        // Uncompressed: example.com. + example.com. + 20 bytes
        assert_eq!(soa.rdata.len(), 13 + 13 + 20);
    }
}
