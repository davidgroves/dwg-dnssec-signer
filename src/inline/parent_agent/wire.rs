//! Minimal TCP DNS exchange for the parent agent.

use crate::inline::dnsmsg::{parse_message, ParsedMessage, CLASS_IN, TYPE_OPT};
use crate::inline::tsig::TsigKey;
use crate::name::wire::to_wire_name;
use anyhow::{ensure, Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

/// One request / one response over TCP (RFC 1035 §4.2.2 length framing).
pub fn tcp_exchange(addr: &str, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    ensure!(req.len() <= u16::MAX as usize, "message too large");
    let mut s = crate::inline::dns_target::connect_tcp(
        addr,
        timeout.min(crate::tune::parent_agent_connect_cap()),
    )
    .with_context(|| format!("connect {addr}"))?;
    tcp_exchange_stream(&mut s, req, timeout)
}

/// Exchange with an already-resolved address.
pub fn tcp_exchange_addr(addr: SocketAddr, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    ensure!(req.len() <= u16::MAX as usize, "message too large");
    let mut s =
        TcpStream::connect_timeout(&addr, timeout.min(crate::tune::parent_agent_connect_cap()))
            .with_context(|| format!("connect {addr}"))?;
    tcp_exchange_stream(&mut s, req, timeout)
}

fn tcp_exchange_stream(s: &mut TcpStream, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(&(req.len() as u16).to_be_bytes())?;
    s.write_all(req)?;
    s.flush()?;
    let mut lenb = [0u8; 2];
    s.read_exact(&mut lenb).context("read response length")?;
    let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
    s.read_exact(&mut body).context("read response body")?;
    Ok(body)
}

/// Options for one [`query`].
#[derive(Clone, Copy, Debug)]
pub struct QueryOpts<'a> {
    /// Set the EDNS DO bit so RRSIGs are returned.
    pub dnssec_ok: bool,
    /// Recursion desired (resolvers); authoritative queries leave it clear.
    pub recursion: bool,
    pub timeout: Duration,
    pub tsig: Option<&'a TsigKey>,
}

impl QueryOpts<'_> {
    /// Authoritative query with DO set and no TSIG.
    pub fn authoritative(timeout: Duration) -> Self {
        Self {
            dnssec_ok: true,
            recursion: false,
            timeout,
            tsig: None,
        }
    }
}

static NEXT_ID: AtomicU16 = AtomicU16::new(0x3100);

/// Build a single-question QUERY.
pub fn build_query(id: u16, qname: &str, qtype: u16, dnssec_ok: bool, rd: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = if rd { 0x0100 } else { 0 };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&u16::from(dnssec_ok).to_be_bytes());
    out.extend(to_wire_name(qname)?);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    if dnssec_ok {
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&crate::inline::dnsmsg::edns_udp_payload().to_be_bytes());
        out.push(0); // extended rcode
        out.push(0); // version
        out.extend_from_slice(&0x8000u16.to_be_bytes()); // DO
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    Ok(out)
}

/// TCP query `qname`/`qtype` at `server` and return the parsed response.
pub fn query(server: &str, qname: &str, qtype: u16, opts: QueryOpts<'_>) -> Result<ParsedMessage> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let msg = build_query(id, qname, qtype, opts.dnssec_ok, opts.recursion)?;
    let (wire, mac) = match opts.tsig {
        Some(k) => crate::inline::tsig::sign_request(msg, k)?,
        None => (msg, Vec::new()),
    };
    let resp = tcp_exchange(server, &wire, opts.timeout)?;
    let resp = match opts.tsig {
        Some(k) => crate::inline::tsig::verify_response(&resp, k, &mac, false)?.0,
        None => resp,
    };
    let parsed = parse_message(&resp).with_context(|| format!("parse response from {server}"))?;
    ensure!(
        parsed.id == id,
        "response id mismatch from {server} ({} != {id})",
        parsed.id
    );
    Ok(parsed)
}

/// Response code (low four header bits).
pub fn rcode(p: &ParsedMessage) -> u8 {
    (p.flags & 0x0f) as u8
}

/// AA header bit.
pub fn is_authoritative(p: &ParsedMessage) -> bool {
    p.flags & 0x0400 != 0
}

/// AD header bit.
pub fn is_authenticated_data(p: &ParsedMessage) -> bool {
    p.flags & 0x0020 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_layout_sets_do_and_rd() {
        let q = build_query(7, "example.", 48, true, true).unwrap();
        let p = parse_message(&q).unwrap();
        assert_eq!(p.id, 7);
        assert_eq!(p.flags & 0x0100, 0x0100);
        assert_eq!(p.questions[0].qtype, 48);
        assert_eq!(p.additional.len(), 1);
        assert_eq!(p.additional[0].rtype, TYPE_OPT);
        assert_eq!(p.additional[0].ttl & 0x8000, 0x8000);
        let q = build_query(8, "example.", 48, false, false).unwrap();
        let p = parse_message(&q).unwrap();
        assert_eq!(p.flags, 0);
        assert!(p.additional.is_empty());
    }
}
