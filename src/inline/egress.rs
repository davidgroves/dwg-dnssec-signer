//! Push signed diffs as RFC 2136 UPDATE (DDNS egress).

use crate::inline::diff::SignedDiff;
use crate::inline::dnsmsg::{
    encode_name, parse_message, CLASS_IN, OPCODE_UPDATE, QTYPE_SOA, RCODE_NOERROR,
};
use crate::inline::tsig::{self, TsigKey};
use crate::inline::view::WireRr;
use crate::name::wire::to_wire_name;
use crate::rr::types;
use anyhow::{ensure, Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const CLASS_NONE: u16 = 254;

/// Send one UPDATE containing the RR changes from `diff` (excluding SOA bookkeeping
/// already reflected in serial — we include SOA replace from the apex).
pub fn push_update(
    zone: &str,
    current_soa: &WireRr,
    diff: &SignedDiff,
    peer: SocketAddr,
    tsig: Option<&TsigKey>,
) -> Result<()> {
    let mut stream = {
        let connect_secs = crate::tune::ddns_connect_timeout_secs();
        if connect_secs == 0 {
            TcpStream::connect(peer).context("connect DDNS peer")?
        } else {
            TcpStream::connect_timeout(&peer, Duration::from_secs(connect_secs))
                .context("connect DDNS peer")?
        }
    };
    stream
        .set_read_timeout(Some(crate::tune::ddns_io_timeout()))
        .ok();
    stream
        .set_write_timeout(Some(crate::tune::ddns_io_timeout()))
        .ok();

    let mut body = Vec::new();
    // Zone section (question)
    body.extend(encode_name(zone)?);
    body.extend_from_slice(&QTYPE_SOA.to_be_bytes());
    body.extend_from_slice(&CLASS_IN.to_be_bytes());

    // Prerequisite: empty
    // Update section: deletes then adds from diff, plus final SOA
    let mut update_rrs = Vec::new();
    let changes = crate::inline::diff::coalesce_changes(&diff.changes);
    for ch in &changes {
        if ch.rtype == types::T_SOA {
            continue; // emit once at end from current_soa
        }
        let rr = WireRr {
            owner: ch.owner.clone(),
            rtype: ch.rtype,
            ttl: if ch.add { ch.ttl.max(1) } else { 0 },
            rdata: ch.rdata.clone(),
        };
        update_rrs.push((rr, ch.add));
    }
    // SOA to new serial
    update_rrs.push((current_soa.clone(), true));

    let mut update_wire = Vec::new();
    for (rr, add) in &update_rrs {
        update_wire.extend(to_wire_name(&rr.owner)?);
        update_wire.extend_from_slice(&rr.rtype.to_be_bytes());
        let class = if *add { CLASS_IN } else { CLASS_NONE };
        update_wire.extend_from_slice(&class.to_be_bytes());
        update_wire.extend_from_slice(&rr.ttl.to_be_bytes());
        update_wire.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
        update_wire.extend_from_slice(&rr.rdata);
    }

    let ancount = 0u16;
    let nscount = update_rrs.len() as u16;
    let mut msg = Vec::new();
    msg.extend_from_slice(&0xdd01u16.to_be_bytes()); // id
    let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&ancount.to_be_bytes());
    msg.extend_from_slice(&nscount.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&body);
    msg.extend_from_slice(&update_wire);

    let (msg, req_mac) = if let Some(key) = tsig {
        tsig::sign_request(msg, key)?
    } else {
        (msg, Vec::new())
    };

    ensure!(msg.len() <= u16::MAX as usize, "UPDATE too large");
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(&msg)?;
    stream.flush()?;

    let mut lenb = [0u8; 2];
    stream
        .read_exact(&mut lenb)
        .context("read UPDATE reply len")?;
    let mut resp = vec![0u8; u16::from_be_bytes(lenb) as usize];
    stream.read_exact(&mut resp).context("read UPDATE reply")?;
    let resp = if let Some(key) = tsig {
        tsig::verify_response(&resp, key, &req_mac, false)?.0
    } else {
        resp
    };
    let p = parse_message(&resp)?;
    ensure!(
        p.flags & 0x0f == RCODE_NOERROR as u16,
        "DDNS peer rcode {}",
        p.flags & 0x0f
    );
    Ok(())
}

pub fn push_update_peers(
    zone: &str,
    current_soa: &WireRr,
    diff: &SignedDiff,
    peers: &[String],
    tsig: Option<&TsigKey>,
) {
    for peer in peers {
        let addrs = match crate::inline::dns_target::resolve_target(
            peer,
            crate::inline::dns_target::DEFAULT_DNS_PORT,
        ) {
            Ok(a) => a,
            Err(e) => {
                let mut ev = crate::inline::observe::WideEvent::new("ddns.out");
                ev.set_str("zone", zone);
                ev.set_str("peer", peer);
                ev.error(format!("{e:#}"));
                if let Some(m) = crate::inline::observe::metrics() {
                    m.record_ddns_out(zone, "error");
                }
                continue;
            }
        };
        for addr in addrs {
            let peer_label = crate::inline::dns_target::format_socket(addr);
            if let Err(e) = push_update(zone, current_soa, diff, addr, tsig) {
                let mut ev = crate::inline::observe::WideEvent::new("ddns.out");
                ev.set_str("zone", zone);
                ev.set_str("peer", &peer_label);
                ev.error(format!("{e:#}"));
                if let Some(m) = crate::inline::observe::metrics() {
                    m.record_ddns_out(zone, "error");
                }
            } else {
                let mut ev = crate::inline::observe::WideEvent::new("ddns.out");
                ev.set_str("zone", zone);
                ev.set_str("peer", &peer_label);
                ev.set_u64("serial_to", u64::from(diff.to_serial));
                ev.set_str("outcome", "ok");
                if let Some(m) = crate::inline::observe::metrics() {
                    m.record_ddns_out(zone, "ok");
                }
            }
        }
    }
}
