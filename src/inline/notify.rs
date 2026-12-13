//! Outbound DNS NOTIFY (UDP, optional TSIG).

use crate::inline::dnsmsg::{
    build_response, Question, CLASS_IN, OPCODE_NOTIFY, QTYPE_SOA, RCODE_NOERROR,
};
use crate::inline::tsig::{self, TsigKey};
use crate::inline::view::WireRr;
use anyhow::{Context, Result};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::Duration;

/// Send NOTIFY for `zone` to each peer (UDP). Best-effort; errors are logged by caller.
pub fn send_notify(
    zone: &str,
    soa: &WireRr,
    peers: &[SocketAddr],
    tsig: Option<&TsigKey>,
) -> Result<()> {
    if peers.is_empty() {
        return Ok(());
    }

    let q = Question {
        name: zone.to_string(),
        qtype: QTYPE_SOA,
        qclass: CLASS_IN,
    };
    // NOTIFY: question + optional answer SOA
    let mut msg = build_response(0x4e4f, OPCODE_NOTIFY, RCODE_NOERROR, Some(&q), &[soa.clone()])?;
    // Clear QR — NOTIFY is a request (opcode 4); build_response sets QR.
    msg[2] &= !0x80;
    // AA bit often set on NOTIFY from primary
    msg[2] |= 0x04;

    let msg = if let Some(key) = tsig {
        tsig::sign_request(msg, key)?.0
    } else {
        msg
    };

    // Bind a socket per address family so IPv6 peers work (0.0.0.0 cannot send to ::).
    let mut sock_v4: Option<UdpSocket> = None;
    let mut sock_v6: Option<UdpSocket> = None;

    for peer in peers {
        let sock = match peer {
            SocketAddr::V4(_) => {
                if sock_v4.is_none() {
                    let s = UdpSocket::bind("0.0.0.0:0").context("bind notify IPv4 socket")?;
                    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
                    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                    sock_v4 = Some(s);
                }
                sock_v4.as_ref().unwrap()
            }
            SocketAddr::V6(_) => {
                if sock_v6.is_none() {
                    let s = UdpSocket::bind("[::]:0").context("bind notify IPv6 socket")?;
                    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
                    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                    sock_v6 = Some(s);
                }
                sock_v6.as_ref().unwrap()
            }
        };
        if let Err(e) = sock.send_to(&msg, peer) {
            let mut ev = crate::inline::observe::WideEvent::new("notify.out");
            ev.set_str("zone", zone);
            ev.set_str("peer", peer.to_string());
            ev.error(format!("{e}"));
            if let Some(m) = crate::inline::observe::metrics() {
                m.record_notify_out(zone, "error");
            }
        } else {
            let mut ev = crate::inline::observe::WideEvent::new("notify.out");
            ev.set_str("zone", zone);
            ev.set_str("peer", peer.to_string());
            ev.set_str("outcome", "ok");
            if let Some(m) = crate::inline::observe::metrics() {
                m.record_notify_out(zone, "ok");
            }
        }
    }
    Ok(())
}

/// Resolve notify/DDNS-style peer specs (`host:port`, `ipv4:port`, `[ipv6]:port`).
pub fn parse_peers(specs: &[String]) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    for s in specs {
        let mut addrs = s
            .to_socket_addrs()
            .with_context(|| format!("invalid notify peer {s}"))?
            .collect::<Vec<_>>();
        anyhow::ensure!(!addrs.is_empty(), "notify peer {s} resolved to no addresses");
        // Prefer stable order: IPv6 then IPv4 (or keep resolver order).
        addrs.sort_by_key(|a| match a {
            SocketAddr::V6(_) => 0u8,
            SocketAddr::V4(_) => 1u8,
        });
        out.extend(addrs);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ipv4_and_bracketed_ipv6() {
        let peers = parse_peers(&[
            "192.0.2.1:53".into(),
            "[2001:db8::1]:53".into(),
            "[::1]:5353".into(),
        ])
        .unwrap();
        assert!(peers.iter().any(|a| a.is_ipv4()));
        assert!(peers.iter().any(|a| a.is_ipv6()));
        assert_eq!(peers.len(), 3);
    }

    #[test]
    fn compressed_ipv6_without_brackets_resolves() {
        // Rust ToSocketAddrs accepts `addr::x:port` when `::` is present; prefer
        // `[addr]:port` in config for clarity (required for uncompressed forms).
        let peers = parse_peers(&["2001:db8::1:53".into()]).unwrap();
        assert_eq!(peers.len(), 1);
        assert!(peers[0].is_ipv6());
        assert_eq!(peers[0].port(), 53);
    }
}
