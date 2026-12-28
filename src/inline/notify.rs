//! Outbound DNS NOTIFY (UDP / TCP / optional TLS, optional ACK wait).
//!
//! Classic NOTIFY(SOA) for secondaries, plus RFC 9859 generalized
//! NOTIFY(CDS)/NOTIFY(CSYNC) via [`send_generalized_notify`].

use crate::inline::dnsmsg::{
    build_response, Question, CLASS_IN, OPCODE_NOTIFY, QTYPE_SOA, RCODE_NOERROR,
};
use crate::inline::tls::{self, ClientTlsOpts};
use crate::inline::tsig::{self, TsigKey};
use crate::inline::view::WireRr;
use crate::rr::types::RrType;
use anyhow::{bail, ensure, Context, Result};
use rustls::ClientConnection;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

const NOTIFY_ID: u16 = 0x4e4f;
fn io_timeout() -> Duration {
    crate::tune::notify_timeout()
}

/// How outbound NOTIFY is delivered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotifyTransport {
    /// UDP only (default).
    #[default]
    Udp,
    /// TCP (RFC 7766 length-prefixed); optional TLS via [`NotifySendOpts::tls`].
    Tcp,
    /// Try UDP first; on send/ACK failure use TCP (or TLS).
    UdpThenTcp,
}

impl NotifyTransport {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            "udp_then_tcp" | "udp-then-tcp" | "fallback" => Ok(Self::UdpThenTcp),
            other => bail!("notify_transport: unknown value {other:?}"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::UdpThenTcp => "udp_then_tcp",
        }
    }
}

/// Per-zone outbound NOTIFY delivery options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotifySendOpts {
    pub transport: NotifyTransport,
    /// When true, wait for a NOTIFY response (UDP recv / TCP framed read).
    pub wait_ack: bool,
    /// When set, wrap the TCP leg with TLS (ALPN `dot`). Invalid with [`NotifyTransport::Udp`].
    pub tls: Option<ClientTlsOpts>,
    /// RFC 9567 agent domain on DSYNC NOTIFY (Report-Channel). Classic SOA NOTIFY leaves this unset.
    pub report_agent: Option<String>,
    /// Sign NOTIFY with GSS-TSIG using the daemon keytab (RFC 3645).
    pub gss: bool,
}

/// Send NOTIFY(SOA) for `zone` to each peer. Per-peer outcomes are logged/metric'd here.
pub fn send_notify(
    zone: &str,
    soa: &WireRr,
    peers: &[SocketAddr],
    tsig: Option<&TsigKey>,
    opts: &NotifySendOpts,
) -> Result<()> {
    send_generalized_notify(
        zone,
        QTYPE_SOA,
        std::slice::from_ref(soa),
        peers,
        tsig,
        opts,
    )
}

/// Send a generalized NOTIFY (RFC 9859) with the given `qtype` and optional answer RRs.
///
/// Answer RRs are optional for CDS/CSYNC nudges; NOTIFY(SOA) typically includes the SOA.
pub fn send_generalized_notify(
    zone: &str,
    qtype: RrType,
    answers: &[WireRr],
    peers: &[SocketAddr],
    tsig: Option<&TsigKey>,
    opts: &NotifySendOpts,
) -> Result<()> {
    if peers.is_empty() {
        return Ok(());
    }
    if opts.tls.is_some() && opts.transport == NotifyTransport::Udp {
        bail!("notify_tls requires notify_transport tcp or udp_then_tcp");
    }

    let msg = build_notify_message(zone, qtype, answers, tsig, opts.report_agent.as_deref())?;
    if opts.gss {
        if tsig.is_some() {
            bail!("GSS-TSIG NOTIFY cannot be combined with TSIG");
        }
        // TKEY negotiation is TCP; send the signed NOTIFY on the same transport.
        for peer in peers {
            let key = crate::inline::gss_tsig::negotiate_client(
                &crate::inline::gss_tsig::daemon_state(),
                &peer.to_string(),
                io_timeout(),
            )?;
            let (signed, _) = crate::inline::gss_tsig::sign_request(
                &crate::inline::gss_tsig::daemon_state(),
                msg.clone(),
                &key,
            )?;
            let _ = send_one_tcp(zone, peer, &signed, opts, false);
        }
        return Ok(());
    }

    match opts.transport {
        NotifyTransport::Udp => {
            for peer in peers {
                let _ = send_one_udp(zone, peer, &msg, opts.wait_ack, false);
            }
        }
        NotifyTransport::Tcp => {
            for peer in peers {
                let _ = send_one_tcp(zone, peer, &msg, opts, false);
            }
        }
        NotifyTransport::UdpThenTcp => {
            for peer in peers {
                // Always wait for ACK on the UDP attempt so fallback is meaningful
                // when wait_ack is false (send-only UDP would always "succeed").
                match send_one_udp(zone, peer, &msg, true, true) {
                    Ok(()) => {
                        record_out(zone, peer, "udp", true, false, Ok(()));
                    }
                    Err(_) => {
                        let _ = send_one_tcp(zone, peer, &msg, opts, true);
                    }
                }
            }
        }
    }
    Ok(())
}

fn build_notify_message(
    zone: &str,
    qtype: RrType,
    answers: &[WireRr],
    tsig: Option<&TsigKey>,
    report_agent: Option<&str>,
) -> Result<Vec<u8>> {
    let q = Question {
        name: zone.to_string(),
        qtype,
        qclass: CLASS_IN,
    };
    let mut msg = build_response(NOTIFY_ID, OPCODE_NOTIFY, RCODE_NOERROR, Some(&q), answers)?;
    msg[2] &= !0x80;
    msg[2] |= 0x04;
    if let Some(agent) = report_agent {
        crate::inline::dnsmsg::append_opt_report_channel(&mut msg, agent)?;
    }
    if let Some(key) = tsig {
        Ok(tsig::sign_request(msg, key)?.0)
    } else {
        Ok(msg)
    }
}

fn record_out(
    zone: &str,
    peer: &SocketAddr,
    transport: &str,
    wait_ack: bool,
    fallback: bool,
    result: Result<()>,
) {
    let mut ev = crate::inline::observe::WideEvent::new("notify.out");
    ev.set_str("zone", zone);
    ev.set_str("peer", peer.to_string());
    ev.set_str("transport", transport);
    ev.set_bool("wait_ack", wait_ack);
    if fallback {
        ev.set_bool("fallback", true);
    }
    match result {
        Ok(()) => {
            ev.set_str("outcome", "ok");
            if let Some(m) = crate::inline::observe::metrics() {
                m.record_notify_out(zone, "ok");
            }
            if let Some(r) = crate::inline::xfr_session::global() {
                r.record_notify_out(zone, &peer.to_string(), "ok");
            }
        }
        Err(e) => {
            ev.error(format!("{e:#}"));
            if let Some(m) = crate::inline::observe::metrics() {
                m.record_notify_out(zone, "error");
            }
            if let Some(r) = crate::inline::xfr_session::global() {
                r.record_notify_out(zone, &peer.to_string(), "error");
            }
        }
    }
}

fn udp_socket_for(peer: SocketAddr) -> Result<UdpSocket> {
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let s = UdpSocket::bind(bind).context("bind notify UDP socket")?;
    s.set_write_timeout(Some(io_timeout())).ok();
    s.set_read_timeout(Some(io_timeout())).ok();
    Ok(s)
}

/// Returns Ok when send (and optional ACK) succeeded. When `quiet` is true, do not
/// emit metrics/events (caller records after deciding fallback).
fn send_one_udp(
    zone: &str,
    peer: &SocketAddr,
    msg: &[u8],
    wait_ack: bool,
    quiet: bool,
) -> Result<()> {
    let result = (|| -> Result<()> {
        let sock = udp_socket_for(*peer)?;
        sock.send_to(msg, peer)
            .with_context(|| format!("UDP send to {peer}"))?;
        if wait_ack {
            wait_udp_ack(&sock, peer)?;
        }
        Ok(())
    })();
    if !quiet {
        let logged = match &result {
            Ok(()) => Ok(()),
            Err(e) => Err(anyhow::anyhow!("{e:#}")),
        };
        record_out(zone, peer, "udp", wait_ack, false, logged);
    }
    result
}

fn wait_udp_ack(sock: &UdpSocket, peer: &SocketAddr) -> Result<()> {
    let mut buf = vec![0u8; crate::tune::udp_recv_bytes()];
    let deadline = std::time::Instant::now() + io_timeout();
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            bail!("UDP NOTIFY ACK timeout from {peer}");
        }
        sock.set_read_timeout(Some(remaining)).ok();
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                if from != *peer {
                    continue;
                }
                if n >= 2 {
                    let id = u16::from_be_bytes([buf[0], buf[1]]);
                    if id == NOTIFY_ID || (buf[2] & 0x80) != 0 {
                        return Ok(());
                    }
                }
                // Any reply from the peer counts as ACK if ID unknown.
                return Ok(());
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                bail!("UDP NOTIFY ACK timeout from {peer}");
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("UDP NOTIFY recv"),
        }
    }
}

fn send_one_tcp(
    zone: &str,
    peer: &SocketAddr,
    msg: &[u8],
    opts: &NotifySendOpts,
    fallback: bool,
) -> Result<()> {
    let transport = if opts.tls.is_some() { "tls" } else { "tcp" };
    let result = send_tcp_inner(peer, msg, opts);
    let logged = match &result {
        Ok(()) => Ok(()),
        Err(e) => Err(anyhow::anyhow!("{e:#}")),
    };
    record_out(zone, peer, transport, opts.wait_ack, fallback, logged);
    result
}

fn send_tcp_inner(peer: &SocketAddr, msg: &[u8], opts: &NotifySendOpts) -> Result<()> {
    let tcp = TcpStream::connect_timeout(peer, io_timeout())
        .with_context(|| format!("TCP connect {peer}"))?;
    tcp.set_read_timeout(Some(io_timeout())).ok();
    tcp.set_write_timeout(Some(io_timeout())).ok();

    if let Some(tls_opts) = &opts.tls {
        let cfg = tls::build_client_config(tls_opts)?;
        let host_port = peer.to_string();
        let server_name = tls::server_name_for(&host_port, tls_opts.server_name.as_deref())?;
        let conn = ClientConnection::new(cfg, server_name).context("TLS client")?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        write_framed(&mut stream, msg)?;
        if opts.wait_ack {
            let _ = read_framed(&mut stream)?;
        }
    } else {
        let mut tcp = tcp;
        write_framed(&mut tcp, msg)?;
        if opts.wait_ack {
            let _ = read_framed(&mut tcp)?;
        }
    }
    Ok(())
}

fn write_framed(stream: &mut impl Write, msg: &[u8]) -> Result<()> {
    ensure!(msg.len() <= u16::MAX as usize, "NOTIFY too large");
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()?;
    Ok(())
}

fn read_framed(stream: &mut impl Read) -> Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    stream
        .read_exact(&mut lenb)
        .context("read NOTIFY ACK len")?;
    let mut buf = vec![0u8; u16::from_be_bytes(lenb) as usize];
    stream
        .read_exact(&mut buf)
        .context("read NOTIFY ACK body")?;
    Ok(buf)
}

/// Resolve notify/DDNS-style peer specs (`host:port`, `ipv4:port`, `[ipv6]:port`).
///
/// Hostnames expand to every current A/AAAA (TTL-cached). IP literals stay as-is.
pub fn parse_peers(specs: &[String]) -> Result<Vec<SocketAddr>> {
    crate::inline::dns_target::resolve_targets(specs, crate::inline::dns_target::DEFAULT_DNS_PORT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::dnsmsg::parse_message;
    use crate::inline::tls::{build_server_config, ServerTlsOpts, TlsMaterial};
    use crate::rr::types;
    use rcgen::{BasicConstraints, DistinguishedName, DnType, IsCa, Issuer, KeyUsagePurpose};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn dummy_soa() -> WireRr {
        WireRr {
            owner: "example.com.".into(),
            rtype: types::T_SOA,
            ttl: 3600,
            rdata: vec![0; 22],
        }
    }

    #[test]
    fn parse_transport() {
        assert_eq!(NotifyTransport::parse("udp").unwrap(), NotifyTransport::Udp);
        assert_eq!(NotifyTransport::parse("tcp").unwrap(), NotifyTransport::Tcp);
        assert_eq!(
            NotifyTransport::parse("udp_then_tcp").unwrap(),
            NotifyTransport::UdpThenTcp
        );
    }

    #[test]
    fn parse_hostname_expands_all_mock_addresses() {
        use crate::inline::dns_target::{
            clear_test_lookup, install_test_lookup, set_test_clock_ms, test_lock, HostLookup,
            LookupAnswer, LookupFail,
        };
        struct Mock;
        impl HostLookup for Mock {
            fn lookup_a_aaaa(&self, _host: &str) -> Result<LookupAnswer, LookupFail> {
                Ok(LookupAnswer {
                    addrs: vec![
                        "192.0.2.10".parse().unwrap(),
                        "2001:db8::10".parse().unwrap(),
                    ],
                    ttl_secs: 30,
                })
            }
        }
        let _g = test_lock();
        set_test_clock_ms(1);
        install_test_lookup(std::sync::Arc::new(Mock));
        let peers = parse_peers(&["notify.example.net:53".into()]).unwrap();
        clear_test_lookup();
        assert_eq!(peers.len(), 2);
        assert!(peers.iter().any(|a| a.is_ipv4()));
        assert!(peers.iter().any(|a| a.is_ipv6()));
    }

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
        let peers = parse_peers(&["2001:db8::1:53".into()]).unwrap();
        assert_eq!(peers.len(), 1);
        assert!(peers[0].is_ipv6());
        assert_eq!(peers[0].port(), 53);
    }

    #[test]
    fn tcp_notify_with_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let got = Arc::new(Mutex::new(false));
        let g2 = Arc::clone(&got);
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut lenb = [0u8; 2];
            s.read_exact(&mut lenb).unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
            s.read_exact(&mut body).unwrap();
            let p = parse_message(&body).unwrap();
            assert_eq!(p.opcode, OPCODE_NOTIFY);
            let mut reply = body;
            reply[2] |= 0x80;
            s.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
            s.write_all(&reply).unwrap();
            *g2.lock().unwrap() = true;
        });
        thread::sleep(Duration::from_millis(30));

        send_notify(
            "example.com.",
            &dummy_soa(),
            &[addr],
            None,
            &NotifySendOpts {
                transport: NotifyTransport::Tcp,
                wait_ack: true,
                tls: None,
                report_agent: None,
                gss: false,
            },
        )
        .unwrap();
        // Client can observe the ACK before the server thread sets `got`.
        server.join().unwrap();
        assert!(*got.lock().unwrap());
    }

    #[test]
    fn udp_then_tcp_falls_back() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let got = Arc::new(Mutex::new(false));
        let g2 = Arc::clone(&got);
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut lenb = [0u8; 2];
            s.read_exact(&mut lenb).unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
            s.read_exact(&mut body).unwrap();
            let mut reply = body;
            reply[2] |= 0x80;
            s.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
            s.write_all(&reply).unwrap();
            *g2.lock().unwrap() = true;
        });
        thread::sleep(Duration::from_millis(30));

        send_notify(
            "example.com.",
            &dummy_soa(),
            &[addr],
            None,
            &NotifySendOpts {
                transport: NotifyTransport::UdpThenTcp,
                // Wait for TCP ACK so the server thread finishes before we assert.
                wait_ack: true,
                tls: None,
                report_agent: None,
                gss: false,
            },
        )
        .unwrap();
        // Client can observe the ACK before the server thread sets `got`.
        server.join().unwrap();
        assert!(*got.lock().unwrap());
    }

    #[test]
    fn tls_notify_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "notify-ca");
        ca_params.distinguished_name = dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_path = tmp.path().join("ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        let issuer = Issuer::new(ca_params, &ca_key);

        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut server_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        server_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        std::fs::write(&cert_path, server_cert.pem()).unwrap();
        std::fs::write(&key_path, server_key.serialize_pem()).unwrap();

        let material = TlsMaterial::Separate {
            cert_file: cert_path,
            key_file: key_path,
        };
        let cfg = Arc::new(build_server_config(&material, &ServerTlsOpts::default()).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let got = Arc::new(Mutex::new(false));
        let g2 = Arc::clone(&got);
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(cfg).unwrap();
            while conn.is_handshaking() {
                let _ = conn.complete_io(&mut sock).unwrap();
            }
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let mut lenb = [0u8; 2];
            tls.read_exact(&mut lenb).unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
            tls.read_exact(&mut body).unwrap();
            assert_eq!(parse_message(&body).unwrap().opcode, OPCODE_NOTIFY);
            let mut reply = body;
            reply[2] |= 0x80;
            tls.write_all(&(reply.len() as u16).to_be_bytes()).unwrap();
            tls.write_all(&reply).unwrap();
            tls.flush().unwrap();
            *g2.lock().unwrap() = true;
        });
        thread::sleep(Duration::from_millis(50));

        send_notify(
            "example.com.",
            &dummy_soa(),
            &[addr],
            None,
            &NotifySendOpts {
                transport: NotifyTransport::Tcp,
                wait_ack: true,
                tls: Some(ClientTlsOpts {
                    server_name: Some("localhost".into()),
                    ca_file: Some(ca_path),
                    ..Default::default()
                }),
                report_agent: None,
                gss: false,
            },
        )
        .unwrap();
        // Client can observe the ACK before the server thread sets `got`.
        server.join().unwrap();
        assert!(*got.lock().unwrap());
    }

    #[test]
    fn udp_tls_rejected() {
        let err = send_notify(
            "example.com.",
            &dummy_soa(),
            &["127.0.0.1:9".parse().unwrap()],
            None,
            &NotifySendOpts {
                transport: NotifyTransport::Udp,
                wait_ack: false,
                tls: Some(ClientTlsOpts::default()),
                report_agent: None,
                gss: false,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("notify_tls"));
    }
}
