//! TCP (optional TLS/mTLS) review listener: AXFR of pending roll candidates.

use crate::inline::acl::{normalize_dns_name, PeerAcl};
use crate::inline::dnsmsg::{
    build_error, parse_message, Question, OPCODE_QUERY, QTYPE_AXFR, RCODE_REFUSED, RCODE_SERVFAIL,
};
use crate::inline::observe::{emit_lifecycle, WideEvent};
use crate::inline::serve::{lock_state, lock_zone, ServeState};
use crate::inline::tls::{peer_identity_from_certs, PeerTlsIdentity, TlsServerState};
use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Accept TCP (or TLS) AXFR for zones with a pending roll candidate until `running` clears.
///
/// When `tls` is `Some`, connections are wrapped with the same [`TlsServerState`] as XoT
/// (including client CA / `client_auth`). If `tls_names` is non-empty, the peer must present
/// a matching verified client identity (SAN DNS / CN).
pub fn serve_review_tcp(
    listen: &str,
    allow: PeerAcl,
    tls: Option<TlsServerState>,
    tls_names: Vec<String>,
    state: Arc<Mutex<ServeState>>,
    running: Arc<AtomicBool>,
    max_connections: usize,
) -> Result<()> {
    let listener = TcpListener::bind(listen).with_context(|| format!("bind review {listen}"))?;
    listener
        .set_nonblocking(true)
        .context("review listener nonblocking")?;
    let bound = listener
        .local_addr()
        .context("review listener local_addr")?
        .to_string();
    emit_lifecycle(
        "daemon.review_listen",
        &[
            ("listen", serde_json::json!(bound)),
            ("tls", serde_json::json!(tls.is_some())),
        ],
    );
    let conn_count = Arc::new(AtomicUsize::new(0));
    while running.load(Ordering::Relaxed) {
        let (stream, peer) = match listener.accept() {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if let Err(e) = stream.set_nonblocking(false) {
            let mut ev = WideEvent::new("daemon.review_connection_error");
            ev.error(format!("set blocking: {e}"));
            drop(stream);
            continue;
        }
        if max_connections > 0 && conn_count.load(Ordering::Relaxed) >= max_connections {
            let mut ev = WideEvent::new("daemon.review_connection_refused");
            ev.warn("max_connections reached");
            drop(stream);
            continue;
        }
        conn_count.fetch_add(1, Ordering::Relaxed);
        let allow = allow.clone();
        let state = Arc::clone(&state);
        let tls = tls.clone();
        let tls_names = tls_names.clone();
        let counter = Arc::clone(&conn_count);
        thread::spawn(move || {
            let _guard = ReviewConnGuard(counter);
            if let Err(e) =
                handle_review_accept(stream, peer, &allow, tls.as_ref(), &tls_names, &state)
            {
                let mut ev = WideEvent::new("review.axfr_error");
                ev.set_str("peer", peer.to_string());
                ev.error(format!("{e:#}"));
            }
        });
    }
    Ok(())
}

struct ReviewConnGuard(Arc<AtomicUsize>);

impl Drop for ReviewConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn handle_review_accept(
    stream: TcpStream,
    peer: SocketAddr,
    allow: &PeerAcl,
    tls: Option<&TlsServerState>,
    tls_names: &[String],
    state: &Arc<Mutex<ServeState>>,
) -> Result<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .context("set read timeout")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .context("set write timeout")?;

    if let Some(tls_state) = tls {
        let cfg = tls_state.current();
        let mut sock = stream;
        let mut conn = rustls::ServerConnection::new(cfg).context("TLS server connection")?;
        while conn.is_handshaking() {
            let (rd, wr) = conn.complete_io(&mut sock).context("TLS handshake")?;
            if rd == 0 && wr == 0 {
                bail!("TLS handshake stalled");
            }
        }
        let tls_id = conn
            .peer_certificates()
            .and_then(|certs| peer_identity_from_certs(certs).ok());
        let path = crate::inline::xfr_session::PathProbe::from_tcp(&sock);
        let mut tls_stream = rustls::StreamOwned::new(conn, sock);
        handle_review_stream(
            &mut tls_stream,
            peer,
            allow,
            tls_id.as_ref(),
            tls_names,
            state,
            path,
        )
    } else {
        // Plaintext: name allowlist cannot be satisfied without a client cert.
        if !tls_names.is_empty() {
            return Ok(());
        }
        let path = crate::inline::xfr_session::PathProbe::from_tcp(&stream);
        let mut stream = stream;
        handle_review_stream(&mut stream, peer, allow, None, tls_names, state, path)
    }
}

fn tls_names_allowed(tls: Option<&PeerTlsIdentity>, required: &[String]) -> bool {
    if required.is_empty() {
        return true;
    }
    let Some(id) = tls else {
        return false;
    };
    let peer_names = id.match_names();
    required.iter().any(|want| {
        let wn = normalize_dns_name(want);
        peer_names.iter().any(|p| normalize_dns_name(p) == wn)
    })
}

fn handle_review_stream(
    stream: &mut (impl Read + Write),
    peer: SocketAddr,
    allow: &PeerAcl,
    tls: Option<&PeerTlsIdentity>,
    tls_names: &[String],
    state: &Arc<Mutex<ServeState>>,
    path: Option<crate::inline::xfr_session::PathProbe>,
) -> Result<()> {
    if !allow.allows(peer.ip()) {
        return Ok(());
    }
    if !tls_names_allowed(tls, tls_names) {
        let mut ev = WideEvent::new("review.axfr");
        ev.set_str("peer", peer.to_string());
        if let Some(id) = tls {
            ev.set_str("tls_id", id.display());
        }
        ev.set_str("acl", "review_tls_deny");
        return Ok(());
    }

    let buf = read_tcp_msg(stream)?;
    let parsed = parse_message(&buf)?;
    let q = parsed
        .questions
        .first()
        .cloned()
        .unwrap_or_else(|| Question {
            name: ".".into(),
            qtype: QTYPE_AXFR,
            qclass: 1,
        });

    let mut ev = WideEvent::new("review.axfr");
    ev.set_str("peer", peer.to_string());
    if let Some(id) = tls {
        ev.set_str("tls_id", id.display());
    }
    ev.set_str("qname", &q.name);

    if parsed.opcode != OPCODE_QUERY || q.qtype != QTYPE_AXFR {
        write_tcp_msg(
            stream,
            &build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?,
        )?;
        ev.set_str("rcode", "REFUSED");
        return Ok(());
    }

    let (snap, apex) = {
        let st = lock_state(state);
        let Some(arc) = st.zone_for_qname(&q.name) else {
            write_tcp_msg(
                stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?,
            )?;
            ev.set_str("rcode", "REFUSED");
            return Ok(());
        };
        drop(st);
        let rt = lock_zone(&arc);
        let Some(cand) = rt.pending_candidate.as_ref() else {
            write_tcp_msg(
                stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?,
            )?;
            ev.set_str("rcode", "REFUSED");
            return Ok(());
        };
        match cand.axfr_snapshot() {
            Ok(s) => (s, rt.apex().to_string()),
            Err(e) => {
                let _ = write_tcp_msg(
                    stream,
                    &build_error(parsed.id, OPCODE_QUERY, RCODE_SERVFAIL, Some(&q))?,
                );
                return Err(e);
            }
        }
    };

    let (axfr_inflight, memory_limit) = {
        let st = lock_state(state);
        (Arc::clone(&st.axfr_inflight), st.memory_limit)
    };
    if memory_limit.is_some() {
        if axfr_inflight
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            write_tcp_msg(
                stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_SERVFAIL, Some(&q))?,
            )?;
            ev.set_str("rcode", "SERVFAIL");
            return Ok(());
        }
    } else {
        axfr_inflight.fetch_add(1, Ordering::Relaxed);
    }

    let handle =
        crate::inline::serve::xfr_registry(state).start(crate::inline::xfr_session::StartXfr {
            direction: crate::inline::xfr_session::XfrDirection::Out,
            zone: apex,
            kind: crate::inline::xfr_session::XfrKind::Axfr,
            source: Some("review".into()),
            catalog: None,
            peer: Some(peer.to_string()),
            transport: if tls.is_some() {
                crate::inline::xfr_session::XfrTransport::Xot
            } else {
                crate::inline::xfr_session::XfrTransport::Tcp
            },
            tsig_key: None,
            tls_id: tls.map(|t| t.display()),
            serial_from: None,
            serial_to: None,
            path,
        });
    handle.set_phase(crate::inline::xfr_session::XfrPhase::Streaming);
    let emit = snap.emit_tracked(
        parsed.id,
        &q,
        &mut |msg| {
            if handle.is_cancelled() {
                anyhow::bail!("cancelled by operator");
            }
            write_tcp_msg(stream, &msg)?;
            handle.add_progress(0, msg.len() as u64, 1, None);
            Ok(())
        },
        Some(&handle),
    );
    axfr_inflight.fetch_sub(1, Ordering::SeqCst);
    match emit {
        Ok(()) => handle.finish("ok", None),
        Err(e) => {
            if handle.is_cancelled() {
                handle.finish("cancelled", Some("cancelled by operator".into()));
            } else {
                handle.finish("error", Some(format!("{e:#}")));
            }
            return Err(e);
        }
    }
    ev.set_str("rcode", "NOERROR");
    Ok(())
}

fn read_tcp_msg(stream: &mut impl Read) -> Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).context("read len")?;
    let len = u16::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).context("read body")?;
    Ok(buf)
}

fn write_tcp_msg(stream: &mut impl Write, msg: &[u8]) -> Result<()> {
    if msg.len() > u16::MAX as usize {
        anyhow::bail!("DNS message too large for TCP framing");
    }
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::client::{axfr_pull_opts, ConnectOpts};
    use crate::inline::tls::{ClientAuthMode, ClientTlsOpts, ServerTlsOpts, TlsMaterial};
    use crate::inline::tsig::TsigKeyStore;
    use rcgen::{BasicConstraints, DistinguishedName, DnType, IsCa, Issuer, KeyUsagePurpose};

    fn mtls_pki(
        tmp: &std::path::Path,
    ) -> (
        TlsMaterial,
        std::path::PathBuf,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "review-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_path = tmp.join("ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        let issuer = Issuer::new(ca_params, &ca_key);

        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut server_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        server_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        server_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
        let cert_path = tmp.join("server-cert.pem");
        let key_path = tmp.join("server-key.pem");
        std::fs::write(&cert_path, server_cert.pem()).unwrap();
        std::fs::write(&key_path, server_key.serialize_pem()).unwrap();

        let client_key = rcgen::KeyPair::generate().unwrap();
        let mut client_params =
            rcgen::CertificateParams::new(vec!["auditor.example.net".into()]).unwrap();
        client_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        client_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();
        let client_cert_path = tmp.join("client-cert.pem");
        let client_key_path = tmp.join("client-key.pem");
        std::fs::write(&client_cert_path, client_cert.pem()).unwrap();
        std::fs::write(&client_key_path, client_key.serialize_pem()).unwrap();

        (
            TlsMaterial::Separate {
                cert_file: cert_path,
                key_file: key_path,
            },
            ca_path,
            client_cert_path,
            client_key_path,
        )
    }

    #[test]
    fn tls_names_gate() {
        let id = PeerTlsIdentity {
            dns_names: vec!["auditor.example.net.".into()],
            cn: None,
        };
        assert!(tls_names_allowed(
            Some(&id),
            &["auditor.example.net.".into()]
        ));
        assert!(!tls_names_allowed(
            Some(&id),
            &["other.example.net.".into()]
        ));
        assert!(!tls_names_allowed(None, &["auditor.example.net.".into()]));
        assert!(tls_names_allowed(None, &[]));
    }

    #[test]
    fn review_mtls_names_allow_and_deny() {
        let tmp = tempfile::tempdir().unwrap();
        let (material, ca_path, client_cert, client_key) = mtls_pki(tmp.path());
        let opts = ServerTlsOpts {
            client_auth: ClientAuthMode::Optional,
            client_ca_file: Some(ca_path.clone()),
        };
        let tls_state = TlsServerState::load(material, opts).unwrap();
        let state = Arc::new(Mutex::new(ServeState::empty(TsigKeyStore::new())));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st = Arc::clone(&state);
        let tls = tls_state.clone();
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((stream, peer)) = listener.accept() {
                    let allow = PeerAcl::Any;
                    let names = vec!["auditor.example.net.".into()];
                    let st = Arc::clone(&st);
                    let tls = tls.clone();
                    thread::spawn(move || {
                        let _ = handle_review_accept(stream, peer, &allow, Some(&tls), &names, &st);
                    });
                }
            }
        });
        thread::sleep(Duration::from_millis(50));
        let host = format!("127.0.0.1:{}", addr.port());

        // Matching client cert → past ACL; no candidate → AXFR error (REFUSED).
        let with_cert = axfr_pull_opts(
            &host,
            "example.com.",
            None,
            &ConnectOpts {
                tls: true,
                tls_opts: ClientTlsOpts {
                    server_name: Some("localhost".into()),
                    ca_file: Some(ca_path.clone()),
                    client_cert_file: Some(client_cert),
                    client_key_file: Some(client_key),
                    ..Default::default()
                },
            },
        );
        assert!(with_cert.is_err());

        // No client cert with names required → ACL deny (no DNS reply).
        let denied = axfr_pull_opts(
            &host,
            "example.com.",
            None,
            &ConnectOpts {
                tls: true,
                tls_opts: ClientTlsOpts {
                    server_name: Some("localhost".into()),
                    ca_file: Some(ca_path),
                    ..Default::default()
                },
            },
        );
        assert!(denied.is_err());
    }
}
