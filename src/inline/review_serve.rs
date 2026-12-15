//! TCP-only review listener: AXFR of pending roll candidates (Cascade-style).

use crate::inline::acl::PeerAcl;
use crate::inline::dnsmsg::{
    build_error, parse_message, Question, OPCODE_QUERY, QTYPE_AXFR, RCODE_REFUSED, RCODE_SERVFAIL,
};
use crate::inline::observe::{emit_lifecycle, WideEvent};
use crate::inline::serve::{lock_state, lock_zone, ServeState};
use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Accept TCP AXFR for zones with a pending roll candidate until `running` clears.
pub fn serve_review_tcp(
    listen: &str,
    allow: PeerAcl,
    state: Arc<Mutex<ServeState>>,
    running: Arc<AtomicBool>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).with_context(|| format!("bind review {listen}"))?;
    listener
        .set_nonblocking(true)
        .context("review listener nonblocking")?;
    emit_lifecycle(
        "daemon.review_listen",
        &[("listen", serde_json::json!(listen))],
    );
    while running.load(Ordering::Relaxed) {
        let (stream, peer) = match listener.accept() {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let allow = allow.clone();
        let state = Arc::clone(&state);
        thread::spawn(move || {
            if let Err(e) = handle_review_conn(stream, peer, &allow, &state) {
                let mut ev = WideEvent::new("review.axfr_error");
                ev.set_str("peer", &peer.to_string());
                ev.error(format!("{e:#}"));
            }
        });
    }
    Ok(())
}

fn read_tcp_msg(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).context("read len")?;
    let len = u16::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).context("read body")?;
    Ok(buf)
}

fn write_tcp_msg(stream: &mut TcpStream, msg: &[u8]) -> Result<()> {
    if msg.len() > u16::MAX as usize {
        anyhow::bail!("DNS message too large for TCP framing");
    }
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()?;
    Ok(())
}

fn handle_review_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    allow: &PeerAcl,
    state: &Arc<Mutex<ServeState>>,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    if !allow.allows(peer.ip()) {
        return Ok(());
    }
    let buf = read_tcp_msg(&mut stream)?;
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
    if parsed.opcode != OPCODE_QUERY || q.qtype != QTYPE_AXFR {
        write_tcp_msg(
            &mut stream,
            &build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?,
        )?;
        return Ok(());
    }

    let snap = {
        let st = lock_state(state);
        let Some(arc) = st.zone_for_qname(&q.name) else {
            write_tcp_msg(
                &mut stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?,
            )?;
            return Ok(());
        };
        drop(st);
        let rt = lock_zone(&arc);
        let Some(cand) = rt.pending_candidate.as_ref() else {
            write_tcp_msg(
                &mut stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(&q))?,
            )?;
            return Ok(());
        };
        match cand.axfr_snapshot() {
            Ok(s) => s,
            Err(e) => {
                let _ = write_tcp_msg(
                    &mut stream,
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
                &mut stream,
                &build_error(parsed.id, OPCODE_QUERY, RCODE_SERVFAIL, Some(&q))?,
            )?;
            return Ok(());
        }
    } else {
        axfr_inflight.fetch_add(1, Ordering::Relaxed);
    }

    let emit = snap.emit(parsed.id, &q, &mut |msg| write_tcp_msg(&mut stream, &msg));
    axfr_inflight.fetch_sub(1, Ordering::SeqCst);
    emit?;
    Ok(())
}
