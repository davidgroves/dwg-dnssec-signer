//! Listen for RFC 9859 NOTIFY(CDS) / NOTIFY(CSYNC) and nudge poll loops.
//!
//! Receipt only advances timing; CDS/CSYNC verification still runs via the
//! existing poll planners.

use crate::inline::dnsmsg::{
    build_response, parse_message, Question, OPCODE_NOTIFY, RCODE_NOERROR, RCODE_REFUSED,
};
use crate::rr::types::{T_CDS, T_CSYNC};
use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Why a poll loop should run immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsyncNudge {
    Cds,
    Csync,
}

/// Fan-out handle: listener sends; poll threads receive.
#[derive(Clone)]
pub struct DsyncNudgeBus {
    cds_tx: Sender<()>,
    csync_tx: Sender<()>,
}

pub struct DsyncNudgeRx {
    pub cds: Receiver<()>,
    pub csync: Receiver<()>,
}

impl DsyncNudgeBus {
    pub fn new() -> (Self, DsyncNudgeRx) {
        let (cds_tx, cds_rx) = mpsc::channel();
        let (csync_tx, csync_rx) = mpsc::channel();
        (
            Self { cds_tx, csync_tx },
            DsyncNudgeRx {
                cds: cds_rx,
                csync: csync_rx,
            },
        )
    }

    fn nudge(&self, kind: DsyncNudge) {
        let _ = match kind {
            DsyncNudge::Cds => self.cds_tx.send(()),
            DsyncNudge::Csync => self.csync_tx.send(()),
        };
    }
}

/// Drain pending nudges; returns true if at least one was waiting.
pub fn take_nudge(rx: &Receiver<()>) -> bool {
    let mut any = false;
    loop {
        match rx.try_recv() {
            Ok(()) => any = true,
            Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
        }
    }
    any
}

/// Sleep up to `interval`, waking early when a nudge arrives.
pub fn wait_interval_or_nudge(rx: &Receiver<()>, interval: Duration, stop: &AtomicBool) {
    let deadline = std::time::Instant::now() + interval;
    while std::time::Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
        if take_nudge(rx) {
            return;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let slice = remaining.min(Duration::from_millis(100));
        if slice.is_zero() {
            break;
        }
        thread::sleep(slice);
    }
    let _ = take_nudge(rx);
}

/// Bind UDP+TCP on `listen` and acknowledge NOTIFY(CDS|CSYNC) for `child`.
pub fn spawn_dsync_listener(
    listen: SocketAddr,
    child: String,
    bus: DsyncNudgeBus,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let child = normalize(&child);
    let udp = UdpSocket::bind(listen).with_context(|| format!("bind DSYNC UDP {listen}"))?;
    udp.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let tcp = TcpListener::bind(listen).with_context(|| format!("bind DSYNC TCP {listen}"))?;
    tcp.set_nonblocking(true).ok();

    let bus_u = bus.clone();
    let child_u = child.clone();
    let stop_u = Arc::clone(&stop);
    thread::Builder::new()
        .name("parent-agent-dsync-udp".into())
        .spawn(move || udp_loop(udp, child_u, bus_u, stop_u))
        .context("spawn dsync udp")?;

    let bus_t = bus;
    let stop_t = stop;
    thread::Builder::new()
        .name("parent-agent-dsync-tcp".into())
        .spawn(move || tcp_loop(tcp, child, bus_t, stop_t))
        .context("spawn dsync tcp")?;

    eprintln!("[parent-agent] DSYNC NOTIFY listen on {listen}");
    Ok(())
}

fn udp_loop(sock: UdpSocket, child: String, bus: DsyncNudgeBus, stop: Arc<AtomicBool>) {
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                if let Some((reply, nudge)) = handle_notify_bytes(&buf[..n], &child) {
                    let _ = sock.send_to(&reply, peer);
                    if let Some(kind) = nudge {
                        bus.nudge(kind);
                        eprintln!(
                            "[parent-agent] DSYNC NOTIFY({kind:?}) from {peer} for {child}"
                        );
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => {
                eprintln!("[parent-agent] dsync udp: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn tcp_loop(listener: TcpListener, child: String, bus: DsyncNudgeBus, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .ok();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .ok();
                let mut lenb = [0u8; 2];
                if stream.read_exact(&mut lenb).is_err() {
                    continue;
                }
                let n = u16::from_be_bytes(lenb) as usize;
                let mut body = vec![0u8; n];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                if let Some((reply, nudge)) = handle_notify_bytes(&body, &child) {
                    let _ = stream.write_all(&(reply.len() as u16).to_be_bytes());
                    let _ = stream.write_all(&reply);
                    if let Some(kind) = nudge {
                        bus.nudge(kind);
                        eprintln!(
                            "[parent-agent] DSYNC NOTIFY({kind:?}) TCP from {peer} for {child}"
                        );
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                eprintln!("[parent-agent] dsync tcp accept: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Returns `(reply, Optional nudge)`. Always ACKs CDS/CSYNC NOTIFY for the
/// configured child; foreign names get REFUSED with no nudge.
fn handle_notify_bytes(buf: &[u8], child: &str) -> Option<(Vec<u8>, Option<DsyncNudge>)> {
    let parsed = parse_message(buf).ok()?;
    if parsed.opcode != OPCODE_NOTIFY {
        return None;
    }
    let q = parsed.questions.first()?;
    let kind = match q.qtype {
        T_CDS => DsyncNudge::Cds,
        T_CSYNC => DsyncNudge::Csync,
        _ => return None,
    };
    let qname = normalize(&q.name);
    let accepted = qname == child;
    let rcode = if accepted {
        RCODE_NOERROR
    } else {
        RCODE_REFUSED
    };
    let question = Question {
        name: q.name.clone(),
        qtype: q.qtype,
        qclass: q.qclass,
    };
    let reply = build_response(parsed.id, OPCODE_NOTIFY, rcode, Some(&question), &[]).ok()?;
    Some((reply, accepted.then_some(kind)))
}

fn normalize(name: &str) -> String {
    let mut n = name.to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::notify::{send_generalized_notify, NotifySendOpts, NotifyTransport};
    use std::time::Duration;

    #[test]
    fn udp_notify_cds_nudges() {
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let (bus, rx) = DsyncNudgeBus::new();
        let stop = Arc::new(AtomicBool::new(false));
        spawn_dsync_listener(addr, "child.example.".into(), bus, Arc::clone(&stop)).unwrap();
        thread::sleep(Duration::from_millis(50));

        send_generalized_notify(
            "child.example.",
            T_CDS,
            &[],
            &[addr],
            None,
            &NotifySendOpts {
                transport: NotifyTransport::Udp,
                wait_ack: true,
                tls: None,
            },
        )
        .unwrap();

        thread::sleep(Duration::from_millis(100));
        assert!(take_nudge(&rx.cds));
        stop.store(true, Ordering::Relaxed);
    }
}
