//! Listen for RFC 9859 NOTIFY(CDS) / NOTIFY(CSYNC) and nudge poll loops.
//!
//! Receipt only advances timing for the named child; CDS/CSYNC verification
//! still runs in the parental scheduler. An EDNS Report-Channel option
//! (RFC 9567) is recorded so later errors can be reported to that agent domain.

use super::report::{record_report_channel, ReportChannels};
use crate::inline::dnsmsg::{
    build_response, parse_message, parse_report_channel, Question, OPCODE_NOTIFY, RCODE_NOERROR,
    RCODE_REFUSED,
};
use crate::rr::types::{T_CDS, T_CSYNC};
use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Why a child should be polled immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DsyncNudge {
    Cds,
    Csync,
}

/// Bounded queue depth; when full, extra nudges are dropped (the child is
/// polled on its timer anyway).
pub const NUDGE_QUEUE: usize = 256;

/// Fan-out handle: listener sends `(child, kind)`; the scheduler receives.
#[derive(Clone)]
pub struct DsyncNudgeBus {
    tx: SyncSender<(String, DsyncNudge)>,
}

/// `(child apex, kind)`.
pub type ChildNudge = (String, DsyncNudge);

pub type DsyncNudgeRx = Receiver<ChildNudge>;

impl DsyncNudgeBus {
    pub fn new() -> (Self, DsyncNudgeRx) {
        let (tx, rx) = mpsc::sync_channel(NUDGE_QUEUE);
        (Self { tx }, rx)
    }

    pub fn nudge(&self, child: &str, kind: DsyncNudge) {
        let _ = self.tx.try_send((normalize(child), kind));
    }
}

/// Bind UDP+TCP on `listen` and acknowledge NOTIFY(CDS|CSYNC) for any
/// managed child.
pub fn spawn_dsync_listener(
    listen: SocketAddr,
    children: Vec<String>,
    bus: DsyncNudgeBus,
    reports: ReportChannels,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let child: Arc<BTreeSet<String>> = Arc::new(children.iter().map(|c| normalize(c)).collect());
    let udp = UdpSocket::bind(listen).with_context(|| format!("bind DSYNC UDP {listen}"))?;
    udp.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let tcp = TcpListener::bind(listen).with_context(|| format!("bind DSYNC TCP {listen}"))?;
    tcp.set_nonblocking(true).ok();

    let bus_u = bus.clone();
    let child_u = Arc::clone(&child);
    let reports_u = Arc::clone(&reports);
    let stop_u = Arc::clone(&stop);
    thread::Builder::new()
        .name("parent-agent-dsync-udp".into())
        .spawn(move || udp_loop(udp, child_u, bus_u, reports_u, stop_u))
        .context("spawn dsync udp")?;

    let bus_t = bus;
    let stop_t = stop;
    thread::Builder::new()
        .name("parent-agent-dsync-tcp".into())
        .spawn(move || tcp_loop(tcp, child, bus_t, reports, stop_t))
        .context("spawn dsync tcp")?;

    eprintln!("[parent-agent] DSYNC NOTIFY listen on {listen}");
    Ok(())
}

fn udp_loop(
    sock: UdpSocket,
    children: Arc<BTreeSet<String>>,
    bus: DsyncNudgeBus,
    reports: ReportChannels,
    stop: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; crate::tune::udp_recv_bytes()];
    while !stop.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, peer)) => {
                if let Some((reply, nudge)) = handle_notify_bytes(&buf[..n], &children, &reports) {
                    let _ = sock.send_to(&reply, peer);
                    if let Some((child, kind)) = nudge {
                        bus.nudge(&child, kind);
                        eprintln!("[parent-agent] DSYNC NOTIFY({kind:?}) from {peer} for {child}");
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                eprintln!("[parent-agent] dsync udp: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn tcp_loop(
    listener: TcpListener,
    children: Arc<BTreeSet<String>>,
    bus: DsyncNudgeBus,
    reports: ReportChannels,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                stream
                    .set_read_timeout(Some(crate::tune::parent_agent_dsync_timeout()))
                    .ok();
                stream
                    .set_write_timeout(Some(crate::tune::parent_agent_dsync_timeout()))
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
                if let Some((reply, nudge)) = handle_notify_bytes(&body, &children, &reports) {
                    let _ = stream.write_all(&(reply.len() as u16).to_be_bytes());
                    let _ = stream.write_all(&reply);
                    if let Some((child, kind)) = nudge {
                        bus.nudge(&child, kind);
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

/// Returns `(reply, Optional nudge)`. ACKs CDS/CSYNC NOTIFY for managed
/// children; foreign names get REFUSED with no nudge.
fn handle_notify_bytes(
    buf: &[u8],
    children: &BTreeSet<String>,
    reports: &ReportChannels,
) -> Option<(Vec<u8>, Option<ChildNudge>)> {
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
    let accepted = children.contains(&qname);
    super::metrics::metrics().record_dsync(
        match kind {
            DsyncNudge::Cds => "cds",
            DsyncNudge::Csync => "csync",
        },
        accepted,
    );
    if accepted {
        if let Some(agent) = parse_report_channel(&parsed) {
            record_report_channel(reports, &qname, &agent);
        }
    }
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
    Some((reply, accepted.then_some((qname, kind))))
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
    use crate::inline::parent_agent::report::new_report_channels;
    use std::time::Duration;

    #[test]
    fn udp_notify_cds_nudges() {
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let (bus, rx) = DsyncNudgeBus::new();
        let reports = new_report_channels();
        let stop = Arc::new(AtomicBool::new(false));
        spawn_dsync_listener(
            addr,
            vec!["other.example.".into(), "child.example.".into()],
            bus,
            Arc::clone(&reports),
            Arc::clone(&stop),
        )
        .unwrap();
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
                report_agent: Some("errors.ns.child.example.".into()),
                gss: false,
            },
        )
        .unwrap();

        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            rx.try_recv().unwrap(),
            ("child.example.".to_string(), DsyncNudge::Cds)
        );
        assert_eq!(
            reports
                .lock()
                .unwrap()
                .get("child.example.")
                .map(String::as_str),
            Some("errors.ns.child.example.")
        );
        stop.store(true, Ordering::Relaxed);
    }
}
