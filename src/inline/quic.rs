//! Inbound DNS-over-QUIC / XoQ (RFC 9250): framed AXFR/IXFR/NOTIFY on QUIC streams.

use anyhow::{Context, Result};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, Incoming, ServerConfig as QuinnServerConfig};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::inline::observe::WideEvent;
use crate::inline::serve::{handle_connection, ConnCtx, ServeState};
use crate::inline::tls::{
    build_quic_server_config, peer_identity_from_certs, PeerTlsIdentity, ServerTlsOpts, TlsMaterial,
};

/// Spawn a dedicated tokio runtime thread that accepts DoQ connections until `running` is clear.
pub fn spawn_quic_listener(
    listen: String,
    material: TlsMaterial,
    opts: ServerTlsOpts,
    state: Arc<Mutex<ServeState>>,
    running: Arc<AtomicBool>,
    conn_count: Arc<AtomicUsize>,
    idle: Duration,
    max_connections: usize,
) {
    thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("dwg-doq")
            .worker_threads(2)
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let mut ev = WideEvent::new("daemon.quic_stop");
                ev.error(format!("runtime: {e:#}"));
                return;
            }
        };
        if let Err(e) = rt.block_on(serve_quic_loop(
            &listen,
            material,
            opts,
            state,
            running,
            conn_count,
            idle,
            max_connections,
        )) {
            let mut ev = WideEvent::new("daemon.quic_stop");
            ev.error(format!("{e:#}"));
        }
    });
}

async fn serve_quic_loop(
    listen: &str,
    material: TlsMaterial,
    opts: ServerTlsOpts,
    state: Arc<Mutex<ServeState>>,
    running: Arc<AtomicBool>,
    conn_count: Arc<AtomicUsize>,
    idle: Duration,
    max_connections: usize,
) -> Result<()> {
    let addr: SocketAddr = listen
        .parse()
        .with_context(|| format!("parse daemon.quic.listen {listen}"))?;
    let endpoint = make_endpoint(addr, &material, &opts, idle)?;

    while running.load(Ordering::Relaxed) {
        let incoming = tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                continue;
            }
            i = endpoint.accept() => i,
        };
        let Some(incoming) = incoming else {
            break;
        };
        if max_connections > 0 && conn_count.load(Ordering::Relaxed) >= max_connections {
            let mut ev = WideEvent::new("daemon.quic_reject");
            ev.set_str("reason", "max_connections");
            continue;
        }
        let st = Arc::clone(&state);
        let counter = Arc::clone(&conn_count);
        let run = Arc::clone(&running);
        tokio::spawn(async move {
            if let Err(e) = handle_incoming(incoming, st, counter, run, idle).await {
                let mut ev = WideEvent::new("daemon.quic_conn_error");
                ev.error(format!("{e:#}"));
            }
        });
    }
    endpoint.close(0u32.into(), b"shutdown");
    Ok(())
}

fn make_endpoint(
    addr: SocketAddr,
    material: &TlsMaterial,
    opts: &ServerTlsOpts,
    idle: Duration,
) -> Result<Endpoint> {
    let rustls_cfg = build_quic_server_config(material, opts)?;
    let quic_crypto = QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| anyhow::anyhow!("quic server crypto: {e}"))?;
    let mut server = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));
    let transport = Arc::get_mut(&mut server.transport).expect("unique transport");
    transport.max_idle_timeout(Some(
        crate::tune::quic_idle(idle)
            .try_into()
            .unwrap_or_else(|_| Duration::from_secs(60).try_into().unwrap()),
    ));
    Endpoint::server(server, addr).context("bind DoQ endpoint")
}

async fn handle_incoming(
    incoming: Incoming,
    state: Arc<Mutex<ServeState>>,
    conn_count: Arc<AtomicUsize>,
    running: Arc<AtomicBool>,
    idle: Duration,
) -> Result<()> {
    let conn = incoming.await.context("quic handshake")?;
    let peer = conn.remote_address();
    let tls_id = peer_identity_from_quic(&conn);
    conn_count.fetch_add(1, Ordering::Relaxed);
    if let Some(m) = crate::inline::observe::metrics() {
        m.set_connections(conn_count.load(Ordering::Relaxed) as i64);
    }
    let _guard = ConnCountGuard(conn_count);

    while running.load(Ordering::Relaxed) {
        let stream = match tokio::time::timeout(idle, conn.accept_bi()).await {
            Ok(Ok(s)) => s,
            Ok(Err(_)) => break,
            Err(_) => {
                if conn.close_reason().is_some() {
                    break;
                }
                continue;
            }
        };
        let (send, recv) = stream;
        let st = Arc::clone(&state);
        let ctx = ConnCtx {
            peer: Some(peer),
            tls: tls_id.clone(),
            transport: crate::inline::xfr_session::XfrTransport::Doq,
            path: Some(crate::inline::xfr_session::PathProbe::Quic(conn.clone())),
            udp: false,
        };
        let handle = tokio::runtime::Handle::current();
        let join = tokio::task::spawn_blocking(move || {
            let mut stream = BlockingBiStream::new(send, recv, handle);
            handle_connection(&mut stream, ctx, st, idle)
        });
        match join.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let mut ev = WideEvent::new("daemon.quic_stream_error");
                ev.error(format!("{e:#}"));
            }
            Err(e) => {
                let mut ev = WideEvent::new("daemon.quic_stream_error");
                ev.error(format!("join: {e}"));
            }
        }
    }
    Ok(())
}

fn peer_identity_from_quic(conn: &quinn::Connection) -> Option<PeerTlsIdentity> {
    let any = conn.peer_identity()?;
    let certs = any.downcast_ref::<Vec<rustls::pki_types::CertificateDer<'static>>>()?;
    peer_identity_from_certs(certs).ok()
}

struct ConnCountGuard(Arc<AtomicUsize>);
impl Drop for ConnCountGuard {
    fn drop(&mut self) {
        let n = self.0.fetch_sub(1, Ordering::Relaxed).saturating_sub(1);
        if let Some(m) = crate::inline::observe::metrics() {
            m.set_connections(n as i64);
        }
    }
}

/// Sync Read/Write over a QUIC bi-stream via the owning tokio handle.
struct BlockingBiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    handle: tokio::runtime::Handle,
    buf: Vec<u8>,
    pos: usize,
}

impl BlockingBiStream {
    fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        handle: tokio::runtime::Handle,
    ) -> Self {
        Self {
            send,
            recv,
            handle,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn fill(&mut self) -> io::Result<()> {
        if self.pos < self.buf.len() {
            return Ok(());
        }
        self.buf.clear();
        self.pos = 0;
        let chunk = self.handle.block_on(async {
            self.recv
                .read_chunk(16 * 1024, true)
                .await
                .map_err(|e| io::Error::other(e.to_string()))
        })?;
        match chunk {
            Some(c) => {
                self.buf.extend_from_slice(&c.bytes);
                Ok(())
            }
            None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "quic eof")),
        }
    }
}

impl Read for BlockingBiStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        self.fill()?;
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

impl crate::inline::serve::SetIdleTimeout for BlockingBiStream {
    fn set_idle_timeout(&mut self, _idle: Duration) {}
}

impl Write for BlockingBiStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.handle.block_on(async {
            self.send
                .write_all(buf)
                .await
                .map_err(|e| io::Error::other(e.to_string()))
        })?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
