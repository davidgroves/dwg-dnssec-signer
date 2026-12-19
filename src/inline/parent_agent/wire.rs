//! Minimal TCP DNS exchange for the parent agent.

use anyhow::{ensure, Context, Result};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// One request / one response over TCP (RFC 1035 §4.2.2 length framing).
pub fn tcp_exchange(addr: &str, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    ensure!(req.len() <= u16::MAX as usize, "message too large");
    let mut s = crate::inline::dns_target::connect_tcp(addr, timeout.min(Duration::from_secs(10)))
        .with_context(|| format!("connect {addr}"))?;
    tcp_exchange_stream(&mut s, req, timeout)
}

/// Exchange with an already-resolved address.
pub fn tcp_exchange_addr(addr: SocketAddr, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    ensure!(req.len() <= u16::MAX as usize, "message too large");
    let mut s = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(10)))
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
