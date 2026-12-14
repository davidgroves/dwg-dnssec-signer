//! Signer-side parent DS observer (query parent for DS at the child name).

use crate::crypto::ds::{compute_ds, DigestType};
use crate::crypto::keyfile::load_key_pair;
use crate::crypto::rollover::{load_roll_state, AckKind};
use crate::inline::dnsmsg::{
    parse_message, CLASS_IN, OPCODE_QUERY, QTYPE_SOA, RCODE_NOERROR,
};
use crate::inline::tsig::{TsigKey, TsigKeyStore};
use crate::rr::types;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

/// Per-zone parent DS observation config (`[zones.parent_ds]`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ParentDsConfig {
    /// Parent authoritative addresses (`host:port`).
    #[serde(default)]
    pub servers: Vec<String>,
    /// Optional TSIG key name from `[[tsig.keys]]`.
    #[serde(default)]
    pub tsig: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// When true, control `ack` is rejected unless parent DS evidence matches.
    #[serde(default)]
    pub require_parent_evidence: bool,
}

fn default_timeout_ms() -> u64 {
    5_000
}

impl ParentDsConfig {
    /// Resolve `self.tsig` against the daemon key store. Missing names fail closed.
    pub fn resolve_tsig(&self, store: &TsigKeyStore) -> Result<Option<TsigKey>> {
        let Some(name) = self.tsig.as_deref() else {
            return Ok(None);
        };
        store
            .get(name)
            .cloned()
            .map(Some)
            .with_context(|| format!("parent_ds.tsig references unknown key {name}"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObservedDs {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest_hex: String,
}

/// Query parent servers for DS at `child` and return decoded records.
pub fn query_parent_ds(
    cfg: &ParentDsConfig,
    child: &str,
    tsig: Option<&TsigKey>,
) -> Result<Vec<ObservedDs>> {
    if cfg.servers.is_empty() {
        bail!("parent_ds.servers is empty");
    }
    let mut last_err = None;
    for server in &cfg.servers {
        match query_one(server, child, Duration::from_millis(cfg.timeout_ms), tsig) {
            Ok(v) => return Ok(v),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no parent_ds servers")))
}

fn query_one(
    server: &str,
    child: &str,
    timeout: Duration,
    tsig: Option<&TsigKey>,
) -> Result<Vec<ObservedDs>> {
    let addr: SocketAddr = server
        .to_socket_addrs()
        .with_context(|| format!("resolving {server}"))?
        .next()
        .with_context(|| format!("no address for {server}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("connect {server}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let qname = normalize_owner(child);
    let msg = build_ds_query(&qname)?;
    let (wire, mac) = match tsig {
        Some(k) => crate::inline::tsig::sign_request(msg, k)?,
        None => (msg, Vec::new()),
    };
    let len = (wire.len() as u16).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(&wire)?;

    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    let n = u16::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    let buf = match tsig {
        Some(k) => crate::inline::tsig::verify_response(&buf, k, &mac, false)?.0,
        None => buf,
    };
    parse_ds_answers(&buf)
}

fn normalize_owner(name: &str) -> String {
    let mut n = name.to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

fn build_ds_query(qname: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes()); // id
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    write_name(&mut out, qname)?;
    out.extend_from_slice(&types::T_DS.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    let _ = (OPCODE_QUERY, QTYPE_SOA, RCODE_NOERROR);
    Ok(out)
}

fn write_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    let n = name.trim_end_matches('.');
    if n.is_empty() {
        out.push(0);
        return Ok(());
    }
    for label in n.split('.') {
        let b = label.as_bytes();
        if b.len() > 63 {
            bail!("label too long");
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    Ok(())
}

fn parse_ds_answers(msg: &[u8]) -> Result<Vec<ObservedDs>> {
    let parsed = parse_message(msg).context("parsing DS response")?;
    let rcode = (parsed.flags & 0x0f) as u8;
    if rcode != RCODE_NOERROR {
        bail!("parent DS query rcode {rcode}");
    }
    let mut out = Vec::new();
    // Only the answer section: authority/additional DS are not the child DS RRset.
    for rr in &parsed.answers {
        if rr.rtype != types::T_DS {
            continue;
        }
        if rr.rdata.len() < 4 {
            continue;
        }
        let key_tag = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
        let algorithm = rr.rdata[2];
        let digest_type = rr.rdata[3];
        let digest_hex = hex::encode(&rr.rdata[4..]);
        out.push(ObservedDs {
            key_tag,
            algorithm,
            digest_type,
            digest_hex,
        });
    }
    Ok(out)
}

/// Reject ack when configured evidence does not match expected parent DS set.
pub fn require_evidence_for_ack(
    child: &str,
    cfg: &ParentDsConfig,
    kind: AckKind,
    key_dir: &Path,
    tsig: Option<&TsigKey>,
) -> Result<()> {
    let state = load_roll_state(key_dir)?.context("no rollover state")?;
    let observed = query_parent_ds(cfg, child, tsig)?;
    match kind {
        AckKind::ParentDsSeen => {
            for base in &state.new_key_bases {
                let k = load_key_pair(base)?;
                if !k.signer.is_sep() {
                    continue;
                }
                let ds = compute_ds(&k, DigestType::Sha256)?;
                let dig = hex::encode(&ds.digest);
                if !observed.iter().any(|o| {
                    o.key_tag == ds.key_tag
                        && o.algorithm == ds.algorithm
                        && o.digest_type == ds.digest_type
                        && o.digest_hex.eq_ignore_ascii_case(&dig)
                }) {
                    bail!(
                        "parent_ds evidence missing new DS tag={} (require_parent_evidence)",
                        ds.key_tag
                    );
                }
            }
        }
        AckKind::ParentDsRemoveSeen => {
            for base in &state.old_key_bases {
                let k = load_key_pair(base)?;
                if !k.signer.is_sep() {
                    continue;
                }
                let ds = compute_ds(&k, DigestType::Sha256)?;
                let dig = hex::encode(&ds.digest);
                if observed.iter().any(|o| {
                    o.key_tag == ds.key_tag
                        && o.algorithm == ds.algorithm
                        && o.digest_type == ds.digest_type
                        && o.digest_hex.eq_ignore_ascii_case(&dig)
                }) {
                    bail!(
                        "parent_ds evidence still has old DS tag={} (require_parent_evidence)",
                        ds.key_tag
                    );
                }
            }
        }
        AckKind::TrustAnchorSeen => {}
    }
    Ok(())
}
