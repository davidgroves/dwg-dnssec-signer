//! Live DNSKEY evidence for rollover publish phases.
//!
//! When `require_dnskey_evidence` (default true), Prepublish / DoubleSign /
//! ActivateNew advances wait until successor key tags appear in the DNSKEY
//! RRset at every configured (or discovered) nameserver — **in addition to**
//! the usual `ipublish` wall-clock timer.
//!
//! Anycast / delayed edges: observing one address does not prove every edge
//! has the new keyset. Prefer listing representative auth addresses in
//! `servers`, or accept that NS discovery is a best-effort sample.

use crate::crypto::keyfile::compute_key_tag;
use crate::crypto::rollover::{DnskeyEvidenceIssue, DnskeyEvidenceReport};
use crate::inline::dnsmsg::{parse_message, CLASS_IN, OPCODE_QUERY, RCODE_NOERROR, TYPE_OPT};
use crate::inline::tsig::{TsigKey, TsigKeyStore};
use crate::name::wire::from_wire_name;
use crate::rr::types;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Per-zone DNSKEY live observation (`[zones.dnskey_evidence]`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnskeyEvidenceConfig {
    /// Authoritative addresses (`host:port`). Non-empty skips NS discovery.
    #[serde(default)]
    pub servers: Vec<String>,
    /// Optional TSIG key name from `[[tsig.keys]]`.
    #[serde(default)]
    pub tsig: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// When true, advance past DNSKEY-publish phases requires live evidence.
    #[serde(default = "default_true")]
    pub require_dnskey_evidence: bool,
    /// Addresses used to discover the zone's NS / glue when `servers` is empty.
    #[serde(default)]
    pub bootstrap: Vec<String>,
    /// When true, reject DNSKEY answers without the AA bit (default false).
    #[serde(default)]
    pub require_aa: bool,
}

fn default_timeout_ms() -> u64 {
    5_000
}

fn default_true() -> bool {
    true
}

impl Default for DnskeyEvidenceConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            tsig: None,
            timeout_ms: default_timeout_ms(),
            require_dnskey_evidence: true,
            bootstrap: Vec::new(),
            require_aa: false,
        }
    }
}

impl DnskeyEvidenceConfig {
    pub fn resolve_tsig(&self, store: &TsigKeyStore) -> Result<Option<TsigKey>> {
        let Some(name) = self.tsig.as_deref() else {
            return Ok(None);
        };
        store
            .get(name)
            .cloned()
            .map(Some)
            .with_context(|| format!("dnskey_evidence.tsig {name} not found in [[tsig.keys]]"))
    }
}

#[derive(Clone, Debug)]
struct EvidenceTarget {
    nameserver: Option<String>,
    server: String,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Whether this roll phase publishes successor DNSKEYs that should be observed.
pub fn phase_needs_dnskey_evidence(phase: &str) -> bool {
    matches!(phase, "prepublish" | "double_sign" | "activate_new")
}

/// Gate a rollover advance: when required for this phase, live DNSKEY must match.
pub fn require_for_advance(
    cfg: &DnskeyEvidenceConfig,
    apex: &str,
    phase: &str,
    expected_tags: &[u16],
    tsig: Option<&TsigKey>,
) -> Result<()> {
    if !cfg.require_dnskey_evidence || !phase_needs_dnskey_evidence(phase) {
        return Ok(());
    }
    let report = evaluate_dnskey_evidence(cfg, apex, expected_tags, tsig);
    if report.content_ok {
        Ok(())
    } else {
        bail!("{}", report.display_message())
    }
}

/// Probe DNSKEY at configured/discovered auth servers for `expected_tags`.
pub fn evaluate_dnskey_evidence(
    cfg: &DnskeyEvidenceConfig,
    apex: &str,
    expected_tags: &[u16],
    tsig: Option<&TsigKey>,
) -> DnskeyEvidenceReport {
    let now = now_unix();
    if expected_tags.is_empty() {
        return DnskeyEvidenceReport::passed(now);
    }
    if cfg.servers.is_empty() && cfg.bootstrap.is_empty() {
        return DnskeyEvidenceReport::failed(
            now,
            vec![DnskeyEvidenceIssue {
                nameserver: None,
                server: "(config)".into(),
                reason: "configure [zones.dnskey_evidence] servers or bootstrap".into(),
            }],
        );
    }

    let targets = match evidence_targets(cfg, apex, tsig) {
        Ok(t) if !t.is_empty() => t,
        Ok(_) => {
            return DnskeyEvidenceReport::failed(
                now,
                vec![DnskeyEvidenceIssue {
                    nameserver: None,
                    server: "(discovery)".into(),
                    reason: "no nameservers found".into(),
                }],
            );
        }
        Err(e) => {
            return DnskeyEvidenceReport::failed(
                now,
                vec![DnskeyEvidenceIssue {
                    nameserver: None,
                    server: "(discovery)".into(),
                    reason: format!("could not discover zone NS ({e:#})"),
                }],
            );
        }
    };

    let timeout = Duration::from_millis(cfg.timeout_ms);
    let mut issues = Vec::new();
    let mut details = Vec::new();
    let want: BTreeSet<u16> = expected_tags.iter().copied().collect();

    for t in &targets {
        match query_dnskey_tags_at(&t.server, apex, timeout, tsig, cfg.require_aa) {
            Ok(seen) => {
                let missing: Vec<u16> = want.difference(&seen).copied().collect();
                if !missing.is_empty() {
                    issues.push(DnskeyEvidenceIssue {
                        nameserver: t.nameserver.clone(),
                        server: t.server.clone(),
                        reason: format!(
                            "missing DNSKEY tag(s) {}",
                            missing
                                .iter()
                                .map(|t| t.to_string())
                                .collect::<Vec<_>>()
                                .join(",")
                        ),
                    });
                } else {
                    let who = match &t.nameserver {
                        Some(ns) if !ns.is_empty() => ns.as_str(),
                        _ => t.server.as_str(),
                    };
                    for tag in &want {
                        details.push(format!("DNSKEY {tag} found on nameserver {who}."));
                    }
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                let reason = if msg.contains("missing AA") {
                    "answer missing AA".to_string()
                } else {
                    format!("unreachable ({e})")
                };
                issues.push(DnskeyEvidenceIssue {
                    nameserver: t.nameserver.clone(),
                    server: t.server.clone(),
                    reason,
                });
            }
        }
    }

    if issues.is_empty() {
        DnskeyEvidenceReport::passed_with_details(now, details)
    } else {
        DnskeyEvidenceReport::failed(now, issues)
    }
}

fn evidence_targets(
    cfg: &DnskeyEvidenceConfig,
    apex: &str,
    tsig: Option<&TsigKey>,
) -> Result<Vec<EvidenceTarget>> {
    if !cfg.servers.is_empty() {
        let servers = crate::inline::dns_target::expand_specs_to_ip_strings(
            &cfg.servers,
            crate::inline::dns_target::DEFAULT_DNS_PORT,
        )?;
        return Ok(servers
            .into_iter()
            .map(|server| EvidenceTarget {
                nameserver: None,
                server,
            })
            .collect());
    }
    discover_zone_ns_targets(cfg, apex, tsig)
}

fn discover_zone_ns_targets(
    cfg: &DnskeyEvidenceConfig,
    apex: &str,
    tsig: Option<&TsigKey>,
) -> Result<Vec<EvidenceTarget>> {
    if cfg.bootstrap.is_empty() {
        bail!("dnskey_evidence.bootstrap is empty (needed when servers is empty)");
    }
    let qname = normalize_owner(apex);
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let mut last_err = None;
    for boot in &cfg.bootstrap {
        match discover_via_bootstrap(boot, &qname, timeout, tsig) {
            Ok(v) if !v.is_empty() => return Ok(v),
            Ok(_) => last_err = Some(anyhow::anyhow!("{boot}: empty NS set for {qname}")),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("dnskey_evidence NS discovery failed")))
}

fn discover_via_bootstrap(
    boot: &str,
    apex: &str,
    timeout: Duration,
    tsig: Option<&TsigKey>,
) -> Result<Vec<EvidenceTarget>> {
    let buf = tcp_query(boot, apex, types::T_NS, timeout, tsig, false)?;
    let parsed = parse_message(&buf).context("parsing NS response")?;
    let rcode = (parsed.flags & 0x0f) as u8;
    if rcode != RCODE_NOERROR {
        bail!("zone NS query rcode {rcode}");
    }
    let mut ns_names = Vec::new();
    for rr in parsed.answers.iter().chain(parsed.authority.iter()) {
        if rr.rtype != types::T_NS {
            continue;
        }
        if let Ok((name, _)) = from_wire_name(&rr.rdata) {
            ns_names.push(normalize_owner(&name));
        }
    }
    ns_names.sort();
    ns_names.dedup();
    if ns_names.is_empty() {
        bail!("no NS records for {apex}");
    }

    let mut out: Vec<EvidenceTarget> = Vec::new();
    let mut seen_addrs: BTreeSet<String> = BTreeSet::new();
    for ns in &ns_names {
        let mut addrs: BTreeSet<SocketAddr> = BTreeSet::new();
        for rr in &parsed.additional {
            if normalize_owner(&rr.owner) != *ns {
                continue;
            }
            if let Some(ip) = ip_from_addr_rr(rr.rtype, &rr.rdata) {
                addrs.insert(SocketAddr::new(ip, 53));
            }
        }
        if addrs.is_empty() {
            for &rtype in &[types::T_A, types::T_AAAA] {
                match tcp_query(boot, ns, rtype, timeout, tsig, false) {
                    Ok(abuf) => {
                        if let Ok(ap) = parse_message(&abuf) {
                            if (ap.flags & 0x0f) as u8 != RCODE_NOERROR {
                                continue;
                            }
                            for rr in &ap.answers {
                                if let Some(ip) = ip_from_addr_rr(rr.rtype, &rr.rdata) {
                                    addrs.insert(SocketAddr::new(ip, 53));
                                }
                            }
                        }
                    }
                    Err(_) => continue,
                }
            }
        }
        if addrs.is_empty() {
            let host_port = format!("{ns}:53");
            if let Ok(resolved) = crate::inline::dns_target::resolve_target(
                &host_port,
                crate::inline::dns_target::DEFAULT_DNS_PORT,
            ) {
                for a in resolved {
                    addrs.insert(a);
                }
            }
        }
        if addrs.is_empty() {
            bail!("no A/AAAA for zone NS {ns}");
        }
        for a in addrs {
            let server = match a {
                SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
                SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
            };
            if seen_addrs.insert(server.clone()) {
                out.push(EvidenceTarget {
                    nameserver: Some(ns.clone()),
                    server,
                });
            }
        }
    }
    Ok(out)
}

fn query_dnskey_tags_at(
    server: &str,
    apex: &str,
    timeout: Duration,
    tsig: Option<&TsigKey>,
    require_aa: bool,
) -> Result<BTreeSet<u16>> {
    let buf = tcp_query(server, apex, types::T_DNSKEY, timeout, tsig, false)?;
    parse_dnskey_tags(&buf, require_aa)
}

fn parse_dnskey_tags(buf: &[u8], require_aa: bool) -> Result<BTreeSet<u16>> {
    let parsed = parse_message(buf).context("parsing DNSKEY response")?;
    let aa = (parsed.flags & 0x0400) != 0;
    if require_aa && !aa {
        bail!("missing AA");
    }
    let rcode = (parsed.flags & 0x0f) as u8;
    if rcode != RCODE_NOERROR {
        bail!("DNSKEY query rcode {rcode}");
    }
    let mut tags = BTreeSet::new();
    for rr in &parsed.answers {
        if rr.rtype != types::T_DNSKEY {
            continue;
        }
        if let Some(tag) = key_tag_from_dnskey_rdata(&rr.rdata) {
            tags.insert(tag);
        }
    }
    Ok(tags)
}

fn key_tag_from_dnskey_rdata(rdata: &[u8]) -> Option<u16> {
    if rdata.len() < 4 {
        return None;
    }
    let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
    let protocol = rdata[2];
    let algorithm = rdata[3];
    Some(compute_key_tag(flags, protocol, algorithm, &rdata[4..]))
}

fn ip_from_addr_rr(rtype: u16, rdata: &[u8]) -> Option<IpAddr> {
    match rtype {
        types::T_A if rdata.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(
            rdata[0], rdata[1], rdata[2], rdata[3],
        ))),
        types::T_AAAA if rdata.len() == 16 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(rdata);
            Some(IpAddr::V6(Ipv6Addr::from(oct)))
        }
        _ => None,
    }
}

fn tcp_query(
    server: &str,
    qname: &str,
    qtype: u16,
    timeout: Duration,
    tsig: Option<&TsigKey>,
    dnssec_ok: bool,
) -> Result<Vec<u8>> {
    let mut stream = crate::inline::dns_target::connect_tcp(server, timeout)
        .with_context(|| format!("connect {server}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let name = normalize_owner(qname);
    let msg = build_query(&name, qtype, dnssec_ok)?;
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
    Ok(buf)
}

fn normalize_owner(name: &str) -> String {
    let mut n = name.to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

fn build_query(qname: &str, qtype: u16, dnssec_ok: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    let arcount: u16 = if dnssec_ok { 1 } else { 0 };
    out.extend_from_slice(&arcount.to_be_bytes());
    write_name(&mut out, qname)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    if dnssec_ok {
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&crate::inline::dnsmsg::edns_udp_payload().to_be_bytes());
        out.extend_from_slice(&0u8.to_be_bytes());
        out.extend_from_slice(&0u8.to_be_bytes());
        out.extend_from_slice(&0x8000u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }
    let _ = OPCODE_QUERY;
    Ok(out)
}

fn write_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    let n = normalize_owner(name);
    if n == "." {
        out.push(0);
        return Ok(());
    }
    for label in n.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            bail!("bad label in {name}");
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_tag_from_minimal_rdata() {
        // flags=256, protocol=3, alg=13, 32-byte fake pubkey
        let mut rdata = vec![0x01, 0x00, 3, 13];
        rdata.extend_from_slice(&[0u8; 32]);
        let tag = key_tag_from_dnskey_rdata(&rdata).unwrap();
        assert_eq!(tag, compute_key_tag(256, 3, 13, &[0u8; 32]));
    }

    #[test]
    fn phase_filter() {
        assert!(phase_needs_dnskey_evidence("prepublish"));
        assert!(phase_needs_dnskey_evidence("double_sign"));
        assert!(phase_needs_dnskey_evidence("activate_new"));
        assert!(!phase_needs_dnskey_evidence("wait_parent_ds"));
    }

    #[test]
    fn require_for_advance_fail_closed_without_targets() {
        let cfg = DnskeyEvidenceConfig::default();
        assert!(cfg.require_dnskey_evidence);
        let err = require_for_advance(&cfg, "example.com.", "prepublish", &[1234], None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("DNSKEY live checks fail"), "{err}");
        assert!(err.contains("servers or bootstrap"), "{err}");
    }

    #[test]
    fn require_for_advance_skips_when_disabled() {
        let cfg = DnskeyEvidenceConfig {
            require_dnskey_evidence: false,
            ..Default::default()
        };
        require_for_advance(&cfg, "example.com.", "prepublish", &[1234], None).unwrap();
    }

    #[test]
    fn evidence_message_names_server() {
        let r = DnskeyEvidenceReport::failed(
            1,
            vec![DnskeyEvidenceIssue {
                nameserver: Some("ns.demo.".into()),
                server: "10.66.0.30:53".into(),
                reason: "missing DNSKEY tag(s) 1234".into(),
            }],
        );
        let msg = r.display_message();
        assert!(msg.contains("DNSKEY live checks fail"), "{msg}");
        assert!(msg.contains("ns.demo."), "{msg}");
    }

    #[test]
    fn passed_details_list_tag_per_nameserver() {
        let r = DnskeyEvidenceReport::passed_with_details(
            1,
            vec![
                "DNSKEY 1111 found on nameserver ns1.example.".into(),
                "DNSKEY 1111 found on nameserver ns2.example.".into(),
            ],
        );
        assert!(r.ok && r.content_ok);
        assert_eq!(r.summary, "DNSKEY live checks passed.");
        assert_eq!(r.details.len(), 2);
        assert!(r.details[0].contains("DNSKEY 1111"));
        assert!(r.details[0].contains("ns1.example."));
    }
}
