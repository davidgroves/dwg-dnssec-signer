//! Signer-side parent DS observer (query parent for DS at the child name).
//!
//! Content evidence can fan out to every configured address or every discovered
//! parent NS. Optional `require_aa` rejects non-authoritative answers. Optional
//! `validation = "not_bogus"` asks a validating recursive (Secure/Insecure OK).

use crate::crypto::ds::{compute_ds, DigestType};
use crate::crypto::keyfile::load_key_pair;
use crate::crypto::rollover::{load_roll_state, AckKind};
use crate::inline::dnsmsg::{
    parse_message, CLASS_IN, OPCODE_QUERY, QTYPE_SOA, RCODE_NOERROR, RCODE_SERVFAIL, TYPE_OPT,
};
use crate::inline::tsig::{TsigKey, TsigKeyStore};
use crate::name::wire::from_wire_name;
use crate::rr::types;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

/// How to treat DNSSEC validation state from a recursive resolver.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ParentDsValidation {
    /// No recursive validation check.
    #[default]
    Off,
    /// Query configured validating resolvers with DO; Secure or Insecure OK;
    /// SERVFAIL / other errors fail (bogus).
    NotBogus,
}

/// Per-zone parent DS observation config (`[zones.parent_ds]`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ParentDsConfig {
    /// Parent authoritative addresses (`host:port`). When non-empty, evidence
    /// queries these directly (no NS discovery).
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
    /// Apex whose NS set is walked when `servers` is empty.
    /// Default at query time: parent of the child apex.
    #[serde(default)]
    pub parent_zone: Option<String>,
    /// Addresses used to discover parent NS / glue when `servers` is empty.
    #[serde(default)]
    pub bootstrap: Vec<String>,
    /// When true, reject DS answers without the AA bit (default off so insecure
    /// / non-AA paths still work).
    #[serde(default)]
    pub require_aa: bool,
    /// Optional path-security check via validating recursive(s).
    #[serde(default)]
    pub validation: ParentDsValidation,
    /// Validating recursive addresses for `validation = "not_bogus"`.
    #[serde(default)]
    pub resolvers: Vec<String>,
    /// Ack parent-DS waits from evidence alone (see [`auto_ack_tick`]).
    #[serde(default)]
    pub auto_ack: bool,
    #[serde(default = "default_auto_ack_interval_secs")]
    pub auto_ack_interval_secs: u64,
}

fn default_timeout_ms() -> u64 {
    5_000
}

fn default_auto_ack_interval_secs() -> u64 {
    10
}

impl Default for ParentDsConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            tsig: None,
            timeout_ms: default_timeout_ms(),
            require_parent_evidence: false,
            parent_zone: None,
            bootstrap: Vec::new(),
            require_aa: false,
            validation: ParentDsValidation::Off,
            resolvers: Vec::new(),
            auto_ack: false,
            auto_ack_interval_secs: default_auto_ack_interval_secs(),
        }
    }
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservedDs {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest_hex: String,
}

pub use crate::crypto::rollover::{ParentEvidenceIssue, ParentEvidenceReport};

#[derive(Clone, Debug)]
struct EvidenceTarget {
    /// Optional NS owner name from discovery.
    nameserver: Option<String>,
    /// `host:port` to query.
    server: String,
}

/// Query parent servers for DS at `child` and return decoded records.
///
/// First successful configured `servers` entry wins (parent-agent confirm/CDS).
pub fn query_parent_ds(
    cfg: &ParentDsConfig,
    child: &str,
    tsig: Option<&TsigKey>,
) -> Result<Vec<ObservedDs>> {
    if cfg.servers.is_empty() {
        bail!("parent_ds.servers is empty");
    }
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let servers = crate::inline::dns_target::expand_specs_to_ip_strings(
        &cfg.servers,
        crate::inline::dns_target::DEFAULT_DNS_PORT,
    )?;
    let mut last_err = None;
    for server in &servers {
        match query_ds_at(server, child, timeout, tsig, false) {
            Ok(v) => return Ok(v),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no parent_ds servers")))
}

/// Parent NS names at the child delegation, plus the NS RRset TTL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedParentNs {
    pub names: Vec<String>,
    pub ttl: u32,
}

/// Query every evidence target for the child NS set at the parent.
pub fn query_parent_ns_all(
    cfg: &ParentDsConfig,
    child: &str,
    tsig: Option<&TsigKey>,
) -> Result<ObservedParentNs> {
    let targets = evidence_targets(cfg, child, tsig)?;
    if targets.is_empty() {
        bail!("parent_ds: no evidence targets");
    }
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let mut first: Option<ObservedParentNs> = None;
    let mut errors = Vec::new();
    for t in &targets {
        match query_ns_at(&t.server, child, timeout, tsig, cfg.require_aa) {
            Ok(obs) => {
                if let Some(ref prev) = first {
                    if prev.names != obs.names {
                        bail!("parent NS evidence disagree at {}", t.server);
                    }
                } else {
                    first = Some(obs);
                }
            }
            Err(e) => errors.push(format!("{}: {e:#}", t.server)),
        }
    }
    if !errors.is_empty() {
        bail!(
            "parent NS evidence incomplete ({}/{} ok): {}",
            targets.len().saturating_sub(errors.len()),
            targets.len(),
            errors.join("; ")
        );
    }
    first.ok_or_else(|| anyhow::anyhow!("parent_ds: no successful NS answers"))
}

/// Query parent DS and return the records plus the DS RRset TTL (0 if empty).
pub fn query_parent_ds_with_ttl(
    cfg: &ParentDsConfig,
    child: &str,
    tsig: Option<&TsigKey>,
) -> Result<(Vec<ObservedDs>, u32)> {
    let observed = query_parent_ds_all(cfg, child, tsig)?;
    let targets = evidence_targets(cfg, child, tsig)?;
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let mut ttl = 0u32;
    if let Some(t) = targets.first() {
        if let Ok(buf) = tcp_query(&t.server, child, types::T_DS, timeout, tsig, false) {
            if let Ok(parsed) = parse_message(&buf) {
                ttl = parsed
                    .answers
                    .iter()
                    .filter(|rr| rr.rtype == types::T_DS)
                    .map(|rr| rr.ttl)
                    .max()
                    .unwrap_or(0);
            }
        }
    }
    Ok((observed, ttl))
}

fn query_ns_at(
    server: &str,
    child: &str,
    timeout: Duration,
    tsig: Option<&TsigKey>,
    require_aa: bool,
) -> Result<ObservedParentNs> {
    let buf = tcp_query(server, child, types::T_NS, timeout, tsig, false)?;
    let parsed = parse_message(&buf).context("parsing parent NS response")?;
    let rcode = (parsed.flags & 0x0f) as u8;
    if rcode != RCODE_NOERROR {
        bail!("parent NS query rcode {rcode}");
    }
    if require_aa && (parsed.flags & 0x0400) == 0 {
        bail!("parent NS answer missing AA");
    }
    let mut names = Vec::new();
    let mut ttl = 0u32;
    for rr in &parsed.answers {
        if rr.rtype != types::T_NS {
            continue;
        }
        if let Ok((name, _)) = from_wire_name(&rr.rdata) {
            names.push(normalize_owner(&name));
            ttl = ttl.max(rr.ttl);
        }
    }
    names.sort();
    names.dedup();
    if names.is_empty() {
        bail!("parent NS query returned no NS for {child}");
    }
    Ok(ObservedParentNs { names, ttl })
}

/// Query every evidence target for DS at `child`; require all succeed and agree.
pub fn query_parent_ds_all(
    cfg: &ParentDsConfig,
    child: &str,
    tsig: Option<&TsigKey>,
) -> Result<Vec<ObservedDs>> {
    let targets = evidence_targets(cfg, child, tsig)?;
    if targets.is_empty() {
        bail!("parent_ds: no evidence targets");
    }
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let mut observations: Vec<(EvidenceTarget, Vec<ObservedDs>)> =
        Vec::with_capacity(targets.len());
    let mut errors = Vec::new();
    for t in &targets {
        match query_ds_at(&t.server, child, timeout, tsig, cfg.require_aa) {
            Ok(v) => observations.push((t.clone(), v)),
            Err(e) => errors.push(format!("{}: {e:#}", t.server)),
        }
    }
    if !errors.is_empty() {
        bail!(
            "parent_ds evidence incomplete ({}/{} ok): {}",
            observations.len(),
            targets.len(),
            errors.join("; ")
        );
    }
    let Some((_, first)) = observations.first() else {
        bail!("parent_ds: no successful DS answers");
    };
    let canon = canonicalize_ds(first);
    for (t, obs) in observations.iter().skip(1) {
        if canonicalize_ds(obs) != canon {
            bail!("parent_ds evidence disagree at {}", t.server);
        }
    }
    Ok(first.clone())
}

fn evidence_targets(
    cfg: &ParentDsConfig,
    child: &str,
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
    let labeled = discover_parent_ns_targets(cfg, child, tsig)?;
    if labeled.is_empty() {
        bail!("parent_ds: discovered no parent NS addresses");
    }
    Ok(labeled)
}

/// Discover A/AAAA for each NS of the parent zone via `bootstrap`.
pub fn discover_parent_ns_addrs(
    cfg: &ParentDsConfig,
    child: &str,
    tsig: Option<&TsigKey>,
) -> Result<Vec<SocketAddr>> {
    let targets = discover_parent_ns_targets(cfg, child, tsig)?;
    let mut out = Vec::new();
    for t in targets {
        if let Ok(addrs) = crate::inline::dns_target::resolve_target(
            &t.server,
            crate::inline::dns_target::DEFAULT_DNS_PORT,
        ) {
            out.extend(addrs);
        }
    }
    Ok(out)
}

fn discover_parent_ns_targets(
    cfg: &ParentDsConfig,
    child: &str,
    tsig: Option<&TsigKey>,
) -> Result<Vec<EvidenceTarget>> {
    if cfg.bootstrap.is_empty() {
        bail!("parent_ds.bootstrap is empty (needed when servers is empty)");
    }
    let parent = cfg
        .parent_zone
        .as_deref()
        .map(normalize_owner)
        .unwrap_or_else(|| parent_of_apex(child));
    if parent == "." {
        bail!("parent_ds: cannot discover NS for root parent of {child}");
    }
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let mut last_err = None;
    for boot in &cfg.bootstrap {
        match discover_via_bootstrap(boot, &parent, timeout, tsig) {
            Ok(v) if !v.is_empty() => return Ok(v),
            Ok(_) => last_err = Some(anyhow::anyhow!("{boot}: empty NS set for {parent}")),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("parent_ds NS discovery failed")))
}

fn discover_via_bootstrap(
    boot: &str,
    parent: &str,
    timeout: Duration,
    tsig: Option<&TsigKey>,
) -> Result<Vec<EvidenceTarget>> {
    let buf = tcp_query(boot, parent, types::T_NS, timeout, tsig, false)?;
    let parsed = parse_message(&buf).context("parsing NS response")?;
    let rcode = (parsed.flags & 0x0f) as u8;
    if rcode != RCODE_NOERROR {
        bail!("parent NS query rcode {rcode}");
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
        bail!("no NS records for {parent}");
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
            bail!("no A/AAAA for parent NS {ns}");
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

fn query_ds_at(
    server: &str,
    child: &str,
    timeout: Duration,
    tsig: Option<&TsigKey>,
    require_aa: bool,
) -> Result<Vec<ObservedDs>> {
    let buf = tcp_query(server, child, types::T_DS, timeout, tsig, false)?;
    parse_ds_answers(&buf, require_aa)
}

/// TCP query used by parent DS/NS observation and multi-signer peer polls.
pub(crate) fn tcp_query(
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

/// Parent apex of `child` (strip one label). Root child → `"."`.
pub fn parent_of_apex(child: &str) -> String {
    let n = normalize_owner(child);
    if n == "." {
        return ".".to_string();
    }
    let body = n.trim_end_matches('.');
    match body.find('.') {
        None => ".".to_string(),
        Some(i) => normalize_owner(&body[i + 1..]),
    }
}

fn build_query(qname: &str, qtype: u16, dnssec_ok: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes()); // id
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&0u16.to_be_bytes()); // ancount
    out.extend_from_slice(&0u16.to_be_bytes()); // nscount
    let arcount: u16 = if dnssec_ok { 1 } else { 0 };
    out.extend_from_slice(&arcount.to_be_bytes());
    write_name(&mut out, qname)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    if dnssec_ok {
        // OPT: root name, TYPE OPT, CLASS=UDP size, TTL with DO bit, RDLEN 0.
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&crate::inline::dnsmsg::edns_udp_payload().to_be_bytes());
        out.extend_from_slice(&0u8.to_be_bytes()); // ext rcode
        out.extend_from_slice(&0u8.to_be_bytes()); // version
        out.extend_from_slice(&0x8000u16.to_be_bytes()); // DO
        out.extend_from_slice(&0u16.to_be_bytes()); // rdlen
    }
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

fn parse_ds_answers(msg: &[u8], require_aa: bool) -> Result<Vec<ObservedDs>> {
    let parsed = parse_message(msg).context("parsing DS response")?;
    let rcode = (parsed.flags & 0x0f) as u8;
    if rcode != RCODE_NOERROR {
        bail!("parent DS query rcode {rcode}");
    }
    if require_aa && (parsed.flags & 0x0400) == 0 {
        bail!("parent DS answer missing AA");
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

fn canonicalize_ds(obs: &[ObservedDs]) -> Vec<ObservedDs> {
    let mut v = obs.to_vec();
    for o in &mut v {
        o.digest_hex = o.digest_hex.to_ascii_lowercase();
    }
    v.sort();
    v.dedup();
    v
}

/// Ask validating resolvers whether the path to `child` DS is not bogus.
///
/// Secure (AD) and insecure (NOERROR without AD) both pass; SERVFAIL fails.
pub fn check_not_bogus(cfg: &ParentDsConfig, child: &str) -> Result<()> {
    match check_not_bogus_report(cfg, child, now_unix()) {
        None => Ok(()),
        Some(r) => bail!("{}", r.display_message()),
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `None` = validation off or passed; `Some(failed report)` = bogus/error.
fn check_not_bogus_report(
    cfg: &ParentDsConfig,
    child: &str,
    now: i64,
) -> Option<ParentEvidenceReport> {
    if cfg.validation != ParentDsValidation::NotBogus {
        return None;
    }
    if cfg.resolvers.is_empty() {
        return Some(ParentEvidenceReport::failed(
            now,
            vec![ParentEvidenceIssue {
                nameserver: None,
                server: "(resolvers)".into(),
                reason: "not configured (validation=not_bogus requires resolvers)".into(),
            }],
        ));
    }
    let timeout = Duration::from_millis(cfg.timeout_ms);
    let qname = normalize_owner(child);
    let mut issues = Vec::new();
    let resolvers = crate::inline::dns_target::expand_specs_to_ip_strings(
        &cfg.resolvers,
        crate::inline::dns_target::DEFAULT_DNS_PORT,
    )
    .unwrap_or_else(|_| cfg.resolvers.clone());
    for resolver in &resolvers {
        match query_not_bogus_one(resolver, &qname, timeout) {
            Ok(()) => return None,
            Err(e) => {
                let reason = if format!("{e:#}").contains("SERVFAIL") {
                    "DNSSEC validation failed (bogus)".to_string()
                } else {
                    format!("DNSSEC path check failed ({e:#})")
                };
                issues.push(ParentEvidenceIssue {
                    nameserver: None,
                    server: resolver.clone(),
                    reason,
                });
            }
        }
    }
    Some(ParentEvidenceReport::failed(now, issues))
}

fn query_not_bogus_one(resolver: &str, qname: &str, timeout: Duration) -> Result<()> {
    let buf = tcp_query(resolver, qname, types::T_DS, timeout, None, true)?;
    let parsed = parse_message(&buf).context("parsing not_bogus response")?;
    let rcode = (parsed.flags & 0x0f) as u8;
    if rcode == RCODE_SERVFAIL {
        bail!("SERVFAIL from {resolver}");
    }
    if rcode != RCODE_NOERROR {
        bail!("rcode {rcode} from {resolver}");
    }
    // AD bit (0x0020) optional: insecure (no AD) is explicitly allowed.
    Ok(())
}

fn expected_ds_check(
    observed: &[ObservedDs],
    kind: AckKind,
    key_dir: &Path,
) -> Result<(bool, String)> {
    let state = load_roll_state(key_dir)?.context("no rollover state")?;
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
                    return Ok((
                        false,
                        format!("doesn't have correct DS (missing tag {})", ds.key_tag),
                    ));
                }
            }
            Ok((true, String::new()))
        }
        AckKind::ParentDsRemoveSeen if state.method.is_go_insecure() => {
            // Go-insecure: parent must hold no DS at all (not just our old tags).
            if observed.is_empty() {
                Ok((true, String::new()))
            } else {
                let tags: Vec<String> = observed.iter().map(|o| o.key_tag.to_string()).collect();
                Ok((
                    false,
                    format!(
                        "go_insecure requires empty parent DS; still has tag(s) {}",
                        tags.join(", ")
                    ),
                ))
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
                    return Ok((false, format!("still has old DS (tag {})", ds.key_tag)));
                }
            }
            Ok((true, String::new()))
        }
        AckKind::ParentDsRollbackSeen => {
            for base in &state.new_key_bases {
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
                    return Ok((false, format!("still has new DS (tag {})", ds.key_tag)));
                }
            }
            Ok((true, String::new()))
        }
        AckKind::ParentDsRemoveRollbackSeen => {
            for base in &state.old_key_bases {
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
                    return Ok((
                        false,
                        format!("doesn't have correct DS (missing old tag {})", ds.key_tag),
                    ));
                }
            }
            Ok((true, String::new()))
        }
        AckKind::TrustAnchorSeen => Ok((true, String::new())),
    }
}

/// Probe parent DS evidence without failing the caller; used for status/UI.
///
/// Must run under `with_live` so roll state is visible. Updates
/// `parent_evidence_seen_at` when content match appears/disappears.
pub fn evaluate_parent_evidence(
    cfg: &ParentDsConfig,
    child: &str,
    kind: AckKind,
    key_dir: &Path,
    tsig: Option<&TsigKey>,
) -> ParentEvidenceReport {
    let now = now_unix();
    if let Some(r) = check_not_bogus_report(cfg, child, now) {
        let _ = clear_evidence_seen(key_dir);
        return r;
    }

    let targets = match evidence_targets(cfg, child, tsig) {
        Ok(t) if !t.is_empty() => t,
        Ok(_) => {
            let _ = clear_evidence_seen(key_dir);
            return ParentEvidenceReport::failed(
                now,
                vec![ParentEvidenceIssue {
                    nameserver: None,
                    server: "(discovery)".into(),
                    reason: "no parent nameservers found".into(),
                }],
            );
        }
        Err(e) => {
            let _ = clear_evidence_seen(key_dir);
            return ParentEvidenceReport::failed(
                now,
                vec![ParentEvidenceIssue {
                    nameserver: None,
                    server: "(discovery)".into(),
                    reason: format!("could not discover parent NS ({e:#})"),
                }],
            );
        }
    };

    let timeout = Duration::from_millis(cfg.timeout_ms);
    let mut issues = Vec::new();
    let mut ok_obs: Option<Vec<ObservedDs>> = None;
    for t in &targets {
        match query_ds_at(&t.server, child, timeout, tsig, cfg.require_aa) {
            Ok(obs) => match expected_ds_check(&obs, kind, key_dir) {
                Ok((true, _)) => {
                    if let Some(ref first) = ok_obs {
                        if canonicalize_ds(first) != canonicalize_ds(&obs) {
                            issues.push(ParentEvidenceIssue {
                                nameserver: t.nameserver.clone(),
                                server: t.server.clone(),
                                reason: "doesn't have correct DS (disagrees with peers)".into(),
                            });
                        }
                    } else {
                        ok_obs = Some(obs);
                    }
                }
                Ok((false, reason)) => {
                    issues.push(ParentEvidenceIssue {
                        nameserver: t.nameserver.clone(),
                        server: t.server.clone(),
                        reason,
                    });
                }
                Err(e) => {
                    issues.push(ParentEvidenceIssue {
                        nameserver: t.nameserver.clone(),
                        server: t.server.clone(),
                        reason: format!("could not evaluate DS ({e:#})"),
                    });
                }
            },
            Err(e) => {
                let msg = format!("{e:#}");
                let reason = if msg.contains("missing AA") {
                    "answer missing AA".to_string()
                } else {
                    format!("unreachable ({e})")
                };
                issues.push(ParentEvidenceIssue {
                    nameserver: t.nameserver.clone(),
                    server: t.server.clone(),
                    reason,
                });
            }
        }
    }

    if !issues.is_empty() {
        let _ = clear_evidence_seen(key_dir);
        return ParentEvidenceReport::failed(now, issues);
    }

    let (ttl_ds, seen_at) = match mark_evidence_seen(key_dir, now) {
        Ok(v) => v,
        Err(e) => {
            return ParentEvidenceReport::failed(
                now,
                vec![ParentEvidenceIssue {
                    nameserver: None,
                    server: "(state)".into(),
                    reason: format!("could not record evidence timing ({e:#})"),
                }],
            );
        }
    };
    let eligible_at = seen_at.saturating_add(i64::from(ttl_ds));
    if now < eligible_at {
        ParentEvidenceReport::pending_ttl(now, ttl_ds, seen_at)
    } else {
        ParentEvidenceReport::passed(now, ttl_ds, seen_at)
    }
}

fn clear_evidence_seen(key_dir: &Path) -> Result<()> {
    let Some(mut state) = load_roll_state(key_dir)? else {
        return Ok(());
    };
    if state.parent_evidence_seen_at.take().is_some() {
        state.updated_at = now_unix();
        crate::crypto::rollover::save_roll_state(key_dir, &state)?;
    }
    Ok(())
}

fn mark_evidence_seen(key_dir: &Path, now: i64) -> Result<(u32, i64)> {
    let mut state = load_roll_state(key_dir)?.context("no rollover state")?;
    let ttl_ds = state.timing.ttl_ds;
    let seen_at = match state.parent_evidence_seen_at {
        Some(t) => t,
        None => {
            state.parent_evidence_seen_at = Some(now);
            state.updated_at = now;
            crate::crypto::rollover::save_roll_state(key_dir, &state)?;
            now
        }
    };
    Ok((ttl_ds, seen_at))
}

/// Reject ack when configured evidence does not match expected parent DS set.
pub fn require_evidence_for_ack(
    child: &str,
    cfg: &ParentDsConfig,
    kind: AckKind,
    key_dir: &Path,
    tsig: Option<&TsigKey>,
) -> Result<()> {
    let report = evaluate_parent_evidence(cfg, child, kind, key_dir, tsig);
    if report.ok {
        Ok(())
    } else {
        bail!("{}", report.display_message())
    }
}

/// Which ack the current roll is waiting for, if it is a parent-DS wait
/// that has not been acked yet.
pub fn pending_parent_ack(roll: &crate::crypto::rollover::RollState) -> Option<AckKind> {
    use crate::crypto::rollover::{Blocker, RolloverPhase};
    if roll.phase.is_terminal() {
        return None;
    }
    match roll.blocker {
        Some(Blocker::WaitingParentDsRollback) => return Some(AckKind::ParentDsRollbackSeen),
        Some(Blocker::WaitingParentDsRemoveRollback) => {
            return Some(AckKind::ParentDsRemoveRollbackSeen)
        }
        _ => {}
    }
    match roll.phase {
        RolloverPhase::WaitParentDs if !roll.parent_ds_acked => Some(AckKind::ParentDsSeen),
        RolloverPhase::WaitParentDsRemove if !roll.parent_ds_remove_acked => {
            Some(AckKind::ParentDsRemoveSeen)
        }
        _ => None,
    }
}

fn auto_ack_last() -> &'static std::sync::Mutex<std::collections::HashMap<String, i64>> {
    static LAST: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, i64>>> =
        std::sync::OnceLock::new();
    LAST.get_or_init(Default::default)
}

/// `[zones.parent_ds] auto_ack`: when the roll waits on the parent and the
/// parent evidence (content + DS TTL soak) matches, ack it. Probes at most
/// every `auto_ack_interval_secs` per zone. Call with live roll state in scope.
pub fn auto_ack_tick(
    child: &str,
    cfg: &ParentDsConfig,
    key_dir: &Path,
    tsig: Option<&TsigKey>,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
    now: i64,
) -> Result<Option<crate::crypto::rollover::RollState>> {
    if !cfg.auto_ack {
        return Ok(None);
    }
    let Some(roll) = load_roll_state(key_dir)? else {
        return Ok(None);
    };
    let Some(kind) = pending_parent_ack(&roll) else {
        return Ok(None);
    };
    {
        let mut last = auto_ack_last().lock().unwrap_or_else(|p| p.into_inner());
        let interval = cfg.auto_ack_interval_secs.max(1) as i64;
        if last.get(child).is_some_and(|t| now - *t < interval) {
            return Ok(None);
        }
        last.insert(child.to_string(), now);
    }
    let report = evaluate_parent_evidence(cfg, child, kind, key_dir, tsig);
    if !report.ok {
        return Ok(None);
    }
    let state = crate::crypto::rollover::ack_rollover(key_dir, kind, now, hooks)?;
    Ok(Some(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_parent_ack_maps_waits() {
        use crate::crypto::rollover::{
            Blocker, RollState, RolloverMethod, RolloverPhase, TimingPolicy,
        };
        let roll = |phase, blocker| RollState {
            id: "r".into(),
            zone: "example.com.".into(),
            method: RolloverMethod::KskDoubleKsk,
            phase,
            phase_since: 0,
            old_key_tags: vec![],
            new_key_tags: vec![],
            old_key_bases: vec![],
            new_key_bases: vec![],
            timing: TimingPolicy::default(),
            next_eligible_at: None,
            blocker,
            parent_ds_acked: false,
            parent_ds_remove_acked: false,
            trust_anchor_acked: false,
            resign_percent: 100,
            last_error: None,
            created_at: 0,
            updated_at: 0,
            cds_delete_all: false,
            jfdi_used: false,
            jfdi_reason: None,
            jfdi_at: None,
            hook_last_error: None,
            purge_deleted_keys: true,
            undo_stack: vec![],
            parent_ds_rollback_acked: false,
            parent_ds_remove_rollback_acked: false,
            parent_evidence_seen_at: None,
        };
        assert_eq!(
            pending_parent_ack(&roll(RolloverPhase::WaitParentDs, None)),
            Some(AckKind::ParentDsSeen)
        );
        assert_eq!(
            pending_parent_ack(&roll(RolloverPhase::WaitParentDsRemove, None)),
            Some(AckKind::ParentDsRemoveSeen)
        );
        assert_eq!(
            pending_parent_ack(&roll(
                RolloverPhase::WaitParentDs,
                Some(Blocker::WaitingParentDsRollback)
            )),
            Some(AckKind::ParentDsRollbackSeen)
        );
        let mut acked = roll(RolloverPhase::WaitParentDs, None);
        acked.parent_ds_acked = true;
        assert_eq!(pending_parent_ack(&acked), None);
    }

    #[test]
    fn parent_of_strips_one_label() {
        assert_eq!(parent_of_apex("demo.example."), "example.");
        assert_eq!(
            parent_of_apex("child.fastroll.example."),
            "fastroll.example."
        );
        assert_eq!(parent_of_apex("example."), ".");
        assert_eq!(parent_of_apex("."), ".");
    }

    #[test]
    fn canonicalize_orders_and_lowercases() {
        let a = ObservedDs {
            key_tag: 2,
            algorithm: 13,
            digest_type: 2,
            digest_hex: "ABCD".into(),
        };
        let b = ObservedDs {
            key_tag: 1,
            algorithm: 13,
            digest_type: 2,
            digest_hex: "ef".into(),
        };
        let c = canonicalize_ds(&[a.clone(), b.clone()]);
        assert_eq!(c[0].key_tag, 1);
        assert_eq!(c[0].digest_hex, "ef");
        assert_eq!(c[1].digest_hex, "abcd");
        assert_eq!(canonicalize_ds(&[b, a]), c);
    }

    #[test]
    fn parse_ds_respects_require_aa() {
        // QR AA NOERROR, empty answers
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1111u16.to_be_bytes());
        msg.extend_from_slice(&0x8400u16.to_be_bytes()); // QR AA
        msg.extend_from_slice(&0u16.to_be_bytes()); // qd
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        assert!(parse_ds_answers(&msg, true).is_ok());
        assert!(parse_ds_answers(&msg, false).is_ok());

        // QR only (no AA)
        let mut msg2 = Vec::new();
        msg2.extend_from_slice(&0x1111u16.to_be_bytes());
        msg2.extend_from_slice(&0x8000u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        msg2.extend_from_slice(&0u16.to_be_bytes());
        assert!(parse_ds_answers(&msg2, false).is_ok());
        let err = parse_ds_answers(&msg2, true).unwrap_err().to_string();
        assert!(err.contains("missing AA"), "{err}");
    }

    #[test]
    fn parse_ds_extracts_answer_section() {
        // Build minimal: QR AA, 0 qd, 1 an DS
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x2222u16.to_be_bytes());
        msg.extend_from_slice(&0x8400u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        // owner demo.example.
        for label in ["lab", "example"] {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&types::T_DS.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&12345u16.to_be_bytes());
        rdata.push(13);
        rdata.push(2);
        rdata.extend_from_slice(&[0xde, 0xad]);
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);

        let obs = parse_ds_answers(&msg, true).unwrap();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].key_tag, 12345);
        assert_eq!(obs[0].algorithm, 13);
        assert_eq!(obs[0].digest_type, 2);
        assert_eq!(obs[0].digest_hex, "dead");
    }

    #[test]
    fn consensus_detects_disagreement_via_canonicalize() {
        let a = vec![ObservedDs {
            key_tag: 1,
            algorithm: 13,
            digest_type: 2,
            digest_hex: "aa".into(),
        }];
        let b = vec![ObservedDs {
            key_tag: 2,
            algorithm: 13,
            digest_type: 2,
            digest_hex: "bb".into(),
        }];
        assert_ne!(canonicalize_ds(&a), canonicalize_ds(&b));
        assert_eq!(canonicalize_ds(&a), canonicalize_ds(&a));
    }

    #[test]
    fn evidence_report_message_names_server() {
        let r = ParentEvidenceReport::failed(
            1_700_000_000,
            vec![ParentEvidenceIssue {
                nameserver: Some("ns.example.".into()),
                server: "10.66.0.10:53".into(),
                reason: "doesn't have correct DS".into(),
            }],
        );
        let msg = r.display_message();
        assert!(msg.starts_with("DS parent checks fail."), "{msg}");
        assert!(
            msg.contains("ns.example. (10.66.0.10:53) doesn't have correct DS"),
            "{msg}"
        );
    }

    #[test]
    fn evidence_pending_ttl_message() {
        let r = ParentEvidenceReport::pending_ttl(100, 10, 95);
        assert!(!r.ok);
        assert!(r.content_ok);
        assert_eq!(r.eligible_at, Some(105));
        assert!(
            r.display_message().contains("wait 5s more"),
            "{}",
            r.display_message()
        );
    }
}
