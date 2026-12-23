//! RFC 9859 Generalized DNS Notifications (DSYNC + NOTIFY(CDS|CSYNC)).
//!
//! Child operators discover parent endpoints via DSYNC under `_dsync`, then send
//! NOTIFY with qtype CDS or CSYNC. Parent agents listen and nudge existing
//! CDS/CSYNC poll loops — the NOTIFY only advances timing, never replaces
//! verification.

use crate::inline::diff::SignedDiff;
use crate::inline::dnsmsg::{
    parse_message, Question, CLASS_IN, OPCODE_QUERY, RCODE_NOERROR, RCODE_NXDOMAIN,
};
use crate::inline::notify::{self, NotifySendOpts};
use crate::inline::tsig::TsigKey;
use crate::name::wire::{from_wire_name, to_wire_name};
use crate::rr::types::{self, RrType, T_A, T_AAAA, T_CDNSKEY, T_CDS, T_CSYNC, T_DSYNC, T_SOA};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;

/// Scheme 1 — conventional DNS NOTIFY (RFC 9859 §2.3).
pub const SCHEME_NOTIFY: u8 = 1;

/// Parsed DSYNC RDATA (RFC 9859 §2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsyncRdata {
    pub rrtype: RrType,
    pub scheme: u8,
    pub port: u16,
    /// Fully-qualified target hostname (presentation, trailing dot).
    pub target: String,
}

impl DsyncRdata {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.target.len() + 2);
        out.extend_from_slice(&self.rrtype.to_be_bytes());
        out.push(self.scheme);
        out.extend_from_slice(&self.port.to_be_bytes());
        // Best-effort: callers should already have absolute lowercase names.
        if let Ok(wire) = to_wire_name(&self.target) {
            out.extend_from_slice(&wire);
        }
        out
    }

    pub fn decode(rdata: &[u8]) -> Result<Self> {
        ensure!(rdata.len() >= 6, "DSYNC RDATA truncated");
        let rrtype = u16::from_be_bytes([rdata[0], rdata[1]]);
        let scheme = rdata[2];
        let port = u16::from_be_bytes([rdata[3], rdata[4]]);
        let (target, n) = from_wire_name(&rdata[5..]).context("DSYNC target")?;
        ensure!(5 + n == rdata.len(), "DSYNC trailing bytes");
        Ok(Self {
            rrtype,
            scheme,
            port,
            target,
        })
    }

    pub fn is_usable_notify(&self) -> bool {
        self.scheme == SCHEME_NOTIFY && self.port != 0
    }
}

/// Parse presentation tokens (`RRtype Scheme Port Target`).
pub fn parse_presentation_parts(
    rrtype_tok: &str,
    scheme_tok: &str,
    port_tok: &str,
    target: &str,
) -> Result<DsyncRdata> {
    let rrtype = types::rr_type_from_str(rrtype_tok)
        .with_context(|| format!("unknown DSYNC RRtype {rrtype_tok:?}"))?;
    let scheme = parse_scheme(scheme_tok)?;
    let port: u16 = port_tok
        .parse()
        .with_context(|| format!("DSYNC port {port_tok:?}"))?;
    let mut target = target.to_ascii_lowercase();
    if !target.ends_with('.') {
        target.push('.');
    }
    Ok(DsyncRdata {
        rrtype,
        scheme,
        port,
        target,
    })
}

fn parse_scheme(s: &str) -> Result<u8> {
    match s.trim().to_ascii_uppercase().as_str() {
        "NOTIFY" => Ok(SCHEME_NOTIFY),
        "NULL" | "0" => Ok(0),
        other => other
            .parse::<u8>()
            .with_context(|| format!("DSYNC scheme {s:?}")),
    }
}

fn scheme_to_str(scheme: u8) -> String {
    match scheme {
        SCHEME_NOTIFY => "NOTIFY".into(),
        0 => "0".into(),
        n => n.to_string(),
    }
}

/// Format presentation RDATA.
pub fn format_presentation(d: &DsyncRdata) -> String {
    format!(
        "{} {} {} {}",
        types::rr_type_to_str(d.rrtype),
        scheme_to_str(d.scheme),
        d.port,
        d.target
    )
}

/// Child-side generalized NOTIFY config (`[zones.dsync]`).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DsyncConfig {
    /// Send NOTIFY(CDS)/NOTIFY(CSYNC) after relevant apex changes.
    #[serde(default)]
    pub notify: bool,
    /// Resolvers / authoritative addresses for DSYNC + target A/AAAA lookups.
    #[serde(default)]
    pub resolvers: Vec<String>,
    /// Optional parent apex hint (skips SOA inference on negative answers).
    #[serde(default)]
    pub parent_zone: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Delay before sending (RFC 9859 §4.2 recommends waiting for a consistent view).
    #[serde(default)]
    pub delay_ms: u64,
    /// Static `host:port` endpoints (skip DSYNC discovery when non-empty).
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// RFC 9567 agent domain placed on outgoing DSYNC NOTIFY (Report-Channel).
    #[serde(default)]
    pub report_agent: Option<String>,
}

fn default_timeout_ms() -> u64 {
    5_000
}

impl DsyncConfig {
    pub fn enabled(&self) -> bool {
        self.notify
    }
}

/// One discovered (or static) notification endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsyncEndpoint {
    pub rrtype: RrType,
    pub addrs: Vec<SocketAddr>,
}

/// Insert `_dsync` after the first label of `child` (RFC 9859 §4.1 step 1).
pub fn initial_lookup_name(child: &str) -> Result<String> {
    let n = normalize_owner(child);
    if n == "." {
        bail!("DSYNC discovery not defined for root");
    }
    let body = n.trim_end_matches('.');
    match body.find('.') {
        None => Ok(format!("{body}._dsync.")),
        Some(i) => Ok(format!("{0}._dsync.{1}.", &body[..i], &body[i + 1..])),
    }
}

/// Drop labels in front of `_dsync` (RFC 9859 §4.1 step 3b).
pub fn strip_prefix_lookup_name(lookup: &str) -> Option<String> {
    let n = normalize_owner(lookup);
    let labels: Vec<&str> = n.trim_end_matches('.').split('.').collect();
    let pos = labels.iter().position(|l| *l == "_dsync")?;
    if pos == 0 {
        return None;
    }
    Some(format!("{}.", labels[pos..].join(".")))
}

/// Child-specific name under a known parent: `{rel}._dsync.{parent}`.
pub fn child_specific_lookup_name(child: &str, parent_zone: &str) -> Result<String> {
    let child = normalize_owner(child);
    let parent = normalize_owner(parent_zone);
    let c = child.trim_end_matches('.');
    let p = parent.trim_end_matches('.');
    if p.is_empty() {
        bail!("empty parent_zone");
    }
    if c == p {
        return Ok(format!("_dsync.{p}."));
    }
    let suffix = format!(".{p}");
    ensure!(
        c.ends_with(&suffix),
        "child {child} is not under parent {parent}"
    );
    let rel = &c[..c.len() - suffix.len()];
    Ok(format!("{rel}._dsync.{p}."))
}

fn normalize_owner(name: &str) -> String {
    let mut n = name.to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

/// Whether a signed diff touched CDS/CDNSKEY at the apex (NOTIFY(CDS)).
pub fn diff_wants_cds_notify(apex: &str, diff: &SignedDiff) -> bool {
    let apex = normalize_owner(apex);
    diff.changes
        .iter()
        .any(|c| normalize_owner(&c.owner) == apex && matches!(c.rtype, T_CDS | T_CDNSKEY))
}

/// Whether a signed diff touched CSYNC at the apex (NOTIFY(CSYNC)).
pub fn diff_wants_csync_notify(apex: &str, diff: &SignedDiff) -> bool {
    let apex = normalize_owner(apex);
    diff.changes
        .iter()
        .any(|c| normalize_owner(&c.owner) == apex && c.rtype == T_CSYNC)
}

/// Discover NOTIFY endpoints for `rrtype` (CDS or CSYNC).
pub fn discover(child: &str, rrtype: RrType, cfg: &DsyncConfig) -> Result<Vec<DsyncEndpoint>> {
    if !cfg.endpoints.is_empty() {
        let addrs = notify::parse_peers(&cfg.endpoints)?;
        return Ok(vec![DsyncEndpoint { rrtype, addrs }]);
    }
    if cfg.resolvers.is_empty() {
        bail!("dsync: configure resolvers or endpoints");
    }
    let timeout = Duration::from_millis(cfg.timeout_ms.max(1));
    let resolvers = if cfg.resolvers.is_empty() {
        Vec::new()
    } else {
        crate::inline::dns_target::expand_specs_to_ip_strings(
            &cfg.resolvers,
            crate::inline::dns_target::DEFAULT_DNS_PORT,
        )
        .unwrap_or_else(|_| cfg.resolvers.clone())
    };
    let mut lookup = initial_lookup_name(child)?;
    let mut tried = 0u8;
    loop {
        tried += 1;
        ensure!(tried <= 8, "DSYNC discovery loop");
        match query_dsync_at(&resolvers, &lookup, timeout)? {
            DsyncQuery::Records(recs) => {
                let mut out = Vec::new();
                for d in recs {
                    if d.rrtype != rrtype || !d.is_usable_notify() {
                        continue;
                    }
                    let addrs = resolve_host_port(&d.target, d.port, &resolvers, timeout)?;
                    if !addrs.is_empty() {
                        out.push(DsyncEndpoint { rrtype, addrs });
                    }
                }
                return Ok(out);
            }
            DsyncQuery::Negative { soa_owner } => {
                if let Some(parent) = cfg.parent_zone.as_deref() {
                    let parent = normalize_owner(parent);
                    // Prefer child-specific under known parent, then catch-all.
                    let specific = child_specific_lookup_name(child, &parent)?;
                    if lookup != specific {
                        lookup = specific;
                        continue;
                    }
                    let catchall = format!("_dsync.{}", parent.trim_start_matches('.'));
                    let catchall = normalize_owner(&catchall);
                    if lookup != catchall {
                        lookup = catchall;
                        continue;
                    }
                    return Ok(Vec::new());
                }
                // Infer parent depth from negative SOA (RFC 9859 §4.1 step 3a).
                if let Some(ref soa) = soa_owner {
                    let soa = normalize_owner(soa);
                    let dsync_idx = lookup
                        .trim_end_matches('.')
                        .split('.')
                        .position(|l| l == "_dsync");
                    if let Some(idx) = dsync_idx {
                        // Labels after _dsync in lookup vs SOA owner labels.
                        let after: Vec<&str> = lookup
                            .trim_end_matches('.')
                            .split('.')
                            .skip(idx + 1)
                            .collect();
                        let soa_labels: Vec<&str> = soa.trim_end_matches('.').split('.').collect();
                        if after.len() > soa_labels.len() {
                            // Parent is farther; rebuild with child labels before parent.
                            if let Ok(next) = child_specific_lookup_name(child, &soa) {
                                if next != lookup {
                                    lookup = next;
                                    continue;
                                }
                            }
                        }
                    }
                }
                if let Some(next) = strip_prefix_lookup_name(&lookup) {
                    lookup = next;
                    continue;
                }
                return Ok(Vec::new());
            }
        }
    }
}

enum DsyncQuery {
    Records(Vec<DsyncRdata>),
    Negative { soa_owner: Option<String> },
}

fn query_dsync_at(resolvers: &[String], qname: &str, timeout: Duration) -> Result<DsyncQuery> {
    let mut last_err: Option<anyhow::Error> = None;
    for server in resolvers {
        match tcp_query_rrs(server, qname, T_DSYNC, timeout) {
            Ok(parsed) => {
                let rcode = parsed.flags & 0x0f;
                let answers: Vec<DsyncRdata> = parsed
                    .answers
                    .iter()
                    .filter(|rr| rr.rtype == T_DSYNC)
                    .filter_map(|rr| DsyncRdata::decode(&rr.rdata).ok())
                    .collect();
                if !answers.is_empty() {
                    return Ok(DsyncQuery::Records(answers));
                }
                if rcode == RCODE_NXDOMAIN as u16 || rcode == RCODE_NOERROR as u16 {
                    let soa_owner = parsed
                        .authority
                        .iter()
                        .find(|rr| rr.rtype == T_SOA)
                        .map(|rr| rr.owner.clone());
                    return Ok(DsyncQuery::Negative { soa_owner });
                }
                last_err = Some(anyhow::anyhow!("unexpected rcode {rcode} from {server}"));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no resolvers for DSYNC query")))
}

fn resolve_host_port(
    host: &str,
    port: u16,
    resolvers: &[String],
    timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    let host = normalize_owner(host);
    // Literal address?
    if let Ok(ip) = host.trim_end_matches('.').parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let mut addrs = Vec::new();
    for server in resolvers {
        for qtype in [T_A, T_AAAA] {
            if let Ok(parsed) = tcp_query_rrs(server, &host, qtype, timeout) {
                for rr in parsed.answers.iter().filter(|r| r.rtype == qtype) {
                    if let Some(ip) = parse_addr_rdata(qtype, &rr.rdata) {
                        addrs.push(SocketAddr::new(ip, port));
                    }
                }
            }
        }
        if !addrs.is_empty() {
            break;
        }
    }
    if addrs.is_empty() {
        // Fall back to the stub resolver used for hostname config targets.
        let name = format!("{}:{}", host.trim_end_matches('.'), port);
        addrs.extend(
            crate::inline::dns_target::resolve_target(
                &name,
                crate::inline::dns_target::DEFAULT_DNS_PORT,
            )
            .with_context(|| format!("resolve {name}"))?,
        );
    }
    Ok(addrs)
}

fn parse_addr_rdata(qtype: u16, rdata: &[u8]) -> Option<std::net::IpAddr> {
    match qtype {
        T_A if rdata.len() == 4 => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            rdata[0], rdata[1], rdata[2], rdata[3],
        ))),
        T_AAAA if rdata.len() == 16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(rdata);
            Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

fn tcp_query_rrs(
    server: &str,
    qname: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<crate::inline::dnsmsg::ParsedMessage> {
    let mut stream = crate::inline::dns_target::connect_tcp(server, timeout)
        .with_context(|| format!("connect {server}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let msg = build_query(qname, qtype)?;
    let len = (msg.len() as u16).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(&msg)?;
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    let n = u16::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    parse_message(&buf).context("parse DNS response")
}

fn build_query(qname: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x4453u16.to_be_bytes()); // "DS"
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&to_wire_name(qname)?);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    let _ = OPCODE_QUERY;
    Ok(out)
}

/// Send NOTIFY(CDS) and/or NOTIFY(CSYNC) for changes in `diff`.
pub fn maybe_notify_after_diff(
    apex: &str,
    diff: &SignedDiff,
    cfg: &DsyncConfig,
    tsig: Option<&TsigKey>,
    opts: &NotifySendOpts,
) {
    if !cfg.notify {
        return;
    }
    let want_cds = diff_wants_cds_notify(apex, diff);
    let want_csync = diff_wants_csync_notify(apex, diff);
    if !want_cds && !want_csync {
        return;
    }
    if cfg.delay_ms > 0 {
        std::thread::sleep(Duration::from_millis(cfg.delay_ms));
    }
    if want_cds {
        notify_one(apex, T_CDS, cfg, tsig, opts);
    }
    if want_csync {
        notify_one(apex, T_CSYNC, cfg, tsig, opts);
    }
}

fn notify_one(
    apex: &str,
    qtype: RrType,
    cfg: &DsyncConfig,
    tsig: Option<&TsigKey>,
    opts: &NotifySendOpts,
) {
    let mut ev = crate::inline::observe::WideEvent::new("dsync.notify.out");
    ev.set_str("zone", apex);
    ev.set_str("qtype", types::rr_type_to_str(qtype));
    match discover(apex, qtype, cfg) {
        Ok(endpoints) if endpoints.is_empty() => {
            ev.set_str("outcome", "no_endpoint");
        }
        Ok(endpoints) => {
            let mut any_ok = false;
            for ep in &endpoints {
                let mut send_opts = opts.clone();
                if send_opts.report_agent.is_none() {
                    send_opts.report_agent = cfg.report_agent.clone();
                }
                match notify::send_generalized_notify(apex, qtype, &[], &ep.addrs, tsig, &send_opts)
                {
                    Ok(()) => any_ok = true,
                    Err(e) => {
                        let mut e2 = crate::inline::observe::WideEvent::new("dsync.notify.out");
                        e2.set_str("zone", apex);
                        e2.set_str("qtype", types::rr_type_to_str(qtype));
                        e2.error(format!("{e:#}"));
                    }
                }
            }
            ev.set_str("outcome", if any_ok { "ok" } else { "error" });
            ev.set_u64("endpoints", endpoints.len() as u64);
        }
        Err(e) => {
            ev.error(format!("{e:#}"));
        }
    }
}

/// Build a NOTIFY question for generalized notifications (tests / parent listen).
pub fn notify_question(zone: &str, qtype: RrType) -> Question {
    Question {
        name: normalize_owner(zone),
        qtype,
        qclass: CLASS_IN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_round_trip() {
        let d = DsyncRdata {
            rrtype: T_CDS,
            scheme: SCHEME_NOTIFY,
            port: 5359,
            target: "cds-scanner.example.net.".into(),
        };
        let wire = d.encode();
        let back = DsyncRdata::decode(&wire).unwrap();
        assert_eq!(back, d);
        assert_eq!(
            format_presentation(&d),
            "CDS NOTIFY 5359 cds-scanner.example.net."
        );
    }

    #[test]
    fn presentation_notify_mnemonic() {
        let d = parse_presentation_parts("CSYNC", "NOTIFY", "5360", "csync.example.").unwrap();
        assert_eq!(d.rrtype, T_CSYNC);
        assert_eq!(d.scheme, SCHEME_NOTIFY);
        assert_eq!(d.port, 5360);
        assert_eq!(d.target, "csync.example.");
    }

    #[test]
    fn lookup_names() {
        assert_eq!(
            initial_lookup_name("child.example.").unwrap(),
            "child._dsync.example."
        );
        assert_eq!(
            initial_lookup_name("sub.child.example.com.").unwrap(),
            "sub._dsync.child.example.com."
        );
        assert_eq!(
            strip_prefix_lookup_name("child._dsync.example.").unwrap(),
            "_dsync.example."
        );
        assert_eq!(
            child_specific_lookup_name("sub.child.example.", "example.").unwrap(),
            "sub.child._dsync.example."
        );
    }

    #[test]
    fn diff_detects_cds_and_csync() {
        let mut d = SignedDiff {
            from_serial: 1,
            to_serial: 2,
            changes: vec![],
        };
        d.push_add("example.com.", T_A, 300, vec![1, 2, 3, 4]);
        assert!(!diff_wants_cds_notify("example.com.", &d));
        d.push_add("example.com.", T_CDS, 3600, vec![0, 1, 2, 3]);
        assert!(diff_wants_cds_notify("example.com.", &d));
        d.push_add("example.com.", T_CSYNC, 3600, vec![0, 0, 0, 1, 0, 0]);
        assert!(diff_wants_csync_notify("example.com.", &d));
    }

    #[test]
    fn null_scheme_and_zero_port_ignored() {
        let d = DsyncRdata {
            rrtype: T_CDS,
            scheme: 0,
            port: 53,
            target: "x.example.".into(),
        };
        assert!(!d.is_usable_notify());
        let d2 = DsyncRdata {
            scheme: SCHEME_NOTIFY,
            port: 0,
            ..d
        };
        assert!(!d2.is_usable_notify());
    }
}
