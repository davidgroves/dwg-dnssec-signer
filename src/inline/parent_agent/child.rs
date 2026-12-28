//! Child-side views for the parental agent.
//!
//! [`DnsChildSource`] queries every child nameserver the parent delegates to
//! (RFC 7344 §6.1, RFC 7477 §3) with DO set, so callers can validate each
//! server's answers and require that they agree. [`AxfrChildSource`] keeps the
//! legacy TSIG AXFR from one signer for closed / lab setups and is not
//! validated.

use super::validate::Rrset;
use super::wire::{is_authoritative, query, rcode, QueryOpts};
use crate::inline::client::{axfr_pull_opts, ConnectOpts};
use crate::inline::dnsmsg::{ParsedRr, RCODE_NOERROR};
use crate::inline::tsig::TsigKey;
use crate::inline::view::WireRr;
use crate::name::wire::from_wire_name;
use crate::rr::types::{T_A, T_AAAA, T_CDNSKEY, T_CDS, T_CSYNC, T_DNSKEY, T_NS, T_RRSIG, T_SOA};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

/// Apex types every view carries.
pub const APEX_TYPES: [u16; 6] = [T_SOA, T_DNSKEY, T_CDS, T_CDNSKEY, T_NS, T_CSYNC];

pub type RrKey = (String, u16);

/// Where the parental agent reads child data from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ChildSourceKind {
    /// Query every delegated child nameserver and validate (RFC 7344 / 7477).
    #[default]
    Dns,
    /// Legacy: TSIG AXFR from one signer, trusted without DNSSEC validation.
    Axfr,
}

impl ChildSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Axfr => "axfr",
        }
    }
}

/// RRsets one server returned for the child.
#[derive(Clone, Debug, Default)]
pub struct ServerView {
    pub server: String,
    pub rrsets: BTreeMap<RrKey, Rrset>,
}

impl ServerView {
    pub fn new(server: &str) -> Self {
        Self {
            server: server.to_string(),
            rrsets: BTreeMap::new(),
        }
    }

    pub fn rrset(&self, owner: &str, rtype: u16) -> Option<&Rrset> {
        self.rrsets
            .get(&(normalize(owner), rtype))
            .filter(|r| !r.is_empty())
    }

    /// Canonical RDATA (empty when the RRset is absent).
    pub fn rdatas(&self, owner: &str, rtype: u16) -> Vec<Vec<u8>> {
        self.rrset(owner, rtype)
            .map(Rrset::canonical)
            .unwrap_or_default()
    }

    pub fn soa(&self, apex: &str) -> Option<Soa> {
        let rd = self.rrset(apex, T_SOA)?.rdatas.first()?;
        Soa::parse(rd)
    }

    /// NS target names at `apex`.
    pub fn ns_names(&self, apex: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .rdatas(apex, T_NS)
            .iter()
            .filter_map(|rd| from_wire_name(rd).ok().map(|(n, _)| normalize(&n)))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    fn insert(&mut self, rr: &WireRr) {
        let owner = normalize(&rr.owner);
        if rr.rtype == T_RRSIG {
            if rr.rdata.len() < 2 {
                return;
            }
            let covered = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
            self.rrsets
                .entry((owner.clone(), covered))
                .or_insert_with(|| Rrset::new(&owner, covered))
                .push_sig(rr.rdata.clone());
        } else {
            self.rrsets
                .entry((owner.clone(), rr.rtype))
                .or_insert_with(|| Rrset::new(&owner, rr.rtype))
                .push(rr.ttl, rr.rdata.clone());
        }
    }

    /// Group a flat RR list (e.g. an AXFR) into RRsets with their RRSIGs.
    pub fn from_wire_rrs(server: &str, rrs: &[WireRr]) -> Self {
        let mut v = Self::new(server);
        for rr in rrs {
            v.insert(rr);
        }
        v
    }

    fn insert_answer(&mut self, qname: &str, qtype: u16, rrs: &[ParsedRr]) {
        let key = (normalize(qname), qtype);
        self.rrsets
            .entry(key.clone())
            .or_insert_with(|| Rrset::new(&key.0, qtype));
        for rr in rrs {
            if normalize(&rr.owner) != key.0 {
                continue;
            }
            let covers =
                rr.rtype == T_RRSIG && rr.rdata.len() >= 2 && rr.rdata[0..2] == qtype.to_be_bytes();
            if rr.rtype == qtype || covers {
                self.insert(&rr.to_wire_rr());
            }
        }
    }
}

/// The SOA fields the agent needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    pub mname: String,
    pub serial: u32,
}

impl Soa {
    pub fn parse(rd: &[u8]) -> Option<Self> {
        let (mname, n) = from_wire_name(rd).ok()?;
        let (_, n2) = from_wire_name(rd.get(n..)?).ok()?;
        let off = n + n2;
        let serial = u32::from_be_bytes(rd.get(off..off + 4)?.try_into().ok()?);
        Some(Self {
            mname: normalize(&mname),
            serial,
        })
    }
}

/// Everything the agent learned about one child in one poll.
#[derive(Clone, Debug, Default)]
pub struct ChildView {
    pub child: String,
    /// Nameserver names the parent delegates to (or the child apex NS when
    /// servers were overridden).
    pub ns_names: Vec<String>,
    pub servers: Vec<ServerView>,
    /// Per-server fetch failures; any entry makes the view inconsistent.
    pub errors: Vec<String>,
    /// Delegated nameservers (or addresses) that did not answer. RFC 9975:
    /// consistency is required across the responses received, so these do
    /// not make the view inconsistent, but the parental scheduler retries
    /// them with back-off and refuses to shrink the parent meanwhile.
    pub unreachable: Vec<String>,
    /// Delegated nameservers left out after being unreachable for longer
    /// than the configured limit.
    pub dropped: Vec<String>,
}

/// A delegated nameserver did not answer (RFC 9975 retry candidate).
#[derive(Debug)]
pub struct Unreachable(pub String);

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unreachable {}

impl ChildView {
    /// Require every server that answered to agree on child data.
    ///
    /// DNSKEY / CDS / CDNSKEY / NS / glue RDATA must match exactly. SOA
    /// serials must match between servers that share an SOA MNAME (one
    /// provider); multi-signer providers number serials independently.
    /// CSYNC flags and type bitmap must match; its serial is per provider.
    pub fn consistent(&self) -> Result<&ServerView> {
        if !self.errors.is_empty() {
            bail!("child nameservers incomplete: {}", self.errors.join("; "));
        }
        let Some(first) = self.servers.first() else {
            if !self.unreachable.is_empty() {
                return Err(Unreachable(format!(
                    "no child nameserver answered: {}",
                    self.unreachable.join("; ")
                ))
                .into());
            }
            bail!("no child nameservers answered");
        };
        let apex = normalize(&self.child);
        let data_keys = |v: &ServerView| -> BTreeSet<RrKey> {
            v.rrsets
                .iter()
                .filter(|(k, r)| !r.is_empty() && k.1 != T_SOA && k.1 != T_CSYNC)
                .map(|(k, _)| k.clone())
                .collect()
        };
        let base_keys = data_keys(first);
        let mut serial_by_mname: BTreeMap<String, (u32, String)> = BTreeMap::new();
        for v in &self.servers {
            if data_keys(v) != base_keys {
                bail!(
                    "child nameservers disagree: {} and {} publish different RRsets",
                    first.server,
                    v.server
                );
            }
            for (owner, t) in &base_keys {
                if v.rdatas(owner, *t) != first.rdatas(owner, *t) {
                    bail!(
                        "child nameservers disagree on {owner} type {t}: {} vs {}",
                        first.server,
                        v.server
                    );
                }
            }
            if csync_shape(first, &apex) != csync_shape(v, &apex) {
                bail!(
                    "child nameservers disagree on CSYNC: {} vs {}",
                    first.server,
                    v.server
                );
            }
            if let Some(soa) = v.soa(&apex) {
                match serial_by_mname.get(&soa.mname) {
                    Some((s, srv)) if *s != soa.serial => bail!(
                        "child SOA serial differs between {srv} ({s}) and {} ({})",
                        v.server,
                        soa.serial
                    ),
                    Some(_) => {}
                    None => {
                        serial_by_mname.insert(soa.mname, (soa.serial, v.server.clone()));
                    }
                }
            }
        }
        Ok(first)
    }

    /// Hash of everything fetched (RDATA and RRSIGs) to skip repeat work.
    pub fn fingerprint(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.child.hash(&mut h);
        self.errors.hash(&mut h);
        for v in &self.servers {
            v.server.hash(&mut h);
            for (k, r) in &v.rrsets {
                k.hash(&mut h);
                r.canonical().hash(&mut h);
                let mut sigs = r.sigs.clone();
                sigs.sort();
                sigs.hash(&mut h);
            }
        }
        h.finish()
    }
}

fn csync_shape(v: &ServerView, apex: &str) -> Vec<Vec<u8>> {
    v.rdatas(apex, T_CSYNC)
        .into_iter()
        .map(|rd| rd.get(4..).map(<[u8]>::to_vec).unwrap_or_default())
        .collect()
}

/// A way to fetch child data.
pub trait ChildSource: Send + Sync {
    fn fetch(&self, child: &str) -> Result<ChildView>;
    fn kind(&self) -> ChildSourceKind;
}

/// Legacy AXFR source (one server, TSIG- or SIG(0)-authenticated, not validated).
pub struct AxfrChildSource {
    pub server: String,
    pub tsig: Option<TsigKey>,
    pub sig0: Option<crate::inline::sig0::Sig0Key>,
}

impl ChildSource for AxfrChildSource {
    fn fetch(&self, child: &str) -> Result<ChildView> {
        let child = normalize(child);
        let rrs = axfr_pull_opts(
            self.server.as_str(),
            &child,
            self.tsig.as_ref(),
            &ConnectOpts {
                sig0: self.sig0.clone(),
                gss: crate::inline::gss_tsig::daemon_state().enabled(),
                ..ConnectOpts::default()
            },
        )
        .with_context(|| format!("AXFR {child} from {}", self.server))?;
        let view = ServerView::from_wire_rrs(&self.server, &rrs);
        Ok(ChildView {
            ns_names: view.ns_names(&child),
            unreachable: Vec::new(),
            dropped: Vec::new(),
            child,
            servers: vec![view],
            errors: Vec::new(),
        })
    }

    fn kind(&self) -> ChildSourceKind {
        ChildSourceKind::Axfr
    }
}

/// Validated source: every nameserver in the parent's delegation.
pub struct DnsChildSource {
    /// Parent authoritative used to read the delegation (NS + glue).
    pub parent: String,
    /// Explicit child server `HOST:PORT` list; replaces delegation discovery.
    pub servers: Vec<String>,
    pub timeout: Duration,
    /// TSIG for the delegation query at the parent (child queries are unsigned).
    pub parent_tsig: Option<TsigKey>,
    /// Port for nameservers found in the delegation (53 outside tests).
    pub port: u16,
    /// Validating resolvers (RFC 9975 §3): every address of every delegated
    /// nameserver is looked up here with the AD bit required. Empty keeps
    /// the legacy glue / system-resolver lookup (tests only; the CLI
    /// requires `--resolver`).
    pub resolvers: Vec<String>,
    /// Nameservers unreachable since (unix seconds), kept across polls.
    pub unreachable_since: Mutex<BTreeMap<(String, String), i64>>,
    /// Drop a nameserver from consideration after this long unreachable.
    pub drop_after: Duration,
}

/// One delegated nameserver and every address to query.
#[derive(Clone, Debug)]
pub struct NsTarget {
    pub name: String,
    pub addrs: Vec<String>,
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

impl DnsChildSource {
    /// Nameserver names from the parent's referral, with the glue the
    /// parent offers (a hint only once resolvers are configured).
    fn referral(&self, child: &str) -> Result<Vec<(String, BTreeSet<IpAddr>)>> {
        let opts = QueryOpts {
            dnssec_ok: false,
            recursion: false,
            timeout: self.timeout,
            tsig: self.parent_tsig.as_ref(),
        };
        let resp = query(&self.parent, child, T_NS, opts)
            .with_context(|| format!("delegation NS for {child} at {}", self.parent))?;
        if rcode(&resp) != RCODE_NOERROR {
            bail!(
                "delegation NS for {child}: rcode {} from {}",
                rcode(&resp),
                self.parent
            );
        }
        let mut names = BTreeSet::new();
        for rr in resp.answers.iter().chain(resp.authority.iter()) {
            if rr.rtype == T_NS && normalize(&rr.owner) == child {
                if let Ok((n, _)) = from_wire_name(&rr.rdata) {
                    names.insert(normalize(&n));
                }
            }
        }
        if names.is_empty() {
            bail!("parent {} has no delegation NS for {child}", self.parent);
        }
        Ok(names
            .into_iter()
            .map(|ns| {
                let glue = resp
                    .additional
                    .iter()
                    .filter(|rr| normalize(&rr.owner) == ns)
                    .filter_map(|rr| ip_from_rr(rr.rtype, &rr.rdata))
                    .collect();
                (ns, glue)
            })
            .collect())
    }

    /// Every A / AAAA address of `ns` from the validating resolvers; each
    /// answer must carry the AD bit (RFC 9975 §3).
    fn validated_addrs(&self, ns: &str) -> Result<BTreeSet<IpAddr>> {
        let opts = QueryOpts {
            dnssec_ok: true,
            recursion: true,
            timeout: self.timeout,
            tsig: None,
        };
        let mut last = None;
        for r in &self.resolvers {
            let mut addrs = BTreeSet::new();
            let mut ok = true;
            for t in [T_A, T_AAAA] {
                match query(r, ns, t, opts) {
                    Ok(resp)
                        if matches!(
                            rcode(&resp),
                            RCODE_NOERROR | crate::inline::dnsmsg::RCODE_NXDOMAIN
                        ) =>
                    {
                        if !super::wire::is_authenticated_data(&resp) {
                            bail!("resolver {r}: answer for {ns} lacks the AD bit");
                        }
                        addrs.extend(
                            resp.answers
                                .iter()
                                .filter(|rr| rr.rtype == t && normalize(&rr.owner) == ns)
                                .filter_map(|rr| ip_from_rr(rr.rtype, &rr.rdata)),
                        );
                    }
                    Ok(resp) => {
                        last = Some(format!("resolver {r}: rcode {} for {ns}", rcode(&resp)));
                        ok = false;
                        break;
                    }
                    Err(e) => {
                        last = Some(format!("resolver {r}: {e:#}"));
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return Ok(addrs);
            }
        }
        bail!(last.unwrap_or_else(|| "no resolver configured".into()))
    }

    /// Nameserver names and `ip:port` targets from the parent's referral.
    pub fn delegation(&self, child: &str) -> Result<(Vec<String>, Vec<String>)> {
        let t = self.targets(child)?;
        let names = t.iter().map(|n| n.name.clone()).collect();
        let addrs = t.into_iter().flat_map(|n| n.addrs).collect::<BTreeSet<_>>();
        Ok((names, addrs.into_iter().collect()))
    }

    /// Delegated nameservers with every address to query.
    pub fn targets(&self, child: &str) -> Result<Vec<NsTarget>> {
        let child = normalize(child);
        let mut out = Vec::new();
        for (ns, glue) in self.referral(&child)? {
            let addrs: BTreeSet<IpAddr> = if !self.resolvers.is_empty() {
                let a = self.validated_addrs(&ns)?;
                if a.is_empty() {
                    bail!("no validated address for child NS {ns}");
                }
                a
            } else if !glue.is_empty() {
                glue
            } else {
                if in_bailiwick(&ns, &child) {
                    bail!("in-bailiwick NS {ns} for {child} has no glue at the parent");
                }
                let spec = format!("{}:{}", ns.trim_end_matches('.'), self.port);
                crate::inline::dns_target::resolve_target(&spec, self.port)
                    .map(|v| v.into_iter().map(|a| a.ip()).collect())
                    .unwrap_or_default()
            };
            if addrs.is_empty() {
                bail!("no address for child NS {ns}");
            }
            out.push(NsTarget {
                name: ns,
                addrs: addrs
                    .into_iter()
                    .map(|ip| {
                        crate::inline::dns_target::format_socket(SocketAddr::new(ip, self.port))
                    })
                    .collect(),
            });
        }
        Ok(out)
    }

    /// Nameservers still unreachable past `drop_after` are left out.
    fn dropped_now(&self, child: &str, ns: &str) -> bool {
        let since = self
            .unreachable_since
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        since
            .get(&(child.to_string(), ns.to_string()))
            .is_some_and(|t| now_unix() - t >= self.drop_after.as_secs() as i64)
    }

    fn mark(&self, child: &str, ns: &str, reachable: bool) {
        let mut m = self
            .unreachable_since
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let key = (child.to_string(), ns.to_string());
        if reachable {
            m.remove(&key);
        } else {
            m.entry(key).or_insert_with(now_unix);
        }
    }

    fn fetch_server(&self, server: &str, child: &str) -> Result<ServerView> {
        let mut view = ServerView::new(server);
        let opts = QueryOpts::authoritative(self.timeout);
        for t in APEX_TYPES {
            fetch_rrset(&mut view, server, child, t, opts)?;
        }
        for ns in view.ns_names(child) {
            if ns != child && in_bailiwick(&ns, child) {
                for t in [T_A, T_AAAA] {
                    fetch_rrset(&mut view, server, &ns, t, opts)?;
                }
            }
        }
        Ok(view)
    }
}

fn fetch_rrset(
    view: &mut ServerView,
    server: &str,
    qname: &str,
    qtype: u16,
    opts: QueryOpts<'_>,
) -> Result<()> {
    let resp = query(server, qname, qtype, opts)?;
    let rc = rcode(&resp);
    if rc != RCODE_NOERROR {
        bail!("{qname} type {qtype}: rcode {rc}");
    }
    if !is_authoritative(&resp) {
        bail!("{qname} type {qtype}: answer not authoritative");
    }
    view.insert_answer(qname, qtype, &resp.answers);
    Ok(())
}

impl ChildSource for DnsChildSource {
    fn fetch(&self, child: &str) -> Result<ChildView> {
        let child = normalize(child);
        let mut view = ChildView {
            child: child.clone(),
            ..Default::default()
        };
        if !self.servers.is_empty() {
            for server in &self.servers {
                match self.fetch_server(server, &child) {
                    Ok(v) => view.servers.push(v),
                    Err(e) => view.errors.push(format!("{server}: {e:#}")),
                }
            }
            let mut all: BTreeSet<String> = BTreeSet::new();
            for v in &view.servers {
                all.extend(v.ns_names(&child));
            }
            view.ns_names = all.into_iter().collect();
            return Ok(view);
        }
        for ns in self.targets(&child)? {
            view.ns_names.push(ns.name.clone());
            if self.dropped_now(&child, &ns.name) {
                view.dropped.push(ns.name.clone());
                continue;
            }
            // Every address of the nameserver is queried (RFC 9975 §3).
            let mut failed = Vec::new();
            for addr in &ns.addrs {
                match self.fetch_server(addr, &child) {
                    Ok(v) => view.servers.push(v),
                    Err(e) => failed.push(format!("{addr}: {e:#}")),
                }
            }
            // RFC 9975 §3: every address must be queried; one silent
            // address leaves the nameserver unconfirmed, so retry it.
            self.mark(&child, &ns.name, failed.is_empty());
            if !failed.is_empty() {
                view.unreachable
                    .push(format!("{} ({})", ns.name, failed.join(", ")));
            }
        }
        Ok(view)
    }

    fn kind(&self) -> ChildSourceKind {
        ChildSourceKind::Dns
    }
}

fn ip_from_rr(rtype: u16, rd: &[u8]) -> Option<IpAddr> {
    match rtype {
        T_A if rd.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]))),
        T_AAAA if rd.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(rd);
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
        _ => None,
    }
}

pub fn in_bailiwick(name: &str, apex: &str) -> bool {
    let n = normalize(name);
    let a = normalize(apex);
    a == "." || n == a || n.ends_with(&format!(".{a}"))
}

pub fn normalize(name: &str) -> String {
    let mut n = name.trim().to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::wire::to_wire_name;

    fn rr(owner: &str, rtype: u16, rdata: Vec<u8>) -> WireRr {
        WireRr {
            owner: owner.into(),
            rtype,
            ttl: 300,
            rdata,
        }
    }

    fn soa(mname: &str, serial: u32) -> Vec<u8> {
        let mut rd = to_wire_name(mname).unwrap();
        rd.extend(to_wire_name("h.child.test.").unwrap());
        for v in [serial, 1, 1, 1, 1] {
            rd.extend_from_slice(&v.to_be_bytes());
        }
        rd
    }

    fn view(server: &str, cds: u8, mname: &str, serial: u32) -> ServerView {
        ServerView::from_wire_rrs(
            server,
            &[
                rr("child.test.", T_SOA, soa(mname, serial)),
                rr("child.test.", T_CDS, vec![0, 1, 13, 2, cds]),
                rr(
                    "child.test.",
                    T_RRSIG,
                    vec![0, T_CDS as u8, 13, 2, 0, 0, 0, 0],
                ),
                rr(
                    "child.test.",
                    T_NS,
                    to_wire_name("ns1.child.test.").unwrap(),
                ),
            ],
        )
    }

    fn cv(servers: Vec<ServerView>) -> ChildView {
        ChildView {
            child: "child.test.".into(),
            servers,
            ..Default::default()
        }
    }

    #[test]
    fn groups_rrsigs_by_covered_type() {
        let v = view("a", 1, "ns1.child.test.", 5);
        let r = v.rrset("child.test.", T_CDS).unwrap();
        assert_eq!(r.rdatas.len(), 1);
        assert_eq!(r.sigs.len(), 1);
        assert_eq!(v.soa("child.test.").unwrap().serial, 5);
        assert_eq!(v.ns_names("child.test."), vec!["ns1.child.test."]);
    }

    #[test]
    fn consistency_requires_identical_data() {
        let ok = cv(vec![view("a", 1, "m.", 5), view("b", 1, "m.", 5)]);
        assert!(ok.consistent().is_ok());
        let bad = cv(vec![view("a", 1, "m.", 5), view("b", 2, "m.", 5)]);
        let e = bad.consistent().unwrap_err().to_string();
        assert!(e.contains("disagree"), "{e}");
    }

    #[test]
    fn serial_checked_per_provider() {
        // Two providers (different MNAME) may differ; same provider may not.
        let multi = cv(vec![view("a", 1, "m0.", 5), view("b", 1, "m1.", 9)]);
        assert!(multi.consistent().is_ok());
        let lag = cv(vec![view("a", 1, "m0.", 5), view("b", 1, "m0.", 6)]);
        assert!(lag.consistent().is_err());
    }

    #[test]
    fn unreachable_servers_are_not_inconsistency() {
        let mut v = cv(vec![view("a", 1, "m.", 5)]);
        v.unreachable.push("ns2: timeout".into());
        assert!(v.consistent().is_ok());
        let none = ChildView {
            child: "child.test.".into(),
            unreachable: vec!["ns1: timeout".into()],
            ..Default::default()
        };
        let e = none.consistent().unwrap_err();
        assert!(e.downcast_ref::<Unreachable>().is_some(), "{e}");
    }

    #[test]
    fn fetch_errors_make_view_inconsistent() {
        let mut v = cv(vec![view("a", 1, "m.", 5)]);
        v.errors.push("b: timeout".into());
        assert!(v.consistent().is_err());
        assert_ne!(
            v.fingerprint(),
            cv(vec![view("a", 1, "m.", 5)]).fingerprint()
        );
    }
}
