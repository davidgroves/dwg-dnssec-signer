//! Outbound DNS peer targets: IP literals or hostnames.
//!
//! Hostnames are accepted with a non-fatal warning. Resolution uses the
//! Hickory stub resolver against the host `/etc/resolv.conf` so TTLs are
//! visible. Optional DNSSEC validation is off by default.
//! See `docs/src/guides/hostname-targets.md`.

use crate::inline::observe::WideEvent;
use anyhow::{bail, ensure, Context, Result};
#[cfg(test)]
use hickory_resolver::config::ResolverConfig;
use hickory_resolver::config::{LookupIpStrategy, ResolveHosts, ResolverOpts};
#[cfg(test)]
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::dnssec::Proof;
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::RData;
#[cfg(test)]
use hickory_resolver::Resolver;
use hickory_resolver::TokioResolver;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Default DNS port when a target omits `:port`.
pub const DEFAULT_DNS_PORT: u16 = 53;
/// Floor applied to observed TTLs so a 0-TTL answer cannot spin the stub.
pub const MIN_REFRESH_SECS: u32 = 5;
/// Retry interval after a lookup failure when a last-known-good set exists.
pub const FAILURE_RETRY_SECS: u32 = 5;

fn min_refresh_secs() -> u32 {
    crate::tune::hostname_min_refresh_secs()
}
fn failure_retry_secs() -> u32 {
    crate::tune::hostname_failure_retry_secs()
}
fn query_timeout() -> Duration {
    crate::tune::hostname_query_timeout()
}

/// DNSSEC policy for hostname-target lookups.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HostnameTargetDnssec {
    /// Accept unsigned and signed answers (default). Local validation is off.
    #[default]
    Off,
    /// Require a DNSSEC Secure proof for every A/AAAA/CNAME that produced the set.
    Require,
}

impl HostnameTargetDnssec {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Require => "require",
        }
    }
}

/// Parse `[daemon].hostname_target_dnssec` / CLI (`off` or `require`).
pub fn parse_hostname_target_dnssec(s: &str) -> Result<HostnameTargetDnssec> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "off" => Ok(HostnameTargetDnssec::Off),
        "require" => Ok(HostnameTargetDnssec::Require),
        other => bail!("hostname_target_dnssec must be \"off\" or \"require\", got {other:?}"),
    }
}

/// Parsed outbound peer: a stable IP literal, or a hostname that must be resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsTarget {
    Ip(SocketAddr),
    Name { host: String, port: u16 },
}

impl DnsTarget {
    pub fn is_hostname(&self) -> bool {
        matches!(self, Self::Name { .. })
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(a) => a.port(),
            Self::Name { port, .. } => *port,
        }
    }
}

/// Successful A/AAAA lookup (after CNAME chase).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupAnswer {
    pub addrs: Vec<IpAddr>,
    /// Minimum TTL among the records that produced `addrs` (and chased CNAMEs).
    pub ttl_secs: u32,
}

/// Lookup failure class (documented operator behaviour).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupFail {
    Nxdomain,
    Nodata,
    Servfail,
    Timeout,
    DnssecBogus,
    DnssecInsecure,
    DnssecIndeterminate,
    Other(String),
}

impl LookupFail {
    fn as_str(&self) -> &str {
        match self {
            Self::Nxdomain => "nxdomain",
            Self::Nodata => "nodata",
            Self::Servfail => "servfail",
            Self::Timeout => "timeout",
            Self::DnssecBogus => "dnssec_bogus",
            Self::DnssecInsecure => "dnssec_insecure",
            Self::DnssecIndeterminate => "dnssec_indeterminate",
            Self::Other(_) => "error",
        }
    }
}

impl std::fmt::Display for LookupFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Other(s) => write!(f, "{s}"),
            other => write!(f, "{}", other.as_str()),
        }
    }
}

/// Injectable hostname lookup (production: Hickory stub; tests: mock).
pub trait HostLookup: Send + Sync {
    fn lookup_a_aaaa(&self, host: &str) -> Result<LookupAnswer, LookupFail>;
}

struct CacheEntry {
    addrs: Vec<SocketAddr>,
    /// Monotonic milliseconds when this entry should be refreshed.
    refresh_at_ms: u64,
    last_good: bool,
}

struct CacheState {
    entries: HashMap<(String, u16), CacheEntry>,
}

fn cache() -> &'static Mutex<CacheState> {
    static CACHE: OnceLock<Mutex<CacheState>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(CacheState {
            entries: HashMap::new(),
        })
    })
}

fn lookup_override() -> &'static Mutex<Option<Arc<dyn HostLookup>>> {
    static LOOKUP: OnceLock<Mutex<Option<Arc<dyn HostLookup>>>> = OnceLock::new();
    LOOKUP.get_or_init(|| Mutex::new(None))
}

fn dnssec_mode() -> &'static Mutex<HostnameTargetDnssec> {
    static MODE: OnceLock<Mutex<HostnameTargetDnssec>> = OnceLock::new();
    MODE.get_or_init(|| Mutex::new(HostnameTargetDnssec::Off))
}

fn resolver_slot() -> &'static Mutex<Option<(HostnameTargetDnssec, TokioResolver)>> {
    static SLOT: OnceLock<Mutex<Option<(HostnameTargetDnssec, TokioResolver)>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

static TEST_CLOCK_MS: AtomicU64 = AtomicU64::new(0);
static PROCESS_START: OnceLock<Instant> = OnceLock::new();

fn now_ms() -> u64 {
    let fake = TEST_CLOCK_MS.load(Ordering::Relaxed);
    if fake != 0 {
        return fake;
    }
    PROCESS_START
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// Install hostname-target DNSSEC policy. Clears the address cache when the
/// mode changes so a previous unsigned set cannot satisfy `require`.
pub fn configure_hostname_resolver(mode: HostnameTargetDnssec) {
    let mut current = lock_or_recover(dnssec_mode());
    if *current != mode {
        *current = mode;
        drop(current);
        lock_or_recover(cache()).entries.clear();
        *lock_or_recover(resolver_slot()) = None;
    }
}

/// Current hostname-target DNSSEC policy.
pub fn hostname_target_dnssec() -> HostnameTargetDnssec {
    *lock_or_recover(dnssec_mode())
}

/// Parse `host:port`, `ipv4:port`, `[ipv6]:port`, bare hostname, or bare IP.
pub fn parse_dns_target(spec: &str, default_port: u16) -> Result<DnsTarget> {
    let s = spec.trim();
    ensure!(!s.is_empty(), "empty DNS target");
    ensure!(default_port != 0, "default port must be non-zero");

    if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .with_context(|| format!("invalid IPv6 target {spec:?} (missing ])"))?;
        let ip: Ipv6Addr = rest[..end]
            .parse()
            .with_context(|| format!("invalid IPv6 address in {spec:?}"))?;
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            default_port
        } else {
            let p = after
                .strip_prefix(':')
                .with_context(|| format!("invalid IPv6 target {spec:?}"))?;
            parse_port(p, spec)?
        };
        return Ok(DnsTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
    }

    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(DnsTarget::Ip(sa));
    }

    // Unbracketed IPv6 with a trailing :port (legacy ToSocketAddrs form).
    // Must run before bare IpAddr parse: `2001:db8::1:53` is also a valid IPv6.
    if s.matches(':').count() >= 2 {
        if let Some((left, right)) = s.rsplit_once(':') {
            if let (Ok(ip), Ok(port)) = (left.parse::<Ipv6Addr>(), right.parse::<u16>()) {
                ensure!(port != 0, "port 0 in {spec:?}");
                return Ok(DnsTarget::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
            }
        }
        if let Ok(ip) = s.parse::<Ipv6Addr>() {
            return Ok(DnsTarget::Ip(SocketAddr::new(IpAddr::V6(ip), default_port)));
        }
        bail!("invalid DNS target {spec:?} (bracket IPv6 as [addr]:port)");
    }

    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(DnsTarget::Ip(SocketAddr::new(ip, default_port)));
    }

    if let Some((host, port_s)) = s.rsplit_once(':') {
        if !host.is_empty() && port_s.chars().all(|c| c.is_ascii_digit()) {
            let port = parse_port(port_s, spec)?;
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                return Ok(DnsTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)));
            }
            let host = normalize_hostname(host)?;
            return Ok(DnsTarget::Name { host, port });
        }
    }

    let host = normalize_hostname(s)?;
    Ok(DnsTarget::Name {
        host,
        port: default_port,
    })
}

fn parse_port(s: &str, spec: &str) -> Result<u16> {
    let port: u16 = s
        .parse()
        .with_context(|| format!("invalid port in {spec:?}"))?;
    ensure!(port != 0, "port 0 in {spec:?}");
    Ok(port)
}

fn normalize_hostname(host: &str) -> Result<String> {
    let mut h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    ensure!(!h.is_empty(), "empty hostname");
    ensure!(h.len() <= 253, "hostname too long: {host}");
    ensure!(
        h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_'),
        "invalid hostname {host:?}"
    );
    for label in h.split('.') {
        ensure!(!label.is_empty(), "empty label in hostname {host:?}");
        ensure!(label.len() <= 63, "label too long in hostname {host:?}");
    }
    // Store without trailing dot; queries add it.
    if h.ends_with('.') {
        h.pop();
    }
    Ok(h)
}

/// True when `spec` is a hostname target (not an IP literal).
pub fn spec_is_hostname(spec: &str, default_port: u16) -> bool {
    parse_dns_target(spec, default_port)
        .map(|t| t.is_hostname())
        .unwrap_or(false)
}

/// Format a resolved socket the same way config IP targets are stored.
pub fn format_socket(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

/// Expand one configured target to the current address set.
///
/// IP literals return a single address and never trigger DNS. Hostnames use
/// the TTL cache; on lookup failure after a previous success the last-known-good
/// set is kept and a warning is emitted.
pub fn resolve_target(spec: &str, default_port: u16) -> Result<Vec<SocketAddr>> {
    match parse_dns_target(spec, default_port)? {
        DnsTarget::Ip(addr) => Ok(vec![addr]),
        DnsTarget::Name { host, port } => resolve_hostname(&host, port),
    }
}

/// Expand every spec; concatenate all addresses. Dedup while preserving order.
pub fn resolve_targets(specs: &[String], default_port: u16) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for spec in specs {
        for addr in resolve_target(spec, default_port)? {
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    Ok(out)
}

/// Expand specs to `ip:port` strings (IPv6 bracketed).
pub fn expand_specs_to_ip_strings(specs: &[String], default_port: u16) -> Result<Vec<String>> {
    Ok(resolve_targets(specs, default_port)?
        .into_iter()
        .map(format_socket)
        .collect())
}

fn resolve_hostname(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let key = (host.to_string(), port);
    let now = now_ms();
    {
        let guard = lock_or_recover(cache());
        if let Some(ent) = guard.entries.get(&key) {
            if now < ent.refresh_at_ms && !ent.addrs.is_empty() {
                return Ok(ent.addrs.clone());
            }
        }
    }

    match current_lookup().lookup_a_aaaa(host) {
        Ok(ans) if !ans.addrs.is_empty() => {
            let ttl = ans.ttl_secs.max(min_refresh_secs());
            let mut addrs: Vec<SocketAddr> = ans
                .addrs
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            sort_addrs(&mut addrs);
            addrs.dedup();
            let mut guard = lock_or_recover(cache());
            guard.entries.insert(
                key,
                CacheEntry {
                    addrs: addrs.clone(),
                    refresh_at_ms: now.saturating_add(u64::from(ttl) * 1000),
                    last_good: true,
                },
            );
            Ok(addrs)
        }
        Ok(_) => keep_last_good_or_fail(host, port, LookupFail::Nodata),
        Err(fail) => keep_last_good_or_fail(host, port, fail),
    }
}

fn keep_last_good_or_fail(host: &str, port: u16, fail: LookupFail) -> Result<Vec<SocketAddr>> {
    let key = (host.to_string(), port);
    let now = now_ms();
    let mut guard = lock_or_recover(cache());
    if let Some(ent) = guard.entries.get_mut(&key) {
        if ent.last_good && !ent.addrs.is_empty() {
            ent.refresh_at_ms = now.saturating_add(u64::from(failure_retry_secs()) * 1000);
            let kept = ent.addrs.clone();
            drop(guard);
            emit_warn(
                "dns_target.lookup_failed",
                &format!(
                    "hostname target {host}:{port} lookup failed ({fail}); keeping last known good addresses"
                ),
                &[
                    ("host", host),
                    ("reason", fail.as_str()),
                    ("policy", "keep_last_known_good"),
                ],
            );
            return Ok(kept);
        }
    }
    drop(guard);
    emit_warn(
        "dns_target.lookup_failed",
        &format!("hostname target {host}:{port} lookup failed ({fail}); no last known good set"),
        &[("host", host), ("reason", fail.as_str())],
    );
    bail!("hostname target {host}:{port} lookup failed: {fail}")
}

/// TCP-connect to the first reachable address of a (possibly hostname) target.
pub fn connect_tcp(spec: &str, timeout: Duration) -> Result<std::net::TcpStream> {
    let addrs = resolve_target(spec, DEFAULT_DNS_PORT)?;
    ensure!(!addrs.is_empty(), "no address for {spec}");
    let mut last_err = None;
    for addr in addrs {
        match std::net::TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("connect {spec}")))
    .with_context(|| format!("connect {spec}"))
}

fn sort_addrs(addrs: &mut [SocketAddr]) {
    addrs.sort_by_key(|a| match a {
        SocketAddr::V6(_) => (0u8, a.to_string()),
        SocketAddr::V4(_) => (1u8, a.to_string()),
    });
}

fn current_lookup() -> Arc<dyn HostLookup> {
    if let Some(over) = lock_or_recover(lookup_override()).clone() {
        return over;
    }
    Arc::new(SystemLookup)
}

/// Emit a non-fatal warning that a hostname target is configured.
pub fn warn_hostname_target(field: &str, spec: &str) {
    let msg = format!(
        "hostname DNS target is not recommended: {field}={spec:?} (answers can be inconsistent across resolvers and time; prefer an IP address)"
    );
    eprintln!("warning: {msg}");
    emit_warn(
        "dns_target.hostname",
        &msg,
        &[("field", field), ("target", spec)],
    );
}

fn emit_warn(event: &str, warning: &str, fields: &[(&str, &str)]) {
    let mut ev = WideEvent::new(event);
    ev.warn(warning);
    for (k, v) in fields {
        ev.set_str(k, *v);
    }
    ev.finish();
}

/// Validate syntax of one target. Does not resolve.
pub fn validate_target(spec: &str, default_port: u16, ctx: &str) -> Result<DnsTarget> {
    parse_dns_target(spec, default_port)
        .with_context(|| format!("{ctx}: invalid DNS target {spec:?}"))
}

/// Warn (non-fatal) for each hostname in `specs`.
pub fn warn_hostname_specs(field: &str, specs: &[String], default_port: u16) {
    for spec in specs {
        if spec_is_hostname(spec, default_port) {
            warn_hostname_target(field, spec);
        }
    }
}

/// Prefetch hostname specs so the first send/query can use a cached set.
/// Lookup failure is a warning, not a start error.
pub fn prefetch_hostname_specs(specs: &[String], default_port: u16) {
    for spec in specs {
        if spec_is_hostname(spec, default_port) {
            let _ = resolve_target(spec, default_port);
        }
    }
}

struct SystemLookup;

impl HostLookup for SystemLookup {
    fn lookup_a_aaaa(&self, host: &str) -> Result<LookupAnswer, LookupFail> {
        let resolver = system_resolver()?;
        let mode = hostname_target_dnssec();
        lookup_with_resolver(&resolver, host, mode)
    }
}

fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn apply_resolver_opts(opts: &mut ResolverOpts, mode: HostnameTargetDnssec) {
    opts.ip_strategy = LookupIpStrategy::Ipv6AndIpv4;
    opts.timeout = query_timeout();
    opts.attempts = crate::tune::hostname_query_attempts() as usize;
    opts.try_tcp_on_error = true;
    opts.preserve_intermediates = true;
    opts.validate = matches!(mode, HostnameTargetDnssec::Require);
    if matches!(mode, HostnameTargetDnssec::Require) {
        // Hosts-file answers are not DNSSEC Secure.
        opts.use_hosts_file = ResolveHosts::Never;
    }
}

fn system_resolver() -> Result<TokioResolver, LookupFail> {
    let mode = hostname_target_dnssec();
    {
        let slot = lock_or_recover(resolver_slot());
        if let Some((cached_mode, resolver)) = slot.as_ref() {
            if *cached_mode == mode {
                return Ok(resolver.clone());
            }
        }
    }
    let mut builder = TokioResolver::builder_tokio()
        .map_err(|e| LookupFail::Other(format!("read resolv.conf: {e}")))?;
    apply_resolver_opts(builder.options_mut(), mode);
    let resolver = builder
        .build()
        .map_err(|e| LookupFail::Other(format!("build stub resolver: {e}")))?;
    *lock_or_recover(resolver_slot()) = Some((mode, resolver.clone()));
    Ok(resolver)
}

fn resolver_runtime() -> Result<&'static tokio::runtime::Runtime, LookupFail> {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    if let Some(rt) = RT.get() {
        return Ok(rt);
    }
    let built = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("dwg-dns-target")
        .build()
        .map_err(|e| LookupFail::Other(format!("hostname resolver runtime: {e}")))?;
    Ok(RT.get_or_init(|| built))
}

fn block_on_resolver<T: Send>(fut: impl Future<Output = T> + Send) -> Result<T, LookupFail> {
    let rt = resolver_runtime()?;
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(|| rt.block_on(fut))
                .join()
                .map_err(|_| LookupFail::Other("hostname resolver thread panicked".into()))
        })
    } else {
        Ok(rt.block_on(fut))
    }
}

fn lookup_with_resolver(
    resolver: &TokioResolver,
    host: &str,
    mode: HostnameTargetDnssec,
) -> Result<LookupAnswer, LookupFail> {
    let host = host.to_string();
    block_on_resolver(async move {
        let lookup = resolver
            .lookup_ip(host.as_str())
            .await
            .map_err(classify_net_error)?;
        answer_from_lookup(&lookup, mode)
    })?
}

fn answer_from_lookup(
    lookup: &hickory_resolver::lookup_ip::LookupIp,
    mode: HostnameTargetDnssec,
) -> Result<LookupAnswer, LookupFail> {
    let answers = lookup.as_lookup().answers();
    if matches!(mode, HostnameTargetDnssec::Require) {
        require_secure_records(answers)?;
    }
    let mut addrs = Vec::new();
    let mut ttls = Vec::new();
    for rec in answers {
        match &rec.data {
            RData::A(a) => {
                addrs.push(IpAddr::V4(a.0));
                ttls.push(rec.ttl);
            }
            RData::AAAA(a) => {
                addrs.push(IpAddr::V6(a.0));
                ttls.push(rec.ttl);
            }
            RData::CNAME(_) => ttls.push(rec.ttl),
            _ => {}
        }
    }
    if addrs.is_empty() {
        for ip in lookup.iter() {
            addrs.push(ip);
        }
    }
    if addrs.is_empty() {
        return Err(LookupFail::Nodata);
    }
    addrs.sort();
    addrs.dedup();
    let ttl_secs = ttls.into_iter().min().unwrap_or_else(|| {
        lookup
            .valid_until()
            .saturating_duration_since(Instant::now())
            .as_secs() as u32
    });
    Ok(LookupAnswer { addrs, ttl_secs })
}

fn require_secure_records(
    records: &[hickory_resolver::proto::rr::Record],
) -> Result<(), LookupFail> {
    let mut saw = false;
    for rec in records {
        match &rec.data {
            RData::A(_) | RData::AAAA(_) | RData::CNAME(_) => {
                saw = true;
                match rec.proof {
                    Proof::Secure => {}
                    Proof::Bogus => return Err(LookupFail::DnssecBogus),
                    Proof::Insecure => return Err(LookupFail::DnssecInsecure),
                    Proof::Indeterminate => return Err(LookupFail::DnssecIndeterminate),
                }
            }
            _ => {}
        }
    }
    if !saw {
        return Err(LookupFail::DnssecIndeterminate);
    }
    Ok(())
}

fn classify_net_error(err: NetError) -> LookupFail {
    if err.is_nx_domain() {
        return LookupFail::Nxdomain;
    }
    if err.is_no_records_found() {
        return LookupFail::Nodata;
    }
    match err {
        NetError::Timeout => LookupFail::Timeout,
        NetError::Dns(DnsError::DnssecBogus) => LookupFail::DnssecBogus,
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail)) => LookupFail::Servfail,
        other => LookupFail::Other(other.to_string()),
    }
}

/// Build a stub resolver aimed at one nameserver (tests / local mock).
#[cfg(test)]
fn resolver_for_nameserver(ns: SocketAddr, mode: HostnameTargetDnssec) -> TokioResolver {
    let mut ns_cfg = hickory_resolver::config::NameServerConfig::udp_and_tcp(ns.ip());
    for conn in &mut ns_cfg.connections {
        conn.port = ns.port();
    }
    let mut builder = Resolver::builder_with_config(
        ResolverConfig::from_name_servers(vec![ns_cfg]),
        TokioRuntimeProvider::default(),
    );
    apply_resolver_opts(builder.options_mut(), mode);
    builder.options_mut().use_hosts_file = ResolveHosts::Never;
    builder.build().expect("test resolver")
}

/// Install a mock lookup and optional fake clock (milliseconds). Tests only.
#[cfg(test)]
pub fn install_test_lookup(lookup: Arc<dyn HostLookup>) {
    *lookup_override().lock().expect("dns lookup override") = Some(lookup);
    cache().lock().expect("dns target cache").entries.clear();
}

#[cfg(test)]
pub fn clear_test_lookup() {
    *lookup_override().lock().expect("dns lookup override") = None;
    cache().lock().expect("dns target cache").entries.clear();
    TEST_CLOCK_MS.store(0, Ordering::Relaxed);
}

#[cfg(test)]
pub fn set_test_clock_ms(ms: u64) {
    TEST_CLOCK_MS.store(ms.max(1), Ordering::Relaxed);
}

#[cfg(test)]
pub fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct SeqLookup {
        calls: AtomicUsize,
        answers: Mutex<Vec<Result<LookupAnswer, LookupFail>>>,
    }

    impl HostLookup for SeqLookup {
        fn lookup_a_aaaa(&self, _host: &str) -> Result<LookupAnswer, LookupFail> {
            let i = self.calls.fetch_add(1, Ordering::SeqCst);
            let g = self.answers.lock().unwrap();
            g.get(i)
                .cloned()
                .unwrap_or_else(|| g.last().cloned().unwrap())
        }
    }

    #[test]
    fn parse_ipv4_ipv6_hostname_and_ports() {
        assert_eq!(
            parse_dns_target("192.0.2.1:53", 53).unwrap(),
            DnsTarget::Ip("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_target("192.0.2.1", 53).unwrap(),
            DnsTarget::Ip("192.0.2.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_target("[2001:db8::1]:53", 53).unwrap(),
            DnsTarget::Ip("[2001:db8::1]:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_target("[2001:db8::1]", 53).unwrap(),
            DnsTarget::Ip("[2001:db8::1]:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_target("2001:db8::1:53", 53).unwrap(),
            DnsTarget::Ip("[2001:db8::1]:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_target("ns.example.net:5353", 53).unwrap(),
            DnsTarget::Name {
                host: "ns.example.net".into(),
                port: 5353
            }
        );
        assert_eq!(
            parse_dns_target("NS.Example.NET.", 53).unwrap(),
            DnsTarget::Name {
                host: "ns.example.net".into(),
                port: 53
            }
        );
        assert!(!spec_is_hostname("192.0.2.1:53", 53));
        assert!(spec_is_hostname("notify.example.net:53", 53));
    }

    #[test]
    fn parse_dnssec_knob() {
        assert_eq!(
            parse_hostname_target_dnssec("").unwrap(),
            HostnameTargetDnssec::Off
        );
        assert_eq!(
            parse_hostname_target_dnssec("off").unwrap(),
            HostnameTargetDnssec::Off
        );
        assert_eq!(
            parse_hostname_target_dnssec("REQUIRE").unwrap(),
            HostnameTargetDnssec::Require
        );
        assert!(parse_hostname_target_dnssec("maybe").is_err());
    }

    #[test]
    fn ip_resolve_does_not_need_lookup() {
        let addrs = resolve_target("192.0.2.9:53", 53).unwrap();
        assert_eq!(addrs, vec!["192.0.2.9:53".parse().unwrap()]);
    }

    #[test]
    fn multi_a_aaaa_expands_to_all() {
        let _g = test_lock();
        set_test_clock_ms(1);
        install_test_lookup(Arc::new(SeqLookup {
            calls: AtomicUsize::new(0),
            answers: Mutex::new(vec![Ok(LookupAnswer {
                addrs: vec![
                    "192.0.2.1".parse().unwrap(),
                    "192.0.2.2".parse().unwrap(),
                    "2001:db8::1".parse().unwrap(),
                ],
                ttl_secs: 60,
            })]),
        }));
        let addrs = resolve_target("peer.example.net:53", 53).unwrap();
        clear_test_lookup();
        assert_eq!(addrs.len(), 3);
        assert!(addrs
            .iter()
            .any(|a| a.is_ipv4() && a.ip().to_string() == "192.0.2.1"));
        assert!(addrs
            .iter()
            .any(|a| a.is_ipv4() && a.ip().to_string() == "192.0.2.2"));
        assert!(addrs.iter().any(|a| a.is_ipv6()));
    }

    #[test]
    fn ttl_refresh_changes_target_set() {
        let _g = test_lock();
        set_test_clock_ms(1_000);
        install_test_lookup(Arc::new(SeqLookup {
            calls: AtomicUsize::new(0),
            answers: Mutex::new(vec![
                Ok(LookupAnswer {
                    addrs: vec!["192.0.2.1".parse().unwrap()],
                    ttl_secs: 5,
                }),
                Ok(LookupAnswer {
                    addrs: vec!["192.0.2.99".parse().unwrap()],
                    ttl_secs: 5,
                }),
            ]),
        }));
        let first = resolve_target("roll.example.net:53", 53).unwrap();
        assert_eq!(first, vec!["192.0.2.1:53".parse().unwrap()]);
        // Still inside TTL window (floor is 5s).
        set_test_clock_ms(1_000 + 4_000);
        let cached = resolve_target("roll.example.net:53", 53).unwrap();
        assert_eq!(cached, first);
        set_test_clock_ms(1_000 + 5_000);
        let second = resolve_target("roll.example.net:53", 53).unwrap();
        clear_test_lookup();
        assert_eq!(second, vec!["192.0.2.99:53".parse().unwrap()]);
    }

    #[test]
    fn failure_keeps_last_known_good() {
        let _g = test_lock();
        set_test_clock_ms(1_000);
        install_test_lookup(Arc::new(SeqLookup {
            calls: AtomicUsize::new(0),
            answers: Mutex::new(vec![
                Ok(LookupAnswer {
                    addrs: vec!["192.0.2.7".parse().unwrap()],
                    ttl_secs: 5,
                }),
                Err(LookupFail::Servfail),
            ]),
        }));
        let first = resolve_target("keep.example.net:53", 53).unwrap();
        set_test_clock_ms(1_000 + 5_000);
        let kept = resolve_target("keep.example.net:53", 53).unwrap();
        clear_test_lookup();
        assert_eq!(first, kept);
        assert_eq!(kept, vec!["192.0.2.7:53".parse().unwrap()]);
    }

    #[test]
    fn hostname_warning_detects_names_not_ips() {
        assert!(spec_is_hostname("primary.dns.svc.cluster.local:53", 53));
        assert!(!spec_is_hostname("[::1]:53", 53));
        assert!(!spec_is_hostname("127.0.0.1:53", 53));
    }

    #[test]
    fn require_rejects_insecure_proof() {
        use hickory_resolver::proto::rr::{Name, Record};
        let name = Name::from_ascii("peer.example.").unwrap();
        let mut rec = Record::from_rdata(
            name,
            30,
            RData::A(hickory_resolver::proto::rr::rdata::A(
                "192.0.2.1".parse().unwrap(),
            )),
        );
        rec.proof = Proof::Insecure;
        assert_eq!(
            require_secure_records(&[rec]).unwrap_err(),
            LookupFail::DnssecInsecure
        );
    }

    #[test]
    fn cname_chase_collects_a_and_min_ttl() {
        use crate::inline::dnsmsg::{build_response, parse_message, Question, CLASS_IN};
        use crate::inline::view::WireRr;
        use crate::name::wire::to_wire_name;
        use crate::rr::types::{T_A, T_AAAA, T_CNAME};
        use std::net::UdpSocket;
        use std::thread;

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ns = sock.local_addr().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).ok();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            for _ in 0..32 {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    break;
                };
                let parsed = parse_message(&buf[..n]).unwrap();
                let q = &parsed.questions[0];
                let qname = q.name.to_ascii_lowercase();
                let answers = if (qname == "alias.example." || qname == "alias.example")
                    && (q.qtype == T_A || q.qtype == T_AAAA)
                {
                    vec![WireRr {
                        owner: "alias.example.".into(),
                        rtype: T_CNAME,
                        ttl: 30,
                        rdata: to_wire_name("target.example.").unwrap(),
                    }]
                } else if (qname == "target.example." || qname == "target.example")
                    && q.qtype == T_A
                {
                    vec![WireRr {
                        owner: "target.example.".into(),
                        rtype: T_A,
                        ttl: 20,
                        rdata: vec![192, 0, 2, 10],
                    }]
                } else if (qname == "target.example." || qname == "target.example")
                    && q.qtype == T_AAAA
                {
                    vec![WireRr {
                        owner: "target.example.".into(),
                        rtype: T_AAAA,
                        ttl: 40,
                        rdata: {
                            let mut v = vec![0u8; 16];
                            v[15] = 1;
                            v
                        },
                    }]
                } else {
                    Vec::new()
                };
                let question = Question {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    qclass: CLASS_IN,
                };
                let reply = build_response(parsed.id, 0, 0, Some(&question), &answers).unwrap();
                let _ = sock.send_to(&reply, from);
            }
        });
        thread::sleep(Duration::from_millis(20));
        let resolver = resolver_for_nameserver(ns, HostnameTargetDnssec::Off);
        let ans = lookup_with_resolver(&resolver, "alias.example.", HostnameTargetDnssec::Off)
            .expect("hickory cname lookup");
        assert!(ans.addrs.iter().any(|ip| ip.to_string() == "192.0.2.10"));
        assert!(ans.addrs.iter().any(|ip| ip.is_ipv6()));
        assert_eq!(ans.ttl_secs, 20);
    }

    #[test]
    fn nxdomain_after_success_keeps_last_good() {
        let _g = test_lock();
        set_test_clock_ms(1_000);
        install_test_lookup(Arc::new(SeqLookup {
            calls: AtomicUsize::new(0),
            answers: Mutex::new(vec![
                Ok(LookupAnswer {
                    addrs: vec!["192.0.2.8".parse().unwrap()],
                    ttl_secs: 5,
                }),
                Err(LookupFail::Nxdomain),
            ]),
        }));
        let first = resolve_target("gone.example.net:53", 53).unwrap();
        set_test_clock_ms(1_000 + 5_000);
        let kept = resolve_target("gone.example.net:53", 53).unwrap();
        clear_test_lookup();
        assert_eq!(first, kept);
    }
}
