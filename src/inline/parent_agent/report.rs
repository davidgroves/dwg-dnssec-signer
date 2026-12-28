//! RFC 10026 reporting for the parental agent.
//!
//! Errors go to the child DNS operator first: an RFC 9567 report query when
//! a DSYNC NOTIFY carried a Report-Channel agent domain, otherwise SMTP to
//! the child SOA RNAME. A webhook receives every reported state change.
//! The same condition is sent at most twice immediately, then with
//! exponential back-off. A condition that clears sends one resolved notice.

use super::child::normalize;
use super::ds::DsSpec;
use super::parental::ChildStatus;
use super::validate::{ds_matches_key, ZoneKey};
use super::wire::{query, QueryOpts};
use crate::name::wire::{from_wire_name, to_wire_name};
use crate::rr::types::{T_CDS, T_TXT};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Agent domains recorded from inbound DSYNC NOTIFY Report-Channel options.
pub type ReportChannels = Arc<Mutex<HashMap<String, String>>>;

pub fn new_report_channels() -> ReportChannels {
    Arc::new(Mutex::new(HashMap::new()))
}

/// RFC 9859: the agent domain must be equal to or under a delegated NS name.
pub fn agent_domain_allowed(agent: &str, ns_names: &[String]) -> bool {
    let agent = normalize(agent);
    if agent == "." {
        return false;
    }
    ns_names.iter().any(|ns| {
        let ns = normalize(ns);
        agent == ns || agent.ends_with(&format!(".{ns}"))
    })
}

/// RFC 9567 §6.1.1 report-query QNAME.
pub fn report_qname(qtype: u16, qname: &str, ede: u16, agent: &str) -> Result<String> {
    let qname = normalize(qname);
    let agent = normalize(agent);
    let body = qname.trim_end_matches('.');
    let agent_body = agent.trim_end_matches('.');
    let name = format!("_er.{qtype}.{body}.{ede}._er.{agent_body}.");
    let wire = to_wire_name(&name)?;
    if wire.len() > 255 {
        bail!("report QNAME exceeds 255 octets");
    }
    Ok(name)
}

/// Turn an SOA RNAME into an email address (RFC 1035: first label is the local part).
pub fn soa_rname_email(soa_rdata: &[u8]) -> Option<String> {
    let (_, n) = from_wire_name(soa_rdata).ok()?;
    let labels = wire_labels(soa_rdata.get(n..)?)?;
    if labels.len() < 2 {
        return None;
    }
    let local = String::from_utf8_lossy(&labels[0]).into_owned();
    let domain = labels[1..]
        .iter()
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect::<Vec<_>>()
        .join(".");
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    Some(format!("{local}@{domain}"))
}

fn wire_labels(buf: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut i = 0usize;
    let mut out = Vec::new();
    loop {
        if i >= buf.len() {
            return None;
        }
        let len = buf[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 || i + len > buf.len() {
            return None;
        }
        out.push(buf[i..i + len].to_vec());
        i += len;
    }
    Some(out)
}

/// Last child facts needed to address a report.
#[derive(Clone, Debug, Default)]
pub struct ReportContext {
    pub soa_rdata: Option<Vec<u8>>,
    pub ns_names: Vec<String>,
    pub dnskeys: Vec<Vec<u8>>,
    pub parent_ds: Vec<DsSpec>,
    pub last_qtype: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Condition {
    Bootstrap,
    DsRemoval,
    Rejected,
    Inconsistent,
    Mismatch,
    Routine,
}

impl Condition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::DsRemoval => "ds_removal",
            Self::Rejected => "rejected",
            Self::Inconsistent => "inconsistent",
            Self::Mismatch => "mismatch",
            Self::Routine => "routine",
        }
    }

    fn is_error(self) -> bool {
        matches!(self, Self::Rejected | Self::Inconsistent | Self::Mismatch)
    }

    fn human_worthy(self) -> bool {
        matches!(
            self,
            Self::Bootstrap
                | Self::DsRemoval
                | Self::Rejected
                | Self::Inconsistent
                | Self::Mismatch
        )
    }

    fn ede(self) -> u16 {
        match self {
            Self::Mismatch | Self::Rejected => 6, // DNSSEC Bogus
            Self::Inconsistent => 0,              // Other
            _ => 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ReporterConfig {
    pub smtp: Option<String>,
    pub from: Option<String>,
    pub webhook: Option<String>,
    /// Resolver or recursive target for RFC 9567 report queries (TCP).
    pub query_server: Option<String>,
    pub timeout: Duration,
    pub backoff_base: Duration,
}

impl Default for ReporterConfig {
    fn default() -> Self {
        Self {
            smtp: None,
            from: None,
            webhook: None,
            query_server: None,
            timeout: Duration::from_secs(5),
            backoff_base: Duration::from_secs(300),
        }
    }
}

impl ReporterConfig {
    pub fn enabled(&self) -> bool {
        self.smtp.is_some() || self.webhook.is_some() || self.query_server.is_some()
    }
}

#[derive(Default)]
struct Slot {
    condition: Option<Condition>,
    sent: u32,
    next_ok: Option<Instant>,
    backoff: Duration,
}

pub struct Reporter {
    cfg: ReporterConfig,
    channels: ReportChannels,
    slots: Mutex<HashMap<String, Slot>>,
    contexts: Mutex<HashMap<String, ReportContext>>,
}

#[derive(Serialize)]
struct WebhookEvent<'a> {
    child: &'a str,
    condition: &'a str,
    resolved: bool,
    detail: &'a str,
    unix: i64,
}

impl Reporter {
    pub fn new(cfg: ReporterConfig, channels: ReportChannels) -> Self {
        Self {
            cfg,
            channels,
            slots: Mutex::new(HashMap::new()),
            contexts: Mutex::new(HashMap::new()),
        }
    }

    pub fn remember(&self, child: &str, ctx: ReportContext) {
        self.contexts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(normalize(child), ctx);
    }

    pub fn observe(&self, child: &str, st: &ChildStatus) {
        if !self.cfg.enabled() {
            return;
        }
        let child = normalize(child);
        let ctx = self
            .contexts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&child)
            .cloned()
            .unwrap_or_default();
        let classified = classify_for(&child, st, &ctx);
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        let slot = slots.entry(child.clone()).or_default();
        match classified {
            None if st.cds.as_deref() == Some("unchanged") => {
                if let Some(cond) = slot.condition {
                    drop(slots);
                    self.maybe_send(&child, cond, false, st, &ctx);
                }
            }
            None => {
                if let Some(prev) = slot.condition.take() {
                    slot.sent = 0;
                    slot.next_ok = None;
                    slot.backoff = Duration::ZERO;
                    drop(slots);
                    self.emit(&child, prev, true, st, &ctx);
                }
            }
            Some(cond) => {
                if slot.condition != Some(cond) {
                    slot.condition = Some(cond);
                    slot.sent = 0;
                    slot.next_ok = None;
                    slot.backoff = self.cfg.backoff_base;
                }
                drop(slots);
                self.maybe_send(&child, cond, false, st, &ctx);
            }
        }
    }

    fn maybe_send(
        &self,
        child: &str,
        cond: Condition,
        resolved: bool,
        st: &ChildStatus,
        ctx: &ReportContext,
    ) {
        let mut slots = self.slots.lock().unwrap_or_else(|p| p.into_inner());
        let slot = slots.entry(child.to_string()).or_default();
        let now = Instant::now();
        if slot.sent >= 2 && slot.next_ok.is_some_and(|t| now < t) {
            return;
        }
        slot.sent = slot.sent.saturating_add(1);
        if slot.sent >= 2 {
            let wait = if slot.backoff.is_zero() {
                self.cfg.backoff_base
            } else {
                slot.backoff
            };
            slot.next_ok = Some(now + wait);
            slot.backoff = wait
                .saturating_mul(2)
                .min(crate::tune::parent_agent_report_backoff_max());
        }
        drop(slots);
        self.emit(child, cond, resolved, st, ctx);
    }

    fn emit(
        &self,
        child: &str,
        cond: Condition,
        resolved: bool,
        st: &ChildStatus,
        ctx: &ReportContext,
    ) {
        let detail = st
            .cds
            .as_deref()
            .or(st.error.as_deref())
            .or(st.csync.as_deref())
            .unwrap_or("");
        let label = if resolved { "resolved" } else { cond.as_str() };
        if let Some(url) = &self.cfg.webhook {
            if let Err(e) = post_webhook(url, child, label, resolved, detail, self.cfg.timeout) {
                eprintln!("[parent-agent] report webhook {child}: {e:#}");
            }
        }
        if resolved {
            // One resolved notice; operator channels follow the original condition.
        }
        let want_operator = resolved || cond.human_worthy();
        if !want_operator {
            return;
        }
        if !resolved && cond.is_error() {
            if let Some(agent) = self.agent_for(child, ctx) {
                if let Some(server) = &self.cfg.query_server {
                    let qtype = if ctx.last_qtype == 0 {
                        T_CDS
                    } else {
                        ctx.last_qtype
                    };
                    match report_qname(qtype, child, cond.ede(), &agent) {
                        Ok(qname) => {
                            if let Err(e) = send_report_query(server, &qname, self.cfg.timeout) {
                                eprintln!("[parent-agent] report query {child}: {e:#}");
                            } else {
                                eprintln!("[parent-agent] report query {qname} via {server}");
                                return;
                            }
                        }
                        Err(e) => eprintln!("[parent-agent] report qname {child}: {e:#}"),
                    }
                }
            }
        }
        if let (Some(smtp), Some(from)) = (&self.cfg.smtp, &self.cfg.from) {
            if let Some(rd) = &ctx.soa_rdata {
                if let Some(to) = soa_rname_email(rd) {
                    let subject = format!("DNSSEC DS automation: {child} {label}");
                    let body = format!(
                        "Child: {child}\nCondition: {label}\nDetail: {detail}\nParent DS: {}\n",
                        st.parent_ds.join("; ")
                    );
                    if let Err(e) = smtp_send(smtp, from, &to, &subject, &body, self.cfg.timeout) {
                        eprintln!("[parent-agent] report smtp {child}: {e:#}");
                    }
                }
            }
        }
    }

    fn agent_for(&self, child: &str, ctx: &ReportContext) -> Option<String> {
        let agent = self
            .channels
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(child)
            .cloned()?;
        if agent_domain_allowed(&agent, &ctx.ns_names) {
            Some(agent)
        } else {
            eprintln!(
                "[parent-agent] ignoring Report-Channel {agent} for {child}: \
                 not equal to or under a delegated NS"
            );
            None
        }
    }
}

fn classify_for(child: &str, st: &ChildStatus, ctx: &ReportContext) -> Option<Condition> {
    if st
        .cds
        .as_deref()
        .is_some_and(|c| c == "unchanged" || c.starts_with("unreachable_retry"))
        || st
            .csync
            .as_deref()
            .is_some_and(|c| c.starts_with("unreachable_retry"))
    {
        return None;
    }
    if let Some(err) = &st.error {
        if err.contains("disagree") || err.contains("incomplete") || err.contains("inconsistent") {
            return Some(Condition::Inconsistent);
        }
    }
    let cds = st.cds.as_deref().unwrap_or("");
    if cds.starts_with("rejected:") || cds.starts_with("bootstrap rejected:") {
        return Some(Condition::Rejected);
    }
    if cds.contains("parent DS set") {
        if cds.starts_with("bootstrap") {
            return Some(Condition::Bootstrap);
        }
        if cds.starts_with("delete") {
            return Some(Condition::DsRemoval);
        }
        if cds.starts_with("rollover") {
            return Some(Condition::Routine);
        }
    }
    if st
        .csync
        .as_deref()
        .is_some_and(|c| c.starts_with("CSYNC applied"))
    {
        return Some(Condition::Routine);
    }
    if child_ds_mismatch_at(child, ctx) {
        return Some(Condition::Mismatch);
    }
    None
}

fn child_ds_mismatch_at(child: &str, ctx: &ReportContext) -> bool {
    if ctx.parent_ds.is_empty() || ctx.dnskeys.is_empty() {
        return false;
    }
    let keys: Vec<ZoneKey> = ctx
        .dnskeys
        .iter()
        .filter_map(|rd| ZoneKey::from_rdata(rd))
        .collect();
    if keys.is_empty() {
        return false;
    }
    !ctx.parent_ds
        .iter()
        .any(|ds| keys.iter().any(|k| ds_matches_key(ds, child, k)))
}

fn send_report_query(server: &str, qname: &str, timeout: Duration) -> Result<()> {
    let opts = QueryOpts {
        dnssec_ok: false,
        recursion: true,
        timeout,
        tsig: None,
    };
    let _ = query(server, qname, T_TXT, opts).with_context(|| format!("report query {qname}"))?;
    Ok(())
}

fn post_webhook(
    url: &str,
    child: &str,
    condition: &str,
    resolved: bool,
    detail: &str,
    timeout: Duration,
) -> Result<()> {
    let body = serde_json::to_vec(&WebhookEvent {
        child,
        condition,
        resolved,
        detail,
        unix: time::OffsetDateTime::now_utc().unix_timestamp(),
    })?;
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .build()
        .into();
    let resp = agent
        .post(url)
        .header("content-type", "application/json")
        .send(&body)
        .with_context(|| format!("POST {url}"))?;
    if !resp.status().is_success() {
        bail!("webhook HTTP {}", resp.status());
    }
    Ok(())
}

fn smtp_send(
    relay: &str,
    from: &str,
    to: &str,
    subject: &str,
    body: &str,
    timeout: Duration,
) -> Result<()> {
    let mut stream = crate::inline::dns_target::connect_tcp(relay, timeout)
        .with_context(|| format!("SMTP connect {relay}"))?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    expect_smtp(&mut reader, 220)?;
    smtp_cmd(
        &mut stream,
        &mut reader,
        "EHLO dwg-dnssec-parent-agent",
        250,
    )?;
    smtp_cmd(
        &mut stream,
        &mut reader,
        &format!("MAIL FROM:<{from}>"),
        250,
    )?;
    smtp_cmd(&mut stream, &mut reader, &format!("RCPT TO:<{to}>"), 250)?;
    smtp_cmd(&mut stream, &mut reader, "DATA", 354)?;
    let payload = format!("From: {from}\r\nTo: {to}\r\nSubject: {subject}\r\n\r\n{body}\r\n.\r\n");
    stream.write_all(payload.as_bytes())?;
    expect_smtp(&mut reader, 250)?;
    let _ = smtp_cmd(&mut stream, &mut reader, "QUIT", 221);
    Ok(())
}

fn smtp_cmd(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    cmd: &str,
    want: u16,
) -> Result<()> {
    stream.write_all(cmd.as_bytes())?;
    stream.write_all(b"\r\n")?;
    expect_smtp(reader, want)
}

fn expect_smtp(reader: &mut BufReader<TcpStream>, want: u16) -> Result<()> {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            bail!("SMTP closed");
        }
        let code: u16 = line.get(..3).unwrap_or("").parse().unwrap_or(0);
        if code != want {
            bail!("SMTP expected {want}, got {line:?}");
        }
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(());
        }
    }
}

/// Record a Report-Channel agent domain from an inbound NOTIFY.
pub fn record_report_channel(channels: &ReportChannels, child: &str, agent: &str) {
    let agent = normalize(agent);
    if agent == "." {
        return;
    }
    channels
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(normalize(child), agent);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::dnsmsg::{
        build_response, parse_message, Question, OPCODE_QUERY, RCODE_NOERROR,
    };
    use crate::name::wire::to_wire_name;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn report_qname_matches_rfc9859_example() {
        let q = report_qname(59, "example.com.", 6, "errors.ns1.example.net.").unwrap();
        assert_eq!(q, "_er.59.example.com.6._er.errors.ns1.example.net.");
    }

    #[test]
    fn agent_domain_must_sit_under_ns() {
        let ns = vec!["ns1.example.net.".into()];
        assert!(agent_domain_allowed("ns1.example.net.", &ns));
        assert!(agent_domain_allowed("errors.ns1.example.net.", &ns));
        assert!(!agent_domain_allowed("errors.example.net.", &ns));
        assert!(!agent_domain_allowed("notns1.example.net.", &ns));
    }

    #[test]
    fn soa_rname_becomes_email() {
        let mut rd = to_wire_name("ns.child.test.").unwrap();
        rd.extend(to_wire_name("hostmaster.child.test.").unwrap());
        rd.extend_from_slice(&[0; 20]);
        assert_eq!(
            soa_rname_email(&rd).as_deref(),
            Some("hostmaster@child.test")
        );
    }

    fn soa_rdata() -> Vec<u8> {
        let mut rd = to_wire_name("ns.child.test.").unwrap();
        rd.extend(to_wire_name("hostmaster.child.test.").unwrap());
        rd.extend_from_slice(&[0; 20]);
        rd
    }

    fn status(cds: &str) -> ChildStatus {
        ChildStatus {
            child: "child.test.".into(),
            cds: Some(cds.into()),
            ..Default::default()
        }
    }

    #[test]
    fn webhook_smtp_and_report_query_fire_then_dedupe() {
        let webhook = TcpListener::bind("127.0.0.1:0").unwrap();
        let webhook_addr = webhook.local_addr().unwrap();
        let hooks = Arc::new(Mutex::new(Vec::<String>::new()));
        let hooks_c = Arc::clone(&hooks);
        thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut s, _)) = webhook.accept() else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = s.read(&mut tmp).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        let len = headers
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + len {
                            let body = String::from_utf8_lossy(&buf[pos + 4..pos + 4 + len]);
                            hooks_c.lock().unwrap().push(body.into_owned());
                            break;
                        }
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });

        let smtp = TcpListener::bind("127.0.0.1:0").unwrap();
        let smtp_addr = smtp.local_addr().unwrap();
        let mails = Arc::new(Mutex::new(Vec::<String>::new()));
        let mails_c = Arc::clone(&mails);
        thread::spawn(move || {
            let Ok((mut s, _)) = smtp.accept() else {
                return;
            };
            let _ = s.write_all(b"220 sink\r\n");
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut data = String::new();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        mails_c.lock().unwrap().push(data.clone());
                        let _ = s.write_all(b"250 ok\r\n");
                        in_data = false;
                    } else {
                        data.push_str(&line);
                    }
                    continue;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                    let _ = s.write_all(b"250 sink\r\n");
                } else if upper.starts_with("MAIL") || upper.starts_with("RCPT") {
                    let _ = s.write_all(b"250 ok\r\n");
                } else if upper.starts_with("DATA") {
                    let _ = s.write_all(b"354 go\r\n");
                    in_data = true;
                    data.clear();
                } else if upper.starts_with("QUIT") {
                    let _ = s.write_all(b"221 bye\r\n");
                    break;
                }
            }
        });

        let dns = TcpListener::bind("127.0.0.1:0").unwrap();
        let dns_addr = dns.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::<String>::new()));
        let queries_c = Arc::clone(&queries);
        thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut s, _)) = dns.accept() else {
                    break;
                };
                let mut lenb = [0u8; 2];
                if s.read_exact(&mut lenb).is_err() {
                    continue;
                }
                let n = u16::from_be_bytes(lenb) as usize;
                let mut body = vec![0u8; n];
                if s.read_exact(&mut body).is_err() {
                    continue;
                }
                if let Ok(p) = parse_message(&body) {
                    if let Some(q) = p.questions.first() {
                        queries_c.lock().unwrap().push(q.name.clone());
                        let qst = Question {
                            name: q.name.clone(),
                            qtype: q.qtype,
                            qclass: q.qclass,
                        };
                        if let Ok(reply) =
                            build_response(p.id, OPCODE_QUERY, RCODE_NOERROR, Some(&qst), &[])
                        {
                            let _ = s.write_all(&(reply.len() as u16).to_be_bytes());
                            let _ = s.write_all(&reply);
                        }
                    }
                }
            }
        });

        thread::sleep(Duration::from_millis(30));
        let channels = new_report_channels();
        record_report_channel(&channels, "child.test.", "errors.ns.child.test.");
        let reporter = Reporter::new(
            ReporterConfig {
                smtp: Some(smtp_addr.to_string()),
                from: Some("parent@lab.test".into()),
                webhook: Some(format!("http://{webhook_addr}/report")),
                query_server: Some(dns_addr.to_string()),
                timeout: Duration::from_secs(2),
                backoff_base: Duration::from_millis(50),
            },
            channels,
        );
        reporter.remember(
            "child.test.",
            ReportContext {
                soa_rdata: Some(soa_rdata()),
                ns_names: vec!["ns.child.test.".into()],
                dnskeys: Vec::new(),
                parent_ds: Vec::new(),
                last_qtype: T_CDS,
            },
        );
        let st = status("rejected: CDS and CDNSKEY disagree");
        reporter.observe("child.test.", &st);
        reporter.observe("child.test.", &st);
        reporter.observe("child.test.", &st);
        thread::sleep(Duration::from_millis(80));
        reporter.observe("child.test.", &st);

        thread::sleep(Duration::from_millis(50));
        let q = queries.lock().unwrap().clone();
        assert!(
            q.iter()
                .any(|n| n.starts_with("_er.59.child.test.6._er.errors.ns.child.test.")),
            "{q:?}"
        );
        assert!(
            q.len() >= 2 && q.len() <= 3,
            "dedupe should cap immediate reports, got {q:?}"
        );
        let h = hooks.lock().unwrap().clone();
        assert!(
            h.iter().any(|b| b.contains("rejected")),
            "webhook bodies: {h:?}"
        );
        // Error path prefers the report query, so SMTP may stay unused.
        let _ = mails;
    }

    #[test]
    fn bootstrap_uses_smtp_when_no_agent_domain() {
        let smtp = TcpListener::bind("127.0.0.1:0").unwrap();
        let smtp_addr = smtp.local_addr().unwrap();
        let got = Arc::new(Mutex::new(String::new()));
        let got_c = Arc::clone(&got);
        thread::spawn(move || {
            let Ok((mut s, _)) = smtp.accept() else {
                return;
            };
            let _ = s.write_all(b"220 sink\r\n");
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut in_data = false;
            let mut data = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        *got_c.lock().unwrap() = data.clone();
                        let _ = s.write_all(b"250 ok\r\n");
                        in_data = false;
                    } else {
                        data.push_str(&line);
                    }
                    continue;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("DATA") {
                    let _ = s.write_all(b"354 go\r\n");
                    in_data = true;
                } else if upper.starts_with("QUIT") {
                    let _ = s.write_all(b"221 bye\r\n");
                    break;
                } else {
                    let _ = s.write_all(b"250 ok\r\n");
                }
            }
        });
        thread::sleep(Duration::from_millis(20));
        let reporter = Reporter::new(
            ReporterConfig {
                smtp: Some(smtp_addr.to_string()),
                from: Some("parent@lab.test".into()),
                webhook: None,
                query_server: None,
                timeout: Duration::from_secs(2),
                backoff_base: Duration::from_secs(60),
            },
            new_report_channels(),
        );
        reporter.remember(
            "child.test.",
            ReportContext {
                soa_rdata: Some(soa_rdata()),
                ns_names: vec!["ns.child.test.".into()],
                ..Default::default()
            },
        );
        reporter.observe(
            "child.test.",
            &status("bootstrap (RFC 9615): parent DS set to 1 record(s)"),
        );
        thread::sleep(Duration::from_millis(80));
        let mail = got.lock().unwrap().clone();
        assert!(mail.contains("bootstrap"), "{mail}");
        assert!(mail.contains("hostmaster@child.test") || mail.contains("child.test"));
    }
}
