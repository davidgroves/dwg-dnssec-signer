//! Parent agent: keep a parent's DS / NS / glue in step with its children.
//!
//! Two modes share this crate module and the `dwg-dnssec-parent-agent` binary:
//!
//! - **Pusher** ([`AgentMode::Pusher`], default). Runs for the child operator.
//!   It accepts a `rollover.parent_ds_*` hook from the signer, checks it
//!   against the signer's `/rollover/ds`, sends an RFC 2136 UPDATE to the
//!   parent, confirms at every parent nameserver, and only then calls the
//!   signer control API `rollover/ack`. Hook HTTP 200 is **not** an ack.
//! - **Parental** ([`AgentMode::Parental`]). Runs for the parent operator. It
//!   polls each child's CDS / CDNSKEY / CSYNC from every delegated child
//!   nameserver ([`child::DnsChildSource`]), validates them under
//!   [`policy::AcceptancePolicy`] (RFC 7344, RFC 8078, RFC 9615, RFC 7477),
//!   and UPDATEs the parent primary. It never calls the signer API (except
//!   the legacy `--child-source axfr` path, kept for closed labs).

pub mod bootstrap;
pub mod cds;
pub mod child;
pub mod confirm;
pub mod csync;
pub mod ds;
pub mod dsync_listen;
pub mod metrics;
pub mod parental;
pub mod policy;
pub mod report;
pub mod server;
pub mod signer;
pub mod task;
pub mod update;
pub mod validate;
pub mod wire;

pub use cds::{plan_from_cds, plan_from_cds_scoped, CdsPlan};
pub use child::{AxfrChildSource, ChildSource, ChildSourceKind, ChildView, DnsChildSource};
pub use confirm::{ds_expectation_met, wait_for_ds, wait_for_ds_with};
pub use csync::{plan_from_csync, CsyncPlan};
pub use ds::DsSpec;
pub use dsync_listen::{spawn_dsync_listener, DsyncNudge, DsyncNudgeBus, DsyncNudgeRx};
pub use parental::{run_parental, ChildStatus, Parental, ParentalConfig};
pub use policy::{AcceptancePolicy, BootstrapPolicy, CdsDecision};
pub use report::{new_report_channels, ReportChannels, Reporter, ReporterConfig};
pub use server::{run_hook_server, spawn_hook_server, HookServer};
pub use signer::SignerClient;
pub use task::{task_from_payload, ParentAction, ParentTask};
pub use update::{
    build_ds_update, build_update, send_update, send_update_signed, send_update_to,
    send_update_to_signed, DsUpdateOp, Prereq, PrereqFailed, RrUpdateOp, CLASS_ANY, CLASS_NONE,
};

use crate::crypto::rollover::HookPayload;
use crate::inline::dnsmsg::RCODE_NOERROR;
use crate::inline::parent_ds::{
    discover_parent_ns_addrs, query_parent_ds_all, ObservedDs, ParentDsConfig,
};
use crate::inline::tsig::TsigKey;
use crate::rr::types::{T_A, T_AAAA, T_DS, T_SOA};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Which side of the delegation this agent serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum AgentMode {
    /// Child operator: signer hooks → parent UPDATE → signer ack.
    #[default]
    Pusher,
    /// Parent operator: validated CDS / CDNSKEY / CSYNC polling.
    Parental,
}

impl AgentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pusher => "pusher",
            Self::Parental => "parental",
        }
    }
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub mode: AgentMode,
    /// Parent authoritative `HOST:PORT` used for discovery and DS queries.
    pub parent: String,
    /// Parent zone apex used in the UPDATE zone section (e.g. `com.`).
    pub parent_zone: String,
    /// UPDATE target override; default is the parent SOA MNAME.
    pub parent_primary: Option<String>,
    /// Servers that must all show a change before it counts as done;
    /// default is every NS of the parent zone (falling back to `parent`).
    pub confirm_servers: Vec<String>,
    /// Pusher: when set, hooks for any other zone are rejected.
    pub child: Option<String>,
    /// Parental: the children this agent manages.
    pub children: Vec<String>,
    /// Signer control API (pusher; parental only with `--child-source axfr`).
    /// Empty = no signer.
    pub signer_url: String,
    pub signer_token: String,
    pub tsig: Option<TsigKey>,
    /// Optional SIG(0) key for parent UPDATE (and child AXFR). Exclusive with `tsig`.
    pub sig0: Option<crate::inline::sig0::Sig0Key>,
    /// Optional GSS-TSIG credentials for parent UPDATE (and child AXFR).
    pub gss: Option<crate::inline::gss_tsig::GssState>,
    /// When true, parent DS *queries* use `tsig` as well as UPDATEs.
    /// Off by default: many parents (and TestParent) answer DS unsigned.
    pub tsig_ds_queries: bool,
    /// Total budget for UPDATE + confirm + ack for one task.
    pub confirm_timeout: Duration,
    /// Sleep between parent DS queries / retries.
    pub poll_interval: Duration,
    /// Socket timeout for UPDATE / DS queries.
    pub io_timeout: Duration,
    pub ds_ttl: u32,
    /// When set, `POST /hook` must carry a matching `X-DWG-Signature`.
    pub hook_secret: Option<Vec<u8>>,
    pub policy: AcceptancePolicy,
}

impl AgentConfig {
    /// Pusher config (signer hooks + acks).
    pub fn new(parent: &str, parent_zone: &str, signer_url: &str, signer_token: &str) -> Self {
        Self {
            mode: AgentMode::Pusher,
            parent: parent.to_string(),
            parent_zone: normalize_name(parent_zone),
            parent_primary: None,
            confirm_servers: Vec::new(),
            child: None,
            children: Vec::new(),
            signer_url: signer_url.to_string(),
            signer_token: signer_token.to_string(),
            tsig: None,
            sig0: None,
            gss: None,
            tsig_ds_queries: false,
            confirm_timeout: Duration::from_secs(300),
            poll_interval: Duration::from_millis(500),
            io_timeout: Duration::from_secs(30),
            ds_ttl: 3600,
            hook_secret: None,
            policy: AcceptancePolicy::default(),
        }
    }

    /// Parental config (no signer).
    pub fn parental(parent: &str, parent_zone: &str, children: &[String]) -> Self {
        let mut cfg = Self::new(parent, parent_zone, "", "");
        cfg.mode = AgentMode::Parental;
        cfg.children = children.iter().map(|c| normalize_name(c)).collect();
        cfg
    }
}

/// Result of one completed task (for logging and tests).
#[derive(Clone, Debug)]
pub struct TaskOutcome {
    pub zone: String,
    pub action: ParentAction,
    pub idempotency_key: String,
    pub acked: bool,
    pub error: Option<String>,
}

/// What the hook endpoint decided for an incoming payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookDisposition {
    /// Background task started.
    Accepted,
    /// Same idempotency key already running.
    AlreadyRunning,
    /// Not a parent-gate event.
    Ignored,
}

pub struct ParentAgent {
    pub cfg: AgentConfig,
    signer: Mutex<SignerClient>,
    inflight: Mutex<HashSet<String>>,
    outcomes: Mutex<Vec<TaskOutcome>>,
    pub(crate) next_id: AtomicU16,
    primary: Mutex<Option<Vec<SocketAddr>>>,
    confirm_targets: Mutex<Option<Vec<String>>>,
    pub(crate) status: Mutex<BTreeMap<String, ChildStatus>>,
}

pub fn normalize_name(n: &str) -> String {
    let mut s = n.trim().to_ascii_lowercase();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

impl ParentAgent {
    pub fn new(cfg: AgentConfig) -> Arc<Self> {
        let mut signer = SignerClient::new(&cfg.signer_url, &cfg.signer_token);
        signer.timeout = cfg.io_timeout;
        Arc::new(Self {
            cfg,
            signer: Mutex::new(signer),
            inflight: Mutex::new(HashSet::new()),
            outcomes: Mutex::new(Vec::new()),
            next_id: AtomicU16::new(0x2100),
            primary: Mutex::new(None),
            confirm_targets: Mutex::new(None),
            status: Mutex::new(BTreeMap::new()),
        })
    }

    /// Point ACK / CDS-poll traffic at a newly discovered control URL.
    pub fn set_signer_url(&self, url: &str) {
        let mut signer = self.signer.lock().unwrap_or_else(|p| p.into_inner());
        signer.base_url = url.trim_end_matches('/').to_string();
    }

    pub fn has_signer(&self) -> bool {
        !self
            .signer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .base_url
            .is_empty()
    }

    pub(crate) fn with_signer<R>(&self, f: impl FnOnce(&SignerClient) -> Result<R>) -> Result<R> {
        let signer = self.signer.lock().unwrap_or_else(|p| p.into_inner());
        if signer.base_url.is_empty() {
            bail!("no signer control API configured");
        }
        f(&signer)
    }

    pub fn outcomes(&self) -> Vec<TaskOutcome> {
        self.outcomes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Per-child results from the parental scheduler.
    pub fn child_status(&self) -> Vec<ChildStatus> {
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect()
    }

    fn ds_query_tsig(&self) -> Option<&TsigKey> {
        self.cfg.tsig.as_ref().filter(|_| self.cfg.tsig_ds_queries)
    }

    fn query_opts(&self) -> wire::QueryOpts<'_> {
        wire::QueryOpts {
            tsig: self.ds_query_tsig(),
            ..wire::QueryOpts::authoritative(self.cfg.io_timeout)
        }
    }

    fn zone_allowed(&self, zone: &str) -> bool {
        match &self.cfg.child {
            None => true,
            Some(c) => normalize_name(c) == zone,
        }
    }

    /// UPDATE target: `--parent-primary`, else the parent SOA MNAME, else
    /// `--parent` (logged). Cached after the first success.
    pub fn update_primary(&self) -> Result<Vec<SocketAddr>> {
        if let Some(p) = self
            .primary
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return Ok(p);
        }
        let port = crate::inline::dns_target::resolve_target(
            &self.cfg.parent,
            crate::inline::dns_target::DEFAULT_DNS_PORT,
        )
        .ok()
        .and_then(|a| a.first().map(SocketAddr::port))
        .unwrap_or(crate::inline::dns_target::DEFAULT_DNS_PORT);
        let addrs = if let Some(p) = &self.cfg.parent_primary {
            crate::inline::dns_target::resolve_target(
                p,
                crate::inline::dns_target::DEFAULT_DNS_PORT,
            )
            .with_context(|| format!("resolve --parent-primary {p}"))?
        } else {
            match self.discover_mname(port) {
                Ok(a) if !a.is_empty() => a,
                other => {
                    let why = match other {
                        Err(e) => format!("{e:#}"),
                        Ok(_) => "MNAME has no address".into(),
                    };
                    eprintln!(
                        "[parent-agent] parent primary discovery failed ({why}); \
                         sending UPDATE to --parent {}",
                        self.cfg.parent
                    );
                    crate::inline::dns_target::resolve_target(
                        &self.cfg.parent,
                        crate::inline::dns_target::DEFAULT_DNS_PORT,
                    )?
                }
            }
        };
        if addrs.is_empty() {
            bail!("no address for the parent primary");
        }
        *self.primary.lock().unwrap_or_else(|p| p.into_inner()) = Some(addrs.clone());
        Ok(addrs)
    }

    fn discover_mname(&self, port: u16) -> Result<Vec<SocketAddr>> {
        let soa = wire::query(
            &self.cfg.parent,
            &self.cfg.parent_zone,
            T_SOA,
            self.query_opts(),
        )?;
        let mname = soa
            .answers
            .iter()
            .find(|rr| rr.rtype == T_SOA && normalize_name(&rr.owner) == self.cfg.parent_zone)
            .and_then(|rr| child::Soa::parse(&rr.rdata))
            .map(|s| s.mname)
            .context("parent SOA has no MNAME")?;
        let mut ips: Vec<IpAddr> = Vec::new();
        for t in [T_A, T_AAAA] {
            if let Ok(r) = wire::query(&self.cfg.parent, &mname, t, self.query_opts()) {
                for rr in r.answers.iter().chain(r.additional.iter()) {
                    if normalize_name(&rr.owner) != mname || rr.rtype != t {
                        continue;
                    }
                    if let Some(ip) = ip_from_rdata(t, &rr.rdata) {
                        if !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
        if !ips.is_empty() {
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
        // Out-of-zone MNAME: ordinary resolution, standard port.
        crate::inline::dns_target::resolve_target(
            &format!("{}:53", mname.trim_end_matches('.')),
            crate::inline::dns_target::DEFAULT_DNS_PORT,
        )
    }

    /// DS RRset at the parent primary (where UPDATE prerequisites are checked).
    pub fn observe_parent_ds(&self, child: &str) -> Result<Vec<DsSpec>> {
        match self.observe_parent_ds_at(child, &self.update_primary()?) {
            Ok(v) => Ok(v),
            Err(e) => {
                let Some(parent) = self.fallback_to_parent(&e) else {
                    return Err(e);
                };
                self.observe_parent_ds_at(child, &parent)
            }
        }
    }

    /// After a failure at a discovered primary, switch to `--parent`.
    fn fallback_to_parent(&self, e: &anyhow::Error) -> Option<Vec<SocketAddr>> {
        if self.cfg.parent_primary.is_some() {
            return None;
        }
        let parent = crate::inline::dns_target::resolve_target(
            &self.cfg.parent,
            crate::inline::dns_target::DEFAULT_DNS_PORT,
        )
        .ok()?;
        let mut cur = self.primary.lock().unwrap_or_else(|p| p.into_inner());
        if cur.as_deref() == Some(parent.as_slice()) {
            return None;
        }
        eprintln!(
            "[parent-agent] parent primary {:?} failed ({e:#}); using --parent {}",
            cur.as_deref().unwrap_or_default(),
            self.cfg.parent
        );
        *cur = Some(parent.clone());
        Some(parent)
    }

    fn observe_parent_ds_at(&self, child: &str, primary: &[SocketAddr]) -> Result<Vec<DsSpec>> {
        let primary = primary.to_vec();
        let mut last = None;
        for addr in primary {
            let server = crate::inline::dns_target::format_socket(addr);
            match wire::query(&server, child, T_DS, self.query_opts()) {
                Ok(r) if wire::rcode(&r) == RCODE_NOERROR && wire::is_authoritative(&r) => {
                    let mut out: Vec<DsSpec> = r
                        .answers
                        .iter()
                        .filter(|rr| rr.rtype == T_DS && normalize_name(&rr.owner) == child)
                        .filter_map(|rr| DsSpec::from_rdata(&rr.rdata).ok())
                        .collect();
                    out.sort_by_key(DsSpec::rdata);
                    out.dedup();
                    return Ok(out);
                }
                Ok(r) => {
                    last = Some(anyhow::anyhow!(
                        "DS {child} at {server}: rcode {} aa={}",
                        wire::rcode(&r),
                        wire::is_authoritative(&r)
                    ))
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("no parent primary answered")))
    }

    /// Send one UPDATE with prerequisites to the parent primary. When a
    /// discovered MNAME cannot be reached, retry once via `--parent`.
    pub fn send_update_msg(&self, prereqs: &[Prereq], ops: &[RrUpdateOp]) -> Result<()> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let msg = build_update(id, &self.cfg.parent_zone, prereqs, ops)?;
        let primary = self.update_primary()?;
        match send_update_to_signed(
            &primary,
            msg.clone(),
            self.cfg.tsig.as_ref(),
            self.cfg.sig0.as_ref(),
            self.cfg.io_timeout,
        ) {
            Ok(()) => Ok(()),
            Err(e) if e.downcast_ref::<PrereqFailed>().is_some() => Err(e),
            Err(e) => match self.fallback_to_parent(&e) {
                Some(parent) => send_update_to_signed(
                    &parent,
                    msg,
                    self.cfg.tsig.as_ref(),
                    self.cfg.sig0.as_ref(),
                    self.cfg.io_timeout,
                ),
                None => Err(e),
            },
        }
    }

    /// Move the parent DS set from `observed` to `desired` in one UPDATE,
    /// guarded by "DS RRset is exactly `observed`".
    pub fn replace_ds(&self, child: &str, observed: &[DsSpec], desired: &[DsSpec]) -> Result<()> {
        let mut ops: Vec<DsUpdateOp> = Vec::new();
        if desired.is_empty() {
            ops.push(DsUpdateOp::DeleteAll);
        } else {
            for d in desired {
                if !observed.contains(d) {
                    ops.push(DsUpdateOp::Add(d.clone()));
                }
            }
            for o in observed {
                if !desired.contains(o) {
                    ops.push(DsUpdateOp::DeleteSpecific(o.clone()));
                }
            }
        }
        if ops.is_empty() {
            return Ok(());
        }
        let pre = Prereq::rrset_is(child, T_DS, observed.iter().map(DsSpec::rdata).collect());
        let res = self.send_update_msg(&[pre], &update::ds_ops_to_rr(child, &ops, self.cfg.ds_ttl));
        metrics::metrics().record_update(&normalize_name(child), "DS", &res);
        res
    }

    fn confirm_cfg(&self) -> ParentDsConfig {
        let mut cached = self
            .confirm_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let servers = cached
            .get_or_insert_with(|| {
                if !self.cfg.confirm_servers.is_empty() {
                    return self.cfg.confirm_servers.clone();
                }
                let disc = ParentDsConfig {
                    bootstrap: vec![self.cfg.parent.clone()],
                    parent_zone: Some(self.cfg.parent_zone.clone()),
                    timeout_ms: self.io_timeout_ms(),
                    ..Default::default()
                };
                let parent_addrs = crate::inline::dns_target::resolve_target(
                    &self.cfg.parent,
                    crate::inline::dns_target::DEFAULT_DNS_PORT,
                )
                .unwrap_or_default();
                match discover_parent_ns_addrs(&disc, &self.cfg.parent_zone, self.ds_query_tsig()) {
                    Ok(a) if !a.is_empty() => a
                        .into_iter()
                        .map(|addr| {
                            // An NS at --parent's address is --parent (keeps its port).
                            parent_addrs
                                .iter()
                                .find(|p| p.ip() == addr.ip())
                                .copied()
                                .unwrap_or(addr)
                        })
                        .map(crate::inline::dns_target::format_socket)
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect(),
                    _ => vec![self.cfg.parent.clone()],
                }
            })
            .clone();
        ParentDsConfig {
            servers,
            tsig: self.cfg.tsig.as_ref().map(|k| k.name.clone()),
            timeout_ms: self.io_timeout_ms(),
            require_aa: true,
            ..Default::default()
        }
    }

    fn io_timeout_ms(&self) -> u64 {
        self.cfg.io_timeout.as_millis().min(u128::from(u64::MAX)) as u64
    }

    /// Wait until every confirm server shows all `present` and none of `absent`.
    pub fn confirm_ds(
        &self,
        child: &str,
        present: &[DsSpec],
        absent: &[DsSpec],
        timeout: Duration,
    ) -> Result<Vec<ObservedDs>> {
        let cfg = self.confirm_cfg();
        let res = wait_for_ds_with(
            || query_parent_ds_all(&cfg, child, self.ds_query_tsig()),
            child,
            present,
            absent,
            timeout.max(self.cfg.poll_interval),
            self.cfg.poll_interval,
        );
        metrics::metrics().record_confirm(&normalize_name(child), res.is_ok());
        res
    }

    /// Parse a hook payload and, if it is a parent-gate event, run it in the background.
    pub fn accept_hook(self: &Arc<Self>, payload: &HookPayload) -> Result<HookDisposition> {
        if self.cfg.mode != AgentMode::Pusher {
            bail!("hooks are only accepted in pusher mode");
        }
        let Some(task) = task_from_payload(payload)? else {
            return Ok(HookDisposition::Ignored);
        };
        if !self.zone_allowed(&task.zone) {
            bail!("zone {} not managed by this agent", task.zone);
        }
        {
            let mut g = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
            if !g.insert(task.idempotency_key.clone()) {
                return Ok(HookDisposition::AlreadyRunning);
            }
        }
        let me = Arc::clone(self);
        std::thread::Builder::new()
            .name("parent-agent-task".into())
            .spawn(move || {
                let res = me.run_task(&task);
                let (acked, error) = match &res {
                    Ok(()) => (true, None),
                    Err(e) => (false, Some(format!("{e:#}"))),
                };
                match &error {
                    None => eprintln!(
                        "[parent-agent] {} {} done: parent updated, signer acked",
                        task.action.as_str(),
                        task.zone
                    ),
                    Some(e) => eprintln!(
                        "[parent-agent] {} {} FAILED: {e}",
                        task.action.as_str(),
                        task.zone
                    ),
                }
                metrics::metrics().record_hook_task(
                    &normalize_name(&task.zone),
                    task.action.as_str(),
                    acked,
                );
                me.outcomes
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(TaskOutcome {
                        zone: task.zone.clone(),
                        action: task.action,
                        idempotency_key: task.idempotency_key.clone(),
                        acked,
                        error,
                    });
                me.inflight
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&task.idempotency_key);
            })
            .context("spawn parent-agent task")?;
        Ok(HookDisposition::Accepted)
    }

    /// Full workflow: UPDATE parent primary → confirm at every parent NS → ack signer.
    pub fn run_task(&self, task: &ParentTask) -> Result<()> {
        // Authoritative expected DS set comes from the signer, not the hook body.
        let expected = self
            .with_signer(|signer| signer.rollover_ds(&task.zone))
            .context("GET signer /rollover/ds")?;
        task::verify_task_against_signer(task, &expected)?;

        let deadline = Instant::now() + self.cfg.confirm_timeout;
        let adding = matches!(
            task.action,
            ParentAction::Publish | ParentAction::RollbackRestoreOld
        );
        let (present, absent) = if adding {
            (task.ds.clone(), Vec::new())
        } else {
            (Vec::new(), task.ds.clone())
        };

        // 1. UPDATE the primary, guarded by the DS set we just observed there.
        loop {
            let attempt = self.observe_parent_ds(&task.zone).and_then(|observed| {
                let mut desired: Vec<DsSpec> = observed
                    .iter()
                    .filter(|o| adding || !task.ds.contains(o))
                    .cloned()
                    .collect();
                if adding {
                    for d in &task.ds {
                        if !desired.contains(d) {
                            desired.push(d.clone());
                        }
                    }
                }
                self.replace_ds(&task.zone, &observed, &desired)
            });
            match attempt {
                Ok(()) => break,
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(e.context("parent UPDATE"));
                    }
                    eprintln!("[parent-agent] UPDATE retry: {e:#}");
                    std::thread::sleep(self.cfg.poll_interval);
                }
            }
        }

        // 2. Confirm at every parent nameserver.
        let remaining = deadline.saturating_duration_since(Instant::now());
        self.confirm_ds(&task.zone, &present, &absent, remaining)?;

        // 3. Ack the signer (never implied by the hook's HTTP 200).
        let kind = task.action.ack_kind();
        loop {
            match self.with_signer(|signer| signer.ack(&task.zone, kind)) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(e.context("signer ack"));
                    }
                    eprintln!("[parent-agent] ack retry: {e:#}");
                    std::thread::sleep(self.cfg.poll_interval);
                }
            }
        }
    }
}

fn ip_from_rdata(t: u16, rd: &[u8]) -> Option<IpAddr> {
    match (t, rd.len()) {
        (T_A, 4) => Some(IpAddr::from([rd[0], rd[1], rd[2], rd[3]])),
        (T_AAAA, 16) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(rd);
            Some(IpAddr::from(o))
        }
        _ => None,
    }
}
