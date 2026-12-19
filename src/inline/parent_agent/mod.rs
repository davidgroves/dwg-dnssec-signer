//! Parent agent: apply parent-DS changes for KSK/CSK rolls and ack the signer.
//!
//! Hook HTTP 200 from this agent is **not** a rollover ack. The agent accepts a
//! `rollover.parent_ds_needed` / `rollover.parent_ds_remove_needed` hook,
//! returns immediately, then (in the background) sends an RFC 2136 UPDATE to
//! the parent, polls the parent until the DS set reflects the change, and only
//! then calls the signer control API `rollover/ack`.
//!
//! Optional CDS polling ([`cds`]) is off unless explicitly configured.

pub mod cds;
pub mod confirm;
pub mod csync;
pub mod ds;
pub mod dsync_listen;
pub mod server;
pub mod signer;
pub mod task;
pub mod update;
pub mod wire;

pub use cds::{plan_from_cds, plan_from_cds_scoped, run_cds_poll, CdsPlan, CdsPollConfig};
pub use confirm::{ds_expectation_met, wait_for_ds};
pub use csync::{plan_from_csync, run_csync_poll, CsyncPlan, CsyncPollConfig};
pub use ds::DsSpec;
pub use dsync_listen::{
    spawn_dsync_listener, take_nudge, wait_interval_or_nudge, DsyncNudge, DsyncNudgeBus,
    DsyncNudgeRx,
};
pub use server::{run_hook_server, spawn_hook_server, HookServer};
pub use signer::SignerClient;
pub use task::{task_from_payload, ParentAction, ParentTask};
pub use update::{build_ds_update, send_update, DsUpdateOp, CLASS_ANY, CLASS_NONE};

use crate::crypto::rollover::HookPayload;
use crate::inline::parent_ds::ParentDsConfig;
use crate::inline::tsig::TsigKey;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct AgentConfig {
    /// Parent authoritative `HOST:PORT` (UPDATE + DS queries over TCP).
    pub parent: String,
    /// Parent zone apex used in the UPDATE zone section (e.g. `com.`).
    pub parent_zone: String,
    /// When set, hooks for any other zone are rejected.
    pub child: Option<String>,
    pub signer_url: String,
    pub signer_token: String,
    pub tsig: Option<TsigKey>,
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
}

impl AgentConfig {
    pub fn new(parent: &str, parent_zone: &str, signer_url: &str, signer_token: &str) -> Self {
        Self {
            parent: parent.to_string(),
            parent_zone: normalize_name(parent_zone),
            child: None,
            signer_url: signer_url.to_string(),
            signer_token: signer_token.to_string(),
            tsig: None,
            tsig_ds_queries: false,
            confirm_timeout: Duration::from_secs(300),
            poll_interval: Duration::from_millis(500),
            io_timeout: Duration::from_secs(30),
            ds_ttl: 3600,
            hook_secret: None,
        }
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
    pub signer: Mutex<SignerClient>,
    inflight: Mutex<HashSet<String>>,
    outcomes: Mutex<Vec<TaskOutcome>>,
    pub(crate) next_id: AtomicU16,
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
        let signer = SignerClient::new(&cfg.signer_url, &cfg.signer_token);
        Arc::new(Self {
            cfg,
            signer: Mutex::new(signer),
            inflight: Mutex::new(HashSet::new()),
            outcomes: Mutex::new(Vec::new()),
            next_id: AtomicU16::new(0x2100),
        })
    }

    /// Point ACK / CDS-poll traffic at a newly discovered control URL.
    pub fn set_signer_url(&self, url: &str) {
        let mut signer = self.signer.lock().expect("poison");
        signer.base_url = url.trim_end_matches('/').to_string();
    }

    pub(crate) fn with_signer<R>(&self, f: impl FnOnce(&SignerClient) -> R) -> R {
        let signer = self.signer.lock().expect("poison");
        f(&signer)
    }

    pub fn outcomes(&self) -> Vec<TaskOutcome> {
        self.outcomes.lock().expect("poison").clone()
    }

    pub fn parent_ds_cfg(&self) -> ParentDsConfig {
        ParentDsConfig {
            servers: vec![self.cfg.parent.clone()],
            // Name is informational for the agent; the key is passed separately.
            tsig: self.cfg.tsig.as_ref().map(|k| k.name.clone()),
            timeout_ms: self.cfg.io_timeout.as_millis().min(u128::from(u64::MAX)) as u64,
            require_parent_evidence: false,
            ..Default::default()
        }
    }

    fn ds_query_tsig(&self) -> Option<&TsigKey> {
        self.cfg.tsig.as_ref().filter(|_| self.cfg.tsig_ds_queries)
    }

    fn zone_allowed(&self, zone: &str) -> bool {
        match &self.cfg.child {
            None => true,
            Some(c) => normalize_name(c) == zone,
        }
    }

    /// Parse a hook payload and, if it is a parent-gate event, run it in the background.
    pub fn accept_hook(self: &Arc<Self>, payload: &HookPayload) -> Result<HookDisposition> {
        let Some(task) = task_from_payload(payload)? else {
            return Ok(HookDisposition::Ignored);
        };
        if !self.zone_allowed(&task.zone) {
            bail!("zone {} not managed by this agent", task.zone);
        }
        {
            let mut g = self.inflight.lock().expect("poison");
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
                me.outcomes.lock().expect("poison").push(TaskOutcome {
                    zone: task.zone.clone(),
                    action: task.action,
                    idempotency_key: task.idempotency_key.clone(),
                    acked,
                    error,
                });
                me.inflight
                    .lock()
                    .expect("poison")
                    .remove(&task.idempotency_key);
            })
            .context("spawn parent-agent task")?;
        Ok(HookDisposition::Accepted)
    }

    pub(crate) fn send_ops(&self, child: &str, ops: &[DsUpdateOp]) -> Result<()> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let msg = build_ds_update(id, &self.cfg.parent_zone, child, ops, self.cfg.ds_ttl)?;
        send_update(
            &self.cfg.parent,
            msg,
            self.cfg.tsig.as_ref(),
            self.cfg.io_timeout,
        )
    }

    /// Full workflow: UPDATE parent → confirm via DS query → ack signer.
    pub fn run_task(&self, task: &ParentTask) -> Result<()> {
        // Authoritative expected DS set comes from the signer, not the hook body.
        let expected = self
            .with_signer(|signer| signer.rollover_ds(&task.zone))
            .context("GET signer /rollover/ds")?;
        task::verify_task_against_signer(task, &expected)?;

        let deadline = Instant::now() + self.cfg.confirm_timeout;
        let (ops, present, absent): (Vec<_>, Vec<_>, Vec<_>) = match task.action {
            ParentAction::Publish | ParentAction::RollbackRestoreOld => (
                task.ds.iter().cloned().map(DsUpdateOp::Add).collect(),
                task.ds.clone(),
                Vec::new(),
            ),
            ParentAction::Remove | ParentAction::RollbackRemoveNew => (
                task.ds
                    .iter()
                    .cloned()
                    .map(DsUpdateOp::DeleteSpecific)
                    .collect(),
                Vec::new(),
                task.ds.clone(),
            ),
        };

        // 1. UPDATE the parent (retry until the budget runs out).
        loop {
            match self.send_ops(&task.zone, &ops) {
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

        // 2. Confirm at the parent.
        let remaining = deadline.saturating_duration_since(Instant::now());
        wait_for_ds(
            &self.parent_ds_cfg(),
            &task.zone,
            &present,
            &absent,
            remaining.max(self.cfg.poll_interval),
            self.cfg.poll_interval,
            self.ds_query_tsig(),
        )?;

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
