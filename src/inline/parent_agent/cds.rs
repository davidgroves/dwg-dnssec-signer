//! Optional CDS poll mode: derive parent DS changes from the child's CDS RRset.
//!
//! Disabled unless explicitly configured. An empty CDS RRset never causes
//! deletions, and the RFC 8078 delete sentinel is ignored (logged only).

use super::confirm::wait_for_ds;
use super::ds::DsSpec;
use super::update::DsUpdateOp;
use super::ParentAgent;
use crate::crypto::rollover::AckKind;
use crate::inline::client::axfr_pull;
use crate::inline::parent_ds::query_parent_ds;
use crate::inline::tsig::TsigKey;
use crate::rr::types::T_CDS;
use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct CdsPollConfig {
    /// Child authoritative (signer) address for AXFR (`host:port`).
    pub child_server: String,
    pub interval: Duration,
    pub tsig: Option<TsigKey>,
}

/// Derived parent changes for one poll.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CdsPlan {
    pub add: Vec<DsSpec>,
    pub remove: Vec<DsSpec>,
    /// CDS RRset carried the delete sentinel (ignored).
    pub delete_sentinel_seen: bool,
}

/// Pure planner: parent DS should converge to the CDS set.
pub fn plan_from_cds(cds: &[DsSpec], parent: &[DsSpec]) -> CdsPlan {
    let mut plan = CdsPlan::default();
    if cds.iter().any(DsSpec::is_delete_sentinel) {
        plan.delete_sentinel_seen = true;
        return plan;
    }
    if cds.is_empty() {
        return plan;
    }
    for c in cds {
        if !parent.contains(c) {
            plan.add.push(c.clone());
        }
    }
    for p in parent {
        if !cds.contains(p) {
            plan.remove.push(p.clone());
        }
    }
    plan
}

pub fn fetch_child_cds(cfg: &CdsPollConfig, child: &str) -> Result<Vec<DsSpec>> {
    let rrs = axfr_pull(cfg.child_server.as_str(), child, cfg.tsig.as_ref())
        .with_context(|| format!("AXFR {child} from {}", cfg.child_server))?;
    let mut out = Vec::new();
    for rr in rrs {
        if rr.rtype == T_CDS && rr.owner.eq_ignore_ascii_case(child) {
            let spec = DsSpec::from_rdata(&rr.rdata)?;
            if !out.contains(&spec) {
                out.push(spec);
            }
        }
    }
    Ok(out)
}

struct PendingAck {
    kind: AckKind,
    deadline: Instant,
}

/// Poll loop: reconcile parent DS with child CDS, then ack the signer.
pub fn run_cds_poll(
    agent: Arc<ParentAgent>,
    cfg: CdsPollConfig,
    child: String,
    stop: Arc<AtomicBool>,
) {
    let mut pending: Vec<PendingAck> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        if let Err(e) = poll_once(&agent, &cfg, &child, &mut pending) {
            eprintln!("[parent-agent] cds-poll {child}: {e:#}");
        }
        let until = Instant::now() + cfg.interval;
        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn poll_once(
    agent: &ParentAgent,
    cfg: &CdsPollConfig,
    child: &str,
    pending: &mut Vec<PendingAck>,
) -> Result<()> {
    // Retry outstanding acks first (signer may not be in the wait phase yet).
    pending.retain(|p| {
        if Instant::now() >= p.deadline {
            return false;
        }
        match agent.signer.ack(child, p.kind) {
            Ok(_) => {
                eprintln!("[parent-agent] cds-poll acked {:?} for {child}", p.kind);
                false
            }
            Err(_) => true,
        }
    });

    let cds = fetch_child_cds(cfg, child)?;
    let tsig = agent
        .cfg
        .tsig
        .as_ref()
        .filter(|_| agent.cfg.tsig_ds_queries);
    let observed = query_parent_ds(&agent.parent_ds_cfg(), child, tsig)?;
    let parent: Vec<DsSpec> = observed.iter().map(DsSpec::from).collect();
    let plan = plan_from_cds(&cds, &parent);
    if plan.delete_sentinel_seen {
        eprintln!("[parent-agent] cds-poll {child}: CDS delete sentinel ignored");
        return Ok(());
    }
    if plan.add.is_empty() && plan.remove.is_empty() {
        return Ok(());
    }
    let mut ops: Vec<DsUpdateOp> = plan.add.iter().cloned().map(DsUpdateOp::Add).collect();
    ops.extend(plan.remove.iter().cloned().map(DsUpdateOp::DeleteSpecific));
    agent.send_ops(child, &ops)?;
    wait_for_ds(
        &agent.parent_ds_cfg(),
        child,
        &plan.add,
        &plan.remove,
        agent.cfg.confirm_timeout,
        agent.cfg.poll_interval,
        tsig,
    )?;
    let deadline = Instant::now() + agent.cfg.confirm_timeout;
    if !plan.add.is_empty() {
        pending.push(PendingAck {
            kind: AckKind::ParentDsSeen,
            deadline,
        });
    }
    if !plan.remove.is_empty() {
        pending.push(PendingAck {
            kind: AckKind::ParentDsRemoveSeen,
            deadline,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ds(tag: u16) -> DsSpec {
        DsSpec {
            key_tag: tag,
            algorithm: 13,
            digest_type: 2,
            digest: vec![tag as u8; 32],
        }
    }

    #[test]
    fn plan_add_and_remove() {
        let p = plan_from_cds(&[ds(1), ds(2)], &[ds(1)]);
        assert_eq!(p.add, vec![ds(2)]);
        assert!(p.remove.is_empty());
        let p = plan_from_cds(&[ds(2)], &[ds(1), ds(2)]);
        assert!(p.add.is_empty());
        assert_eq!(p.remove, vec![ds(1)]);
    }

    #[test]
    fn empty_cds_never_deletes() {
        let p = plan_from_cds(&[], &[ds(1)]);
        assert_eq!(p, CdsPlan::default());
    }

    #[test]
    fn sentinel_ignored() {
        let s = DsSpec::from_rdata(&[0, 0, 0, 0]).unwrap();
        let p = plan_from_cds(&[s], &[ds(1)]);
        assert!(p.delete_sentinel_seen);
        assert!(p.add.is_empty() && p.remove.is_empty());
    }
}
