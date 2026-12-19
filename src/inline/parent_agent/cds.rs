//! Optional CDS poll mode: derive parent DS changes from the child's CDS RRset.
//!
//! Disabled unless explicitly configured. An empty CDS RRset never causes
//! deletions, and the RFC 8078 delete sentinel is ignored (logged only) unless
//! the signer reports an active `go_insecure` roll (then all parent DS are
//! deleted, never in an owned-tag / multi-signer scope).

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
    /// When non-empty, only remove parent DS whose key tags are in this set
    /// (RFC 8901 Model 2: this signer's SEP tags). Empty = exact-match (legacy).
    pub owned_key_tags: Vec<u16>,
}

/// Derived parent changes for one poll.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CdsPlan {
    pub add: Vec<DsSpec>,
    pub remove: Vec<DsSpec>,
    /// CDS RRset carried the delete sentinel (ignored unless `go_insecure`).
    pub delete_sentinel_seen: bool,
}

/// Pure planner: parent DS should converge to the CDS set.
///
/// When `owned_tags` is `Some`, **removals** are limited to DS whose key tag is
/// in that set (multi-signer safe: never delete another provider's DS). Adds
/// still follow the full CDS RRset (union CDS can introduce peer DS).
pub fn plan_from_cds(cds: &[DsSpec], parent: &[DsSpec]) -> CdsPlan {
    plan_from_cds_scoped(cds, parent, None)
}

/// Like [`plan_from_cds`], with optional ownership scope for removals.
pub fn plan_from_cds_scoped(
    cds: &[DsSpec],
    parent: &[DsSpec],
    owned_tags: Option<&[u16]>,
) -> CdsPlan {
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
        if cds.contains(p) {
            continue;
        }
        if let Some(owned) = owned_tags {
            if !owned.contains(&p.key_tag) {
                continue; // peer (or unknown) DS — leave alone
            }
        }
        plan.remove.push(p.clone());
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
///
/// When `nudge` is set (RFC 9859 DSYNC listener), a NOTIFY(CDS) wakes the loop
/// early instead of waiting for the full interval.
pub fn run_cds_poll(
    agent: Arc<ParentAgent>,
    mut cfg: CdsPollConfig,
    child: String,
    stop: Arc<AtomicBool>,
    nudge: Option<std::sync::mpsc::Receiver<()>>,
) {
    let bootstrap_owned = cfg.owned_key_tags.clone();
    let mut pending: Vec<PendingAck> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        refresh_owned_tags(&agent, &mut cfg, &child, &bootstrap_owned);
        if let Err(e) = poll_once(&agent, &cfg, &child, &mut pending) {
            eprintln!("[parent-agent] cds-poll {child}: {e:#}");
        }
        if let Some(ref rx) = nudge {
            super::dsync_listen::wait_interval_or_nudge(rx, cfg.interval, &stop);
        } else {
            let until = Instant::now() + cfg.interval;
            while Instant::now() < until && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Refresh Model 2 ownership from the signer's published SEP tags.
///
/// Falls back to CLI `--cds-owned-tags` (bootstrap) when the control call fails
/// or returns an empty list while bootstrap was non-empty.
fn refresh_owned_tags(
    agent: &ParentAgent,
    cfg: &mut CdsPollConfig,
    child: &str,
    bootstrap: &[u16],
) {
    if bootstrap.is_empty() && cfg.owned_key_tags.is_empty() {
        // Legacy exact-match mode — do not invent a scope.
        return;
    }
    match agent.with_signer(|signer| signer.owned_sep_key_tags(child)) {
        Ok(tags) if !tags.is_empty() => {
            if tags != cfg.owned_key_tags {
                eprintln!(
                    "[parent-agent] cds-poll ownership scope updated: {:?} → {:?}",
                    cfg.owned_key_tags, tags
                );
                cfg.owned_key_tags = tags;
            }
        }
        Ok(_) => {
            // Empty published SEPs is unusual mid-roll; keep last/bootstrap.
            if cfg.owned_key_tags.is_empty() && !bootstrap.is_empty() {
                cfg.owned_key_tags = bootstrap.to_vec();
            }
        }
        Err(e) => {
            eprintln!("[parent-agent] cds-poll owned-tags refresh failed: {e:#}");
            if cfg.owned_key_tags.is_empty() && !bootstrap.is_empty() {
                cfg.owned_key_tags = bootstrap.to_vec();
            }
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
        match agent.with_signer(|signer| signer.ack(child, p.kind)) {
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
    let owned = if cfg.owned_key_tags.is_empty() {
        None
    } else {
        Some(cfg.owned_key_tags.as_slice())
    };
    let plan = plan_from_cds_scoped(&cds, &parent, owned);
    if plan.delete_sentinel_seen {
        let go_insecure = agent
            .with_signer(|signer| signer.rollover_ds(child))
            .map(|p| p.method.as_deref() == Some("go_insecure"))
            .unwrap_or(false);
        if !go_insecure {
            eprintln!("[parent-agent] cds-poll {child}: CDS delete sentinel ignored");
            return Ok(());
        }
        if !cfg.owned_key_tags.is_empty() {
            eprintln!(
                "[parent-agent] cds-poll {child}: go_insecure delete sentinel refused \
                 (owned-key-tags scope is set; would remove peer DS)"
            );
            return Ok(());
        }
        if !parent.is_empty() {
            agent.send_ops(child, &[DsUpdateOp::DeleteAll])?;
            let obs = wait_for_ds(
                &agent.parent_ds_cfg(),
                child,
                &[],
                &parent,
                agent.cfg.confirm_timeout,
                agent.cfg.poll_interval,
                tsig,
            )?;
            if !obs.is_empty() {
                anyhow::bail!(
                    "go_insecure: parent DS not empty after delete-all ({} remain)",
                    obs.len()
                );
            }
        }
        if !pending
            .iter()
            .any(|p| p.kind == AckKind::ParentDsRemoveSeen)
        {
            pending.push(PendingAck {
                kind: AckKind::ParentDsRemoveSeen,
                deadline: Instant::now() + agent.cfg.confirm_timeout,
            });
        }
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
    fn owned_scope_preserves_peer_ds() {
        // CDS has only our tag 2; parent has ours (1→retire) and peer (99).
        let p = plan_from_cds_scoped(&[ds(2)], &[ds(1), ds(2), ds(99)], Some(&[1, 2]));
        assert!(p.add.is_empty());
        assert_eq!(p.remove, vec![ds(1)]); // peer 99 untouched
    }

    #[test]
    fn owned_scope_still_adds_from_full_cds() {
        // Union CDS includes peer tag 99 — we still add it.
        let p = plan_from_cds_scoped(&[ds(2), ds(99)], &[ds(2)], Some(&[2]));
        assert_eq!(p.add, vec![ds(99)]);
        assert!(p.remove.is_empty());
    }

    #[test]
    fn empty_cds_never_deletes() {
        let p = plan_from_cds(&[], &[ds(1)]);
        assert_eq!(p, CdsPlan::default());
    }

    #[test]
    fn sentinel_planned_for_go_insecure_handling() {
        let s = DsSpec::from_rdata(&[0, 0, 0, 0]).unwrap();
        let p = plan_from_cds(&[s], &[ds(1)]);
        assert!(p.delete_sentinel_seen);
        assert!(p.add.is_empty() && p.remove.is_empty());
    }
}
