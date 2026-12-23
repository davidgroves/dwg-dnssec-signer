//! Legacy CDS reconciliation for `--child-source axfr`.
//!
//! Trusts one signer's AXFR without DNSSEC validation. An empty CDS RRset
//! never causes deletions, and the RFC 8078 delete sentinel is ignored unless
//! the signer reports an active `go_insecure` roll (then all parent DS are
//! deleted, never in an owned-tag / multi-signer scope). The validated path
//! is [`super::policy::evaluate_cds`].

use super::child::ChildView;
use super::ds::DsSpec;
use super::ParentAgent;
use crate::crypto::rollover::AckKind;
use crate::rr::types::T_CDS;
use anyhow::Result;
use std::time::Instant;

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

/// Legacy (`--child-source axfr`) per-child state.
#[derive(Default)]
pub struct LegacyCdsState {
    pending: Vec<PendingAck>,
    owned_key_tags: Vec<u16>,
}

struct PendingAck {
    kind: AckKind,
    deadline: Instant,
}

/// Legacy CDS pass: trust one signer's AXFR, reconcile parent DS with its
/// CDS (optionally scoped to `bootstrap_owned` tags refreshed from the
/// signer), then ack the signer when it has a control URL.
///
/// The RFC 8078 delete sentinel is honoured only while the signer reports an
/// active `go_insecure` roll, and never in an owned-tag scope.
pub fn legacy_poll(
    agent: &ParentAgent,
    view: &ChildView,
    bootstrap_owned: &[u16],
    state: &mut LegacyCdsState,
) -> Result<String> {
    let child = view.child.as_str();
    refresh_owned_tags(agent, child, bootstrap_owned, &mut state.owned_key_tags);
    // Retry outstanding acks first (signer may not be in the wait phase yet).
    state.pending.retain(|p| {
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

    let base = view.consistent()?;
    let cds: Vec<DsSpec> = base
        .rdatas(child, T_CDS)
        .iter()
        .map(|rd| DsSpec::from_rdata(rd))
        .collect::<Result<_>>()?;
    let parent = agent.observe_parent_ds(child)?;
    let owned = if state.owned_key_tags.is_empty() {
        None
    } else {
        Some(state.owned_key_tags.as_slice())
    };
    let plan = plan_from_cds_scoped(&cds, &parent, owned);
    let want_ack = agent.has_signer();
    if plan.delete_sentinel_seen {
        let go_insecure = agent
            .with_signer(|signer| signer.rollover_ds(child))
            .map(|p| p.method.as_deref() == Some("go_insecure"))
            .unwrap_or(false);
        if !go_insecure {
            return Ok("CDS delete sentinel ignored (no go_insecure roll)".into());
        }
        if owned.is_some() {
            return Ok("go_insecure delete sentinel refused (owned-key-tags scope is set)".into());
        }
        if !parent.is_empty() {
            agent.replace_ds(child, &parent, &[])?;
            agent.confirm_ds(child, &[], &parent, agent.cfg.confirm_timeout)?;
        }
        if want_ack
            && !state
                .pending
                .iter()
                .any(|p| p.kind == AckKind::ParentDsRemoveSeen)
        {
            state.pending.push(PendingAck {
                kind: AckKind::ParentDsRemoveSeen,
                deadline: Instant::now() + agent.cfg.confirm_timeout,
            });
        }
        return Ok("go_insecure: parent DS removed".into());
    }
    if plan.add.is_empty() && plan.remove.is_empty() {
        return Ok(if cds.is_empty() { "no CDS" } else { "in sync" }.into());
    }
    let mut desired: Vec<DsSpec> = parent
        .iter()
        .filter(|p| !plan.remove.contains(p))
        .cloned()
        .collect();
    desired.extend(plan.add.iter().cloned());
    agent.replace_ds(child, &parent, &desired)?;
    agent.confirm_ds(child, &plan.add, &plan.remove, agent.cfg.confirm_timeout)?;
    let deadline = Instant::now() + agent.cfg.confirm_timeout;
    if want_ack && !plan.add.is_empty() {
        state.pending.push(PendingAck {
            kind: AckKind::ParentDsSeen,
            deadline,
        });
    }
    if want_ack && !plan.remove.is_empty() {
        state.pending.push(PendingAck {
            kind: AckKind::ParentDsRemoveSeen,
            deadline,
        });
    }
    Ok(format!(
        "parent DS updated (+{} -{})",
        plan.add.len(),
        plan.remove.len()
    ))
}

/// Refresh Model 2 ownership from the signer's published SEP tags.
///
/// Falls back to CLI `--cds-owned-tags` (bootstrap) when the control call fails
/// or returns an empty list while bootstrap was non-empty.
fn refresh_owned_tags(agent: &ParentAgent, child: &str, bootstrap: &[u16], owned: &mut Vec<u16>) {
    if bootstrap.is_empty() && owned.is_empty() {
        // Legacy exact-match mode — do not invent a scope.
        return;
    }
    match agent.with_signer(|signer| signer.owned_sep_key_tags(child)) {
        Ok(tags) if !tags.is_empty() => {
            if tags != *owned {
                eprintln!("[parent-agent] cds-poll ownership scope updated: {owned:?} → {tags:?}");
                *owned = tags;
            }
        }
        Ok(_) => {
            // Empty published SEPs is unusual mid-roll; keep last/bootstrap.
            if owned.is_empty() {
                *owned = bootstrap.to_vec();
            }
        }
        Err(e) => {
            if agent.has_signer() {
                eprintln!("[parent-agent] cds-poll owned-tags refresh failed: {e:#}");
            }
            if owned.is_empty() {
                *owned = bootstrap.to_vec();
            }
        }
    }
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
