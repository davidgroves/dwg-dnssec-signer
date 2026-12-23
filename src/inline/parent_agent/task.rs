//! Hook payload → parent action.

use super::ds::DsSpec;
use crate::crypto::rollover::{AckKind, HookEvent, HookPayload};
use anyhow::{bail, Result};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentAction {
    /// Add new DS at the parent; ack `parent_ds_seen`.
    Publish,
    /// Remove old DS at the parent; ack `parent_ds_remove_seen`.
    Remove,
    /// Compensating rollback: remove new DS; ack `parent_ds_rollback_seen`.
    RollbackRemoveNew,
    /// Compensating rollback: restore old DS; ack `parent_ds_remove_rollback_seen`.
    RollbackRestoreOld,
}

impl ParentAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Publish => "publish",
            Self::Remove => "remove",
            Self::RollbackRemoveNew => "rollback_remove_new",
            Self::RollbackRestoreOld => "rollback_restore_old",
        }
    }

    pub fn ack_kind(self) -> AckKind {
        match self {
            Self::Publish => AckKind::ParentDsSeen,
            Self::Remove => AckKind::ParentDsRemoveSeen,
            Self::RollbackRemoveNew => AckKind::ParentDsRollbackSeen,
            Self::RollbackRestoreOld => AckKind::ParentDsRemoveRollbackSeen,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParentTask {
    pub zone: String,
    pub action: ParentAction,
    pub ds: Vec<DsSpec>,
    pub idempotency_key: String,
    pub roll_id: Option<String>,
}

fn normalize_zone(z: &str) -> String {
    let mut n = z.trim().to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn tag_list(v: Option<&Value>) -> Vec<u16> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default()
}

/// Interpret a hook payload. `Ok(None)` = event is not a parent-gate event.
pub fn task_from_payload(p: &HookPayload) -> Result<Option<ParentTask>> {
    let action = match HookEvent::parse(&p.event) {
        Some(HookEvent::RolloverParentDsNeeded) => ParentAction::Publish,
        Some(HookEvent::RolloverParentDsRemoveNeeded) => ParentAction::Remove,
        Some(HookEvent::RolloverParentDsRollbackNeeded) => ParentAction::RollbackRemoveNew,
        Some(HookEvent::RolloverParentDsRemoveRollbackNeeded) => ParentAction::RollbackRestoreOld,
        _ => return Ok(None),
    };
    if let Some(a) = p.extra.get("action").and_then(Value::as_str) {
        if a != action.as_str() {
            bail!("hook event {} disagrees with extra.action={a}", p.event);
        }
    }
    let key = match action {
        ParentAction::Publish | ParentAction::RollbackRestoreOld => "ds_to_apply",
        ParentAction::Remove | ParentAction::RollbackRemoveNew => "ds_to_remove",
    };
    let mut lines = str_list(p.extra.get(key));
    if lines.is_empty() {
        // Fall back to ds_candidates filtered by the relevant key tags.
        let tags = tag_list(p.extra.get(match action {
            ParentAction::Publish | ParentAction::RollbackRemoveNew => "new_key_tags",
            ParentAction::Remove | ParentAction::RollbackRestoreOld => "old_key_tags",
        }));
        for line in &p.ds_candidates {
            if let Ok(ds) = DsSpec::parse_line(line) {
                if tags.contains(&ds.key_tag) {
                    lines.push(line.clone());
                }
            }
        }
    }
    let mut ds = Vec::new();
    for l in &lines {
        let spec = DsSpec::parse_line(l)?;
        if !ds.contains(&spec) {
            ds.push(spec);
        }
    }
    if ds.is_empty() {
        bail!(
            "hook {} carries no DS records for action {}",
            p.event,
            action.as_str()
        );
    }
    Ok(Some(ParentTask {
        zone: normalize_zone(&p.zone),
        action,
        ds,
        idempotency_key: p.idempotency_key.clone(),
        roll_id: p.roll_id.clone(),
    }))
}

/// Ensure a hook-derived task matches the signer's authoritative `/rollover/ds`.
pub fn verify_task_against_signer(task: &ParentTask, signer: &HookPayload) -> Result<()> {
    if let Some(rid) = &task.roll_id {
        match &signer.roll_id {
            Some(sr) if sr == rid => {}
            Some(sr) => bail!("hook roll_id {rid} != signer roll_id {sr}"),
            None => bail!("signer /rollover/ds has no roll_id"),
        }
    }
    match task.action {
        ParentAction::Publish | ParentAction::Remove => {
            let expect_phase = match task.action {
                ParentAction::Publish => "wait_parent_ds",
                ParentAction::Remove => "wait_parent_ds_remove",
                _ => unreachable!(),
            };
            match signer.phase.as_deref() {
                Some(p) if p == expect_phase => {}
                Some(p) => bail!(
                    "signer phase {p} does not match expected {expect_phase} for {}",
                    task.action.as_str()
                ),
                None => bail!("signer /rollover/ds has no phase"),
            }
            let key = match task.action {
                ParentAction::Publish => "ds_to_apply",
                ParentAction::Remove => "ds_to_remove",
                _ => unreachable!(),
            };
            let mut allowed = str_list(signer.extra.get(key));
            if allowed.is_empty() {
                allowed = signer.ds_candidates.clone();
            }
            let allowed_specs: Vec<DsSpec> = allowed
                .iter()
                .filter_map(|l| DsSpec::parse_line(l).ok())
                .collect();
            for ds in &task.ds {
                if !allowed_specs.contains(ds) {
                    bail!("hook DS {} not in signer {key} set", ds.presentation("."));
                }
            }
            if task.action == ParentAction::Remove {
                let apply: Vec<DsSpec> = str_list(signer.extra.get("ds_to_apply"))
                    .iter()
                    .filter_map(|l| DsSpec::parse_line(l).ok())
                    .collect();
                for ds in &task.ds {
                    if apply.contains(ds) {
                        bail!(
                            "refusing to remove DS still listed in signer ds_to_apply: {}",
                            ds.presentation(".")
                        );
                    }
                }
            }
        }
        // Rollback: the phase stays on the forward step; the blocker names the
        // compensating action. Remove-new undoes ds_to_apply; restore-old
        // re-adds ds_to_remove.
        ParentAction::RollbackRemoveNew | ParentAction::RollbackRestoreOld => {
            let (blocker, key) = match task.action {
                ParentAction::RollbackRemoveNew => ("waiting_parent_ds_rollback", "ds_to_apply"),
                _ => ("waiting_parent_ds_remove_rollback", "ds_to_remove"),
            };
            match signer.extra.get("blocker").and_then(Value::as_str) {
                Some(b) if b == blocker => {}
                Some(b) => bail!(
                    "signer blocker {b} does not match expected {blocker} for {}",
                    task.action.as_str()
                ),
                None => bail!("signer /rollover/ds reports no rollback blocker"),
            }
            let allowed: Vec<DsSpec> = str_list(signer.extra.get(key))
                .iter()
                .filter_map(|l| DsSpec::parse_line(l).ok())
                .collect();
            for ds in &task.ds {
                if !allowed.contains(ds) {
                    bail!("hook DS {} not in signer {key} set", ds.presentation("."));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn payload(event: &str, extra: Value, cands: Vec<&str>) -> HookPayload {
        HookPayload {
            event: event.into(),
            zone: "Example.com".into(),
            roll_id: Some("r1".into()),
            phase: Some("wait_parent_ds".into()),
            method: Some("csk".into()),
            keys: vec![],
            ds_candidates: cands.into_iter().map(str::to_owned).collect(),
            cds_candidates: vec![],
            serial: None,
            ts: 0,
            idempotency_key: "k".into(),
            extra,
        }
    }

    #[test]
    fn rollback_remove_new_from_hook() {
        let p = payload(
            "rollover.parent_ds_rollback_needed",
            json!({"action":"rollback_remove_new","ds_to_remove":["example.com. 3600 IN DS 10 13 2 AABB"]}),
            vec![],
        );
        let t = task_from_payload(&p).unwrap().expect("task");
        assert_eq!(t.action, ParentAction::RollbackRemoveNew);
        assert_eq!(t.action.ack_kind(), AckKind::ParentDsRollbackSeen);
    }

    #[test]
    fn apply_and_remove() {
        let p = payload(
            "rollover.parent_ds_needed",
            json!({"action":"publish","ds_to_apply":["example.com. 3600 IN DS 10 13 2 AABB"]}),
            vec![],
        );
        let t = task_from_payload(&p).unwrap().unwrap();
        assert_eq!(t.action, ParentAction::Publish);
        assert_eq!(t.zone, "example.com.");
        assert_eq!(t.ds[0].key_tag, 10);

        let p = payload(
            "rollover.parent_ds_remove_needed",
            json!({"action":"remove","old_key_tags":[20],
                   "ds_to_remove":[]}),
            vec![
                "example.com. 3600 IN DS 10 13 2 AABB",
                "example.com. 3600 IN DS 20 13 2 CCDD",
            ],
        );
        let t = task_from_payload(&p).unwrap().unwrap();
        assert_eq!(t.action, ParentAction::Remove);
        assert_eq!(t.ds.len(), 1);
        assert_eq!(t.ds[0].key_tag, 20);
    }

    #[test]
    fn rollback_checked_against_signer_blocker() {
        let line = "example.com. 3600 IN DS 10 13 2 AABB";
        let p = payload(
            "rollover.parent_ds_rollback_needed",
            json!({"action":"rollback_remove_new","ds_to_remove":[line]}),
            vec![],
        );
        let t = task_from_payload(&p).unwrap().unwrap();
        let signer = |blocker: &str, apply: &str| {
            payload(
                "rollover.parent_ds_needed",
                json!({"blocker": blocker, "ds_to_apply": [apply], "ds_to_remove": []}),
                vec![],
            )
        };
        assert!(
            verify_task_against_signer(&t, &signer("waiting_parent_ds_rollback", line)).is_ok()
        );
        // Not rolling back: refuse.
        let e = verify_task_against_signer(&t, &signer("waiting_parent_ds", line)).unwrap_err();
        assert!(e.to_string().contains("blocker"), "{e}");
        // DS the signer never added: refuse.
        let other = "example.com. 3600 IN DS 11 13 2 CCDD";
        assert!(
            verify_task_against_signer(&t, &signer("waiting_parent_ds_rollback", other)).is_err()
        );
    }

    #[test]
    fn other_events_ignored() {
        let p = payload("rollover.phase", json!({}), vec![]);
        assert!(task_from_payload(&p).unwrap().is_none());
    }
}
