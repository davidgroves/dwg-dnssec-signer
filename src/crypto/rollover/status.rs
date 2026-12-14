//! Status projection for keys and active rolls.

use super::phase::RolloverPhase;
use super::state::{load_roll_state, Blocker, RollState};
use crate::crypto::DnssecKey;
use crate::sign::rrsig::SigningPlan;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveKeyState {
    Future,
    Published,
    Active,
    Retired,
    Deleted,
}

impl EffectiveKeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Future => "future",
            Self::Published => "published",
            Self::Active => "active",
            Self::Retired => "retired",
            Self::Deleted => "deleted",
        }
    }
}

pub fn infer_key_effective_state(key: &DnssecKey, now: i64) -> EffectiveKeyState {
    if let Some(d) = key.delete {
        if now >= d {
            return EffectiveKeyState::Deleted;
        }
    }
    if !key.is_published(now) {
        return EffectiveKeyState::Future;
    }
    if key.is_active(now) {
        return EffectiveKeyState::Active;
    }
    if let Some(ina) = key.inactive {
        if now >= ina {
            return EffectiveKeyState::Retired;
        }
    }
    EffectiveKeyState::Published
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyStatus {
    pub key_tag: u16,
    pub algorithm: u8,
    pub role: String,
    pub flags: u16,
    pub state: EffectiveKeyState,
    pub publish: Option<i64>,
    pub activate: Option<i64>,
    pub inactive: Option<i64>,
    pub delete: Option<i64>,
    pub key_file: String,
    pub private_file: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZoneKeyStatus {
    pub zone: String,
    pub now: i64,
    pub keys: Vec<KeyStatus>,
    pub roll: Option<RollStatusView>,
    pub next_timing_boundary: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WaitingOnParent {
    pub phase: String,
    pub blocker: String,
    pub action: String,
    pub old_key_tags: Vec<u16>,
    pub new_key_tags: Vec<u16>,
    pub ack_kind: String,
    pub ack_command: String,
    pub hook_last_error: Option<String>,
    pub operator_steps: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RollStatusView {
    pub id: String,
    pub method: String,
    pub phase: String,
    pub phase_description: String,
    pub phase_since: i64,
    pub next_phase: Option<String>,
    pub next_eligible_at: Option<i64>,
    pub blockers: Vec<String>,
    pub recommended_action: String,
    pub old_key_tags: Vec<u16>,
    pub new_key_tags: Vec<u16>,
    pub resign_percent: u8,
    pub parent_ds_acked: bool,
    pub parent_ds_remove_acked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_on_parent: Option<WaitingOnParent>,
    pub jfdi_used: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jfdi_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jfdi_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_last_error: Option<String>,
    pub operator_steps: Vec<String>,
}

fn infer_role(key: &DnssecKey, plan: Option<&SigningPlan>, keys: &[DnssecKey]) -> String {
    let sep = key.signer.is_sep();
    if let Some(plan) = plan {
        let in_dnskey = plan
            .keys(keys, crate::rr::types::T_DNSKEY)
            .any(|k| k.key_tag == key.key_tag && k.algorithm == key.algorithm);
        let in_data = plan
            .keys(keys, crate::rr::types::T_A)
            .any(|k| k.key_tag == key.key_tag && k.algorithm == key.algorithm);
        return match (sep, in_dnskey, in_data) {
            (true, true, true) => "csk".into(),
            (true, _, _) => "ksk".into(),
            (false, _, _) => "zsk".into(),
        };
    }
    if sep { "ksk_or_csk" } else { "zsk" }.into()
}

/// Earliest future Publish/Activate/Inactive/Delete across keys.
pub fn next_timing_boundary(keys: &[DnssecKey], now: i64) -> Option<i64> {
    let mut best: Option<i64> = None;
    for k in keys {
        for t in [k.publish, k.activate, k.inactive, k.delete]
            .into_iter()
            .flatten()
        {
            if t > now {
                best = Some(best.map_or(t, |b| b.min(t)));
            }
        }
    }
    best
}

pub fn project_status(
    zone: &str,
    keys: &[DnssecKey],
    now: i64,
    key_dir: Option<&Path>,
) -> Result<ZoneKeyStatus> {
    let plan = SigningPlan::new(
        keys,
        zone,
        now,
        now.saturating_sub(3600) as u32,
        now.saturating_add(14 * 86400) as u32,
        0,
    )
    .ok();
    let mut key_statuses = Vec::new();
    for k in keys {
        key_statuses.push(KeyStatus {
            key_tag: k.key_tag,
            algorithm: k.algorithm.number(),
            role: infer_role(k, plan.as_ref(), keys),
            flags: k.flags,
            state: infer_key_effective_state(k, now),
            publish: k.publish,
            activate: k.activate,
            inactive: k.inactive,
            delete: k.delete,
            key_file: k.key_file.display().to_string(),
            private_file: k.private_file.display().to_string(),
        });
    }
    let roll = if let Some(dir) = key_dir {
        load_roll_state(dir)?.map(|r| roll_view(&r))
    } else {
        None
    };
    Ok(ZoneKeyStatus {
        zone: zone.to_owned(),
        now,
        keys: key_statuses,
        roll,
        next_timing_boundary: next_timing_boundary(keys, now),
    })
}

fn roll_view(r: &RollState) -> RollStatusView {
    let next = super::phase::next_phase(r.method, r.phase).map(|p| p.as_str().to_owned());
    let mut blockers = Vec::new();
    if let Some(b) = &r.blocker {
        blockers.push(b.as_label());
    }
    let waiting_on_parent = match &r.blocker {
        Some(Blocker::WaitingParentDs) => Some(WaitingOnParent {
            phase: r.phase.as_str().into(),
            blocker: "waiting_parent_ds".into(),
            action: "publish".into(),
            old_key_tags: r.old_key_tags.clone(),
            new_key_tags: r.new_key_tags.clone(),
            ack_kind: "parent_ds_seen".into(),
            ack_command: format!(
                "dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_seen",
                r.zone
            ),
            hook_last_error: r.hook_last_error.clone(),
            operator_steps: vec![
                "WAITING ON PARENT: publish the new DS at the parent (see ds_to_apply / CDS)".into(),
                format!(
                    "Ack with: dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_seen",
                    r.zone
                ),
                "Then: dwg-dnssec-signer-inline ctl rollover-advance --zone …".into(),
            ],
        }),
        Some(Blocker::WaitingParentDsRemove) => Some(WaitingOnParent {
            phase: r.phase.as_str().into(),
            blocker: "waiting_parent_ds_remove".into(),
            action: "remove".into(),
            old_key_tags: r.old_key_tags.clone(),
            new_key_tags: r.new_key_tags.clone(),
            ack_kind: "parent_ds_remove_seen".into(),
            ack_command: format!(
                "dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_remove_seen",
                r.zone
            ),
            hook_last_error: r.hook_last_error.clone(),
            operator_steps: vec![
                "WAITING ON PARENT: remove the old DS at the parent (specific DS for old key tag)".into(),
                format!(
                    "Ack with: dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_remove_seen",
                    r.zone
                ),
                "Then: dwg-dnssec-signer-inline ctl rollover-advance --zone …".into(),
            ],
        }),
        _ => None,
    };
    let mut operator_steps = Vec::new();
    if r.jfdi_used {
        operator_steps.push(format!(
            "*** JFDI WAS USED *** reason: {} at {:?}",
            r.jfdi_reason.as_deref().unwrap_or("?"),
            r.jfdi_at
        ));
    }
    if let Some(w) = &waiting_on_parent {
        operator_steps.extend(w.operator_steps.clone());
    } else {
        operator_steps.push(r.recommended_action());
    }
    RollStatusView {
        id: r.id.clone(),
        method: r.method.as_str().into(),
        phase: r.phase.as_str().into(),
        phase_description: r.phase.description().into(),
        phase_since: r.phase_since,
        next_phase: next,
        next_eligible_at: r.next_eligible_at,
        blockers,
        recommended_action: r.recommended_action(),
        old_key_tags: r.old_key_tags.clone(),
        new_key_tags: r.new_key_tags.clone(),
        resign_percent: r.resign_percent,
        parent_ds_acked: r.parent_ds_acked,
        parent_ds_remove_acked: r.parent_ds_remove_acked,
        waiting_on_parent,
        jfdi_used: r.jfdi_used,
        jfdi_reason: r.jfdi_reason.clone(),
        jfdi_at: r.jfdi_at,
        hook_last_error: r.hook_last_error.clone(),
        operator_steps,
    }
}

/// When no roll object exists, describe an inferred story from timings alone.
#[allow(dead_code)]
pub fn inferred_phase_hint(keys: &[DnssecKey], now: i64) -> Option<(RolloverPhase, String)> {
    let published_inactive: Vec<_> = keys
        .iter()
        .filter(|k| k.is_published(now) && !k.is_active(now))
        .collect();
    let active: Vec<_> = keys.iter().filter(|k| k.is_active(now)).collect();
    if !published_inactive.is_empty() && !active.is_empty() {
        return Some((
            RolloverPhase::Prepublish,
            format!(
                "Published-but-inactive key(s) present (tags {:?}) alongside active signer(s)",
                published_inactive
                    .iter()
                    .map(|k| k.key_tag)
                    .collect::<Vec<_>>()
            ),
        ));
    }
    if active.len() > 1 {
        let algs: std::collections::BTreeSet<_> =
            active.iter().map(|k| k.algorithm.number()).collect();
        if algs.len() == 1 {
            return Some((
                RolloverPhase::DoubleSign,
                "Multiple active keys for one algorithm (double-signature window)".into(),
            ));
        }
    }
    let _ = Blocker::WaitingParentDs;
    None
}
