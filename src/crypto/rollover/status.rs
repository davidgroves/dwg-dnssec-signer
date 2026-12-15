//! Status projection for keys and active rolls.

use super::phase::RolloverPhase;
use super::state::{load_roll_history, load_roll_state, Blocker, RollState};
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
    /// Previously finished rolls (newest first), excluding the current `roll` sidecar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<RollStatusView>,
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
    /// Live `[zones.parent_ds]` evidence probe when `require_parent_evidence`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<ParentEvidenceReport>,
}

/// One failing parent-DS evidence check (API / UI).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParentEvidenceIssue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<String>,
    pub server: String,
    pub reason: String,
}

impl ParentEvidenceIssue {
    pub fn display_line(&self) -> String {
        let who = match &self.nameserver {
            Some(ns) if !ns.is_empty() => format!("{ns} ({})", self.server),
            _ => self.server.clone(),
        };
        format!("{who} {}", self.reason)
    }
}

/// Result of a parent-DS evidence probe.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParentEvidenceReport {
    /// Ready to ack: content matches **and** DS TTL soak has elapsed.
    pub ok: bool,
    /// Parent NS answers match the expected DS set (before TTL soak).
    #[serde(default)]
    pub content_ok: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<ParentEvidenceIssue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// Configured `timing.ttl_ds` for this roll (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ds: Option<u32>,
    /// When content first matched (unix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seen_at: Option<i64>,
    /// `seen_at + ttl_ds` — ack allowed at/after this time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligible_at: Option<i64>,
    /// When this probe ran (unix).
    #[serde(default)]
    pub checked_at: i64,
}

impl ParentEvidenceReport {
    pub fn passed(now: i64, ttl_ds: u32, seen_at: i64) -> Self {
        Self {
            ok: true,
            content_ok: true,
            summary: "DS parent checks passed.".into(),
            issues: Vec::new(),
            details: Vec::new(),
            ttl_ds: Some(ttl_ds),
            seen_at: Some(seen_at),
            eligible_at: Some(seen_at.saturating_add(i64::from(ttl_ds))),
            checked_at: now,
        }
    }

    pub fn pending_ttl(now: i64, ttl_ds: u32, seen_at: i64) -> Self {
        let eligible_at = seen_at.saturating_add(i64::from(ttl_ds));
        let left = (eligible_at - now).max(0);
        Self {
            ok: false,
            content_ok: true,
            summary: "DS parent checks pending DS TTL.".into(),
            issues: Vec::new(),
            details: vec![format!(
                "Observed at parent; wait {left}s more (DS TTL {ttl_ds}s) before ack"
            )],
            ttl_ds: Some(ttl_ds),
            seen_at: Some(seen_at),
            eligible_at: Some(eligible_at),
            checked_at: now,
        }
    }

    pub fn failed(now: i64, issues: Vec<ParentEvidenceIssue>) -> Self {
        let details: Vec<String> = issues.iter().map(ParentEvidenceIssue::display_line).collect();
        Self {
            ok: false,
            content_ok: false,
            summary: "DS parent checks fail.".into(),
            issues,
            details,
            ttl_ds: None,
            seen_at: None,
            eligible_at: None,
            checked_at: now,
        }
    }

    pub fn display_message(&self) -> String {
        if self.ok {
            return self.summary.clone();
        }
        if self.details.is_empty() {
            return self.summary.clone();
        }
        format!("{} {}", self.summary, self.details.join(" "))
    }
}

/// One failing DNSKEY live-evidence check (API / UI).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnskeyEvidenceIssue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<String>,
    pub server: String,
    pub reason: String,
}

impl DnskeyEvidenceIssue {
    pub fn display_line(&self) -> String {
        let who = match &self.nameserver {
            Some(ns) if !ns.is_empty() => format!("{ns} ({})", self.server),
            _ => self.server.clone(),
        };
        format!("{who} {}", self.reason)
    }
}

/// Result of a DNSKEY live-evidence probe (publish phases).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnskeyEvidenceReport {
    /// Successor DNSKEY tags are visible at every probed nameserver.
    pub ok: bool,
    /// Same as `ok` for DNSKEY (no separate soak — `ipublish` timer is separate).
    #[serde(default)]
    pub content_ok: bool,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<DnskeyEvidenceIssue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    #[serde(default)]
    pub checked_at: i64,
}

impl DnskeyEvidenceReport {
    pub fn passed(now: i64) -> Self {
        Self {
            ok: true,
            content_ok: true,
            summary: "DNSKEY live checks passed.".into(),
            issues: Vec::new(),
            details: Vec::new(),
            checked_at: now,
        }
    }

    pub fn failed(now: i64, issues: Vec<DnskeyEvidenceIssue>) -> Self {
        let details: Vec<String> = issues.iter().map(DnskeyEvidenceIssue::display_line).collect();
        Self {
            ok: false,
            content_ok: false,
            summary: "DNSKEY live checks fail.".into(),
            issues,
            details,
            checked_at: now,
        }
    }

    pub fn display_message(&self) -> String {
        if self.ok {
            return self.summary.clone();
        }
        if self.details.is_empty() {
            return self.summary.clone();
        }
        format!("{} {}", self.summary, self.details.join(" "))
    }
}

/// One step on the operator-facing roll timeline.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimelineStep {
    pub phase: String,
    pub description: String,
    /// Explicit DNSKEY / parent-DS actions for this step (human-readable).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    /// Parent DS presentation lines to **add** at this step (SHA-256).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ds_add: Vec<String>,
    /// Parent DS presentation lines to **remove** at this step (SHA-256).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ds_remove: Vec<String>,
    /// `done` | `current` | `upcoming`
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    /// When the current gate clears / next action may run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eligible_at: Option<i64>,
    /// Estimated start for upcoming steps (from RFC 7583 timing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_at: Option<i64>,
    pub estimated: bool,
    pub needs_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_label: Option<String>,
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
    /// True when a normal `/advance` (resign_percent=100) would succeed now.
    #[serde(default)]
    pub can_advance: bool,
    /// Human reason the normal Advance button is blocked (JFDI still possible).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advance_blocked_reason: Option<String>,
    /// True when a local `/rollback` can run (or will enter a parent reverse wait).
    #[serde(default)]
    pub can_rollback: bool,
    /// Why rollback is refused (empty undo stack, point of no return, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_blocked_reason: Option<String>,
    /// Number of undo frames available.
    #[serde(default)]
    pub undo_depth: usize,
    pub recommended_action: String,
    pub old_key_tags: Vec<u16>,
    pub new_key_tags: Vec<u16>,
    pub resign_percent: u8,
    pub parent_ds_acked: bool,
    pub parent_ds_remove_acked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_on_parent: Option<WaitingOnParent>,
    /// Live `[zones.dnskey_evidence]` probe during DNSKEY-publish phases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnskey_evidence: Option<DnskeyEvidenceReport>,
    pub jfdi_used: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jfdi_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jfdi_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_last_error: Option<String>,
    pub operator_steps: Vec<String>,
    /// Vertical timeline for the UI (happy-path phases for this method).
    #[serde(default)]
    pub timeline: Vec<TimelineStep>,
    pub created_at: i64,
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
    let (roll, history) = if let Some(dir) = key_dir {
        let roll = load_roll_state(dir)?.map(|r| roll_view(&r, keys, now));
        let history = load_roll_history(dir)?
            .into_iter()
            .map(|r| roll_view(&r, keys, now))
            .collect();
        (roll, history)
    } else {
        (None, Vec::new())
    };
    Ok(ZoneKeyStatus {
        zone: zone.to_owned(),
        now,
        keys: key_statuses,
        roll,
        history,
        next_timing_boundary: next_timing_boundary(keys, now),
    })
}

fn fmt_unix_rfc3339(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| ts.to_string())
}

fn blocker_human(b: &super::state::Blocker, now: i64) -> String {
    use super::state::Blocker::*;
    match b {
        Propagation { eligible_at } => {
            let left = (*eligible_at - now).max(0);
            format!(
                "Propagation / publish-safety wait until {} ({}s remaining)",
                fmt_unix_rfc3339(*eligible_at),
                left
            )
        }
        Resign { percent } => {
            format!("Keyset resign incomplete ({percent}% reported; need 100%)")
        }
        WaitingParentDs => "Waiting for parent DS add acknowledgement".into(),
        WaitingParentDsRemove => "Waiting for parent DS remove acknowledgement".into(),
        WaitingTrustAnchor => "Waiting for trust-anchor acknowledgement".into(),
        WaitingParentDsRollback => {
            "Rollback waiting: remove the new DS at the parent".into()
        }
        WaitingParentDsRemoveRollback => {
            "Rollback waiting: restore the old DS at the parent".into()
        }
        Manual { reason } => format!("Manual hold: {reason}"),
        Diverged { detail } => format!("Timings diverged: {detail}"),
    }
}

fn roll_view(r: &RollState, keys: &[DnssecKey], now: i64) -> RollStatusView {
    let next = super::phase::next_phase(r.method, r.phase).map(|p| p.as_str().to_owned());
    // Evaluate gates at `now` with resign=100 (what the UI Advance button sends).
    let live_blocker = super::orchestrator::current_blocker(r, now, 100);
    let mut blockers = Vec::new();
    if let Some(ref b) = live_blocker {
        blockers.push(b.as_label());
    }
    let can_advance = !r.phase.is_terminal() && live_blocker.is_none() && next.is_some();
    let advance_blocked_reason = if can_advance {
        None
    } else if r.phase.is_terminal() {
        Some("Rollover already finished".into())
    } else if next.is_none() {
        Some("No next phase for this method".into())
    } else {
        live_blocker.as_ref().map(|b| blocker_human(b, now))
    };
    // Use live blocker for recommended_action text.
    let mut r_for_action = r.clone();
    r_for_action.blocker = live_blocker.clone();
    let ds_ttl = r.timing.ttl_ds;
    let ds_add = ds_lines_for_tags(keys, &r.new_key_tags, ds_ttl);
    let ds_remove = ds_lines_for_tags(keys, &r.old_key_tags, ds_ttl);
    let waiting_on_parent = match &live_blocker {
        Some(Blocker::WaitingParentDs) => {
            let mut steps = vec![format!(
                "WAITING ON PARENT: ADD DS for new key tag(s) {}",
                fmt_tag_list(keys, &r.new_key_tags)
            )];
            for line in &ds_add {
                steps.push(format!("  DS to add: {line}"));
            }
            steps.push(format!(
                "Ack with: dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_seen",
                r.zone
            ));
            Some(WaitingOnParent {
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
                operator_steps: steps,
                evidence: None,
            })
        }
        Some(Blocker::WaitingParentDsRemove) => {
            let mut steps = vec![format!(
                "WAITING ON PARENT: REMOVE DS for old key tag(s) {}",
                fmt_tag_list(keys, &r.old_key_tags)
            )];
            for line in &ds_remove {
                steps.push(format!("  DS to remove: {line}"));
            }
            steps.push(format!(
                "Ack with: dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_remove_seen",
                r.zone
            ));
            Some(WaitingOnParent {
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
                operator_steps: steps,
                evidence: None,
            })
        }
        Some(Blocker::WaitingParentDsRollback) => {
            let mut steps = vec![format!(
                "ROLLBACK: REMOVE new DS for key tag(s) {} at the parent",
                fmt_tag_list(keys, &r.new_key_tags)
            )];
            for line in &ds_add {
                steps.push(format!("  DS to remove: {line}"));
            }
            steps.push(format!(
                "Ack with: dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_rollback_seen",
                r.zone
            ));
            Some(WaitingOnParent {
                phase: r.phase.as_str().into(),
                blocker: "waiting_parent_ds_rollback".into(),
                action: "rollback_remove_new".into(),
                old_key_tags: r.old_key_tags.clone(),
                new_key_tags: r.new_key_tags.clone(),
                ack_kind: "parent_ds_rollback_seen".into(),
                ack_command: format!(
                    "dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_rollback_seen",
                    r.zone
                ),
                hook_last_error: r.hook_last_error.clone(),
                operator_steps: steps,
                evidence: None,
            })
        }
        Some(Blocker::WaitingParentDsRemoveRollback) => {
            let mut steps = vec![format!(
                "ROLLBACK: RESTORE old DS for key tag(s) {} at the parent",
                fmt_tag_list(keys, &r.old_key_tags)
            )];
            for line in &ds_remove {
                steps.push(format!("  DS to restore: {line}"));
            }
            steps.push(format!(
                "Ack with: dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_remove_rollback_seen",
                r.zone
            ));
            Some(WaitingOnParent {
                phase: r.phase.as_str().into(),
                blocker: "waiting_parent_ds_remove_rollback".into(),
                action: "rollback_restore_old".into(),
                old_key_tags: r.old_key_tags.clone(),
                new_key_tags: r.new_key_tags.clone(),
                ack_kind: "parent_ds_remove_rollback_seen".into(),
                ack_command: format!(
                    "dwg-dnssec-signer-inline ctl rollover-ack --zone {} --kind parent_ds_remove_rollback_seen",
                    r.zone
                ),
                hook_last_error: r.hook_last_error.clone(),
                operator_steps: steps,
                evidence: None,
            })
        }
        _ => None,
    };
    let (can_rollback, rollback_blocked_reason) = rollback_status(r);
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
        operator_steps.push(r_for_action.recommended_action());
    }
    let timeline = project_timeline(r, keys);
    RollStatusView {
        id: r.id.clone(),
        method: r.method.as_str().into(),
        phase: r.phase.as_str().into(),
        phase_description: r.phase.description().into(),
        phase_since: r.phase_since,
        next_phase: next,
        next_eligible_at: r.next_eligible_at,
        blockers,
        can_advance,
        advance_blocked_reason,
        can_rollback,
        rollback_blocked_reason,
        undo_depth: r.undo_stack.len(),
        recommended_action: r_for_action.recommended_action(),
        old_key_tags: r.old_key_tags.clone(),
        new_key_tags: r.new_key_tags.clone(),
        resign_percent: r.resign_percent,
        parent_ds_acked: r.parent_ds_acked,
        parent_ds_remove_acked: r.parent_ds_remove_acked,
        waiting_on_parent,
        dnskey_evidence: None,
        jfdi_used: r.jfdi_used,
        jfdi_reason: r.jfdi_reason.clone(),
        jfdi_at: r.jfdi_at,
        hook_last_error: r.hook_last_error.clone(),
        operator_steps,
        timeline,
        created_at: r.created_at,
    }
}

fn rollback_status(r: &RollState) -> (bool, Option<String>) {
    if r.phase.is_terminal() {
        return (false, Some("Rollover already finished".into()));
    }
    if matches!(
        r.blocker,
        Some(Blocker::WaitingParentDsRollback) | Some(Blocker::WaitingParentDsRemoveRollback)
    ) {
        return (
            false,
            Some(
                "Waiting for parent DS reverse acknowledgement (Approve above, or JFDI)"
                    .into(),
            ),
        );
    }
    if r.undo_stack.is_empty() {
        return (
            false,
            Some("No undo frames (already fully rolled back or legacy roll)".into()),
        );
    }
    if let Some(top) = r.undo_stack.last() {
        if top.point_of_no_return || top.revoked {
            return (
                false,
                Some(
                    top.point_of_no_return_reason
                        .clone()
                        .unwrap_or_else(|| "This step cannot be safely reversed".into()),
                ),
            );
        }
    }
    (true, None)
}

/// Estimate seconds spent in a phase before the next can start (RFC 7583-ish).
fn phase_dwell_secs(phase: RolloverPhase, timing: &super::timing::TimingPolicy) -> u32 {
    let iv = timing.intervals();
    match phase {
        RolloverPhase::Prepublish | RolloverPhase::DoubleSign => iv.ipublish,
        RolloverPhase::WaitParentDs | RolloverPhase::WaitParentDsRemove => iv.ids,
        RolloverPhase::WaitRrsigDrain => iv.iretire,
        RolloverPhase::WaitTrustAnchor => iv.ids,
        // Local work / CDS / activate / retire / remove — typically immediate once gated.
        _ => 0,
    }
}

fn approval_for_phase(
    phase: RolloverPhase,
    r: &RollState,
    keys: &[DnssecKey],
) -> (bool, Option<String>, Option<String>) {
    match phase {
        RolloverPhase::WaitParentDs if !r.parent_ds_acked => (
            true,
            Some("parent_ds_seen".into()),
            Some(format!(
                "Approve parent ADD DS for {}",
                fmt_tag_list(keys, &r.new_key_tags)
            )),
        ),
        RolloverPhase::WaitParentDsRemove if !r.parent_ds_remove_acked => (
            true,
            Some("parent_ds_remove_seen".into()),
            Some(format!(
                "Approve parent REMOVE DS for {}",
                fmt_tag_list(keys, &r.old_key_tags)
            )),
        ),
        RolloverPhase::WaitTrustAnchor if !r.trust_anchor_acked => (
            true,
            Some("trust_anchor_seen".into()),
            Some("Confirm trust-anchor update".into()),
        ),
        _ => match &r.blocker {
            Some(Blocker::Manual { reason }) if phase == r.phase => (
                true,
                Some("advance".into()),
                Some(format!("Approve: {reason}")),
            ),
            _ => (false, None, None),
        },
    }
}

fn fmt_tag(keys: &[DnssecKey], tag: u16) -> String {
    if let Some(k) = keys.iter().find(|k| k.key_tag == tag) {
        let role = if k.signer.is_sep() {
            if keys
                .iter()
                .any(|o| !o.signer.is_sep() && o.algorithm == k.algorithm)
            {
                "KSK"
            } else {
                "CSK"
            }
        } else {
            "ZSK"
        };
        format!("{tag} ({role}/alg {})", k.algorithm.number())
    } else {
        tag.to_string()
    }
}

fn fmt_tag_list(keys: &[DnssecKey], tags: &[u16]) -> String {
    if tags.is_empty() {
        return "(none)".into();
    }
    tags.iter()
        .map(|t| fmt_tag(keys, *t))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ds_lines_for_tags(keys: &[DnssecKey], tags: &[u16], ttl: u32) -> Vec<String> {
    use crate::crypto::ds::{compute_ds, DigestType};
    let want: std::collections::BTreeSet<_> = tags.iter().copied().collect();
    keys.iter()
        .filter(|k| want.contains(&k.key_tag) && k.signer.is_sep())
        .filter_map(|k| {
            compute_ds(k, DigestType::Sha256)
                .ok()
                .map(|d| d.to_presentation_with_ttl(ttl))
        })
        .collect()
}

/// Per-phase explicit DNSKEY / parent-DS actions for the timeline UI.
fn phase_actions(
    phase: RolloverPhase,
    r: &RollState,
    keys: &[DnssecKey],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    use RolloverPhase::*;
    let old = fmt_tag_list(keys, &r.old_key_tags);
    let new = fmt_tag_list(keys, &r.new_key_tags);
    let ds_ttl = r.timing.ttl_ds;
    let ds_new = ds_lines_for_tags(keys, &r.new_key_tags, ds_ttl);
    let ds_old = ds_lines_for_tags(keys, &r.old_key_tags, ds_ttl);
    let mut actions = Vec::new();
    let mut ds_add = Vec::new();
    let mut ds_remove = Vec::new();
    match phase {
        Prepublish => {
            actions.push(format!(
                "Publish DNSKEY {new} in the child zone (not signing yet)"
            ));
            actions.push(format!(
                "Keep DNSKEY {old} active as the current signer(s)"
            ));
        }
        DoubleSign => {
            actions.push(format!("DNSKEY {old} remain active signers"));
            actions.push(format!("Activate DNSKEY {new} as additional signer(s)"));
        }
        CdsPublish => {
            actions.push(format!(
                "Publish CDS/CDNSKEY covering successor DNSKEY {new}"
            ));
            if !ds_new.is_empty() {
                actions.push(
                    "Parent will need to ADD the following DS record(s) (shown under Wait parent DS)"
                        .into(),
                );
                ds_add = ds_new.clone();
            }
        }
        WaitParentDs => {
            actions.push(format!(
                "Parent must ADD DS for successor DNSKEY {new}"
            ));
            ds_add = ds_new;
            if ds_add.is_empty() {
                actions.push(
                    "(No SEP DS computed — successor may be ZSK-only for this method)".into(),
                );
            }
        }
        ActivateNew => {
            actions.push(format!(
                "Make DNSKEY {new} the active signer(s) for this method"
            ));
            actions.push(format!(
                "DNSKEY {old} stay published until retire/remove phases"
            ));
        }
        WaitRrsigDrain => {
            actions.push(format!(
                "Wait for RRSIGs produced by DNSKEY {old} to expire from caches"
            ));
            actions.push(format!("DNSKEY {new} continue as active signer(s)"));
        }
        RetireOld => {
            actions.push(format!(
                "Mark DNSKEY {old} Inactive (stop signing; still published)"
            ));
            actions.push(format!("DNSKEY {new} remain the active signer(s)"));
        }
        CdsRemoveOld => {
            actions.push(format!(
                "Update CDS/CDNSKEY to drop predecessor DNSKEY {old}"
            ));
            if !ds_old.is_empty() {
                actions.push(
                    "Parent will need to REMOVE the following DS record(s) (shown under Wait parent DS remove)"
                        .into(),
                );
                ds_remove = ds_old.clone();
            }
        }
        WaitParentDsRemove => {
            actions.push(format!(
                "Parent must REMOVE DS for predecessor DNSKEY {old}"
            ));
            ds_remove = ds_old;
            if ds_remove.is_empty() {
                actions.push(
                    "(No SEP DS computed for old tags — may be ZSK-only)".into(),
                );
            }
        }
        RemoveOld => {
            actions.push(format!(
                "Delete / unpublish DNSKEY {old} from the child DNSKEY RRset"
            ));
            actions.push(format!("DNSKEY {new} remain published and active"));
        }
        Revoking => {
            actions.push(format!("Set REVOKE bit on DNSKEY {old}"));
        }
        WaitTrustAnchor => {
            actions.push(format!(
                "Confirm trust-anchor / parent update for DNSKEY {new}"
            ));
        }
        Done => {
            actions.push(format!("Rollover finished; active DNSKEY {new}"));
            if !r.old_key_tags.is_empty() {
                actions.push(format!("Predecessor DNSKEY {old} removed or retired"));
            }
        }
        Planned | Aborted | Diverged => {}
    }
    (actions, ds_add, ds_remove)
}

fn project_timeline(r: &RollState, keys: &[DnssecKey]) -> Vec<TimelineStep> {
    use RolloverPhase::*;
    let path = super::phase::phase_path(r.method);
    // Skip Planned once the roll has left it (start jumps into first real phase).
    let path: Vec<_> = if r.phase != Planned {
        path.into_iter().filter(|p| *p != Planned).collect()
    } else {
        path
    };

    let cur_idx = path.iter().position(|p| *p == r.phase);
    let mut steps = Vec::with_capacity(path.len());
    let mut cursor_est = r
        .next_eligible_at
        .unwrap_or(r.phase_since)
        .max(r.phase_since);

    for (i, phase) in path.iter().enumerate() {
        let (needs, kind, label) = approval_for_phase(*phase, r, keys);
        let (actions, ds_add, ds_remove) = phase_actions(*phase, r, keys);
        let status = match cur_idx {
            Some(ci) if i < ci => "done",
            Some(ci) if i == ci => {
                // Finished rolls should not look "in progress".
                if phase.is_terminal() {
                    "done"
                } else {
                    "current"
                }
            }
            Some(_) => "upcoming",
            None => {
                if r.phase.is_terminal() && *phase == r.phase {
                    "done"
                } else if r.phase.is_terminal() {
                    // Aborted/diverged off the happy path — prior steps done.
                    "done"
                } else {
                    "upcoming"
                }
            }
        };

        let mut step = TimelineStep {
            phase: phase.as_str().into(),
            description: phase.description().into(),
            actions,
            ds_add,
            ds_remove,
            status: status.into(),
            started_at: None,
            ended_at: None,
            eligible_at: None,
            estimated_at: None,
            estimated: false,
            needs_approval: needs && status == "current",
            approval_kind: if status == "current" { kind } else { None },
            approval_label: if status == "current" { label } else { None },
        };

        match status {
            "done" => {
                // Exact history is not stored; show roll start for the first done step.
                if i == 0 {
                    step.started_at = Some(r.created_at);
                }
                if cur_idx == Some(i + 1) {
                    step.ended_at = Some(r.phase_since);
                }
            }
            "current" => {
                step.started_at = Some(r.phase_since);
                step.eligible_at = r.next_eligible_at;
                if phase.is_terminal() {
                    step.ended_at = Some(r.updated_at);
                }
            }
            "upcoming" => {
                // cursor_est is already the estimated start (next_eligible_at for
                // the first upcoming after current, then + prior own dwells).
                step.estimated_at = Some(cursor_est);
                step.estimated = true;
                let own = phase_dwell_secs(*phase, &r.timing);
                cursor_est = cursor_est.saturating_add(i64::from(own));
            }
            _ => {}
        }
        steps.push(step);
    }

    // If aborted/diverged and not on the happy path, append a terminal marker.
    if matches!(r.phase, Aborted | Diverged)
        && !steps.iter().any(|s| s.phase == r.phase.as_str())
    {
        steps.push(TimelineStep {
            phase: r.phase.as_str().into(),
            description: r.phase.description().into(),
            actions: vec![],
            ds_add: vec![],
            ds_remove: vec![],
            status: "current".into(),
            started_at: Some(r.phase_since),
            ended_at: None,
            eligible_at: None,
            estimated_at: None,
            estimated: false,
            needs_approval: false,
            approval_kind: None,
            approval_label: None,
        });
    }
    steps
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rollover::method::RolloverMethod;
    use crate::crypto::rollover::timing::TimingPolicy;
    use std::path::PathBuf;

    fn sample_roll(phase: RolloverPhase, next_eligible: Option<i64>) -> RollState {
        RollState {
            id: "roll-1".into(),
            zone: "example.".into(),
            method: RolloverMethod::ZskPrePublication,
            phase,
            phase_since: 1_000,
            old_key_tags: vec![1],
            new_key_tags: vec![2],
            old_key_bases: vec![PathBuf::from("Kold")],
            new_key_bases: vec![PathBuf::from("Knew")],
            timing: TimingPolicy::default(),
            next_eligible_at: next_eligible,
            blocker: None,
            parent_ds_acked: false,
            parent_ds_remove_acked: false,
            trust_anchor_acked: false,
            resign_percent: 100,
            last_error: None,
            created_at: 900,
            updated_at: 1_000,
            cds_delete_all: false,
            jfdi_used: false,
            jfdi_reason: None,
            jfdi_at: None,
            hook_last_error: None,
            purge_deleted_keys: true,
            undo_stack: vec![],
            parent_ds_rollback_acked: false,
            parent_ds_remove_rollback_acked: false,
            parent_evidence_seen_at: None,
        }
    }

    #[test]
    fn timeline_marks_done_current_upcoming() {
        let r = sample_roll(RolloverPhase::ActivateNew, Some(2_000));
        let tl = project_timeline(&r, &[]);
        assert!(!tl.is_empty());
        assert_eq!(tl[0].phase, "prepublish");
        assert_eq!(tl[0].status, "done");
        assert_eq!(tl[0].ended_at, Some(1_000));
        assert!(tl[0].actions.iter().any(|a| a.contains("Publish DNSKEY 2")));
        assert!(tl[0].actions.iter().any(|a| a.contains("Keep DNSKEY 1")));

        let cur = tl.iter().find(|s| s.status == "current").unwrap();
        assert_eq!(cur.phase, "activate_new");
        assert_eq!(cur.started_at, Some(1_000));
        assert_eq!(cur.eligible_at, Some(2_000));
        assert!(cur.actions.iter().any(|a| a.contains("Make DNSKEY 2")));

        let first_up = tl.iter().find(|s| s.status == "upcoming").unwrap();
        assert_eq!(first_up.phase, "wait_rrsig_drain");
        assert_eq!(first_up.estimated_at, Some(2_000));
        assert!(first_up.estimated);

        let iretire = i64::from(TimingPolicy::default().intervals().iretire);
        let retire = tl.iter().find(|s| s.phase == "retire_old").unwrap();
        assert_eq!(retire.estimated_at, Some(2_000 + iretire));
        assert!(retire.actions.iter().any(|a| a.contains("Inactive")));
    }

    #[test]
    fn timeline_flags_parent_ds_approval() {
        let mut r = sample_roll(RolloverPhase::WaitParentDs, None);
        r.method = RolloverMethod::KskDoubleDs;
        r.blocker = Some(Blocker::WaitingParentDs);
        let tl = project_timeline(&r, &[]);
        let cur = tl.iter().find(|s| s.status == "current").unwrap();
        assert_eq!(cur.phase, "wait_parent_ds");
        assert!(cur.needs_approval);
        assert_eq!(cur.approval_kind.as_deref(), Some("parent_ds_seen"));
        assert!(cur.approval_label.as_ref().unwrap().contains("ADD DS"));
        assert!(cur.actions.iter().any(|a| a.contains("Parent must ADD DS")));
        assert!(cur.actions.iter().any(|a| a.contains("2")));

        let remove = tl
            .iter()
            .find(|s| s.phase == "wait_parent_ds_remove")
            .unwrap();
        assert!(remove
            .actions
            .iter()
            .any(|a| a.contains("Parent must REMOVE DS")));
        assert!(remove.actions.iter().any(|a| a.contains("1")));
    }
}
