//! Status projection for keys and active rolls.

use super::method::RolloverMethod;
use super::phase::RolloverPhase;
use super::state::{load_roll_history, load_roll_state, Blocker, RollState};
use super::timing::TimingPolicy;
use crate::crypto::DnssecKey;
use crate::sign::rrsig::SigningPlan;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveKeyState {
    Spare,
    Future,
    Published,
    Active,
    Retired,
    Deleted,
}

impl EffectiveKeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spare => "spare",
            Self::Future => "future",
            Self::Published => "published",
            Self::Active => "active",
            Self::Retired => "retired",
            Self::Deleted => "deleted",
        }
    }
}

pub fn infer_key_effective_state(key: &DnssecKey, now: i64) -> EffectiveKeyState {
    if key.spare {
        return EffectiveKeyState::Spare;
    }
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
pub struct SpareInventory {
    pub zsk: usize,
    pub ksk: usize,
    /// True when `min_spare_zsk` / `min_spare_ksk` thresholds are configured and unmet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub under_stocked: bool,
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
    /// Counts of `Spare: yes` keys by role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spares: Option<SpareInventory>,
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
        let details: Vec<String> = issues
            .iter()
            .map(ParentEvidenceIssue::display_line)
            .collect();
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
        Self::passed_with_details(now, Vec::new())
    }

    pub fn passed_with_details(now: i64, details: Vec<String>) -> Self {
        Self {
            ok: true,
            content_ok: true,
            summary: "DNSKEY live checks passed.".into(),
            issues: Vec::new(),
            details,
            checked_at: now,
        }
    }

    pub fn failed(now: i64, issues: Vec<DnskeyEvidenceIssue>) -> Self {
        let details: Vec<String> = issues
            .iter()
            .map(DnskeyEvidenceIssue::display_line)
            .collect();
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

/// One addend in a timing wait (RFC 7583-style).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WaitTerm {
    /// Config field or derived label (`propagation_delay`, `ttl_dnskey`, …).
    pub name: String,
    pub seconds: u32,
    /// Why this term is in the sum.
    pub note: String,
}

/// Why the current gate is waiting, with a timing breakdown when applicable.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WaitExplain {
    /// `ipublish` | `iretire` | `ids` | `idrain` | `retire_safety` | `ds_ttl_soak`
    /// | `resign` | `parent_ack` | `trust_anchor` | `manual` | `diverged` | `other`
    pub kind: String,
    pub title: String,
    /// Plain-language reason for this wait.
    pub why: String,
    /// Human arithmetic, e.g. `2 + 2 + 1 = 5s (ipublish)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub terms: Vec<WaitTerm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_secs: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eligible_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<i64>,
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
    /// Why the current wait is as long as it is (timing formula + terms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_explain: Option<WaitExplain>,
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
    project_status_with_thresholds(zone, keys, now, key_dir, 0, 0)
}

/// Like [`project_status`], with optional spare under-stock thresholds from strategy.
pub fn project_status_with_thresholds(
    zone: &str,
    keys: &[DnssecKey],
    now: i64,
    key_dir: Option<&Path>,
    min_spare_zsk: usize,
    min_spare_ksk: usize,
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
    let (zsk, ksk) = crate::crypto::keyfile::count_spares(keys);
    let under_stocked =
        (min_spare_zsk > 0 && zsk < min_spare_zsk) || (min_spare_ksk > 0 && ksk < min_spare_ksk);
    Ok(ZoneKeyStatus {
        zone: zone.to_owned(),
        now,
        keys: key_statuses,
        roll,
        history,
        next_timing_boundary: next_timing_boundary(keys, now),
        spares: Some(SpareInventory {
            zsk,
            ksk,
            under_stocked,
        }),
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
        WaitingParentDsRollback => "Rollback waiting: remove the new DS at the parent".into(),
        WaitingParentDsRemoveRollback => {
            "Rollback waiting: restore the old DS at the parent".into()
        }
        Manual { reason } => format!("Manual hold: {reason}"),
        Diverged { detail } => format!("Timings diverged: {detail}"),
        AwaitingSkr { detail } => format!("Awaiting SKR import: {detail}"),
    }
}

fn wait_term(name: &str, seconds: u32, note: &str) -> WaitTerm {
    WaitTerm {
        name: name.into(),
        seconds,
        note: note.into(),
    }
}

fn format_sum(terms: &[WaitTerm], label: &str) -> (u32, String) {
    let total: u32 = terms.iter().map(|t| t.seconds).fold(0, u32::saturating_add);
    let parts: Vec<String> = terms.iter().map(|t| t.seconds.to_string()).collect();
    let formula = if parts.is_empty() {
        format!("0s ({label})")
    } else {
        format!("{} = {total}s ({label})", parts.join(" + "))
    };
    (total, formula)
}

fn remaining_until(eligible_at: Option<i64>, now: i64) -> Option<i64> {
    eligible_at.map(|at| (at - now).max(0))
}

/// RFC 7583 Ipublication: DprpC + TTL + publish-safety.
fn explain_ipublish(timing: &TimingPolicy, eligible_at: Option<i64>, now: i64) -> WaitExplain {
    let publish_ttl = timing.publish_ttl();
    let mut terms = vec![wait_term(
        "propagation_delay",
        timing.propagation_delay,
        "Time for the new DNSKEY (and dual-signed data) to reach all secondaries / edges",
    )];
    if timing.ttl_data != 0 && timing.ttl_data != timing.ttl_dnskey {
        terms.push(wait_term(
            "publish_ttl",
            publish_ttl,
            &format!(
                "max(ttl_dnskey={}s, ttl_data={}s) so caches of either RRset expire",
                timing.ttl_dnskey, timing.ttl_data
            ),
        ));
    } else {
        terms.push(wait_term(
            "ttl_dnskey",
            timing.ttl_dnskey,
            "DNSKEY TTL — resolvers may cache the old RRset this long",
        ));
    }
    terms.push(wait_term(
        "publish_safety",
        timing.publish_safety,
        "Extra margin after publish before treating the key as universally visible (RFC 7583)",
    ));
    let (total, formula) = format_sum(&terms, "ipublish");
    WaitExplain {
        kind: "ipublish".into(),
        title: "Waiting for DNSKEY / data publish to propagate".into(),
        why:
            "New key material must be visible everywhere before it starts (or continues) signing. \
              The wait is propagation delay + the relevant TTL + publish-safety."
                .into(),
        formula: Some(formula),
        terms,
        total_secs: Some(total),
        eligible_at,
        remaining_secs: remaining_until(eligible_at, now),
    }
}

/// RFC 7583 Iretire: signature validity + DprpC + TTL + retire-safety.
fn explain_iretire(timing: &TimingPolicy, eligible_at: Option<i64>, now: i64) -> WaitExplain {
    let terms = vec![
        wait_term(
            "signature_validity",
            timing.signature_validity,
            "Longest RRSIG lifetime that may still be signed by the old key",
        ),
        wait_term(
            "propagation_delay",
            timing.propagation_delay,
            "Time for updated (re-signed) data to reach all secondaries",
        ),
        wait_term(
            "ttl_dnskey",
            timing.ttl_dnskey,
            "DNSKEY TTL — old key may still appear published in caches",
        ),
        wait_term(
            "retire_safety",
            timing.retire_safety,
            "Extra margin before deleting the old key (RFC 7583 retire-safety)",
        ),
    ];
    let (total, formula) = format_sum(&terms, "iretire");
    WaitExplain {
        kind: "iretire".into(),
        title: "Waiting for old signatures to drain".into(),
        why: "The old key stopped signing, but RRSIGs it already produced can live until \
              signature_validity elapses, then caches and secondaries must catch up."
            .into(),
        formula: Some(formula),
        terms,
        total_secs: Some(total),
        eligible_at,
        remaining_secs: remaining_until(eligible_at, now),
    }
}

/// After parent publishes new DS: DprpP + TTLds + registration + publish-safety.
fn explain_ids(timing: &TimingPolicy, eligible_at: Option<i64>, now: i64) -> WaitExplain {
    let mut terms = vec![
        wait_term(
            "propagation_delay",
            timing.propagation_delay,
            "Parent-side / resolver path delay after the DS change",
        ),
        wait_term(
            "ttl_ds",
            timing.ttl_ds,
            "DS TTL — validators may keep the previous DS RRset this long",
        ),
    ];
    if timing.parent_registration_delay > 0 {
        terms.push(wait_term(
            "parent_registration_delay",
            timing.parent_registration_delay,
            "Extra delay when the parent registry is slow to publish DS",
        ));
    }
    terms.push(wait_term(
        "publish_safety",
        timing.publish_safety,
        "Extra margin after the new DS is considered published",
    ));
    let (total, formula) = format_sum(&terms, "ids");
    WaitExplain {
        kind: "ids".into(),
        title: "Waiting for parent DS change to propagate".into(),
        why: "After the parent DS is updated (or removed), validators must see the new DS \
              everywhere before the child stops relying on the previous chain of trust."
            .into(),
        formula: Some(formula),
        terms,
        total_secs: Some(total),
        eligible_at,
        remaining_secs: remaining_until(eligible_at, now),
    }
}

/// Algorithm-roll drain: DprpC + data TTL + retire-safety.
fn explain_idrain(timing: &TimingPolicy, eligible_at: Option<i64>, now: i64) -> WaitExplain {
    let data_ttl = timing.effective_ttl_data();
    let terms = vec![
        wait_term(
            "propagation_delay",
            timing.propagation_delay,
            "Time for re-signed data (new algorithm) to reach all secondaries",
        ),
        wait_term(
            "ttl_data",
            data_ttl,
            "Longest authoritative data RR TTL — old-algorithm RRSIGs may remain cached",
        ),
        wait_term(
            "retire_safety",
            timing.retire_safety,
            "Extra margin before dropping old-algorithm DNSKEY / DS advertisements",
        ),
    ];
    let (total, formula) = format_sum(&terms, "idrain");
    WaitExplain {
        kind: "idrain".into(),
        title: "Waiting for old-algorithm signatures to leave caches".into(),
        why: "Algorithm rolls keep dual-signing until data-plane RRSIGs for the old \
              algorithm expire from caches, then the old key/DS can be removed safely."
            .into(),
        formula: Some(formula),
        terms,
        total_secs: Some(total),
        eligible_at,
        remaining_secs: remaining_until(eligible_at, now),
    }
}

/// DS TTL soak after parent content evidence matches (used by control after probe).
pub fn explain_ds_ttl_soak(ttl_ds: u32, eligible_at: i64, now: i64) -> WaitExplain {
    let terms = vec![wait_term(
        "ttl_ds",
        ttl_ds,
        "Configured DS TTL soak after every parent NS returns matching DS",
    )];
    let (total, formula) = format_sum(&terms, "ds_ttl_soak");
    WaitExplain {
        kind: "ds_ttl_soak".into(),
        title: "Parent DS matches — soaking DS TTL".into(),
        why: "Content checks passed on all configured parent servers. \
              Waiting one DS TTL so resolvers that cached the previous \
              DS can expire it before we treat the parent change as complete."
            .into(),
        formula: Some(formula),
        terms,
        total_secs: Some(total),
        eligible_at: Some(eligible_at),
        remaining_secs: remaining_until(Some(eligible_at), now),
    }
}

fn explain_retire_safety(timing: &TimingPolicy, eligible_at: Option<i64>, now: i64) -> WaitExplain {
    let terms = vec![wait_term(
        "retire_safety",
        timing.retire_safety,
        "Configured retire-safety margin before the final delete of the old key",
    )];
    let (total, formula) = format_sum(&terms, "retire_safety");
    WaitExplain {
        kind: "retire_safety".into(),
        title: "Retire-safety hold before removing the old key".into(),
        why: "A short configured margin after the old key is inactivated, before unlinking \
              / destroying key material."
            .into(),
        formula: Some(formula),
        terms,
        total_secs: Some(total),
        eligible_at,
        remaining_secs: remaining_until(eligible_at, now),
    }
}

fn explain_propagation_for_phase(r: &RollState, eligible_at: i64, now: i64) -> WaitExplain {
    let timing = &r.timing;
    match r.phase {
        RolloverPhase::Prepublish | RolloverPhase::DoubleSign => {
            explain_ipublish(timing, Some(eligible_at), now)
        }
        RolloverPhase::ActivateNew => {
            // ZSK/CSK activate starts an iretire clock; other methods use ipublish.
            if matches!(
                r.method,
                RolloverMethod::ZskPrePublication | RolloverMethod::Csk
            ) {
                explain_iretire(timing, Some(eligible_at), now)
            } else {
                explain_ipublish(timing, Some(eligible_at), now)
            }
        }
        RolloverPhase::WaitRrsigDrain => {
            if matches!(
                r.method,
                RolloverMethod::Algorithm | RolloverMethod::GoInsecure
            ) {
                explain_idrain(timing, Some(eligible_at), now)
            } else {
                explain_iretire(timing, Some(eligible_at), now)
            }
        }
        RolloverPhase::WaitParentDs | RolloverPhase::WaitParentDsRemove => {
            explain_ids(timing, Some(eligible_at), now)
        }
        RolloverPhase::RetireOld => explain_retire_safety(timing, Some(eligible_at), now),
        RolloverPhase::WaitTrustAnchor => explain_ids(timing, Some(eligible_at), now),
        _ => {
            // Generic fallback: show configured ipublish as the usual publish wait.
            let mut expl = explain_ipublish(timing, Some(eligible_at), now);
            expl.kind = "other".into();
            expl.title = "Timing / propagation wait".into();
            expl
        }
    }
}

fn wait_explain_for(
    r: &RollState,
    live_blocker: &Option<Blocker>,
    waiting_on_parent: &Option<WaitingOnParent>,
    now: i64,
) -> Option<WaitExplain> {
    match live_blocker {
        Some(Blocker::Propagation { eligible_at }) => {
            Some(explain_propagation_for_phase(r, *eligible_at, now))
        }
        Some(Blocker::Resign { percent }) => Some(WaitExplain {
            kind: "resign".into(),
            title: "Waiting for zone re-sign onto the new key".into(),
            why: format!(
                "Background resign has covered {percent}% of the keyset; advance needs 100% \
                 so every RRset is signed by the new active key before the old one is retired."
            ),
            formula: None,
            terms: vec![],
            total_secs: None,
            eligible_at: None,
            remaining_secs: None,
        }),
        Some(Blocker::WaitingParentDs)
        | Some(Blocker::WaitingParentDsRemove)
        | Some(Blocker::WaitingParentDsRollback)
        | Some(Blocker::WaitingParentDsRemoveRollback) => {
            // Prefer DS TTL soak when evidence already matches.
            if let Some(w) = waiting_on_parent {
                if let Some(ev) = &w.evidence {
                    if ev.content_ok && !ev.ok {
                        if let Some(at) = ev.eligible_at {
                            let ttl = ev.ttl_ds.unwrap_or(r.timing.ttl_ds);
                            return Some(explain_ds_ttl_soak(ttl, at, now));
                        }
                    }
                }
            }
            let (title, why) = match live_blocker {
                Some(Blocker::WaitingParentDs) => (
                    "Waiting for parent to publish new DS",
                    "This is an operator / parent-agent step, not a local timer. \
                     After the DS is published and acked, a separate ids wait \
                     (propagation + DS TTL + publish-safety) starts.",
                ),
                Some(Blocker::WaitingParentDsRemove) => (
                    "Waiting for parent to remove old DS",
                    "Operator / parent-agent must remove the old DS at the parent. \
                     After ack, an ids soak covers DS TTL + propagation.",
                ),
                Some(Blocker::WaitingParentDsRollback) => (
                    "Rollback: waiting to remove the new DS at the parent",
                    "Reverse the parent DS add before local key timings can be undone.",
                ),
                _ => (
                    "Rollback: waiting to restore the old DS at the parent",
                    "Reverse the parent DS removal before local key timings can be undone.",
                ),
            };
            Some(WaitExplain {
                kind: "parent_ack".into(),
                title: title.into(),
                why: why.into(),
                formula: None,
                terms: vec![],
                total_secs: None,
                eligible_at: None,
                remaining_secs: None,
            })
        }
        Some(Blocker::WaitingTrustAnchor) => Some(WaitExplain {
            kind: "trust_anchor".into(),
            title: "Waiting for trust-anchor confirmation".into(),
            why: "A human or external process must confirm the trust-anchor update \
                  (not a local TTL timer)."
                .into(),
            formula: None,
            terms: vec![],
            total_secs: None,
            eligible_at: None,
            remaining_secs: None,
        }),
        Some(Blocker::Manual { reason }) => Some(WaitExplain {
            kind: "manual".into(),
            title: "Manual hold".into(),
            why: reason.clone(),
            formula: None,
            terms: vec![],
            total_secs: None,
            eligible_at: None,
            remaining_secs: None,
        }),
        Some(Blocker::Diverged { detail }) => Some(WaitExplain {
            kind: "diverged".into(),
            title: "Key timings diverged from roll state".into(),
            why: detail.clone(),
            formula: None,
            terms: vec![],
            total_secs: None,
            eligible_at: None,
            remaining_secs: None,
        }),
        Some(Blocker::AwaitingSkr { detail }) => Some(WaitExplain {
            kind: "skr".into(),
            title: "Awaiting SKR from air-gapped KSK ceremony".into(),
            why: format!(
                "{detail}. Run `ksk request` on this host, `ksk sign` on the air gap, \
                 then `ksk import` here before advancing."
            ),
            formula: None,
            terms: vec![],
            total_secs: None,
            eligible_at: None,
            remaining_secs: None,
        }),
        None => None,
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
    let wait_explain = wait_explain_for(r, &live_blocker, &waiting_on_parent, now);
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
        wait_explain,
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
            Some("Waiting for parent DS reverse acknowledgement (Approve above, or JFDI)".into()),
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
        // Prefer idrain (data TTL path); same magnitude as iretire when ttl_data mirrors.
        RolloverPhase::WaitRrsigDrain => iv.idrain.max(iv.iretire),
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
            Some(if r.method.is_go_insecure() {
                "Approve parent removed ALL DS records".to_owned()
            } else {
                format!(
                    "Approve parent REMOVE DS for {}",
                    fmt_tag_list(keys, &r.old_key_tags)
                )
            }),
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
            actions.push(format!("Keep DNSKEY {old} active as the current signer(s)"));
        }
        DoubleSign => {
            actions.push(format!("DNSKEY {old} remain active signers"));
            actions.push(format!("Activate DNSKEY {new} as additional signer(s)"));
        }
        CdsPublish if r.method.is_go_insecure() => {
            actions.push("Publish CDS/CDNSKEY delete sentinel (RFC 8078 §4)".into());
            actions.push(format!(
                "Parent will need to remove ALL DS records (covering DNSKEY {old})"
            ));
            ds_remove = ds_old.clone();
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
            actions.push(format!("Parent must ADD DS for successor DNSKEY {new}"));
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
        WaitRrsigDrain if r.method.is_go_insecure() => {
            actions.push(format!(
                "Wait for DS and RRSIGs from DNSKEY {old} to leave caches before going unsigned"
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
        WaitParentDsRemove if r.method.is_go_insecure() => {
            actions.push(format!(
                "Parent must remove ALL DS records (delete sentinel published); expected DS for DNSKEY {old}"
            ));
            ds_remove = ds_old;
        }
        WaitParentDsRemove => {
            actions.push(format!(
                "Parent must REMOVE DS for predecessor DNSKEY {old}"
            ));
            ds_remove = ds_old;
            if ds_remove.is_empty() {
                actions.push("(No SEP DS computed for old tags — may be ZSK-only)".into());
            }
        }
        RemoveOld if r.method.is_go_insecure() => {
            actions.push(format!(
                "Delete DNSKEY {old}; strip DNSSEC records and serve the zone unsigned"
            ));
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
        Done if r.method.is_go_insecure() => {
            actions.push("Go-insecure finished; zone is no longer DNSSEC-signed".into());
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
    if matches!(r.phase, Aborted | Diverged) && !steps.iter().any(|s| s.phase == r.phase.as_str()) {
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

    #[test]
    fn wait_explain_breaks_down_ipublish() {
        let mut r = sample_roll(RolloverPhase::Prepublish, Some(1_005));
        r.timing = TimingPolicy {
            ttl_dnskey: 2,
            ttl_ds: 2,
            signature_validity: 8,
            propagation_delay: 2,
            publish_safety: 1,
            retire_safety: 1,
            parent_registration_delay: 0,
            ttl_data: 0,
        };
        r.blocker = Some(Blocker::Propagation { eligible_at: 1_005 });
        let view = roll_view(&r, &[], 1_000);
        let w = view.wait_explain.expect("wait_explain");
        assert_eq!(w.kind, "ipublish");
        assert_eq!(w.total_secs, Some(5)); // 2+2+1
        assert!(w.formula.as_deref().unwrap().contains("2 + 2 + 1 = 5s"));
        assert_eq!(w.remaining_secs, Some(5));
        assert_eq!(w.terms.len(), 3);
        assert!(w.why.contains("propagation"));
    }
}
