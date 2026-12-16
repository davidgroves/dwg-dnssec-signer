//! Durable rollover state (JSON sidecar next to the key directory).
//!
//! Public load/save helpers honour an active [`super::live::ZoneLiveState`]
//! override (inline `state.redb`); otherwise they use sidecars under `key_dir`.

use super::method::RolloverMethod;
use super::phase::RolloverPhase;
use super::timing::TimingPolicy;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ROLL_STATE_FILE: &str = ".dwg-rollover.json";
/// Compact archive of finished rolls (newest first). Written when a new roll starts.
pub const ROLL_HISTORY_FILE: &str = ".dwg-rollover-history.json";
/// Default cap on archived rolls per zone (oldest dropped).
/// Overridable via `[zones.rollover] history_max` / strategy `history_max`.
pub const ROLL_HISTORY_MAX: usize = 10;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Blocker {
    Propagation {
        eligible_at: i64,
    },
    Resign {
        percent: u8,
    },
    WaitingParentDs,
    WaitingParentDsRemove,
    WaitingTrustAnchor,
    /// Rollback waiting for parent to remove the new DS we previously added.
    WaitingParentDsRollback,
    /// Rollback waiting for parent to restore the old DS we previously removed.
    WaitingParentDsRemoveRollback,
    Manual {
        reason: String,
    },
    Diverged {
        detail: String,
    },
    /// Opt-in offline KSK: need an SKR covering the next apex DNSKEY/CDS state.
    AwaitingSkr {
        detail: String,
    },
}

impl Blocker {
    pub fn as_label(&self) -> String {
        match self {
            Self::Propagation { eligible_at } => format!("propagation(until={eligible_at})"),
            Self::Resign { percent } => format!("resign_{percent}%"),
            Self::WaitingParentDs => "waiting_parent_ds".into(),
            Self::WaitingParentDsRemove => "waiting_parent_ds_remove".into(),
            Self::WaitingTrustAnchor => "waiting_trust_anchor".into(),
            Self::WaitingParentDsRollback => "waiting_parent_ds_rollback".into(),
            Self::WaitingParentDsRemoveRollback => "waiting_parent_ds_remove_rollback".into(),
            Self::Manual { reason } => format!("manual:{reason}"),
            Self::Diverged { detail } => format!("diverged:{detail}"),
            Self::AwaitingSkr { detail } => format!("awaiting_skr:{detail}"),
        }
    }
}

/// Timing snapshot for one key base (absolute path string for JSON stability).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyTimingSnap {
    pub base: String,
    pub key_tag: u16,
    pub publish: Option<i64>,
    pub activate: Option<i64>,
    pub inactive: Option<i64>,
    pub delete: Option<i64>,
    /// Key was minted by this roll (did not exist before the frame).
    #[serde(default)]
    pub created_by_roll: bool,
}

/// One forward transition that can be undone.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UndoFrame {
    pub from_phase: RolloverPhase,
    pub to_phase: RolloverPhase,
    pub at: i64,
    pub key_timings: Vec<KeyTimingSnap>,
    pub parent_ds_acked: bool,
    pub parent_ds_remove_acked: bool,
    pub trust_anchor_acked: bool,
    pub next_eligible_at: Option<i64>,
    pub resign_percent: u8,
    /// Leaving WaitParentDs after parent applied new DS — rollback must remove it first.
    #[serde(default)]
    pub needs_parent_ds_rollback: bool,
    /// Leaving WaitParentDsRemove after parent removed old DS — restore it first.
    #[serde(default)]
    pub needs_parent_ds_remove_rollback: bool,
    /// RemoveOld destroyed/purged old key material — not reversible.
    #[serde(default)]
    pub point_of_no_return: bool,
    #[serde(default)]
    pub point_of_no_return_reason: Option<String>,
    /// Emergency revoke set REVOKE on old keys at start.
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RollState {
    pub id: String,
    pub zone: String,
    pub method: RolloverMethod,
    pub phase: RolloverPhase,
    pub phase_since: i64,
    pub old_key_tags: Vec<u16>,
    pub new_key_tags: Vec<u16>,
    /// Key file bases (without .key/.private) relative or absolute.
    pub old_key_bases: Vec<PathBuf>,
    pub new_key_bases: Vec<PathBuf>,
    pub timing: TimingPolicy,
    /// When the current local wait (propagation / retire) becomes eligible.
    pub next_eligible_at: Option<i64>,
    pub blocker: Option<Blocker>,
    pub parent_ds_acked: bool,
    pub parent_ds_remove_acked: bool,
    /// Trust-anchor / RFC 5011 hold-down gate for emergency revoke.
    #[serde(default)]
    pub trust_anchor_acked: bool,
    pub resign_percent: u8,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// When true, apex emits RFC 8078 `CDS 0 0 0 0` (delete-all) instead of key CDS.
    #[serde(default)]
    pub cds_delete_all: bool,
    /// JFDI break-glass was used at least once on this roll.
    #[serde(default)]
    pub jfdi_used: bool,
    /// Most recent JFDI reason (operator-supplied).
    #[serde(default)]
    pub jfdi_reason: Option<String>,
    /// Unix time of most recent JFDI advance.
    #[serde(default)]
    pub jfdi_at: Option<i64>,
    /// Last hook delivery error for parent-gate events (surfaced in status).
    #[serde(default)]
    pub hook_last_error: Option<String>,
    /// At [`RolloverPhase::RemoveOld`], unlink local key files (and HSM objects).
    /// Defaults to true; set false to keep deleted keys on disk for audit.
    #[serde(default = "default_purge_deleted_keys")]
    pub purge_deleted_keys: bool,
    /// Forward steps; pop on rollback. Empty on rolls started before undo support.
    #[serde(default)]
    pub undo_stack: Vec<UndoFrame>,
    /// Parent confirmed reverse of new-DS add during rollback.
    #[serde(default)]
    pub parent_ds_rollback_acked: bool,
    /// Parent confirmed reverse of old-DS remove during rollback.
    #[serde(default)]
    pub parent_ds_remove_rollback_acked: bool,
    /// When parent DS content evidence first matched (unix). Cleared if match is lost.
    /// Ack stays blocked until `seen_at + timing.ttl_ds` (DS TTL soak).
    #[serde(default)]
    pub parent_evidence_seen_at: Option<i64>,
}

fn default_purge_deleted_keys() -> bool {
    true
}

impl RollState {
    pub fn recommended_action(&self) -> String {
        if let Some(b) = &self.blocker {
            return match b {
                Blocker::WaitingParentDs => {
                    "Submit new DS to the parent (or run parental agent), then rollover.ack parent_ds_seen"
                        .into()
                }
                Blocker::WaitingParentDsRemove => {
                    "Remove old DS at the parent, then rollover.ack parent_ds_remove_seen".into()
                }
                Blocker::WaitingTrustAnchor => {
                    "Confirm trust-anchor / parent update, then rollover.ack trust_anchor_seen"
                        .into()
                }
                Blocker::WaitingParentDsRollback => {
                    "Rollback: remove the new DS at the parent, then rollover.ack parent_ds_rollback_seen"
                        .into()
                }
                Blocker::WaitingParentDsRemoveRollback => {
                    "Rollback: restore the old DS at the parent, then rollover.ack parent_ds_remove_rollback_seen"
                        .into()
                }
                Blocker::Propagation { eligible_at } => {
                    let when = time::OffsetDateTime::from_unix_timestamp(*eligible_at)
                        .ok()
                        .and_then(|t| {
                            t.format(&time::format_description::well_known::Rfc3339)
                                .ok()
                        })
                        .unwrap_or_else(|| eligible_at.to_string());
                    format!("Wait until {when} (propagation), then rollover.advance")
                }
                Blocker::Resign { percent } => {
                    format!("Wait for keyset resign sweep ({percent}% done), then rollover.advance")
                }
                Blocker::Manual { reason } => format!("Resolve manually: {reason}"),
                Blocker::Diverged { detail } => {
                    format!("Timings diverged ({detail}); rollover.reconcile or rollover.abort")
                }
                Blocker::AwaitingSkr { detail } => {
                    format!(
                        "Import an SKR covering the next apex DNSKEY/CDS state ({detail}); \
                         see `dwg-dnssec-signer ksk --help`"
                    )
                }
            };
        }
        if self.phase.is_terminal() {
            return "No action (roll finished)".into();
        }
        format!(
            "Phase {}: {}. Call rollover.advance when ready.",
            self.phase.as_str(),
            self.phase.description()
        )
    }
}

pub fn roll_state_path(key_dir: &Path) -> PathBuf {
    key_dir.join(ROLL_STATE_FILE)
}

pub fn roll_history_path(key_dir: &Path) -> PathBuf {
    key_dir.join(ROLL_HISTORY_FILE)
}

pub fn load_roll_state(key_dir: &Path) -> Result<Option<RollState>> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.load_roll();
    }
    load_roll_state_sidecar(key_dir)
}

pub fn save_roll_state(key_dir: &Path, state: &RollState) -> Result<()> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.save_roll(state);
    }
    save_roll_state_sidecar(key_dir, state)
}

pub fn clear_roll_state(key_dir: &Path) -> Result<()> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.clear_roll();
    }
    clear_roll_state_sidecar(key_dir)
}

/// Finished rolls for this zone, newest first. Missing file → empty.
pub fn load_roll_history(key_dir: &Path) -> Result<Vec<RollState>> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.load_history();
    }
    load_roll_history_sidecar(key_dir)
}

/// Archive a terminal roll before starting a new one. No-op if not terminal.
/// Dedupes by `id` (idempotent if called twice).
pub fn archive_finished_roll(key_dir: &Path, finished: &RollState, max: usize) -> Result<()> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.archive_finished(finished, max);
    }
    archive_finished_roll_sidecar(key_dir, finished, max)
}

pub(crate) fn load_roll_state_sidecar(key_dir: &Path) -> Result<Option<RollState>> {
    let path = roll_state_path(key_dir);
    if !path.exists() {
        return Ok(None);
    }
    let txt =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let state: RollState =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(state))
}

pub(crate) fn save_roll_state_sidecar(key_dir: &Path, state: &RollState) -> Result<()> {
    let path = roll_state_path(key_dir);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(state).context("serializing roll state")?;
    std::fs::write(&tmp, &body).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

pub(crate) fn clear_roll_state_sidecar(key_dir: &Path) -> Result<()> {
    let path = roll_state_path(key_dir);
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn load_roll_history_sidecar(key_dir: &Path) -> Result<Vec<RollState>> {
    let path = roll_history_path(key_dir);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let txt =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let mut entries: Vec<RollState> =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    for e in &mut entries {
        e.undo_stack.clear();
    }
    Ok(entries)
}

fn save_roll_history_sidecar(key_dir: &Path, entries: &[RollState]) -> Result<()> {
    let path = roll_history_path(key_dir);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(entries).context("serializing roll history")?;
    std::fs::write(&tmp, &body).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

pub(crate) fn archive_finished_roll_sidecar(
    key_dir: &Path,
    finished: &RollState,
    max: usize,
) -> Result<()> {
    if !finished.phase.is_terminal() {
        return Ok(());
    }
    let mut entries = load_roll_history_sidecar(key_dir)?;
    if entries.iter().any(|e| e.id == finished.id) {
        return Ok(());
    }
    let mut archived = finished.clone();
    archived.undo_stack.clear();
    entries.insert(0, archived);
    let cap = max.min(entries.len());
    if entries.len() > cap {
        entries.truncate(cap);
    }
    save_roll_history_sidecar(key_dir, &entries)
}

/// Drop oldest archived rolls so `entries.len() <= max` (newest first).
pub fn trim_roll_history(key_dir: &Path, max: usize) -> Result<()> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.trim_history(max);
    }
    trim_roll_history_sidecar(key_dir, max)
}

pub(crate) fn trim_roll_history_sidecar(key_dir: &Path, max: usize) -> Result<()> {
    let mut entries = load_roll_history_sidecar(key_dir)?;
    if entries.len() <= max {
        return Ok(());
    }
    entries.truncate(max);
    save_roll_history_sidecar(key_dir, &entries)
}
