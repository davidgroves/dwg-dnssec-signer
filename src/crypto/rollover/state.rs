//! Durable rollover state (JSON sidecar next to the key directory).

use super::method::RolloverMethod;
use super::phase::RolloverPhase;
use super::timing::TimingPolicy;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const ROLL_STATE_FILE: &str = ".dwg-rollover.json";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Blocker {
    Propagation { eligible_at: i64 },
    Resign { percent: u8 },
    WaitingParentDs,
    WaitingParentDsRemove,
    WaitingTrustAnchor,
    Manual { reason: String },
    Diverged { detail: String },
}

impl Blocker {
    pub fn as_label(&self) -> String {
        match self {
            Self::Propagation { eligible_at } => format!("propagation(until={eligible_at})"),
            Self::Resign { percent } => format!("resign_{percent}%"),
            Self::WaitingParentDs => "waiting_parent_ds".into(),
            Self::WaitingParentDsRemove => "waiting_parent_ds_remove".into(),
            Self::WaitingTrustAnchor => "waiting_trust_anchor".into(),
            Self::Manual { reason } => format!("manual:{reason}"),
            Self::Diverged { detail } => format!("diverged:{detail}"),
        }
    }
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
                Blocker::Propagation { eligible_at } => {
                    format!("Wait until {eligible_at} (propagation), then rollover.advance")
                }
                Blocker::Resign { percent } => {
                    format!("Wait for keyset resign sweep ({percent}% done), then rollover.advance")
                }
                Blocker::Manual { reason } => format!("Resolve manually: {reason}"),
                Blocker::Diverged { detail } => {
                    format!("Timings diverged ({detail}); rollover.reconcile or rollover.abort")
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

pub fn load_roll_state(key_dir: &Path) -> Result<Option<RollState>> {
    let path = roll_state_path(key_dir);
    if !path.exists() {
        return Ok(None);
    }
    let txt = std::fs::read_to_string(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    let state: RollState = serde_json::from_str(&txt)
        .with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(state))
}

pub fn save_roll_state(key_dir: &Path, state: &RollState) -> Result<()> {
    let path = roll_state_path(key_dir);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(state).context("serializing roll state")?;
    std::fs::write(&tmp, &body).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

pub fn clear_roll_state(key_dir: &Path) -> Result<()> {
    let path = roll_state_path(key_dir);
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    }
    Ok(())
}
