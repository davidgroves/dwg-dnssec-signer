//! Rollover strategy: auto vs manual gates, checks, schedules, and presets.
//!
//! TOML supplies the **configured** baseline. An optional durable sidecar
//! `{key_dir}/.dwg-strategy.json` is an **operator override**. Effective =
//! override if present, else configured.

use super::method::RolloverMethod;
use super::phase::RolloverPhase;
use super::state::{Blocker, RollState};
use super::timing::TimingPolicy;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const STRATEGY_OVERRIDE_FILE: &str = ".dwg-strategy.json";

/// Whether a logical gate advances without an operator (or waits on Manual).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatePolicy {
    #[default]
    Manual,
    Auto,
}

impl GatePolicy {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "manual" => Some(Self::Manual),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }
}

/// Whether scheduled / default rollover starts may CreateKeyPair.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MintPolicy {
    /// Always mint a new successor (historical default).
    #[default]
    AlwaysMint,
    /// Prefer the oldest matching spare; mint only if none remain.
    PreferSpare,
    /// Never CreateKeyPair; fail loudly if no matching spare exists.
    RequireSpare,
}

impl MintPolicy {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "always_mint" | "always-mint" => Some(Self::AlwaysMint),
            "prefer_spare" | "prefer-spare" => Some(Self::PreferSpare),
            "require_spare" | "require-spare" => Some(Self::RequireSpare),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysMint => "always_mint",
            Self::PreferSpare => "prefer_spare",
            Self::RequireSpare => "require_spare",
        }
    }
}

/// Automated checks that must pass before auto-advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollCheck {
    ResignComplete,
    TimingElapsed,
    ParentDsEvidence,
}

impl RollCheck {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "resign_complete" => Some(Self::ResignComplete),
            "timing_elapsed" => Some(Self::TimingElapsed),
            "parent_ds_evidence" => Some(Self::ParentDsEvidence),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ResignComplete => "resign_complete",
            Self::TimingElapsed => "timing_elapsed",
            Self::ParentDsEvidence => "parent_ds_evidence",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePolicies {
    #[serde(default)]
    pub start: GatePolicy,
    #[serde(default)]
    pub propagation: GatePolicy,
    #[serde(default)]
    pub resign: GatePolicy,
    #[serde(default)]
    pub parent_ds: GatePolicy,
    #[serde(default)]
    pub parent_ds_remove: GatePolicy,
    #[serde(default)]
    pub trust_anchor: GatePolicy,
    #[serde(default)]
    pub remove_old: GatePolicy,
    /// Opt-in offline KSK: wait for a covering SKR before apex-changing phases.
    #[serde(default)]
    pub skr: GatePolicy,
}

impl Default for GatePolicies {
    fn default() -> Self {
        Self {
            start: GatePolicy::Manual,
            propagation: GatePolicy::Manual,
            resign: GatePolicy::Manual,
            parent_ds: GatePolicy::Manual,
            parent_ds_remove: GatePolicy::Manual,
            trust_anchor: GatePolicy::Manual,
            remove_old: GatePolicy::Manual,
            skr: GatePolicy::Manual,
        }
    }
}

impl GatePolicies {
    fn all_auto_except_trust() -> Self {
        Self {
            start: GatePolicy::Auto,
            propagation: GatePolicy::Auto,
            resign: GatePolicy::Auto,
            parent_ds: GatePolicy::Auto,
            parent_ds_remove: GatePolicy::Auto,
            trust_anchor: GatePolicy::Manual,
            remove_old: GatePolicy::Auto,
            skr: GatePolicy::Manual,
        }
    }

    fn supervised() -> Self {
        Self {
            start: GatePolicy::Manual,
            propagation: GatePolicy::Auto,
            resign: GatePolicy::Auto,
            parent_ds: GatePolicy::Manual,
            parent_ds_remove: GatePolicy::Manual,
            trust_anchor: GatePolicy::Manual,
            remove_old: GatePolicy::Auto,
            skr: GatePolicy::Manual,
        }
    }
}

/// Effective rollover policy for a zone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloverStrategy {
    /// Preset name when this strategy was built from one (`manual`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Daemon may call `advance` when gates/checks clear.
    #[serde(default)]
    pub auto_advance: bool,
    /// Default timing applied when starting rolls under this strategy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timing: Option<TimingPolicy>,
    /// Scheduled ZSK starts (seconds). `None`/`0` = disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zsk_interval_secs: Option<u64>,
    /// Scheduled KSK/CSK starts (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ksk_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method_zsk: Option<RolloverMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method_ksk: Option<RolloverMethod>,
    #[serde(default)]
    pub gates: GatePolicies,
    #[serde(default)]
    pub checks: Vec<RollCheck>,
    /// Resign % required for [`RollCheck::ResignComplete`].
    #[serde(default = "default_resign_percent")]
    pub resign_percent: u8,
    /// At RemoveOld, unlink local key files (and destroy HSM objects). Default true.
    #[serde(default = "default_purge_deleted_keys")]
    pub purge_deleted_keys: bool,
    /// Max finished rolls kept in zone history (newest first). Default
    /// [`super::state::ROLL_HISTORY_MAX`].
    #[serde(default = "default_history_max")]
    pub history_max: usize,
    /// How successor keys are obtained when `--successor` is omitted.
    #[serde(default)]
    pub mint_policy: MintPolicy,
    /// Alert threshold: spare ZSK count below this is under-stocked (0 = disabled).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub min_spare_zsk: usize,
    /// Alert threshold: spare KSK/CSK count below this is under-stocked (0 = disabled).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub min_spare_ksk: usize,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn default_resign_percent() -> u8 {
    100
}

fn default_purge_deleted_keys() -> bool {
    true
}

fn default_history_max() -> usize {
    super::state::ROLL_HISTORY_MAX
}

impl Default for RolloverStrategy {
    fn default() -> Self {
        Self::preset_manual()
    }
}

impl RolloverStrategy {
    pub fn preset_manual() -> Self {
        Self {
            preset: Some("manual".into()),
            auto_advance: false,
            timing: None,
            zsk_interval_secs: None,
            ksk_interval_secs: None,
            method_zsk: Some(RolloverMethod::ZskPrePublication),
            method_ksk: Some(RolloverMethod::KskDoubleDs),
            gates: GatePolicies::default(),
            checks: vec![RollCheck::TimingElapsed, RollCheck::ResignComplete],
            resign_percent: 100,
            purge_deleted_keys: true,
            history_max: default_history_max(),
            mint_policy: MintPolicy::AlwaysMint,
            min_spare_zsk: 0,
            min_spare_ksk: 0,
        }
    }

    pub fn preset_supervised() -> Self {
        Self {
            preset: Some("supervised".into()),
            auto_advance: true,
            timing: None,
            zsk_interval_secs: None,
            ksk_interval_secs: None,
            method_zsk: Some(RolloverMethod::ZskPrePublication),
            method_ksk: Some(RolloverMethod::KskDoubleDs),
            gates: GatePolicies::supervised(),
            checks: vec![RollCheck::TimingElapsed, RollCheck::ResignComplete],
            resign_percent: 100,
            purge_deleted_keys: true,
            history_max: default_history_max(),
            mint_policy: MintPolicy::AlwaysMint,
            min_spare_zsk: 0,
            min_spare_ksk: 0,
        }
    }

    pub fn preset_automatic() -> Self {
        Self {
            preset: Some("automatic".into()),
            auto_advance: true,
            timing: None,
            zsk_interval_secs: None,
            ksk_interval_secs: None,
            method_zsk: Some(RolloverMethod::ZskPrePublication),
            method_ksk: Some(RolloverMethod::KskDoubleDs),
            gates: GatePolicies::all_auto_except_trust(),
            // start stays Auto for schedule-capable, but intervals unset
            checks: vec![RollCheck::TimingElapsed, RollCheck::ResignComplete],
            resign_percent: 100,
            purge_deleted_keys: true,
            history_max: default_history_max(),
            mint_policy: MintPolicy::AlwaysMint,
            min_spare_zsk: 0,
            min_spare_ksk: 0,
        }
    }

    /// Lab preset with tiny timing; intervals filled by caller/TOML.
    pub fn preset_lab_fast() -> Self {
        let mut s = Self::preset_automatic();
        s.preset = Some("lab_fast".into());
        s.timing = Some(TimingPolicy {
            ttl_dnskey: 2,
            ttl_ds: 2,
            signature_validity: 8,
            propagation_delay: 2,
            publish_safety: 1,
            retire_safety: 1,
            parent_registration_delay: 0,
            ttl_data: 0,
        });
        // ~2–3 ZSK cycles then a KSK (ZSK preferred when both due).
        s.zsk_interval_secs = Some(12);
        s.ksk_interval_secs = Some(40);
        s.gates.start = GatePolicy::Auto;
        s
    }

    pub fn from_preset(name: &str) -> Result<Self> {
        Ok(match name {
            "manual" => Self::preset_manual(),
            "supervised" => Self::preset_supervised(),
            "automatic" => Self::preset_automatic(),
            "lab_fast" => Self::preset_lab_fast(),
            other => bail!("unknown rollover strategy preset: {other}"),
        })
    }

    pub fn display_name(&self) -> String {
        self.preset.clone().unwrap_or_else(|| "custom".into())
    }

    pub fn schedule_enabled(&self) -> bool {
        matches!(self.gates.start, GatePolicy::Auto)
            && (self.zsk_interval_secs.unwrap_or(0) > 0 || self.ksk_interval_secs.unwrap_or(0) > 0)
    }

    /// Merge a partial patch onto `self` (non-None / non-default fields from `patch`).
    pub fn merge_patch(&mut self, patch: &RolloverStrategyPatch) {
        if let Some(ref p) = patch.preset {
            if let Ok(base) = Self::from_preset(p) {
                *self = base;
            }
        }
        if let Some(v) = patch.auto_advance {
            self.auto_advance = v;
        }
        if patch.timing.is_some() {
            self.timing = patch.timing.clone();
        }
        if patch.zsk_interval_secs.is_some() {
            self.zsk_interval_secs = patch.zsk_interval_secs;
        }
        if patch.ksk_interval_secs.is_some() {
            self.ksk_interval_secs = patch.ksk_interval_secs;
        }
        if patch.method_zsk.is_some() {
            self.method_zsk = patch.method_zsk;
        }
        if patch.method_ksk.is_some() {
            self.method_ksk = patch.method_ksk;
        }
        if let Some(ref g) = patch.gates {
            if let Some(v) = g.start {
                self.gates.start = v;
            }
            if let Some(v) = g.propagation {
                self.gates.propagation = v;
            }
            if let Some(v) = g.resign {
                self.gates.resign = v;
            }
            if let Some(v) = g.parent_ds {
                self.gates.parent_ds = v;
            }
            if let Some(v) = g.parent_ds_remove {
                self.gates.parent_ds_remove = v;
            }
            if let Some(v) = g.trust_anchor {
                self.gates.trust_anchor = v;
            }
            if let Some(v) = g.remove_old {
                self.gates.remove_old = v;
            }
            if let Some(v) = g.skr {
                self.gates.skr = v;
            }
        }
        if let Some(ref c) = patch.checks {
            self.checks = c.clone();
        }
        if let Some(v) = patch.resign_percent {
            self.resign_percent = v;
        }
        if let Some(v) = patch.purge_deleted_keys {
            self.purge_deleted_keys = v;
        }
        if let Some(v) = patch.history_max {
            self.history_max = v;
        }
        if let Some(v) = patch.mint_policy {
            self.mint_policy = v;
        }
        if let Some(v) = patch.min_spare_zsk {
            self.min_spare_zsk = v;
        }
        if let Some(v) = patch.min_spare_ksk {
            self.min_spare_ksk = v;
        }
        if patch.preset.is_none() {
            self.preset = Some("custom".into());
        }
    }

    /// Gate policy that applies to the current roll phase / blocker.
    pub fn gate_for_state(&self, state: &RollState) -> GatePolicy {
        if let Some(b) = &state.blocker {
            return match b {
                Blocker::Propagation { .. } => self.gates.propagation,
                Blocker::Resign { .. } => self.gates.resign,
                Blocker::WaitingParentDs => self.gates.parent_ds,
                Blocker::WaitingParentDsRemove => self.gates.parent_ds_remove,
                Blocker::WaitingTrustAnchor => self.gates.trust_anchor,
                Blocker::WaitingParentDsRollback | Blocker::WaitingParentDsRemoveRollback => {
                    GatePolicy::Manual
                }
                Blocker::Manual { .. } => GatePolicy::Manual,
                Blocker::Diverged { .. } => GatePolicy::Manual,
                Blocker::AwaitingSkr { .. } => self.gates.skr,
            };
        }
        match state.phase {
            RolloverPhase::RemoveOld | RolloverPhase::RetireOld => self.gates.remove_old,
            RolloverPhase::WaitTrustAnchor | RolloverPhase::Revoking => self.gates.trust_anchor,
            RolloverPhase::WaitParentDs => self.gates.parent_ds,
            RolloverPhase::WaitParentDsRemove => self.gates.parent_ds_remove,
            _ => {
                if self.auto_advance {
                    GatePolicy::Auto
                } else {
                    GatePolicy::Manual
                }
            }
        }
    }

    /// Whether the daemon may call advance now (ignores parent-ack requirement;
    /// caller must still ensure advance_rollover would succeed without JFDI).
    pub fn may_auto_advance(&self, state: &RollState, now: i64) -> bool {
        if !self.auto_advance || state.phase.is_terminal() {
            return false;
        }
        if matches!(self.gate_for_state(state), GatePolicy::Manual) {
            return false;
        }
        // Parent / trust waits need an ack first — auto_advance does not forge acks.
        if matches!(
            state.blocker,
            Some(Blocker::WaitingParentDs)
                | Some(Blocker::WaitingParentDsRemove)
                | Some(Blocker::WaitingTrustAnchor)
                | Some(Blocker::WaitingParentDsRollback)
                | Some(Blocker::WaitingParentDsRemoveRollback)
                | Some(Blocker::Manual { .. })
                | Some(Blocker::Diverged { .. })
        ) {
            return false;
        }
        self.checks_pass(state, now)
    }

    pub fn checks_pass(&self, state: &RollState, now: i64) -> bool {
        for c in &self.checks {
            match c {
                RollCheck::ResignComplete => {
                    if state.resign_percent < self.resign_percent {
                        return false;
                    }
                    if let Some(Blocker::Resign { percent }) = &state.blocker {
                        if *percent < self.resign_percent {
                            return false;
                        }
                    }
                }
                RollCheck::TimingElapsed => {
                    if let Some(Blocker::Propagation { eligible_at }) = &state.blocker {
                        if now < *eligible_at {
                            return false;
                        }
                    }
                    if let Some(at) = state.next_eligible_at {
                        if now < at {
                            return false;
                        }
                    }
                }
                RollCheck::ParentDsEvidence => {
                    // Evidence is enforced at ack time by parent_ds config; nothing
                    // extra here for auto-advance past local gates.
                }
            }
        }
        true
    }
}

/// Partial update from API/TOML overlays.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RolloverStrategyPatch {
    pub preset: Option<String>,
    pub auto_advance: Option<bool>,
    pub timing: Option<TimingPolicy>,
    pub zsk_interval_secs: Option<u64>,
    pub ksk_interval_secs: Option<u64>,
    pub method_zsk: Option<RolloverMethod>,
    pub method_ksk: Option<RolloverMethod>,
    pub gates: Option<GatePoliciesPatch>,
    pub checks: Option<Vec<RollCheck>>,
    pub resign_percent: Option<u8>,
    pub purge_deleted_keys: Option<bool>,
    pub history_max: Option<usize>,
    pub mint_policy: Option<MintPolicy>,
    pub min_spare_zsk: Option<usize>,
    pub min_spare_ksk: Option<usize>,
}

impl RolloverStrategyPatch {
    /// Refuse `go_insecure` as a scheduled / default roll method (operator-started only).
    pub fn validate_methods(&self) -> Result<()> {
        for (field, m) in [
            ("method_zsk", self.method_zsk),
            ("method_ksk", self.method_ksk),
        ] {
            if matches!(m, Some(x) if x.is_go_insecure()) {
                bail!(
                    "{field}=go_insecure is not allowed in a rollover strategy; \
                     start go_insecure explicitly (rollover start --method go_insecure)"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GatePoliciesPatch {
    pub start: Option<GatePolicy>,
    pub propagation: Option<GatePolicy>,
    pub resign: Option<GatePolicy>,
    pub parent_ds: Option<GatePolicy>,
    pub parent_ds_remove: Option<GatePolicy>,
    pub trust_anchor: Option<GatePolicy>,
    pub remove_old: Option<GatePolicy>,
    pub skr: Option<GatePolicy>,
}

/// Durable operator override sidecar.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StrategyOverride {
    pub strategy: RolloverStrategy,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_by: Option<String>,
    pub set_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_preset_at_set: Option<String>,
}

pub fn strategy_override_path(key_dir: &Path) -> PathBuf {
    key_dir.join(STRATEGY_OVERRIDE_FILE)
}

pub fn load_strategy_override(key_dir: &Path) -> Result<Option<StrategyOverride>> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.load_strategy_override();
    }
    load_strategy_override_sidecar(key_dir)
}

pub fn save_strategy_override(key_dir: &Path, o: &StrategyOverride) -> Result<()> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.save_strategy_override(o);
    }
    save_strategy_override_sidecar(key_dir, o)
}

pub fn clear_strategy_override(key_dir: &Path) -> Result<()> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.clear_strategy_override();
    }
    clear_strategy_override_sidecar(key_dir)
}

/// Resolve effective strategy from configured + optional override.
pub fn effective_strategy(
    configured: &RolloverStrategy,
    key_dir: &Path,
) -> Result<(RolloverStrategy, Option<StrategyOverride>)> {
    match load_strategy_override(key_dir)? {
        Some(o) => Ok((o.strategy.clone(), Some(o))),
        None => Ok((configured.clone(), None)),
    }
}

/// Schedule bookkeeping persisted beside the override (optional small file).
pub const STRATEGY_SCHEDULE_FILE: &str = ".dwg-strategy-schedule.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StrategyScheduleState {
    pub last_zsk_start: Option<i64>,
    pub last_ksk_start: Option<i64>,
    /// ZSK starts since the last KSK (drives “couple of ZSKs then a KSK”).
    #[serde(default)]
    pub zsk_since_ksk: u32,
}

pub fn load_schedule_state(key_dir: &Path) -> Result<StrategyScheduleState> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.load_schedule();
    }
    load_schedule_state_sidecar(key_dir)
}

pub fn save_schedule_state(key_dir: &Path, s: &StrategyScheduleState) -> Result<()> {
    if let Some(live) = super::live::active_zone_live_state() {
        return live.save_schedule(s);
    }
    save_schedule_state_sidecar(key_dir, s)
}

pub(crate) fn load_strategy_override_sidecar(key_dir: &Path) -> Result<Option<StrategyOverride>> {
    let path = strategy_override_path(key_dir);
    if !path.exists() {
        return Ok(None);
    }
    let txt =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let o: StrategyOverride =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(o))
}

pub(crate) fn save_strategy_override_sidecar(key_dir: &Path, o: &StrategyOverride) -> Result<()> {
    let path = strategy_override_path(key_dir);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(o).context("serializing strategy override")?;
    std::fs::write(&tmp, &body).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

pub(crate) fn clear_strategy_override_sidecar(key_dir: &Path) -> Result<()> {
    let path = strategy_override_path(key_dir);
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn load_schedule_state_sidecar(key_dir: &Path) -> Result<StrategyScheduleState> {
    let path = key_dir.join(STRATEGY_SCHEDULE_FILE);
    if !path.exists() {
        return Ok(StrategyScheduleState::default());
    }
    let txt = std::fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&txt).unwrap_or_default())
}

pub(crate) fn save_schedule_state_sidecar(key_dir: &Path, s: &StrategyScheduleState) -> Result<()> {
    let path = key_dir.join(STRATEGY_SCHEDULE_FILE);
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(s)?;
    std::fs::write(&tmp, &body)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Which scheduled roll (if any) is due.
///
/// When both ZSK and KSK intervals are due, prefer ZSK until
/// [`StrategyScheduleState::zsk_since_ksk`] reaches 2, then KSK — so a short
/// ZSK cadence yields a couple of ZSK rolls before each KSK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduledRollKind {
    Ksk,
    Zsk,
}

/// How many ZSK starts to complete before a concurrent KSK due-date wins.
const ZSKS_BEFORE_KSK: u32 = 2;

pub fn due_scheduled_roll(
    strategy: &RolloverStrategy,
    sched: &StrategyScheduleState,
    now: i64,
) -> Option<ScheduledRollKind> {
    if !strategy.schedule_enabled() {
        return None;
    }
    let ksk_due = strategy
        .ksk_interval_secs
        .filter(|&i| i > 0)
        .is_some_and(|interval| {
            sched
                .last_ksk_start
                .map(|t| now.saturating_sub(t) >= interval as i64)
                .unwrap_or(true)
        });
    let zsk_due = strategy
        .zsk_interval_secs
        .filter(|&i| i > 0)
        .is_some_and(|interval| {
            sched
                .last_zsk_start
                .map(|t| now.saturating_sub(t) >= interval as i64)
                .unwrap_or(true)
        });
    match (zsk_due, ksk_due) {
        (true, true) => {
            if sched.zsk_since_ksk >= ZSKS_BEFORE_KSK {
                Some(ScheduledRollKind::Ksk)
            } else {
                Some(ScheduledRollKind::Zsk)
            }
        }
        (true, false) => Some(ScheduledRollKind::Zsk),
        (false, true) => Some(ScheduledRollKind::Ksk),
        (false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_parse() {
        assert_eq!(
            RolloverStrategy::from_preset("manual")
                .unwrap()
                .preset
                .as_deref(),
            Some("manual")
        );
        assert!(
            RolloverStrategy::from_preset("lab_fast")
                .unwrap()
                .auto_advance
        );
        assert!(RolloverStrategy::from_preset("nope").is_err());
    }

    #[test]
    fn couple_zsks_then_ksk_when_both_due() {
        let s = RolloverStrategy::preset_lab_fast();
        let mut sched = StrategyScheduleState::default();
        // First starts: both due, prefer ZSK.
        assert_eq!(
            due_scheduled_roll(&s, &sched, 100),
            Some(ScheduledRollKind::Zsk)
        );
        sched.last_zsk_start = Some(100);
        sched.zsk_since_ksk = 1;
        // Second ZSK still preferred while zsk_since_ksk < 2.
        assert_eq!(
            due_scheduled_roll(&s, &sched, 112),
            Some(ScheduledRollKind::Zsk)
        );
        sched.last_zsk_start = Some(112);
        sched.zsk_since_ksk = 2;
        // After two ZSKs, KSK wins when both due.
        assert_eq!(
            due_scheduled_roll(&s, &sched, 124),
            Some(ScheduledRollKind::Ksk)
        );
        // Only KSK due (ZSK interval not elapsed).
        sched.last_zsk_start = Some(124);
        sched.zsk_since_ksk = 0;
        sched.last_ksk_start = Some(124);
        assert_eq!(due_scheduled_roll(&s, &sched, 124 + 12 - 1), None);
        assert_eq!(
            due_scheduled_roll(&s, &sched, 124 + 12),
            Some(ScheduledRollKind::Zsk)
        );
    }

    #[test]
    fn may_auto_advance_respects_manual_gate() {
        let s = RolloverStrategy::preset_manual();
        let mut state = RollState {
            id: "t".into(),
            zone: "ex.".into(),
            method: RolloverMethod::ZskPrePublication,
            phase: RolloverPhase::Prepublish,
            phase_since: 0,
            old_key_tags: vec![],
            new_key_tags: vec![],
            old_key_bases: vec![],
            new_key_bases: vec![],
            timing: TimingPolicy::default(),
            next_eligible_at: Some(0),
            blocker: None,
            parent_ds_acked: false,
            parent_ds_remove_acked: false,
            trust_anchor_acked: false,
            resign_percent: 100,
            last_error: None,
            created_at: 0,
            updated_at: 0,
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
        };
        assert!(!s.may_auto_advance(&state, 10));
        let auto = RolloverStrategy::preset_automatic();
        assert!(auto.may_auto_advance(&state, 10));
        state.blocker = Some(Blocker::WaitingParentDs);
        assert!(!auto.may_auto_advance(&state, 10));
    }
}
