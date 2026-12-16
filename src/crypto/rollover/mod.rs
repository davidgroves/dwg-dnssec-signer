//! DNSSEC key rollover orchestration (RFC 6781 / 7583 / 8078).
//!
//! BIND `.private` timing remains the signing authority. This module schedules
//! those timings, tracks operator-visible phases, and gates parent-DS steps on
//! explicit acknowledgements (hooks never auto-complete a KSK roll).

mod cds;
mod hooks;
mod live;
mod method;
mod orchestrator;
mod phase;
mod state;
mod status;
mod strategy;
mod timing;

pub use cds::roll_cds_overlay;
pub use hooks::{
    dispatch_hooks, ds_cds_for_keys, hook_payload, hook_signature_hex, verify_hook_signature,
    AckKind, HookConfig, HookDelivery, HookEndpoint, HookEvent, HookKeyInfo, HookPayload,
    HOOK_SIGNATURE_HEADER,
};
pub use live::{with_zone_live_state, SidecarLiveState, ZoneLiveState};
pub use method::RolloverMethod;
pub use orchestrator::{
    abort_rollover, ack_rollover, advance_rollover, apply_proposed_timings_to_keys,
    commit_proposed_advance, current_blocker, plan_phase_transition, propose_advance_rollover,
    reconcile_rollover, rollback_rollover, safe_abort_rollover, start_rollover,
    suggest_ds_for_roll, PhasePlan, ProposedAdvance, StartRolloverOpts,
};
pub use phase::{phase_path, RolloverPhase};
pub use state::{
    archive_finished_roll, load_roll_history, load_roll_state, roll_history_path, roll_state_path,
    save_roll_state, trim_roll_history, Blocker, KeyTimingSnap, RollState, UndoFrame,
    ROLL_HISTORY_FILE, ROLL_HISTORY_MAX,
};
#[allow(unused_imports)] // migration / SidecarLiveState
pub(crate) use state::{
    archive_finished_roll_sidecar, clear_roll_state_sidecar, load_roll_history_sidecar,
    load_roll_state_sidecar, save_roll_state_sidecar,
};
pub use status::{
    explain_ds_ttl_soak, infer_key_effective_state, next_timing_boundary, project_status,
    project_status_with_thresholds, DnskeyEvidenceIssue, DnskeyEvidenceReport, EffectiveKeyState,
    KeyStatus, ParentEvidenceIssue, ParentEvidenceReport, RollStatusView, SpareInventory,
    TimelineStep, WaitExplain, WaitTerm, WaitingOnParent, ZoneKeyStatus,
};
pub use strategy::{
    clear_strategy_override, due_scheduled_roll, effective_strategy, load_schedule_state,
    load_strategy_override, save_schedule_state, save_strategy_override, strategy_override_path,
    GatePolicies, GatePoliciesPatch, GatePolicy, MintPolicy, RollCheck, RolloverStrategy,
    RolloverStrategyPatch, ScheduledRollKind, StrategyOverride, StrategyScheduleState,
    STRATEGY_OVERRIDE_FILE, STRATEGY_SCHEDULE_FILE,
};
pub(crate) use strategy::{
    clear_strategy_override_sidecar, load_schedule_state_sidecar, load_strategy_override_sidecar,
    save_schedule_state_sidecar, save_strategy_override_sidecar,
};
pub use timing::{ComputedIntervals, TimingPolicy};
