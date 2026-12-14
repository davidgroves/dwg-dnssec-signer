//! DNSSEC key rollover orchestration (RFC 6781 / 7583 / 8078).
//!
//! BIND `.private` timing remains the signing authority. This module schedules
//! those timings, tracks operator-visible phases, and gates parent-DS steps on
//! explicit acknowledgements (hooks never auto-complete a KSK roll).

mod hooks;
mod method;
mod orchestrator;
mod phase;
mod state;
mod status;
mod timing;

pub use hooks::{
    dispatch_hooks, ds_cds_for_keys, hook_payload, hook_signature_hex, verify_hook_signature,
    AckKind, HookConfig, HookDelivery, HookEndpoint, HookEvent, HookPayload, HOOK_SIGNATURE_HEADER,
};
pub use method::RolloverMethod;
pub use orchestrator::{
    abort_rollover, ack_rollover, advance_rollover, reconcile_rollover, start_rollover,
    suggest_ds_for_roll, StartRolloverOpts,
};
pub use phase::RolloverPhase;
pub use state::{load_roll_state, save_roll_state, roll_state_path, Blocker, RollState};
pub use status::{
    infer_key_effective_state, next_timing_boundary, project_status, EffectiveKeyState, KeyStatus,
    RollStatusView, WaitingOnParent, ZoneKeyStatus,
};
pub use timing::{ComputedIntervals, TimingPolicy};
