//! Pluggable durable storage for per-zone rollover / strategy live state.
//!
//! Default persistence is JSON sidecars under `key_dir`. The inline daemon
//! installs a [`ZoneLiveState`] override for the duration of a rollover call
//! via [`with_zone_live_state`] so orchestrator code keeps taking `key_dir`
//! for key-file mutations while live JSON goes to `state.redb`.

use super::state::RollState;
use super::strategy::{StrategyOverride, StrategyScheduleState};
use anyhow::Result;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Per-zone mutable live state (roll, strategy override, schedule).
pub trait ZoneLiveState: Send + Sync {
    fn load_roll(&self) -> Result<Option<RollState>>;
    fn save_roll(&self, state: &RollState) -> Result<()>;
    fn clear_roll(&self) -> Result<()>;
    fn load_history(&self) -> Result<Vec<RollState>>;
    fn archive_finished(&self, finished: &RollState, max: usize) -> Result<()>;
    fn trim_history(&self, max: usize) -> Result<()>;
    fn load_strategy_override(&self) -> Result<Option<StrategyOverride>>;
    fn save_strategy_override(&self, o: &StrategyOverride) -> Result<()>;
    fn clear_strategy_override(&self) -> Result<()>;
    fn load_schedule(&self) -> Result<StrategyScheduleState>;
    fn save_schedule(&self, s: &StrategyScheduleState) -> Result<()>;
}

/// JSON sidecars in `key_dir` (offline CLI + migration fallback).
#[derive(Clone, Debug)]
pub struct SidecarLiveState {
    key_dir: PathBuf,
}

impl SidecarLiveState {
    pub fn new(key_dir: impl Into<PathBuf>) -> Self {
        Self {
            key_dir: key_dir.into(),
        }
    }

    pub fn key_dir(&self) -> &Path {
        &self.key_dir
    }
}

impl ZoneLiveState for SidecarLiveState {
    fn load_roll(&self) -> Result<Option<RollState>> {
        super::state::load_roll_state_sidecar(&self.key_dir)
    }
    fn save_roll(&self, state: &RollState) -> Result<()> {
        super::state::save_roll_state_sidecar(&self.key_dir, state)
    }
    fn clear_roll(&self) -> Result<()> {
        super::state::clear_roll_state_sidecar(&self.key_dir)
    }
    fn load_history(&self) -> Result<Vec<RollState>> {
        super::state::load_roll_history_sidecar(&self.key_dir)
    }
    fn archive_finished(&self, finished: &RollState, max: usize) -> Result<()> {
        super::state::archive_finished_roll_sidecar(&self.key_dir, finished, max)
    }
    fn trim_history(&self, max: usize) -> Result<()> {
        super::state::trim_roll_history_sidecar(&self.key_dir, max)
    }
    fn load_strategy_override(&self) -> Result<Option<StrategyOverride>> {
        super::strategy::load_strategy_override_sidecar(&self.key_dir)
    }
    fn save_strategy_override(&self, o: &StrategyOverride) -> Result<()> {
        super::strategy::save_strategy_override_sidecar(&self.key_dir, o)
    }
    fn clear_strategy_override(&self) -> Result<()> {
        super::strategy::clear_strategy_override_sidecar(&self.key_dir)
    }
    fn load_schedule(&self) -> Result<StrategyScheduleState> {
        super::strategy::load_schedule_state_sidecar(&self.key_dir)
    }
    fn save_schedule(&self, s: &StrategyScheduleState) -> Result<()> {
        super::strategy::save_schedule_state_sidecar(&self.key_dir, s)
    }
}

thread_local! {
    static LIVE_OVERRIDE: RefCell<Option<Arc<dyn ZoneLiveState>>> = const { RefCell::new(None) };
}

/// Run `f` with `live` as the active [`ZoneLiveState`] for sidecar free
/// functions (`load_roll_state`, …) on this thread.
pub fn with_zone_live_state<R>(live: Arc<dyn ZoneLiveState>, f: impl FnOnce() -> R) -> R {
    LIVE_OVERRIDE.with(|cell| {
        let prev = cell.replace(Some(live));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        *cell.borrow_mut() = prev;
        match result {
            Ok(v) => v,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    })
}

pub(crate) fn active_zone_live_state() -> Option<Arc<dyn ZoneLiveState>> {
    LIVE_OVERRIDE.with(|cell| cell.borrow().clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rollover::{
        load_roll_state, save_roll_state, RolloverMethod, RolloverPhase, RollState, TimingPolicy,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::tempdir;

    struct CountingLive {
        saves: AtomicUsize,
        roll: std::sync::Mutex<Option<RollState>>,
    }

    impl ZoneLiveState for CountingLive {
        fn load_roll(&self) -> Result<Option<RollState>> {
            Ok(self.roll.lock().unwrap().clone())
        }
        fn save_roll(&self, state: &RollState) -> Result<()> {
            self.saves.fetch_add(1, Ordering::SeqCst);
            *self.roll.lock().unwrap() = Some(state.clone());
            Ok(())
        }
        fn clear_roll(&self) -> Result<()> {
            *self.roll.lock().unwrap() = None;
            Ok(())
        }
        fn load_history(&self) -> Result<Vec<RollState>> {
            Ok(Vec::new())
        }
        fn archive_finished(&self, _: &RollState, _: usize) -> Result<()> {
            Ok(())
        }
        fn trim_history(&self, _: usize) -> Result<()> {
            Ok(())
        }
        fn load_strategy_override(
            &self,
        ) -> Result<Option<crate::crypto::rollover::StrategyOverride>> {
            Ok(None)
        }
        fn save_strategy_override(
            &self,
            _: &crate::crypto::rollover::StrategyOverride,
        ) -> Result<()> {
            Ok(())
        }
        fn clear_strategy_override(&self) -> Result<()> {
            Ok(())
        }
        fn load_schedule(&self) -> Result<crate::crypto::rollover::StrategyScheduleState> {
            Ok(Default::default())
        }
        fn save_schedule(
            &self,
            _: &crate::crypto::rollover::StrategyScheduleState,
        ) -> Result<()> {
            Ok(())
        }
    }

    fn sample_roll() -> RollState {
        RollState {
            id: "r1".into(),
            zone: "example.com.".into(),
            method: RolloverMethod::ZskPrePublication,
            phase: RolloverPhase::Planned,
            phase_since: 1,
            old_key_tags: vec![],
            new_key_tags: vec![],
            old_key_bases: vec![],
            new_key_bases: vec![],
            timing: TimingPolicy::default(),
            next_eligible_at: None,
            blocker: None,
            parent_ds_acked: false,
            parent_ds_remove_acked: false,
            trust_anchor_acked: false,
            resign_percent: 0,
            last_error: None,
            created_at: 1,
            updated_at: 1,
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
    fn override_routes_free_functions_away_from_sidecar() {
        let dir = tempdir().unwrap();
        let live = Arc::new(CountingLive {
            saves: AtomicUsize::new(0),
            roll: std::sync::Mutex::new(None),
        });
        let key_dir = dir.path();
        with_zone_live_state(Arc::clone(&live) as Arc<dyn ZoneLiveState>, || {
            save_roll_state(key_dir, &sample_roll()).unwrap();
            let loaded = load_roll_state(key_dir).unwrap().unwrap();
            assert_eq!(loaded.id, "r1");
        });
        assert_eq!(live.saves.load(Ordering::SeqCst), 1);
        // No sidecar written.
        assert!(!key_dir.join(".dwg-rollover.json").exists());
        // Outside override, sidecar path is used (still empty).
        assert!(load_roll_state(key_dir).unwrap().is_none());
    }
}
