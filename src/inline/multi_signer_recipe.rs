//! Decentralized multi-signer join / leave recipes
//! (draft-ietf-dnsop-dnssec-automation §5.3 / §5.4).
//!
//! Each signer observes parent DS/NS and peer DNSKEY state, computes the
//! draft wait times, and advances when the observed state matches. Manual
//! `ms-advance --ack` remains an override. A parent wait that exceeds
//! `multi_signer.step_timeout` stalls the recipe for operator attention.

use crate::inline::peer_ns::PeerNs;
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const RECIPE_SIDECAR: &str = ".dwg-ms-recipe.json";

/// Default parent-wait timeout (24 h) when `step_timeout` is omitted.
pub const DEFAULT_STEP_TIMEOUT_SECS: u64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeKind {
    Join,
    Leave,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipePhase {
    /// Intent recorded; waiting for peer DNSKEY import (join) or NS removal (leave).
    Started,
    /// Peer keys present / leave NS removed from ownership set.
    KeysReady,
    /// Parent DS covers the combined CDS set (join).
    DsAcked,
    /// Apex NS union updated for this provider.
    NsMerged,
    /// Signer-owned CSYNC published.
    CsyncPublished,
    /// Parent NS matches the child (join done path uses this before Done).
    ParentNsAcked,
    /// Leave: peer keys removed; waiting for parent DS to drop those SEPs.
    KeysDropped,
    Done,
}

impl RecipePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::KeysReady => "keys_ready",
            Self::DsAcked => "ds_acked",
            Self::NsMerged => "ns_merged",
            Self::CsyncPublished => "csync_published",
            Self::ParentNsAcked => "parent_ns_acked",
            Self::KeysDropped => "keys_dropped",
            Self::Done => "done",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultiSignerRecipe {
    pub kind: RecipeKind,
    pub provider: String,
    pub phase: RecipePhase,
    /// NS entries this recipe adds (join) or removes (leave).
    pub nameservers: Vec<PeerNs>,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Recommended next operator action.
    pub next_action: String,
    /// Unix time the current parent/peer wait began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_started_at: Option<i64>,
    /// Unix time a TTL soak (DS/DNSKEY/NS/RRSIG wait) may end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soak_until: Option<i64>,
    /// Parent wait exceeded `step_timeout`; auto-advance is paused.
    #[serde(default)]
    pub stalled: bool,
    /// SEP tags removed on leave; parent DS must drop them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_sep_tags: Vec<u16>,
}

/// Observed parent / peer / local state used by [`decide_auto`].
#[derive(Clone, Debug, Default)]
pub struct RecipeObservations {
    pub peer_keys_present: bool,
    pub parent_ds_covers_cds: bool,
    pub parent_ds_missing_removed_seps: bool,
    pub parent_ns_matches_child: bool,
    pub ds_ttl: u32,
    pub dnskey_ttl: u32,
    pub ns_ttl: u32,
    pub data_ttl: u32,
    pub secondary_publish_secs: u32,
}

/// Draft wait times derived from observations and configured propagation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTimes {
    pub ds_wait: u64,
    pub dnskey_wait: u64,
    pub join_soak: u64,
    pub ns_wait: u64,
    pub rrsig_wait: u64,
}

impl WaitTimes {
    pub fn from_obs(obs: &RecipeObservations) -> Self {
        let ds_wait = u64::from(obs.ds_ttl.max(1));
        let dnskey_wait = u64::from(obs.dnskey_ttl.max(1)) + u64::from(obs.secondary_publish_secs);
        let ns_wait = u64::from(obs.ns_ttl.max(1));
        let rrsig_wait = u64::from(obs.secondary_publish_secs) + u64::from(obs.data_ttl.max(1));
        Self {
            ds_wait,
            dnskey_wait,
            join_soak: ds_wait.max(dnskey_wait),
            ns_wait,
            rrsig_wait,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoAction {
    None,
    Stall(String),
    Advance,
}

impl MultiSignerRecipe {
    pub fn start_join(provider: &str, nameservers: Vec<PeerNs>, now: i64) -> Result<Self> {
        let provider = provider.trim().to_owned();
        ensure!(!provider.is_empty(), "provider required");
        ensure!(provider != "local", "cannot join provider label 'local'");
        ensure!(!nameservers.is_empty(), "join requires at least one NS");
        for ns in &nameservers {
            ensure!(
                ns.provider == provider,
                "NS {} provider {} does not match recipe provider {provider}",
                ns.name,
                ns.provider
            );
        }
        Ok(Self {
            kind: RecipeKind::Join,
            provider,
            phase: RecipePhase::Started,
            nameservers,
            created_at: now,
            updated_at: now,
            last_error: None,
            next_action: String::new(),
            wait_started_at: Some(now),
            soak_until: None,
            stalled: false,
            removed_sep_tags: Vec::new(),
        }
        .with_next_action())
    }

    pub fn start_leave(provider: &str, nameservers: Vec<PeerNs>, now: i64) -> Result<Self> {
        let provider = provider.trim().to_owned();
        ensure!(!provider.is_empty(), "provider required");
        ensure!(provider != "local", "cannot leave provider label 'local'");
        Ok(Self {
            kind: RecipeKind::Leave,
            provider,
            phase: RecipePhase::Started,
            nameservers,
            created_at: now,
            updated_at: now,
            last_error: None,
            next_action: String::new(),
            wait_started_at: None,
            soak_until: None,
            stalled: false,
            removed_sep_tags: Vec::new(),
        }
        .with_next_action())
    }

    fn with_next_action(mut self) -> Self {
        self.refresh_next_action();
        self
    }

    pub fn refresh_next_action(&mut self) {
        if self.stalled {
            self.next_action = format!(
                "step timed out ({}); operator attention: ctl ms-advance --ack … or ms-abort",
                self.last_error.as_deref().unwrap_or("parent wait")
            );
            return;
        }
        self.next_action = match (self.kind, self.phase) {
            (RecipeKind::Join, RecipePhase::Started) => {
                "Waiting for peer DNSKEY/SEP (import or observe at the joining NS)".into()
            }
            (RecipeKind::Join, RecipePhase::KeysReady) => {
                "Waiting for parent DS to cover the combined CDS set".into()
            }
            (RecipeKind::Join, RecipePhase::DsAcked) => {
                "Waiting max(DS-Wait-Time, DNSKEY-Wait-Time) before merging NS".into()
            }
            (RecipeKind::Join, RecipePhase::NsMerged) => "Publish CSYNC (parent NS sync)".into(),
            (RecipeKind::Join, RecipePhase::CsyncPublished) => {
                "Waiting for parent NS to match the child".into()
            }
            (RecipeKind::Join, RecipePhase::ParentNsAcked | RecipePhase::Done) => {
                "Join complete".into()
            }
            (RecipeKind::Leave, RecipePhase::Started) => {
                "Remove this provider's NS from the apex union".into()
            }
            (RecipeKind::Leave, RecipePhase::NsMerged) => {
                "Publish CSYNC for the trimmed NS set".into()
            }
            (RecipeKind::Leave, RecipePhase::CsyncPublished) => {
                "Waiting for parent NS to drop the leaving provider".into()
            }
            (RecipeKind::Leave, RecipePhase::ParentNsAcked) => {
                "Waiting NS-Wait-Time, then RRSIG-Wait-Time, before dropping peer keys".into()
            }
            (RecipeKind::Leave, RecipePhase::KeysDropped) => {
                "Waiting for parent DS to drop the leaving SEP".into()
            }
            (RecipeKind::Leave, RecipePhase::Done) => "Leave complete".into(),
            _ => format!("phase={}", self.phase.as_str()),
        };
    }

    /// True while the recipe is waiting on parent or peer observation.
    pub fn in_parent_wait(&self) -> bool {
        if self.stalled || self.phase == RecipePhase::Done {
            return false;
        }
        matches!(
            (self.kind, self.phase),
            (
                RecipeKind::Join,
                RecipePhase::Started | RecipePhase::KeysReady | RecipePhase::CsyncPublished
            ) | (
                RecipeKind::Leave,
                RecipePhase::CsyncPublished | RecipePhase::KeysDropped
            )
        )
    }
}

/// Decide the next automatic action from observations and timers.
pub fn decide_auto(
    recipe: &MultiSignerRecipe,
    obs: &RecipeObservations,
    now: i64,
    step_timeout: u64,
) -> AutoAction {
    if recipe.stalled || recipe.phase == RecipePhase::Done {
        return AutoAction::None;
    }
    if recipe.in_parent_wait() {
        if let Some(started) = recipe.wait_started_at {
            if step_timeout > 0 && now.saturating_sub(started) >= step_timeout as i64 {
                return AutoAction::Stall(format!(
                    "{} wait exceeded step_timeout={}s",
                    recipe.phase.as_str(),
                    step_timeout
                ));
            }
        }
    }
    let waits = WaitTimes::from_obs(obs);
    match (recipe.kind, recipe.phase) {
        (RecipeKind::Join, RecipePhase::Started) => {
            if obs.peer_keys_present {
                AutoAction::Advance
            } else {
                AutoAction::None
            }
        }
        (RecipeKind::Join, RecipePhase::KeysReady) => {
            if obs.parent_ds_covers_cds {
                AutoAction::Advance
            } else {
                AutoAction::None
            }
        }
        (RecipeKind::Join, RecipePhase::DsAcked) => {
            if recipe.soak_until.is_some_and(|t| now >= t) {
                AutoAction::Advance
            } else {
                AutoAction::None
            }
        }
        (RecipeKind::Join, RecipePhase::NsMerged) => AutoAction::Advance,
        (RecipeKind::Join, RecipePhase::CsyncPublished) => {
            if obs.parent_ns_matches_child {
                AutoAction::Advance
            } else {
                AutoAction::None
            }
        }
        (RecipeKind::Leave, RecipePhase::Started | RecipePhase::NsMerged) => AutoAction::Advance,
        (RecipeKind::Leave, RecipePhase::CsyncPublished) => {
            if obs.parent_ns_matches_child {
                AutoAction::Advance
            } else {
                AutoAction::None
            }
        }
        (RecipeKind::Leave, RecipePhase::ParentNsAcked) => {
            if recipe.soak_until.is_some_and(|t| now >= t) {
                AutoAction::Advance
            } else {
                AutoAction::None
            }
        }
        (RecipeKind::Leave, RecipePhase::KeysDropped) => {
            if obs.parent_ds_missing_removed_seps {
                AutoAction::Advance
            } else {
                AutoAction::None
            }
        }
        _ => {
            let _ = waits;
            AutoAction::None
        }
    }
}

/// Soak duration to arm when entering a timed phase.
pub fn soak_secs_for(recipe: &MultiSignerRecipe, obs: &RecipeObservations) -> Option<u64> {
    let waits = WaitTimes::from_obs(obs);
    match (recipe.kind, recipe.phase) {
        (RecipeKind::Join, RecipePhase::DsAcked) => Some(waits.join_soak),
        (RecipeKind::Leave, RecipePhase::ParentNsAcked) => {
            Some(waits.ns_wait.saturating_add(waits.rrsig_wait))
        }
        _ => None,
    }
}

pub fn load_recipe(key_dir: &Path) -> Result<Option<MultiSignerRecipe>> {
    let path = key_dir.join(RECIPE_SIDECAR);
    if !path.exists() {
        return Ok(None);
    }
    let txt = std::fs::read_to_string(&path)?;
    let mut r: MultiSignerRecipe = serde_json::from_str(&txt)?;
    r.refresh_next_action();
    Ok(Some(r))
}

pub fn save_recipe(key_dir: &Path, recipe: Option<&MultiSignerRecipe>) -> Result<()> {
    let path = key_dir.join(RECIPE_SIDECAR);
    match recipe {
        None => {
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
        }
        Some(r) => {
            let txt = serde_json::to_string_pretty(r)?;
            std::fs::write(&path, txt)?;
        }
    }
    Ok(())
}

/// Operator ack token for advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipeAck {
    None,
    Keys,
    Ds,
    ParentNs,
}

impl RecipeAck {
    pub fn parse(s: Option<&str>) -> Result<Self> {
        match s.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::None),
            Some("keys") => Ok(Self::Keys),
            Some("ds") => Ok(Self::Ds),
            Some("parent_ns") | Some("parent-ns") | Some("ns") => Ok(Self::ParentNs),
            Some(other) => bail!("unknown ack {other:?} (want keys|ds|parent_ns)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::peer_ns::{PeerNs, PeerNsOrigin};

    fn sample_ns(provider: &str) -> PeerNs {
        PeerNs {
            name: "ns.example.".into(),
            provider: provider.into(),
            a: vec!["192.0.2.1".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        }
    }

    fn obs_ready() -> RecipeObservations {
        RecipeObservations {
            peer_keys_present: true,
            parent_ds_covers_cds: true,
            parent_ds_missing_removed_seps: true,
            parent_ns_matches_child: true,
            ds_ttl: 10,
            dnskey_ttl: 10,
            ns_ttl: 10,
            data_ttl: 10,
            secondary_publish_secs: 12,
        }
    }

    #[test]
    fn join_phases_and_acks() {
        let mut r = MultiSignerRecipe::start_join("peer-a", vec![sample_ns("peer-a")], 1).unwrap();
        assert_eq!(r.phase, RecipePhase::Started);
        r.phase = RecipePhase::KeysReady;
        r.refresh_next_action();
        assert!(r.next_action.contains("parent DS"));
        assert!(RecipeAck::parse(Some("ds")).unwrap() == RecipeAck::Ds);
        assert!(RecipeAck::parse(Some("parent_ns")).unwrap() == RecipeAck::ParentNs);
        assert!(RecipeAck::parse(Some("nope")).is_err());
    }

    #[test]
    fn leave_rejects_local_provider() {
        assert!(MultiSignerRecipe::start_leave("local", vec![], 1).is_err());
    }

    #[test]
    fn join_rejects_mismatched_provider() {
        assert!(MultiSignerRecipe::start_join("a", vec![sample_ns("b")], 1).is_err());
    }

    #[test]
    fn wait_times_use_draft_max() {
        let w = WaitTimes::from_obs(&obs_ready());
        assert_eq!(w.ds_wait, 10);
        assert_eq!(w.dnskey_wait, 22);
        assert_eq!(w.join_soak, 22);
        assert_eq!(w.ns_wait, 10);
        assert_eq!(w.rrsig_wait, 22);
    }

    #[test]
    fn join_auto_advances_each_observed_step() {
        let mut r =
            MultiSignerRecipe::start_join("peer-a", vec![sample_ns("peer-a")], 100).unwrap();
        let mut obs = obs_ready();
        obs.peer_keys_present = false;
        assert_eq!(decide_auto(&r, &obs, 100, 60), AutoAction::None);
        obs.peer_keys_present = true;
        assert_eq!(decide_auto(&r, &obs, 101, 60), AutoAction::Advance);

        r.phase = RecipePhase::KeysReady;
        obs.parent_ds_covers_cds = false;
        assert_eq!(decide_auto(&r, &obs, 102, 60), AutoAction::None);
        obs.parent_ds_covers_cds = true;
        assert_eq!(decide_auto(&r, &obs, 103, 60), AutoAction::Advance);

        r.phase = RecipePhase::DsAcked;
        r.soak_until = Some(130);
        assert_eq!(decide_auto(&r, &obs, 120, 60), AutoAction::None);
        assert_eq!(decide_auto(&r, &obs, 130, 60), AutoAction::Advance);

        r.phase = RecipePhase::NsMerged;
        r.soak_until = None;
        assert_eq!(decide_auto(&r, &obs, 131, 60), AutoAction::Advance);

        r.phase = RecipePhase::CsyncPublished;
        r.wait_started_at = Some(131);
        obs.parent_ns_matches_child = false;
        assert_eq!(decide_auto(&r, &obs, 132, 60), AutoAction::None);
        obs.parent_ns_matches_child = true;
        assert_eq!(decide_auto(&r, &obs, 133, 60), AutoAction::Advance);
    }

    #[test]
    fn leave_auto_advances_each_observed_step() {
        let mut r = MultiSignerRecipe::start_leave("peer-a", vec![sample_ns("peer-a")], 1).unwrap();
        let mut obs = obs_ready();
        assert_eq!(decide_auto(&r, &obs, 1, 60), AutoAction::Advance);
        r.phase = RecipePhase::NsMerged;
        assert_eq!(decide_auto(&r, &obs, 2, 60), AutoAction::Advance);
        r.phase = RecipePhase::CsyncPublished;
        r.wait_started_at = Some(2);
        obs.parent_ns_matches_child = false;
        assert_eq!(decide_auto(&r, &obs, 3, 60), AutoAction::None);
        obs.parent_ns_matches_child = true;
        assert_eq!(decide_auto(&r, &obs, 4, 60), AutoAction::Advance);
        r.phase = RecipePhase::ParentNsAcked;
        r.soak_until = Some(40);
        assert_eq!(decide_auto(&r, &obs, 20, 60), AutoAction::None);
        assert_eq!(decide_auto(&r, &obs, 40, 60), AutoAction::Advance);
        r.phase = RecipePhase::KeysDropped;
        r.wait_started_at = Some(40);
        obs.parent_ds_missing_removed_seps = false;
        assert_eq!(decide_auto(&r, &obs, 41, 60), AutoAction::None);
        obs.parent_ds_missing_removed_seps = true;
        assert_eq!(decide_auto(&r, &obs, 42, 60), AutoAction::Advance);
    }

    #[test]
    fn parent_wait_timeout_stalls() {
        let mut r = MultiSignerRecipe::start_join("peer-a", vec![sample_ns("peer-a")], 10).unwrap();
        r.phase = RecipePhase::KeysReady;
        r.wait_started_at = Some(10);
        let mut obs = obs_ready();
        obs.parent_ds_covers_cds = false;
        assert_eq!(decide_auto(&r, &obs, 20, 30), AutoAction::None);
        match decide_auto(&r, &obs, 40, 30) {
            AutoAction::Stall(msg) => assert!(msg.contains("step_timeout=30")),
            other => panic!("expected stall, got {other:?}"),
        }
        r.stalled = true;
        r.last_error = Some("keys_ready wait exceeded step_timeout=30s".into());
        r.refresh_next_action();
        assert!(r.next_action.contains("timed out"));
        assert_eq!(decide_auto(&r, &obs, 100, 30), AutoAction::None);
    }

    #[test]
    fn soak_wait_is_not_a_parent_timeout() {
        let mut r = MultiSignerRecipe::start_join("peer-a", vec![sample_ns("peer-a")], 1).unwrap();
        r.phase = RecipePhase::DsAcked;
        r.wait_started_at = Some(1);
        r.soak_until = Some(10_000);
        let obs = obs_ready();
        assert!(!r.in_parent_wait());
        assert_eq!(decide_auto(&r, &obs, 500, 30), AutoAction::None);
    }
}
