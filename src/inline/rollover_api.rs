//! Domain helpers for key rollover (CLI and REST control plane).

use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::rollover::{
    abort_rollover, ack_rollover, advance_rollover, ds_cds_for_keys, hook_payload, load_roll_state,
    project_status, reconcile_rollover, start_rollover, suggest_ds_for_roll, AckKind, HookEvent,
    HookPayload, RolloverMethod, RollState, StartRolloverOpts, TimingPolicy, ZoneKeyStatus,
};
use crate::crypto::settime::{set_key_timing, KeyTimingUpdate};
use crate::crypto::{Algorithm, DnssecKey};
use crate::inline::keys::{
    keyset_sweep_shard, policy_for_roll, reload_keys, update_roll_resign_progress, ApexDnssecPolicy,
    KeysetSweepStats,
};
use crate::inline::state::InlineZone;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub fn list_keys(zone: &str, key_dir: &Path, now: i64) -> Result<ZoneKeyStatus> {
    let keys = load_keys_from_dir(key_dir, zone)?;
    project_status(zone, &keys, now, Some(key_dir))
}

pub fn settime(base: &Path, update: &KeyTimingUpdate) -> Result<DnssecKey> {
    set_key_timing(base, update)
}

pub fn rollover_start(
    zone: &str,
    key_dir: &Path,
    now: i64,
    opts: StartRolloverOpts,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
) -> Result<RollState> {
    let keys = load_keys_from_dir(key_dir, zone)?;
    start_rollover(zone, key_dir, &keys, now, opts, hooks)
}

pub fn rollover_advance(
    key_dir: &Path,
    now: i64,
    resign_percent: u8,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
    jfdi_reason: Option<&str>,
) -> Result<RollState> {
    advance_rollover(key_dir, now, resign_percent, hooks, jfdi_reason)
}

pub fn rollover_ack(
    key_dir: &Path,
    kind: AckKind,
    now: i64,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
) -> Result<RollState> {
    ack_rollover(key_dir, kind, now, hooks)
}

pub fn rollover_abort(
    key_dir: &Path,
    now: i64,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
) -> Result<RollState> {
    abort_rollover(key_dir, now, hooks)
}

pub fn rollover_reconcile(key_dir: &Path, now: i64) -> Result<Option<RollState>> {
    reconcile_rollover(key_dir, now)
}

pub fn rollover_status(key_dir: &Path) -> Result<Option<RollState>> {
    load_roll_state(key_dir)
}

pub fn ds_suggest_payload(key_dir: &Path) -> Result<HookPayload> {
    let state = load_roll_state(key_dir)?.context("no rollover state")?;
    let (infos, ds, cds) = suggest_ds_for_roll(key_dir)?;
    // Also compute remove-side DS from old SEP keys so the parent agent can
    // cross-check both publish and remove hooks against one endpoint.
    let old_keys: Vec<DnssecKey> = state
        .old_key_bases
        .iter()
        .filter_map(|b| crate::crypto::keyfile::load_key_pair(b).ok())
        .collect();
    let new_keys: Vec<DnssecKey> = state
        .new_key_bases
        .iter()
        .filter_map(|b| crate::crypto::keyfile::load_key_pair(b).ok())
        .collect();
    let ds_to_apply: Vec<String> = new_keys
        .iter()
        .filter(|k| k.signer.is_sep())
        .filter_map(|k| {
            crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                .ok()
                .map(|d| d.to_presentation())
        })
        .collect();
    let ds_to_remove: Vec<String> = old_keys
        .iter()
        .filter(|k| k.signer.is_sep() && k.flags & 0x80 == 0)
        .filter_map(|k| {
            crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                .ok()
                .map(|d| d.to_presentation())
        })
        .collect();
    let event = match state.phase.as_str() {
        "wait_parent_ds_remove" | "cds_remove_old" => HookEvent::RolloverParentDsRemoveNeeded,
        _ => HookEvent::RolloverParentDsNeeded,
    };
    let action = match event {
        HookEvent::RolloverParentDsRemoveNeeded => "remove",
        _ => "publish",
    };
    Ok(hook_payload(
        event,
        &state.zone,
        Some(&state),
        &infos,
        &ds,
        &cds,
        None,
        time::OffsetDateTime::now_utc().unix_timestamp(),
        serde_json::json!({
            "action": action,
            "old_key_tags": state.old_key_tags,
            "new_key_tags": state.new_key_tags,
            "ds_to_apply": ds_to_apply,
            "ds_to_remove": ds_to_remove,
        }),
    ))
}

pub fn zone_reload_keys(
    zone: &mut InlineZone,
    key_dir: &Path,
    now: i64,
    base_policy: ApexDnssecPolicy,
) -> Result<ZoneKeyStatus> {
    let policy = policy_for_roll(key_dir, base_policy)?;
    reload_keys(zone, key_dir, now, &policy)
}

pub fn zone_keyset_sweep(
    zone: &mut InlineZone,
    key_dir: &Path,
    cursor: &mut Option<(crate::name::SortKey, u16)>,
    examine_budget: usize,
    resign_limit: usize,
    now: i64,
    bump_serial: bool,
) -> Result<(Option<crate::inline::diff::SignedDiff>, KeysetSweepStats)> {
    let out = keyset_sweep_shard(
        zone,
        cursor,
        examine_budget,
        resign_limit,
        now,
        bump_serial,
    )?;
    let percent = if out.1.examined == 0 {
        100
    } else if out.1.mismatched == 0 && out.1.resigned == 0 {
        100
    } else {
        let done = out.1.resigned as u32;
        let total = (out.1.mismatched + out.1.resigned).max(1) as u32;
        ((done * 100) / total).min(99) as u8
    };
    update_roll_resign_progress(key_dir, percent, now)?;
    Ok(out)
}

pub fn parse_method(s: &str) -> Option<RolloverMethod> {
    RolloverMethod::parse(s)
}

pub fn parse_ack(s: &str) -> Option<AckKind> {
    AckKind::parse(s)
}

pub fn default_timing() -> TimingPolicy {
    TimingPolicy::default()
}

pub fn hooks_test_payload(zone: &str, key_dir: &Path) -> Result<HookPayload> {
    ds_suggest_payload(key_dir).or_else(|_| {
        let keys = load_keys_from_dir(key_dir, zone)?;
        let refs: Vec<&DnssecKey> = keys.iter().collect();
        let (infos, ds, cds) = ds_cds_for_keys(zone, &refs)?;
        Ok(hook_payload(
            HookEvent::RolloverStarted,
            zone,
            None,
            &infos,
            &ds,
            &cds,
            None,
            time::OffsetDateTime::now_utc().unix_timestamp(),
            serde_json::json!({"dry_run": true}),
        ))
    })
}

pub fn generate_key_in_dir(
    zone: &str,
    alg: Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
) -> Result<PathBuf> {
    crate::crypto::keygen::generate_key(zone, alg, sep, bits, out_dir)
}
