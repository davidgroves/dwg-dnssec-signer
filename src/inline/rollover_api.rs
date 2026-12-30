//! Domain helpers for key rollover (CLI and REST control plane).

use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::rollover::{
    abort_rollover, ack_rollover, advance_rollover, clear_strategy_override, ds_cds_for_keys,
    due_scheduled_roll, effective_strategy, hook_payload, load_roll_state, load_schedule_state,
    load_strategy_override, project_status_with_thresholds, reconcile_rollover, rollback_rollover,
    safe_abort_rollover, save_schedule_state, save_strategy_override, start_rollover,
    suggest_ds_for_roll, trim_roll_history, AckKind, HookEvent, HookPayload, RollState,
    RolloverMethod, RolloverStrategy, RolloverStrategyPatch, ScheduledRollKind, StartRolloverOpts,
    StrategyOverride, TimingPolicy, ZoneKeyStatus,
};
use crate::crypto::settime::{set_key_timing, KeyTimingUpdate};
use crate::crypto::{Algorithm, DnssecKey};
use crate::inline::diff::SignedDiff;
use crate::inline::keys::{
    keyset_sweep_shard, policy_for_roll, reload_keys, update_roll_resign_progress,
    ApexDnssecPolicy, KeysetSweepStats,
};
use crate::inline::observe::WideEvent;
use crate::inline::state::InlineZone;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub fn list_keys(zone: &str, key_dir: &Path, now: i64) -> Result<ZoneKeyStatus> {
    list_keys_with_strategy(zone, key_dir, now, None)
}

pub fn list_keys_with_strategy(
    zone: &str,
    key_dir: &Path,
    now: i64,
    strategy: Option<&RolloverStrategy>,
) -> Result<ZoneKeyStatus> {
    let keys = load_keys_from_dir(key_dir, zone)?;
    let (min_zsk, min_ksk) = strategy
        .map(|s| (s.min_spare_zsk, s.min_spare_ksk))
        .unwrap_or((0, 0));
    project_status_with_thresholds(zone, &keys, now, Some(key_dir), min_zsk, min_ksk)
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

pub fn rollover_rollback(
    key_dir: &Path,
    now: i64,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
    jfdi_reason: Option<&str>,
) -> Result<RollState> {
    rollback_rollover(key_dir, now, hooks, jfdi_reason)
}

pub fn rollover_safe_abort(
    key_dir: &Path,
    now: i64,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
) -> Result<RollState> {
    safe_abort_rollover(key_dir, now, hooks)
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
            "blocker": state.blocker.as_ref().map(|b| b.as_label()),
        }),
    ))
}

pub fn zone_reload_keys(
    zone: &mut InlineZone,
    key_dir: &Path,
    now: i64,
    base_policy: ApexDnssecPolicy,
    serial_policy: crate::serial::SerialPolicy,
) -> Result<(ZoneKeyStatus, Option<crate::inline::diff::SignedDiff>)> {
    let policy = policy_for_roll(key_dir, base_policy)?;
    reload_keys(zone, key_dir, now, &policy, serial_policy)
}

pub fn zone_keyset_sweep(
    zone: &mut InlineZone,
    key_dir: &Path,
    policy: &crate::inline::resign::ResignPolicy,
    cursor: &mut Option<(crate::name::SortKey, u16)>,
    examine_budget: usize,
    resign_limit: usize,
    now: i64,
    bump_serial: bool,
    serial_policy: crate::serial::SerialPolicy,
) -> Result<(Option<crate::inline::diff::SignedDiff>, KeysetSweepStats)> {
    let out = keyset_sweep_shard(
        zone,
        policy,
        cursor,
        examine_budget,
        resign_limit,
        now,
        bump_serial,
        serial_policy,
    )?;
    let percent = if out.1.examined == 0 || (out.1.mismatched == 0 && out.1.resigned == 0) {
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

/// Mint a key into `key_dir` (disk or HSM) and return the key base path.
pub fn mint_zone_key(
    zone: &str,
    key_dir: &Path,
    alg: Algorithm,
    role: &str,
    bits: u32,
    engine: Option<&str>,
    hsm_server: Option<&str>,
) -> Result<PathBuf> {
    mint_zone_key_spare(zone, key_dir, alg, role, bits, engine, hsm_server, false)
}

/// Mint a key into `key_dir`, optionally as a spare (`Spare: yes`).
pub fn mint_zone_key_spare(
    zone: &str,
    key_dir: &Path,
    alg: Algorithm,
    role: &str,
    bits: u32,
    engine: Option<&str>,
    hsm_server: Option<&str>,
    spare: bool,
) -> Result<PathBuf> {
    let sep = matches!(role, "ksk" | "csk");
    std::fs::create_dir_all(key_dir).with_context(|| format!("creating {}", key_dir.display()))?;
    if let Some(engine) = engine {
        if engine == "disk" {
            return crate::crypto::keygen::generate_key_spare(zone, alg, sep, bits, key_dir, spare);
        }
        let server = hsm_server.context("hsm_server required for pkcs11|kmip|tpm")?;
        crate::crypto::hsm::generate_hsm_key_spare(
            zone, alg, sep, bits, key_dir, engine, server, spare,
        )
    } else {
        crate::crypto::keygen::generate_key_spare(zone, alg, sep, bits, key_dir, spare)
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct StrategyView {
    pub configured: RolloverStrategy,
    pub effective: RolloverStrategy,
    pub overridden: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub override_meta: Option<StrategyOverrideMeta>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct StrategyOverrideMeta {
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_by: Option<String>,
    pub set_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_preset_at_set: Option<String>,
}

pub fn strategy_view(configured: &RolloverStrategy, key_dir: &Path) -> Result<StrategyView> {
    let (effective, ov) = effective_strategy(configured, key_dir)?;
    Ok(StrategyView {
        configured: configured.clone(),
        effective,
        overridden: ov.is_some(),
        override_meta: ov.map(|o| StrategyOverrideMeta {
            reason: o.reason,
            set_by: o.set_by,
            set_at: o.set_at,
            base_preset_at_set: o.base_preset_at_set,
        }),
    })
}

pub fn strategy_set_override(
    configured: &RolloverStrategy,
    key_dir: &Path,
    patch: &RolloverStrategyPatch,
    reason: &str,
    set_by: Option<&str>,
    now: i64,
) -> Result<StrategyView> {
    if reason.trim().is_empty() {
        bail!("strategy override requires a non-empty reason");
    }
    patch.validate_methods()?;
    let mut strategy = if let Some(ref p) = patch.preset {
        RolloverStrategy::from_preset(p)?
    } else {
        configured.clone()
    };
    // Apply remaining fields even when preset was set.
    let mut rest = patch.clone();
    if patch.preset.is_some() {
        rest.preset = None;
    }
    strategy.merge_patch(&rest);
    if patch.preset.is_some() {
        strategy.preset = patch.preset.clone();
    }
    let o = StrategyOverride {
        strategy,
        reason: reason.trim().to_owned(),
        set_by: set_by.map(|s| s.to_owned()),
        set_at: now,
        base_preset_at_set: configured.preset.clone(),
    };
    save_strategy_override(key_dir, &o)?;
    strategy_view(configured, key_dir)
}

pub fn strategy_clear_override(
    configured: &RolloverStrategy,
    key_dir: &Path,
) -> Result<StrategyView> {
    clear_strategy_override(key_dir)?;
    strategy_view(configured, key_dir)
}

/// Run strategy-driven auto-advance and/or scheduled start for one zone.
/// Returns the key-reload diff when apex DNSSEC records changed.
///
/// Callers must publish that diff. Marking the zone dirty without the RR
/// changes lets periodic durable publish copy new apex RDATA while leaving
/// the previous RRSIGs in place.
///
/// When `candidate_pending` is true, auto-advance is skipped so a parked
/// propose/commit candidate is not raced by the strategy tick.
pub fn zone_strategy_tick(
    zone: &mut InlineZone,
    key_dir: &Path,
    configured: &RolloverStrategy,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
    now: i64,
    candidate_pending: bool,
    dnskey_evidence: Option<&crate::inline::dnskey_evidence::DnskeyEvidenceConfig>,
    dnskey_tsig: Option<&crate::inline::tsig::TsigKey>,
) -> Result<Option<SignedDiff>> {
    if key_dir.as_os_str().is_empty() {
        return Ok(None);
    }
    let strategy = effective_strategy(configured, key_dir)?.0;
    // Keep finished-roll history bounded (lab_fast demos roll often).
    let _ = trim_roll_history(key_dir, strategy.history_max);
    let mut reload_diff = None;

    if let Some(roll) = load_roll_state(key_dir)? {
        if !roll.phase.is_terminal() {
            if candidate_pending {
                // Operator must commit/discard before auto-advance resumes.
            } else if strategy.may_auto_advance(&roll, now) {
                let dnskey_ok = match dnskey_evidence {
                    Some(cfg) if cfg.require_dnskey_evidence => {
                        crate::inline::dnskey_evidence::require_for_advance(
                            cfg,
                            zone.cfg.apex.as_str(),
                            roll.phase.as_str(),
                            &roll.new_key_tags,
                            dnskey_tsig,
                        )
                        .is_ok()
                    }
                    _ => true,
                };
                if !dnskey_ok {
                    // Timer clear but successor DNSKEY not yet observed.
                    // Still reload so a newly minted successor can publish;
                    // returning first deadlocks double-sign on the live check.
                    let mut policy = apex_policy_from_strategy(&strategy);
                    policy.cds_digests = zone.cfg.cds_digests.clone();
                    if let Ok((_, Some(diff))) = zone_reload_keys(
                        zone,
                        key_dir,
                        now,
                        policy,
                        crate::serial::SerialPolicy::Increment,
                    ) {
                        reload_diff = Some(diff);
                    }
                    return Ok(reload_diff);
                }
                match advance_rollover(
                    key_dir,
                    now,
                    roll.resign_percent.max(strategy.resign_percent),
                    hooks,
                    None,
                ) {
                    Ok(new_state) => {
                        let mut ev = WideEvent::new("rollover.auto_advance");
                        ev.set_str("zone", zone.cfg.apex.as_str());
                        ev.set_str("phase", new_state.phase.as_str());
                        ev.set_str("roll_id", new_state.id.as_str());
                        ev.finish();
                        // Go-insecure strip is applied by the ZoneRuntime caller
                        // (serve tick / control); here only reload keys when still signing.
                        if !new_state.method.is_go_insecure()
                            || new_state.phase != crate::crypto::rollover::RolloverPhase::RemoveOld
                        {
                            let mut policy = apex_policy_from_strategy(&strategy);
                            policy.cds_digests = zone.cfg.cds_digests.clone();
                            let (_, diff) = zone_reload_keys(
                                zone,
                                key_dir,
                                now,
                                policy,
                                crate::serial::SerialPolicy::Increment,
                            )?;
                            reload_diff = diff;
                        }
                    }
                    Err(e) => {
                        let mut ev = WideEvent::new("rollover.auto_advance_failed");
                        ev.set_str("zone", zone.cfg.apex.as_str());
                        ev.set_str("detail", e.to_string());
                        ev.finish();
                    }
                }
            } else if strategy.auto_advance {
                // Parent waits skip auto-advance so acks are never forged. Re-fire
                // the hook so a parent-agent that timed out or restarted can finish.
                let _ = crate::crypto::rollover::nudge_waiting_parent_hooks(
                    key_dir,
                    now,
                    roll.resign_percent.max(strategy.resign_percent),
                    hooks,
                );
                // Re-apply CDS overlay: a restart or a reload that missed live
                // state can republish a withdrawn SEP and pin the parent wait.
                let mut policy = apex_policy_from_strategy(&strategy);
                policy.cds_digests = zone.cfg.cds_digests.clone();
                if let Ok((_, Some(diff))) = zone_reload_keys(
                    zone,
                    key_dir,
                    now,
                    policy,
                    crate::serial::SerialPolicy::Increment,
                ) {
                    reload_diff = Some(diff);
                }
            }
            return Ok(reload_diff);
        }
    }

    // Idle: maybe schedule a new roll.
    if let Some(kind) = due_scheduled_roll(&strategy, &load_schedule_state(key_dir)?, now) {
        let method = match kind {
            ScheduledRollKind::Zsk => strategy
                .method_zsk
                .unwrap_or(RolloverMethod::ZskPrePublication),
            ScheduledRollKind::Ksk => strategy.method_ksk.unwrap_or(RolloverMethod::KskDoubleDs),
        };
        let opts = StartRolloverOpts {
            method: Some(method),
            successor: None,
            algorithm: None,
            timing: strategy.timing.clone(),
            algorithm_csk: false,
            purge_deleted_keys: Some(strategy.purge_deleted_keys),
            history_max: Some(strategy.history_max),
            mint_policy: strategy.mint_policy,
            ..Default::default()
        };
        match rollover_start(&zone.cfg.apex, key_dir, now, opts, hooks) {
            Ok(state) => {
                let mut sched = load_schedule_state(key_dir)?;
                match kind {
                    ScheduledRollKind::Zsk => {
                        sched.last_zsk_start = Some(now);
                        sched.zsk_since_ksk = sched.zsk_since_ksk.saturating_add(1);
                    }
                    ScheduledRollKind::Ksk => {
                        sched.last_ksk_start = Some(now);
                        sched.zsk_since_ksk = 0;
                    }
                }
                let _ = save_schedule_state(key_dir, &sched);
                let mut ev = WideEvent::new("rollover.scheduled_start");
                ev.set_str("zone", zone.cfg.apex.as_str());
                ev.set_str("method", state.method.as_str());
                ev.set_str(
                    "kind",
                    match kind {
                        ScheduledRollKind::Zsk => "zsk",
                        ScheduledRollKind::Ksk => "ksk",
                    },
                );
                ev.finish();
                let mut policy = apex_policy_from_strategy(&strategy);
                policy.cds_digests = zone.cfg.cds_digests.clone();
                let (_, diff) = zone_reload_keys(
                    zone,
                    key_dir,
                    now,
                    policy,
                    crate::serial::SerialPolicy::Increment,
                )?;
                reload_diff = diff;
            }
            Err(e) => {
                let mut ev = WideEvent::new("rollover.scheduled_start_failed");
                ev.set_str("zone", zone.cfg.apex.as_str());
                ev.set_str("detail", e.to_string());
                ev.finish();
            }
        }
    }
    // Refresh spare inventory gauges (and under-stock alert) after each tick.
    refresh_spare_metrics(&zone.cfg.apex, &zone.keys, &strategy);
    Ok(reload_diff)
}

fn refresh_spare_metrics(apex: &str, keys: &[DnssecKey], strategy: &RolloverStrategy) {
    let (zsk, ksk) = crate::crypto::keyfile::count_spares(keys);
    let under = (strategy.min_spare_zsk > 0 && zsk < strategy.min_spare_zsk)
        || (strategy.min_spare_ksk > 0 && ksk < strategy.min_spare_ksk);
    if let Some(m) = crate::inline::observe::metrics() {
        m.set_spare_keys(apex, zsk, ksk, under);
    }
}

pub fn load_override_for_status(key_dir: &Path) -> Result<Option<StrategyOverride>> {
    load_strategy_override(key_dir)
}

/// Apex DNSKEY/CDS TTL from strategy timing (`ttl_dnskey`), else 3600.
pub fn apex_policy_from_strategy(strategy: &RolloverStrategy) -> ApexDnssecPolicy {
    ApexDnssecPolicy {
        dnskey_ttl: strategy
            .timing
            .as_ref()
            .map(|t| t.ttl_dnskey)
            .unwrap_or(3600),
        ..ApexDnssecPolicy::default()
    }
}
