//! Start / advance / ack / abort / reconcile rollovers.

use super::hooks::{
    ds_cds_for_keys, hook_payload, AckKind, HookConfig, HookEvent, HookKeyInfo,
};
use super::method::RolloverMethod;
use super::phase::{next_phase, RolloverPhase};
use super::state::{
    clear_roll_state, load_roll_state, save_roll_state, Blocker, RollState,
};
use super::timing::TimingPolicy;
use crate::crypto::keyfile::load_key_pair;
use crate::crypto::keygen::generate_key;
use crate::crypto::settime::{set_key_timing, KeyTimingUpdate};
use crate::crypto::{Algorithm, DnssecKey};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct StartRolloverOpts {
    pub method: Option<RolloverMethod>,
    /// Existing successor key base (without suffix). If absent, a new key is generated.
    pub successor: Option<PathBuf>,
    pub algorithm: Option<Algorithm>,
    pub timing: Option<TimingPolicy>,
    /// For algorithm rolls: generate a complete new CSK (SEP) or KSK+ZSK pair.
    pub algorithm_csk: bool,
}

fn new_roll_id(now: i64) -> String {
    format!("roll-{now}-{:04x}", (now as u32) ^ 0xa5a5)
}

fn key_base(key: &DnssecKey) -> PathBuf {
    key.key_file.with_extension("")
}

fn active_keys<'a>(keys: &'a [DnssecKey], now: i64, sep: Option<bool>) -> Vec<&'a DnssecKey> {
    keys.iter()
        .filter(|k| k.is_active(now))
        .filter(|k| match sep {
            Some(true) => k.signer.is_sep(),
            Some(false) => !k.signer.is_sep(),
            None => true,
        })
        .collect()
}

fn default_method_for_keys(keys: &[DnssecKey], now: i64) -> Result<RolloverMethod> {
    let zsks = active_keys(keys, now, Some(false));
    let ksks = active_keys(keys, now, Some(true));
    if zsks.is_empty() && ksks.len() == 1 {
        // Sole SEP key acts as CSK.
        return Ok(RolloverMethod::Csk);
    }
    if !zsks.is_empty() && ksks.is_empty() {
        bail!("active ZSK(s) present but no KSK; use an explicit method or add a KSK");
    }
    if !zsks.is_empty() {
        return Ok(RolloverMethod::ZskPrePublication);
    }
    if !ksks.is_empty() {
        return Ok(RolloverMethod::KskDoubleDs);
    }
    bail!("no active keys to roll");
}

/// Start a rollover: generate/accept successor, write initial timings, persist state.
pub fn start_rollover(
    zone: &str,
    key_dir: &Path,
    keys: &[DnssecKey],
    now: i64,
    opts: StartRolloverOpts,
    hooks: Option<&HookConfig>,
) -> Result<RollState> {
    if let Some(existing) = load_roll_state(key_dir)? {
        if !existing.phase.is_terminal() {
            bail!(
                "active rollover {} in phase {}; abort or finish it first",
                existing.id,
                existing.phase.as_str()
            );
        }
    }

    let method = opts
        .method
        .map(Ok)
        .unwrap_or_else(|| default_method_for_keys(keys, now))?;
    let timing = opts.timing.unwrap_or_default();
    let intervals = timing.intervals();

    let (old_keys, new_bases, initial_phase) = match method {
        RolloverMethod::ZskPrePublication => {
            let old = active_keys(keys, now, Some(false));
            if old.is_empty() {
                // CSK acting as data signer
                let old = active_keys(keys, now, Some(true));
                if old.is_empty() {
                    bail!("no active ZSK/CSK for pre-publication roll");
                }
            }
            let old = if active_keys(keys, now, Some(false)).is_empty() {
                active_keys(keys, now, Some(true))
            } else {
                active_keys(keys, now, Some(false))
            };
            let alg = opts
                .algorithm
                .unwrap_or(old[0].algorithm);
            let sep = false;
            let base =
                ensure_successor(zone, key_dir, &opts.successor, alg, sep, old.first().copied())?;
            // New: publish now, activate after ipublish. Old: unchanged until activate.
            set_key_timing(
                &base,
                &KeyTimingUpdate::default()
                    .set_publish(now)
                    .set_activate(now + i64::from(intervals.ipublish))
                    .clear_inactive()
                    .clear_delete(),
            )?;
            (old, vec![base], RolloverPhase::Prepublish)
        }
        RolloverMethod::ZskDoubleSignature => {
            let old = active_keys(keys, now, Some(false));
            if old.is_empty() {
                bail!("no active ZSK for double-signature roll");
            }
            let alg = opts.algorithm.unwrap_or(old[0].algorithm);
            let base =
                ensure_successor(
                    zone,
                    key_dir,
                    &opts.successor,
                    alg,
                    false,
                    old.first().copied(),
                )?;
            set_key_timing(
                &base,
                &KeyTimingUpdate::default()
                    .set_publish(now)
                    .set_activate(now)
                    .clear_inactive()
                    .clear_delete(),
            )?;
            (old, vec![base], RolloverPhase::DoubleSign)
        }
        RolloverMethod::KskDoubleDs
        | RolloverMethod::KskDoubleKsk
        | RolloverMethod::KskDoubleRrset => {
            let old = active_keys(keys, now, Some(true));
            if old.is_empty() {
                bail!("no active KSK/CSK for KSK roll");
            }
            let alg = opts.algorithm.unwrap_or(old[0].algorithm);
            let double = matches!(
                method,
                RolloverMethod::KskDoubleKsk | RolloverMethod::KskDoubleRrset
            );
            let base =
                ensure_successor(
                    zone,
                    key_dir,
                    &opts.successor,
                    alg,
                    true,
                    old.first().copied(),
                )?;
            if double {
                set_key_timing(
                    &base,
                    &KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now)
                        .clear_inactive()
                        .clear_delete(),
                )?;
                (old, vec![base], RolloverPhase::DoubleSign)
            } else {
                set_key_timing(
                    &base,
                    &KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now + i64::from(intervals.ipublish))
                        .clear_inactive()
                        .clear_delete(),
                )?;
                (old, vec![base], RolloverPhase::Prepublish)
            }
        }
        RolloverMethod::Csk => {
            let old = active_keys(keys, now, Some(true));
            if old.is_empty() {
                bail!("no active CSK/KSK for CSK roll");
            }
            let alg = opts.algorithm.unwrap_or(old[0].algorithm);
            let base =
                ensure_successor(
                    zone,
                    key_dir,
                    &opts.successor,
                    alg,
                    true,
                    old.first().copied(),
                )?;
            set_key_timing(
                &base,
                &KeyTimingUpdate::default()
                    .set_publish(now)
                    .set_activate(now + i64::from(intervals.ipublish))
                    .clear_inactive()
                    .clear_delete(),
            )?;
            (old, vec![base], RolloverPhase::Prepublish)
        }
        RolloverMethod::Algorithm => {
            // Liberal RFC 6781 §4.1.4 path: publish and activate the new
            // algorithm together. SigningPlan (and RFC 4035 §2.2) require an
            // active signer for every published algorithm; delayed Activate
            // after Publish would leave a published alg with no signer.
            // Conservative "sign then publish" needs unpublished-but-signing
            // keys, which KeyTiming does not model yet.
            let old: Vec<_> = active_keys(keys, now, None);
            if old.is_empty() {
                bail!("no active keys for algorithm roll");
            }
            let alg = opts
                .algorithm
                .context("--algorithm required for algorithm rollover")?;
            if old.iter().any(|k| k.algorithm == alg) {
                bail!(
                    "algorithm roll target {:?} is already present among active keys",
                    alg
                );
            }
            let mut bases = Vec::new();
            if opts.algorithm_csk || active_keys(keys, now, Some(false)).is_empty() {
                let base =
                    ensure_successor(
                        zone,
                        key_dir,
                        &opts.successor,
                        alg,
                        true,
                        old.first().copied(),
                    )?;
                set_key_timing(
                    &base,
                    &KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now)
                        .clear_inactive()
                        .clear_delete(),
                )?;
                bases.push(base);
            } else {
                // Algorithm roll with split KSK/ZSK: HSM mint needs a same-engine
                // peer; use the first old key as template when it is HSM-backed.
                let peer = old.first().copied();
                let ksk = ensure_successor(zone, key_dir, &None, alg, true, peer)?;
                let zsk = ensure_successor(zone, key_dir, &None, alg, false, peer)?;
                for b in [&ksk, &zsk] {
                    set_key_timing(
                        b,
                        &KeyTimingUpdate::default()
                            .set_publish(now)
                            .set_activate(now)
                            .clear_inactive()
                            .clear_delete(),
                    )?;
                }
                bases.push(ksk);
                bases.push(zsk);
            }
            (old, bases, RolloverPhase::DoubleSign)
        }
        RolloverMethod::EmergencyRevoke => {
            // Successor should already exist, be SEP, matching algorithm, and active.
            let base = opts
                .successor
                .clone()
                .context("emergency revoke requires --successor (replacement key)")?;
            let succ = load_key_pair(&base)?;
            if !succ.signer.is_sep() {
                bail!("emergency revoke successor must be a KSK/CSK (SEP)");
            }
            if !succ.is_active(now) {
                bail!("emergency revoke successor must be published and active");
            }
            let succ_base = key_base(&succ);
            let old: Vec<_> = active_keys(keys, now, Some(true))
                .into_iter()
                .filter(|k| key_base(k) != succ_base)
                .collect();
            if old.is_empty() {
                bail!("no active KSK/CSK to revoke (successor excluded)");
            }
            let old_alg = old[0].algorithm;
            if succ.algorithm != old_alg {
                bail!(
                    "successor algorithm {:?} does not match revoked key {:?}",
                    succ.algorithm,
                    old_alg
                );
            }
            (old, vec![base], RolloverPhase::Revoking)
        }
    };

    let new_keys: Vec<DnssecKey> = new_bases
        .iter()
        .map(|b| load_key_pair(b))
        .collect::<Result<_>>()?;

    let eligible = now + i64::from(intervals.ipublish);
    let mut state = RollState {
        id: new_roll_id(now),
        zone: zone.to_owned(),
        method,
        phase: initial_phase,
        phase_since: now,
        old_key_tags: old_keys.iter().map(|k| k.key_tag).collect(),
        new_key_tags: new_keys.iter().map(|k| k.key_tag).collect(),
        old_key_bases: old_keys.iter().map(|k| key_base(k)).collect(),
        new_key_bases: new_bases,
        timing,
        next_eligible_at: Some(eligible),
        blocker: Some(Blocker::Propagation {
            eligible_at: eligible,
        }),
        parent_ds_acked: false,
        parent_ds_remove_acked: false,
        trust_anchor_acked: false,
        resign_percent: 0,
        last_error: None,
        created_at: now,
        updated_at: now,
        cds_delete_all: false,
        jfdi_used: false,
        jfdi_reason: None,
        jfdi_at: None,
        hook_last_error: None,
    };

    if matches!(method, RolloverMethod::EmergencyRevoke) {
        let mut revoked_tags = Vec::with_capacity(state.old_key_bases.len());
        for b in &state.old_key_bases {
            let revoked = crate::crypto::settime::revoke_key(b)?;
            revoked_tags.push(revoked.key_tag);
        }
        state.old_key_tags = revoked_tags;
        // Revoking is local work; advance moves into WaitTrustAnchor.
        state.blocker = None;
        state.next_eligible_at = None;
    }

    save_roll_state(key_dir, &state)?;
    emit_roll_hook(hooks, HookEvent::RolloverStarted, &mut state, &new_keys, now);
    emit_roll_hook(hooks, HookEvent::RolloverPhase, &mut state, &new_keys, now);
    save_roll_state(key_dir, &state)?;
    Ok(state)
}

fn ensure_successor(
    zone: &str,
    key_dir: &Path,
    successor: &Option<PathBuf>,
    alg: Algorithm,
    sep: bool,
    hsm_peer: Option<&DnssecKey>,
) -> Result<PathBuf> {
    if let Some(base) = successor {
        let k = load_key_pair(base)?;
        if k.signer.is_sep() != sep {
            bail!(
                "successor {} has wrong SEP role for this rollover",
                base.display()
            );
        }
        if k.algorithm != alg {
            bail!(
                "successor algorithm {:?} does not match {:?}",
                k.algorithm,
                alg
            );
        }
        return Ok(base.clone());
    }
    // Automatic HSM mint when the peer key is Engine-backed.
    if let Some(peer) = hsm_peer {
        let base = key_base_from(peer);
        if crate::crypto::hsm::EngineFields::read_from_base(&base)?
            .is_some()
        {
            return crate::crypto::hsm::generate_hsm_successor(
                zone, alg, sep, 0, key_dir, &base,
            );
        }
    }
    generate_key(zone, alg, sep, 0, key_dir)
}

fn key_base_from(k: &DnssecKey) -> PathBuf {
    let s = k.private_file.to_string_lossy();
    if let Some(b) = s.strip_suffix(".private") {
        PathBuf::from(b)
    } else {
        k.private_file.clone()
    }
}

fn emit_roll_hook(
    hooks: Option<&HookConfig>,
    event: HookEvent,
    state: &mut RollState,
    keys: &[DnssecKey],
    now: i64,
) {
    let Some(cfg) = hooks else { return };
    let refs: Vec<&DnssecKey> = keys.iter().collect();
    let (infos, ds, cds) =
        ds_cds_for_keys(&state.zone, &refs).unwrap_or_else(|_| (vec![], vec![], vec![]));
    let action = match event {
        HookEvent::RolloverParentDsNeeded => "publish",
        HookEvent::RolloverParentDsRemoveNeeded => "remove",
        _ => "notify",
    };
    let (ds_to_apply, ds_to_remove) = match event {
        HookEvent::RolloverParentDsNeeded => {
            // New SEP DS that should appear at the parent.
            let new_tags: std::collections::BTreeSet<_> =
                state.new_key_tags.iter().copied().collect();
            let apply: Vec<String> = keys
                .iter()
                .filter(|k| k.signer.is_sep() && new_tags.contains(&k.key_tag))
                .filter_map(|k| {
                    crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                        .ok()
                        .map(|d| d.to_presentation())
                })
                .collect();
            (apply, Vec::new())
        }
        HookEvent::RolloverParentDsRemoveNeeded => {
            let old_tags: std::collections::BTreeSet<_> =
                state.old_key_tags.iter().copied().collect();
            let remove: Vec<String> = keys
                .iter()
                .filter(|k| k.signer.is_sep() && old_tags.contains(&k.key_tag))
                .filter_map(|k| {
                    crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                        .ok()
                        .map(|d| d.to_presentation())
                })
                .collect();
            (Vec::new(), remove)
        }
        _ => (Vec::new(), Vec::new()),
    };
    let payload = hook_payload(
        event,
        &state.zone,
        Some(state),
        &infos,
        &ds,
        &cds,
        None,
        now,
        serde_json::json!({
            "action": action,
            "old_key_tags": state.old_key_tags,
            "new_key_tags": state.new_key_tags,
            "ds_to_apply": ds_to_apply,
            "ds_to_remove": ds_to_remove,
            "blocker": state.blocker.as_ref().map(|b| b.as_label()),
            "recommended_action": state.recommended_action(),
            "jfdi_used": state.jfdi_used,
            "jfdi_reason": state.jfdi_reason,
        }),
    );
    let deliveries = super::hooks::dispatch_hooks(cfg, event, &payload);
    if matches!(
        event,
        HookEvent::RolloverParentDsNeeded | HookEvent::RolloverParentDsRemoveNeeded
    ) {
        if let Some(err) = deliveries.iter().find(|d| !d.ok) {
            state.hook_last_error = Some(format!("{}: {}", err.endpoint, err.detail));
        } else if !deliveries.is_empty() {
            state.hook_last_error = None;
        }
    }
}

/// Acknowledge an external gate (parent DS, trust anchor). Does not advance
/// past local work; call [`advance_rollover`] after.
pub fn ack_rollover(
    key_dir: &Path,
    kind: AckKind,
    now: i64,
    hooks: Option<&HookConfig>,
) -> Result<RollState> {
    let mut state = load_roll_state(key_dir)?.context("no rollover state")?;
    if state.phase.is_terminal() {
        bail!("rollover {} already finished", state.id);
    }
    match kind {
        AckKind::ParentDsSeen => {
            if state.phase != RolloverPhase::WaitParentDs {
                bail!(
                    "parent_ds_seen only valid in wait_parent_ds (now {}); use advance --jfdi to force past gates",
                    state.phase.as_str()
                );
            }
            state.parent_ds_acked = true;
            // After parent publishes new DS, wait ids (DprpP + TTLds + …) before
            // treating the gate as clear (RFC 7583).
            let at = now + i64::from(state.timing.intervals().ids);
            state.next_eligible_at = Some(at);
            state.blocker = Some(Blocker::Propagation { eligible_at: at });
        }
        AckKind::ParentDsRemoveSeen => {
            if state.phase != RolloverPhase::WaitParentDsRemove {
                bail!(
                    "parent_ds_remove_seen only valid in wait_parent_ds_remove (now {}); use advance --jfdi to force past gates",
                    state.phase.as_str()
                );
            }
            state.parent_ds_remove_acked = true;
            let at = now + i64::from(state.timing.intervals().ids);
            state.next_eligible_at = Some(at);
            state.blocker = Some(Blocker::Propagation { eligible_at: at });
        }
        AckKind::TrustAnchorSeen => {
            if state.phase != RolloverPhase::WaitTrustAnchor {
                bail!(
                    "trust_anchor_seen only valid in wait_trust_anchor (now {}); use advance --jfdi to force past gates",
                    state.phase.as_str()
                );
            }
            state.trust_anchor_acked = true;
            state.blocker = None;
            state.next_eligible_at = None;
        }
    }
    state.updated_at = now;
    save_roll_state(key_dir, &state)?;
    let keys = load_roll_keys(&state)?;
    emit_roll_hook(hooks, HookEvent::RolloverPhase, &mut state, &keys, now);
    save_roll_state(key_dir, &state)?;
    Ok(state)
}

fn load_roll_keys(state: &RollState) -> Result<Vec<DnssecKey>> {
    let mut out = Vec::new();
    for b in state.old_key_bases.iter().chain(state.new_key_bases.iter()) {
        if let Ok(k) = load_key_pair(b) {
            out.push(k);
        }
    }
    Ok(out)
}

/// Advance one phase when local gates pass. External gates require [`ack_rollover`] first.
///
/// When `jfdi_reason` is `Some`, the **single next** phase transition is forced with
/// no regard for propagation / resign / parent / trust-anchor blockers. The reason
/// must be non-empty; usage is persisted loudly on the roll state.
pub fn advance_rollover(
    key_dir: &Path,
    now: i64,
    resign_percent: u8,
    hooks: Option<&HookConfig>,
    jfdi_reason: Option<&str>,
) -> Result<RollState> {
    let mut state = load_roll_state(key_dir)?.context("no rollover state")?;
    if state.phase.is_terminal() {
        bail!("rollover {} already finished", state.id);
    }
    state.resign_percent = resign_percent;

    let jfdi = match jfdi_reason {
        Some(r) if r.trim().is_empty() => {
            bail!("--jfdi / X-DWG-JFDI requires a non-empty reason")
        }
        Some(r) => Some(r.trim()),
        None => None,
    };

    // Refresh blockers for current phase.
    refresh_blocker(&mut state, now, resign_percent)?;
    if state.blocker.is_some() && jfdi.is_none() {
        state.updated_at = now;
        save_roll_state(key_dir, &state)?;
        let keys = load_roll_keys(&state)?;
        emit_roll_hook(hooks, HookEvent::RolloverBlocked, &mut state, &keys, now);
        if matches!(
            state.blocker,
            Some(Blocker::WaitingParentDs) | Some(Blocker::WaitingParentDsRemove)
        ) {
            let ev = if matches!(state.blocker, Some(Blocker::WaitingParentDs)) {
                HookEvent::RolloverParentDsNeeded
            } else {
                HookEvent::RolloverParentDsRemoveNeeded
            };
            emit_roll_hook(hooks, ev, &mut state, &keys, now);
            save_roll_state(key_dir, &state)?;
        }
        bail!(
            "cannot advance: {}",
            state.blocker.as_ref().unwrap().as_label()
        );
    }

    if let Some(reason) = jfdi {
        let skipped = state
            .blocker
            .as_ref()
            .map(|b| b.as_label())
            .unwrap_or_else(|| "none".into());
        eprintln!(
            "*** JFDI *** rollover {} forcing next phase from {} (skipped gate: {skipped}); reason: {reason}",
            state.id,
            state.phase.as_str()
        );
        state.jfdi_used = true;
        state.jfdi_reason = Some(reason.to_owned());
        state.jfdi_at = Some(now);
        state.last_error = Some(format!("JFDI: skipped gate [{skipped}]: {reason}"));
        state.blocker = None;
        // Parent waits reset acks when entered; if JFDI-ing out of a parent wait,
        // mark the corresponding ack so refresh_blocker stays clear after transition.
        if state.phase == RolloverPhase::WaitParentDs {
            state.parent_ds_acked = true;
        }
        if state.phase == RolloverPhase::WaitParentDsRemove {
            state.parent_ds_remove_acked = true;
        }
        if state.phase == RolloverPhase::WaitTrustAnchor {
            state.trust_anchor_acked = true;
        }
    }

    let Some(next) = next_phase(state.method, state.phase) else {
        bail!("no next phase from {}", state.phase.as_str());
    };

    apply_phase_transition(&mut state, next, now)?;
    state.phase = next;
    state.phase_since = now;
    state.updated_at = now;
    refresh_blocker(&mut state, now, resign_percent)?;
    save_roll_state(key_dir, &state)?;

    let keys = load_roll_keys(&state)?;
    emit_roll_hook(hooks, HookEvent::RolloverPhase, &mut state, &keys, now);
    if state.phase == RolloverPhase::Done {
        emit_roll_hook(hooks, HookEvent::RolloverCompleted, &mut state, &keys, now);
    } else if matches!(
        state.blocker,
        Some(Blocker::WaitingParentDs) | Some(Blocker::WaitingParentDsRemove)
    ) {
        let ev = if matches!(state.blocker, Some(Blocker::WaitingParentDs)) {
            HookEvent::RolloverParentDsNeeded
        } else {
            HookEvent::RolloverParentDsRemoveNeeded
        };
        emit_roll_hook(hooks, ev, &mut state, &keys, now);
    }
    save_roll_state(key_dir, &state)?;
    Ok(state)
}

fn refresh_blocker(state: &mut RollState, now: i64, resign_percent: u8) -> Result<()> {
    state.resign_percent = resign_percent;
    match state.phase {
        RolloverPhase::Prepublish | RolloverPhase::DoubleSign | RolloverPhase::ActivateNew => {
            if let Some(at) = state.next_eligible_at {
                if now < at {
                    state.blocker = Some(Blocker::Propagation { eligible_at: at });
                    return Ok(());
                }
            }
            // After activation, ZSK/CSK may need resign before retire.
            if matches!(
                state.phase,
                RolloverPhase::ActivateNew | RolloverPhase::DoubleSign
            ) && matches!(
                state.method,
                RolloverMethod::ZskPrePublication
                    | RolloverMethod::ZskDoubleSignature
                    | RolloverMethod::Csk
                    | RolloverMethod::Algorithm
            ) && resign_percent < 100
            {
                state.blocker = Some(Blocker::Resign {
                    percent: resign_percent,
                });
                return Ok(());
            }
            state.blocker = None;
        }
        RolloverPhase::WaitRrsigDrain => {
            if let Some(at) = state.next_eligible_at {
                if now < at {
                    state.blocker = Some(Blocker::Propagation { eligible_at: at });
                    return Ok(());
                }
            }
            if resign_percent < 100 {
                state.blocker = Some(Blocker::Resign {
                    percent: resign_percent,
                });
            } else {
                state.blocker = None;
            }
        }
        RolloverPhase::WaitParentDs => {
            if !state.parent_ds_acked {
                state.blocker = Some(Blocker::WaitingParentDs);
            } else if let Some(at) = state.next_eligible_at {
                if now < at {
                    state.blocker = Some(Blocker::Propagation { eligible_at: at });
                } else {
                    state.blocker = None;
                }
            } else {
                state.blocker = None;
            }
        }
        RolloverPhase::WaitParentDsRemove => {
            if !state.parent_ds_remove_acked {
                state.blocker = Some(Blocker::WaitingParentDsRemove);
            } else if let Some(at) = state.next_eligible_at {
                if now < at {
                    state.blocker = Some(Blocker::Propagation { eligible_at: at });
                } else {
                    state.blocker = None;
                }
            } else {
                state.blocker = None;
            }
        }
        RolloverPhase::WaitTrustAnchor => {
            state.blocker = if state.trust_anchor_acked {
                None
            } else {
                Some(Blocker::WaitingTrustAnchor)
            };
        }
        RolloverPhase::CdsPublish | RolloverPhase::CdsRemoveOld => {
            // Local CDS update is immediate; next advance enters wait_*.
            state.blocker = None;
        }
        RolloverPhase::RetireOld | RolloverPhase::RemoveOld | RolloverPhase::Revoking => {
            state.blocker = None;
        }
        _ => {}
    }
    Ok(())
}

fn apply_phase_transition(state: &mut RollState, next: RolloverPhase, now: i64) -> Result<()> {
    let intervals = state.timing.intervals();
    match next {
        RolloverPhase::ActivateNew => {
            // Ensure new keys are active; schedule old inactive after drain for pre-pub.
            for b in &state.new_key_bases {
                set_key_timing(
                    b,
                    &KeyTimingUpdate::default()
                        .set_publish(now.min(
                            load_key_pair(b)?.publish.unwrap_or(now),
                        ))
                        .set_activate(now),
                )?;
            }
            if matches!(
                state.method,
                RolloverMethod::ZskPrePublication | RolloverMethod::Csk
            ) {
                // Old stops signing now; delete later after iretire.
                for b in &state.old_key_bases {
                    set_key_timing(b, &KeyTimingUpdate::default().set_inactive(now))?;
                }
                state.next_eligible_at = Some(now + i64::from(intervals.iretire));
            } else {
                state.next_eligible_at = Some(now + i64::from(intervals.ipublish));
            }
        }
        RolloverPhase::WaitRrsigDrain => {
            state.next_eligible_at = Some(
                state
                    .next_eligible_at
                    .unwrap_or(now + i64::from(intervals.iretire)),
            );
        }
        RolloverPhase::RetireOld => {
            if matches!(state.method, RolloverMethod::Algorithm) {
                // Old algorithm must leave the apex DNSKEY RRset in the same
                // step it stops signing; otherwise SigningPlan rejects a
                // published algorithm with no active signer.
                for b in &state.old_key_bases {
                    set_key_timing(
                        b,
                        &KeyTimingUpdate::default()
                            .set_inactive(now)
                            .set_delete(now),
                    )?;
                }
            } else {
                for b in &state.old_key_bases {
                    set_key_timing(b, &KeyTimingUpdate::default().set_inactive(now))?;
                }
            }
            state.next_eligible_at = Some(now + i64::from(state.timing.retire_safety));
        }
        RolloverPhase::RemoveOld => {
            for b in &state.old_key_bases {
                set_key_timing(
                    b,
                    &KeyTimingUpdate::default()
                        .set_inactive(load_key_pair(b)?.inactive.unwrap_or(now))
                        .set_delete(now),
                )?;
                // Best-effort: destroy HSM objects when configured (default on).
                if let Err(e) = crate::crypto::hsm::destroy_engine_key(b) {
                    eprintln!(
                        "warning: HSM destroy for {}: {e:#}",
                        b.display()
                    );
                }
            }
            state.next_eligible_at = None;
        }
        RolloverPhase::CdsPublish | RolloverPhase::CdsRemoveOld => {
            // Apex CDS sync is the caller's job (inline keys / control plane).
            state.next_eligible_at = None;
        }
        RolloverPhase::WaitParentDs => {
            state.parent_ds_acked = false;
            state.blocker = Some(Blocker::WaitingParentDs);
            state.next_eligible_at = None;
        }
        RolloverPhase::WaitParentDsRemove => {
            state.parent_ds_remove_acked = false;
            state.blocker = Some(Blocker::WaitingParentDsRemove);
            state.next_eligible_at = None;
        }
        RolloverPhase::WaitTrustAnchor => {
            state.trust_anchor_acked = false;
            state.blocker = Some(Blocker::WaitingTrustAnchor);
            state.next_eligible_at = None;
        }
        RolloverPhase::DoubleSign => {
            for b in &state.new_key_bases {
                set_key_timing(
                    b,
                    &KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now),
                )?;
            }
            state.next_eligible_at = Some(now + i64::from(intervals.ipublish));
        }
        RolloverPhase::Done => {
            state.blocker = None;
            state.next_eligible_at = None;
        }
        _ => {}
    }
    Ok(())
}

pub fn abort_rollover(
    key_dir: &Path,
    now: i64,
    hooks: Option<&HookConfig>,
) -> Result<RollState> {
    let mut state = load_roll_state(key_dir)?.context("no rollover state")?;
    state.phase = RolloverPhase::Aborted;
    state.phase_since = now;
    state.updated_at = now;
    state.blocker = None;
    save_roll_state(key_dir, &state)?;
    let keys = load_roll_keys(&state)?;
    emit_roll_hook(hooks, HookEvent::RolloverAborted, &mut state, &keys, now);
    save_roll_state(key_dir, &state)?;
    Ok(state)
}

/// Clear diverged flag by rebuilding schedule from current key timings, or
/// drop finished state.
pub fn reconcile_rollover(key_dir: &Path, now: i64) -> Result<Option<RollState>> {
    let Some(mut state) = load_roll_state(key_dir)? else {
        return Ok(None);
    };
    if state.phase.is_terminal() {
        clear_roll_state(key_dir)?;
        return Ok(None);
    }
    if matches!(state.blocker, Some(Blocker::Diverged { .. })) {
        state.blocker = None;
        state.phase = RolloverPhase::Diverged;
        // Operator must abort or manually set phase; mark updated.
        state.updated_at = now;
        state.last_error = Some(
            "reconcile cleared diverge marker; set timings and advance carefully".into(),
        );
        save_roll_state(key_dir, &state)?;
    }
    Ok(Some(state))
}

/// Helper for control plane: suggest DS/CDS lines for new keys in the active roll.
pub fn suggest_ds_for_roll(key_dir: &Path) -> Result<(Vec<HookKeyInfo>, Vec<String>, Vec<String>)> {
    let state = load_roll_state(key_dir)?.context("no rollover state")?;
    let keys: Vec<DnssecKey> = state
        .new_key_bases
        .iter()
        .map(|b| load_key_pair(b))
        .collect::<Result<_>>()?;
    let refs: Vec<&DnssecKey> = keys.iter().collect();
    ds_cds_for_keys(&state.zone, &refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keyfile::{load_key_pair, load_keys_from_dir};
    use crate::crypto::keygen::generate_key;
    use crate::crypto::Algorithm;
    use tempfile::tempdir;

    fn activate_all(dir: &Path, zone: &str, now: i64) {
        for k in load_keys_from_dir(dir, zone).unwrap() {
            let base = k.key_file.with_extension("");
            set_key_timing(
                &base,
                &KeyTimingUpdate::default()
                    .set_publish(now - 3600)
                    .set_activate(now - 3600)
                    .clear_inactive()
                    .clear_delete(),
            )
            .unwrap();
        }
    }

    #[test]
    fn zsk_prepublish_blocks_then_advances_with_time() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = TimingPolicy {
            ttl_dnskey: 10,
            propagation_delay: 10,
            publish_safety: 10,
            signature_validity: 100,
            retire_safety: 10,
            ttl_ds: 10,
            parent_registration_delay: 0,
        };
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(timing),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.phase, RolloverPhase::Prepublish);
        assert!(advance_rollover(dir.path(), now, 100, None, None).is_err());
        let later = now + 10 + 10 + 10;
        let state = advance_rollover(dir.path(), later, 100, None, None).unwrap();
        assert_eq!(state.phase, RolloverPhase::ActivateNew);
    }

    #[test]
    fn ksk_waits_for_parent_ack() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = TimingPolicy {
            ttl_dnskey: 1,
            propagation_delay: 1,
            publish_safety: 1,
            signature_validity: 10,
            retire_safety: 1,
            ttl_ds: 1,
            parent_registration_delay: 0,
        };
        start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::KskDoubleDs),
                timing: Some(timing),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let t = now + 3;
        // prepublish -> cds_publish
        let s = advance_rollover(dir.path(), t, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::CdsPublish);
        let s = advance_rollover(dir.path(), t, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::WaitParentDs);
        assert!(advance_rollover(dir.path(), t, 100, None, None).is_err());
        ack_rollover(dir.path(), AckKind::ParentDsSeen, t, None).unwrap();
        // ids = DprpP(1) + TTLds(1) + registration(0) + publish_safety(1) = 3
        assert!(
            advance_rollover(dir.path(), t, 100, None, None).is_err(),
            "must wait ids after parent ack"
        );
        let s = advance_rollover(dir.path(), t + 3, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::ActivateNew);
    }

    #[test]
    fn emergency_revoke_trust_anchor_ack() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        let old = generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        let succ = generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::EmergencyRevoke),
                successor: Some(succ.clone()),
                timing: Some(TimingPolicy {
                    ttl_dnskey: 1,
                    propagation_delay: 1,
                    publish_safety: 1,
                    signature_validity: 10,
                    retire_safety: 1,
                    ttl_ds: 1,
                    parent_registration_delay: 0,
                }),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.phase, RolloverPhase::Revoking);
        // Old key must reload with REVOKE bit.
        let revoked = load_key_pair(&old).unwrap();
        assert_eq!(revoked.flags & 0x80, 0x80);
        assert_eq!(state.old_key_tags, vec![revoked.key_tag]);
        assert!(load_keys_from_dir(dir.path(), zone).is_ok());

        let s = advance_rollover(dir.path(), now, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::WaitTrustAnchor);
        assert!(advance_rollover(dir.path(), now, 100, None, None).is_err());
        ack_rollover(dir.path(), AckKind::TrustAnchorSeen, now, None).unwrap();
        let s = advance_rollover(dir.path(), now, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::RemoveOld);
    }

    #[test]
    fn algorithm_start_double_signs_immediately() {
        use crate::sign::rrsig::SigningPlan;

        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = TimingPolicy {
            ttl_dnskey: 1,
            propagation_delay: 1,
            publish_safety: 1,
            signature_validity: 10,
            retire_safety: 1,
            ttl_ds: 1,
            parent_registration_delay: 0,
        };
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::Algorithm),
                algorithm: Some(Algorithm::Ecdsap256sha256),
                timing: Some(timing),
                algorithm_csk: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.phase, RolloverPhase::DoubleSign);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        assert!(
            SigningPlan::new(&keys, zone, now, now as u32 - 60, now as u32 + 3600, 0).is_ok(),
            "published algorithms must all have active signers at start"
        );
        let new = load_key_pair(&state.new_key_bases[0]).unwrap();
        assert!(new.is_published(now));
        assert!(new.is_active(now));
        assert_eq!(new.algorithm, Algorithm::Ecdsap256sha256);

        // Drive to retire_old and confirm old alg is unpublished with inactive.
        let t = now + 3;
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // cds_publish
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // wait_parent_ds
        ack_rollover(dir.path(), AckKind::ParentDsSeen, t, None).unwrap();
        let t2 = t + 3;
        advance_rollover(dir.path(), t2, 100, None, None).unwrap(); // wait_rrsig_drain
        advance_rollover(dir.path(), t2, 100, None, None).unwrap(); // cds_remove_old
        advance_rollover(dir.path(), t2, 100, None, None).unwrap(); // wait_parent_ds_remove
        ack_rollover(dir.path(), AckKind::ParentDsRemoveSeen, t2, None).unwrap();
        let t3 = t2 + 3;
        let s = advance_rollover(dir.path(), t3, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::RetireOld);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        assert!(
            SigningPlan::new(&keys, zone, t3, t3 as u32 - 60, t3 as u32 + 3600, 0).is_ok(),
            "retire_old must unpublish old algorithm with inactivation"
        );
        let old = load_key_pair(&s.old_key_bases[0]).unwrap();
        assert!(!old.is_published(t3));
        assert!(!old.is_active(t3));
    }

    #[test]
    fn jfdi_forces_past_parent_wait() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = TimingPolicy {
            ttl_dnskey: 1,
            propagation_delay: 1,
            publish_safety: 1,
            signature_validity: 10,
            retire_safety: 1,
            ttl_ds: 1,
            parent_registration_delay: 0,
        };
        start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::KskDoubleDs),
                timing: Some(timing),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let t = now + 3;
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // cds_publish
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // wait_parent_ds
        let s = advance_rollover(dir.path(), t, 100, None, Some("lab break-glass")).unwrap();
        assert_eq!(s.phase, RolloverPhase::ActivateNew);
        assert!(s.jfdi_used);
        assert_eq!(s.jfdi_reason.as_deref(), Some("lab break-glass"));
    }
}
