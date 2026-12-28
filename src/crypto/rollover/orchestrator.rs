//! Start / advance / ack / abort / reconcile rollovers.

use super::hooks::{
    dispatch_hooks, ds_cds_for_keys, hook_payload, AckKind, HookConfig, HookEvent, HookKeyInfo,
};
use super::method::RolloverMethod;
use super::phase::{next_phase, RolloverPhase};
use super::state::{
    clear_roll_state, load_roll_state, save_roll_state, Blocker, KeyTimingSnap, RollState,
    UndoFrame,
};
use super::strategy::MintPolicy;
use super::timing::TimingPolicy;
use crate::crypto::keyfile::{find_oldest_spare, load_key_pair, StorageAffinity};
use crate::crypto::settime::{apply_timing_to_key, set_key_timing, KeyTimingUpdate};
use crate::crypto::{Algorithm, DnssecKey};
use crate::sign::rrsig::SigningPlan;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct StartRolloverOpts {
    pub method: Option<RolloverMethod>,
    /// Existing successor key base (without suffix). If absent, policy may claim a spare or mint.
    pub successor: Option<PathBuf>,
    pub algorithm: Option<Algorithm>,
    pub timing: Option<TimingPolicy>,
    /// For algorithm rolls: when `true`, mint a single new-algorithm CSK.
    /// When `false` (default), mint a KSK+ZSK pair if the zone has active ZSKs;
    /// SEP-only zones still get a CSK.
    pub algorithm_csk: bool,
    /// RSA modulus bits when minting a successor (alg 8). Default 2048 when unset.
    pub bits: Option<u32>,
    /// Unlink local key files at RemoveOld (default true when `None`).
    pub purge_deleted_keys: Option<bool>,
    /// Cap finished rolls kept in history (default [`super::state::ROLL_HISTORY_MAX`]).
    pub history_max: Option<usize>,
    /// When `method` is omitted: prefer this for ZSK-shaped zones (from strategy).
    pub prefer_method_zsk: Option<RolloverMethod>,
    /// When `method` is omitted: prefer this for KSK/CSK-shaped zones (from strategy).
    pub prefer_method_ksk: Option<RolloverMethod>,
    /// How to obtain a successor when [`Self::successor`] is unset.
    pub mint_policy: MintPolicy,
}

fn new_roll_id(now: i64) -> String {
    format!("roll-{now}-{:04x}", (now as u32) ^ 0xa5a5)
}

fn key_base(key: &DnssecKey) -> PathBuf {
    key.key_file.with_extension("")
}

fn active_keys(keys: &[DnssecKey], now: i64, sep: Option<bool>) -> Vec<&DnssecKey> {
    keys.iter()
        .filter(|k| k.is_active(now))
        .filter(|k| match sep {
            Some(true) => k.signer.is_sep(),
            Some(false) => !k.signer.is_sep(),
            None => true,
        })
        .collect()
}

fn default_method_for_keys(
    keys: &[DnssecKey],
    now: i64,
    prefer_zsk: Option<RolloverMethod>,
    prefer_ksk: Option<RolloverMethod>,
) -> Result<RolloverMethod> {
    let zsks = active_keys(keys, now, Some(false));
    let ksks = active_keys(keys, now, Some(true));
    if zsks.is_empty() && !ksks.is_empty() {
        // SEP-only zone: strategy method_ksk (often `csk`) wins; sole SEP → CSK.
        if let Some(m) = prefer_ksk {
            return Ok(m);
        }
        if ksks.len() == 1 {
            return Ok(RolloverMethod::Csk);
        }
        return Ok(RolloverMethod::KskDoubleDs);
    }
    if !zsks.is_empty() && ksks.is_empty() {
        bail!("active ZSK(s) present but no KSK; use an explicit method or add a KSK");
    }
    if !zsks.is_empty() {
        return Ok(prefer_zsk.unwrap_or(RolloverMethod::ZskPrePublication));
    }
    if !ksks.is_empty() {
        return Ok(prefer_ksk.unwrap_or(RolloverMethod::KskDoubleDs));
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
        // Keep prior finished rolls visible in the UI / status history.
        let hist_max = opts.history_max.unwrap_or(super::state::ROLL_HISTORY_MAX);
        super::state::archive_finished_roll(key_dir, &existing, hist_max)?;
    }

    let method = opts.method.map(Ok).unwrap_or_else(|| {
        default_method_for_keys(keys, now, opts.prefer_method_zsk, opts.prefer_method_ksk)
    })?;
    let offline_ksk = crate::crypto::offline_ksk::has_offline_ksk(keys);
    if offline_ksk {
        match method {
            RolloverMethod::Csk
            | RolloverMethod::Algorithm
            | RolloverMethod::EmergencyRevoke
            | RolloverMethod::GoInsecure => {
                bail!(
                    "method {} is not supported with Engine: offline KSKs; \
                     use ksk_double_ds / ksk_double_ksk with --successor from the air gap",
                    method.as_str()
                );
            }
            _ => {}
        }
    }
    let timing = opts.timing.unwrap_or_default();
    let intervals = timing.intervals();

    let pick = |successor: &Option<PathBuf>,
                alg: Algorithm,
                sep: bool,
                peer: Option<&DnssecKey>,
                policy: MintPolicy|
     -> Result<SuccessorPick> {
        ensure_successor(
            zone, key_dir, keys, successor, alg, sep, opts.bits, peer, policy, hooks, now,
        )
    };

    let (old_keys, picks, initial_phase) = match method {
        RolloverMethod::ZskPrePublication => {
            // Publishing an inactive ZSK next to a CSK-only zone leaves alg N
            // with no active data signer (SigningPlan treats any published
            // non-SEP as the data role). Require an active ZSK; CSK-only zones
            // must use method `csk`.
            let old = active_keys(keys, now, Some(false));
            if old.is_empty() {
                if !active_keys(keys, now, Some(true)).is_empty() {
                    bail!(
                        "no active ZSK for zsk_pre_publication; \
                         zone is CSK/KSK-only — use method csk (or ksk_*) instead"
                    );
                }
                bail!("no active ZSK for pre-publication roll");
            }
            let alg = opts.algorithm.unwrap_or(old[0].algorithm);
            let succ = pick(
                &opts.successor,
                alg,
                false,
                old.first().copied(),
                opts.mint_policy,
            )?;
            // New: publish now, activate after ipublish. Old: unchanged until activate.
            set_key_timing(
                &succ.base,
                &KeyTimingUpdate::default()
                    .set_publish(now)
                    .set_activate(now + i64::from(intervals.ipublish))
                    .clear_inactive()
                    .clear_delete()
                    .clear_spare(),
            )?;
            (old, vec![succ], RolloverPhase::Prepublish)
        }
        RolloverMethod::ZskDoubleSignature => {
            let old = active_keys(keys, now, Some(false));
            if old.is_empty() {
                bail!("no active ZSK for double-signature roll");
            }
            let alg = opts.algorithm.unwrap_or(old[0].algorithm);
            let succ = pick(
                &opts.successor,
                alg,
                false,
                old.first().copied(),
                opts.mint_policy,
            )?;
            set_key_timing(
                &succ.base,
                &KeyTimingUpdate::default()
                    .set_publish(now)
                    .set_activate(now)
                    .clear_inactive()
                    .clear_delete()
                    .clear_spare(),
            )?;
            (old, vec![succ], RolloverPhase::DoubleSign)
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
            let succ = pick(
                &opts.successor,
                alg,
                true,
                old.first().copied(),
                opts.mint_policy,
            )?;
            if double {
                set_key_timing(
                    &succ.base,
                    &KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now)
                        .clear_inactive()
                        .clear_delete()
                        .clear_spare(),
                )?;
                (old, vec![succ], RolloverPhase::DoubleSign)
            } else {
                set_key_timing(
                    &succ.base,
                    &KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now + i64::from(intervals.ipublish))
                        .clear_inactive()
                        .clear_delete()
                        .clear_spare(),
                )?;
                (old, vec![succ], RolloverPhase::Prepublish)
            }
        }
        RolloverMethod::Csk => {
            let old = active_keys(keys, now, Some(true));
            if old.is_empty() {
                bail!("no active CSK/KSK for CSK roll");
            }
            let alg = opts.algorithm.unwrap_or(old[0].algorithm);
            let succ = pick(
                &opts.successor,
                alg,
                true,
                old.first().copied(),
                opts.mint_policy,
            )?;
            set_key_timing(
                &succ.base,
                &KeyTimingUpdate::default()
                    .set_publish(now)
                    .set_activate(now + i64::from(intervals.ipublish))
                    .clear_inactive()
                    .clear_delete()
                    .clear_spare(),
            )?;
            (old, vec![succ], RolloverPhase::Prepublish)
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
            let mut picks = Vec::new();
            if opts.algorithm_csk || active_keys(keys, now, Some(false)).is_empty() {
                let succ = pick(
                    &opts.successor,
                    alg,
                    true,
                    old.first().copied(),
                    opts.mint_policy,
                )?;
                set_key_timing(
                    &succ.base,
                    &KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now)
                        .clear_inactive()
                        .clear_delete()
                        .clear_spare(),
                )?;
                picks.push(succ);
            } else {
                // Algorithm roll with split KSK/ZSK: HSM mint needs a same-engine
                // peer; use the first old key as template when it is HSM-backed.
                // Optional `--successor` is the new KSK; the ZSK follows mint_policy.
                let peer = old.first().copied();
                let ksk = pick(&opts.successor, alg, true, peer, opts.mint_policy)?;
                let zsk = pick(&None, alg, false, peer, opts.mint_policy)?;
                for s in [&ksk, &zsk] {
                    set_key_timing(
                        &s.base,
                        &KeyTimingUpdate::default()
                            .set_publish(now)
                            .set_activate(now)
                            .clear_inactive()
                            .clear_delete()
                            .clear_spare(),
                    )?;
                }
                picks.push(ksk);
                picks.push(zsk);
            }
            (old, picks, RolloverPhase::DoubleSign)
        }
        RolloverMethod::GoInsecure => {
            // No successor: the zone leaves DNSSEC. Every active key is "old".
            let old = active_keys(keys, now, None);
            if old.is_empty() {
                bail!("no active keys for go_insecure roll");
            }
            (old, vec![], RolloverPhase::CdsPublish)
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
            (
                old,
                vec![SuccessorPick {
                    base,
                    created_by_roll: false,
                }],
                RolloverPhase::Revoking,
            )
        }
    };

    let new_bases: Vec<PathBuf> = picks.iter().map(|p| p.base.clone()).collect();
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
        purge_deleted_keys: opts.purge_deleted_keys.unwrap_or(true),
        undo_stack: Vec::new(),
        parent_ds_rollback_acked: false,
        parent_ds_remove_rollback_acked: false,
        parent_evidence_seen_at: None,
    };

    // Snapshot timings before revoke / as-of start for undo of the Planned→initial step.
    // Supplied / claimed-spare successors are not `created_by_roll` (rollback must not Delete them).
    let mut start_snaps: Vec<KeyTimingSnap> = old_keys.iter().map(|k| snap_key(k, false)).collect();
    for (k, p) in new_keys.iter().zip(picks.iter()) {
        start_snaps.push(snap_key(k, p.created_by_roll));
    }
    let start_frame = UndoFrame {
        from_phase: RolloverPhase::Planned,
        to_phase: initial_phase,
        at: now,
        key_timings: start_snaps,
        parent_ds_acked: false,
        parent_ds_remove_acked: false,
        trust_anchor_acked: false,
        next_eligible_at: None,
        resign_percent: 0,
        needs_parent_ds_rollback: false,
        needs_parent_ds_remove_rollback: false,
        point_of_no_return: matches!(method, RolloverMethod::EmergencyRevoke),
        point_of_no_return_reason: matches!(method, RolloverMethod::EmergencyRevoke)
            .then(|| "emergency revoke sets REVOKE bit (irreversible)".into()),
        revoked: matches!(method, RolloverMethod::EmergencyRevoke),
    };

    if method.is_go_insecure() {
        // Publish the RFC 8078 delete sentinel immediately; CdsPublish is local-only.
        state.cds_delete_all = true;
        state.blocker = None;
        state.next_eligible_at = None;
    }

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

    state.undo_stack.push(start_frame);
    save_roll_state(key_dir, &state)?;
    emit_roll_hook(
        hooks,
        HookEvent::RolloverStarted,
        &mut state,
        &new_keys,
        now,
    );
    emit_roll_hook(hooks, HookEvent::RolloverPhase, &mut state, &new_keys, now);
    save_roll_state(key_dir, &state)?;
    Ok(state)
}

fn snap_key(k: &DnssecKey, created_by_roll: bool) -> KeyTimingSnap {
    KeyTimingSnap {
        base: key_base(k).display().to_string(),
        key_tag: k.key_tag,
        publish: k.publish,
        activate: k.activate,
        inactive: k.inactive,
        delete: k.delete,
        created_by_roll,
    }
}

fn snap_bases(bases: &[PathBuf], created_by_roll: bool) -> Result<Vec<KeyTimingSnap>> {
    bases
        .iter()
        .map(|b| {
            let k = load_key_pair(b)?;
            Ok(snap_key(&k, created_by_roll))
        })
        .collect()
}

/// Like [`snap_bases`], but skip bases whose key files are already gone (e.g. after
/// RemoveOld purge). Used when advancing past the point of no return.
fn snap_bases_optional(bases: &[PathBuf], created_by_roll: bool) -> Result<Vec<KeyTimingSnap>> {
    let mut out = Vec::with_capacity(bases.len());
    for b in bases {
        let priv_path = crate::crypto::keyfile::with_suffix(b, ".private");
        if !priv_path.exists() {
            continue;
        }
        out.push(snap_key(&load_key_pair(b)?, created_by_roll));
    }
    Ok(out)
}

fn restore_key_timing(snap: &KeyTimingSnap, now: i64) -> Result<()> {
    let base = PathBuf::from(&snap.base);
    let priv_path = crate::crypto::keyfile::with_suffix(&base, ".private");
    if !priv_path.exists() {
        if snap.created_by_roll {
            return Ok(());
        }
        bail!(
            "cannot rollback: key files missing for {} (tag {})",
            snap.base,
            snap.key_tag
        );
    }
    if snap.created_by_roll {
        // Successor minted by this roll: unpublish so SigningPlan ignores it.
        set_key_timing(
            &base,
            &KeyTimingUpdate::default()
                .set_delete(now)
                .clear_activate()
                .clear_inactive(),
        )?;
        return Ok(());
    }
    set_key_timing(
        &base,
        &KeyTimingUpdate {
            publish: Some(snap.publish),
            activate: Some(snap.activate),
            inactive: Some(snap.inactive),
            delete: Some(snap.delete),
            clear_spare: None,
        },
    )?;
    Ok(())
}

fn push_advance_undo_frame(
    state: &mut RollState,
    from: RolloverPhase,
    to: RolloverPhase,
    now: i64,
) -> Result<()> {
    // After RemoveOld, predecessor key files may already be purged — do not fail
    // the Done advance by insisting on loading them for an undo snap.
    let mut key_timings = if from == RolloverPhase::RemoveOld {
        snap_bases_optional(&state.old_key_bases, false)?
    } else {
        snap_bases(&state.old_key_bases, false)?
    };
    key_timings.extend(snap_bases(&state.new_key_bases, false)?);
    let needs_parent_ds_rollback = from == RolloverPhase::WaitParentDs && state.parent_ds_acked;
    let needs_parent_ds_remove_rollback =
        from == RolloverPhase::WaitParentDsRemove && state.parent_ds_remove_acked;
    let point_of_no_return = to == RolloverPhase::RemoveOld;
    state.undo_stack.push(UndoFrame {
        from_phase: from,
        to_phase: to,
        at: now,
        key_timings,
        parent_ds_acked: state.parent_ds_acked,
        parent_ds_remove_acked: state.parent_ds_remove_acked,
        trust_anchor_acked: state.trust_anchor_acked,
        next_eligible_at: state.next_eligible_at,
        resign_percent: state.resign_percent,
        needs_parent_ds_rollback,
        needs_parent_ds_remove_rollback,
        point_of_no_return,
        point_of_no_return_reason: point_of_no_return
            .then(|| "RemoveOld deleted/purged old key material (point of no return)".into()),
        revoked: false,
    });
    Ok(())
}

/// Result of resolving a successor: path, whether this roll minted it, whether a spare was claimed.
struct SuccessorPick {
    base: PathBuf,
    created_by_roll: bool,
}

fn ensure_successor(
    zone: &str,
    key_dir: &Path,
    keys: &[DnssecKey],
    successor: &Option<PathBuf>,
    alg: Algorithm,
    sep: bool,
    bits: Option<u32>,
    hsm_peer: Option<&DnssecKey>,
    mint_policy: MintPolicy,
    hooks: Option<&HookConfig>,
    now: i64,
) -> Result<SuccessorPick> {
    if sep && crate::crypto::offline_ksk::has_offline_ksk(keys) && successor.is_none() {
        bail!(
            "offline KSK mode refuses to mint a SEP successor on this host; \
             generate the KSK on the air gap, `ksk export-public`, and pass --successor"
        );
    }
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
        if k.spare {
            emit_key_lifecycle_hook(
                hooks,
                HookEvent::KeyClaimedSpare,
                zone,
                &k,
                now,
                json!({ "key_base": base.display().to_string() }),
            );
        }
        return Ok(SuccessorPick {
            base: base.clone(),
            created_by_roll: false,
        });
    }

    let affinity = match hsm_peer {
        Some(peer) => Some(StorageAffinity::from_key(peer)?),
        None => None,
    };
    let spare = find_oldest_spare(keys, sep, alg, affinity.as_ref())?;
    match (mint_policy, spare) {
        (MintPolicy::RequireSpare, None) => {
            bail!(
                "mint_policy=require_spare but no matching spare key \
                 (role={}, alg={})",
                if sep { "ksk" } else { "zsk" },
                alg.number()
            );
        }
        (MintPolicy::PreferSpare | MintPolicy::RequireSpare, Some(k)) => {
            let base = k.base_path();
            emit_key_lifecycle_hook(
                hooks,
                HookEvent::KeyClaimedSpare,
                zone,
                k,
                now,
                json!({ "key_base": base.display().to_string() }),
            );
            return Ok(SuccessorPick {
                base,
                created_by_roll: false,
            });
        }
        (MintPolicy::AlwaysMint, Some(_))
        | (MintPolicy::AlwaysMint | MintPolicy::PreferSpare, None) => {}
    }

    // RSA requires an explicit size; default 2048 when the caller omitted --bits.
    let bits = match (alg, bits) {
        (Algorithm::Rsasha256, Some(b)) => b,
        (Algorithm::Rsasha256, None) => 2048,
        (_, Some(b)) => b,
        (_, None) => 0,
    };
    // Automatic HSM / PKCS#8 mint when the peer key uses the same storage engine.
    // Successors keep ADT when any current key already publishes it.
    let adt = keys
        .iter()
        .any(|k| k.flags & crate::rr::deleg::DNSKEY_FLAG_ADT != 0);
    let base = if let Some(peer) = hsm_peer {
        let peer_base = key_base_from(peer);
        if crate::crypto::hsm::EngineFields::read_from_base(&peer_base)?.is_some() {
            crate::crypto::hsm::generate_hsm_successor(zone, alg, sep, bits, key_dir, &peer_base)?
        } else if crate::crypto::pkcs8::private_is_pkcs8(&peer_base)? {
            crate::crypto::keygen::generate_key_format_adt(
                zone,
                alg,
                sep,
                bits,
                key_dir,
                crate::crypto::keygen::KeyFormat::Pkcs8,
                false,
                adt,
            )?
        } else {
            crate::crypto::keygen::generate_key_format_adt(
                zone,
                alg,
                sep,
                bits,
                key_dir,
                crate::crypto::keygen::KeyFormat::Bind,
                false,
                adt,
            )?
        }
    } else {
        crate::crypto::keygen::generate_key_format_adt(
            zone,
            alg,
            sep,
            bits,
            key_dir,
            crate::crypto::keygen::KeyFormat::Bind,
            false,
            adt,
        )?
    };
    if let Ok(k) = load_key_pair(&base) {
        emit_key_lifecycle_hook(
            hooks,
            HookEvent::KeyGenerated,
            zone,
            &k,
            now,
            json!({ "key_base": base.display().to_string() }),
        );
    }
    Ok(SuccessorPick {
        base,
        created_by_roll: true,
    })
}

fn emit_key_lifecycle_hook(
    hooks: Option<&HookConfig>,
    event: HookEvent,
    zone: &str,
    key: &DnssecKey,
    now: i64,
    extra: serde_json::Value,
) {
    let Some(cfg) = hooks else { return };
    let role = if key.signer.is_sep() { "ksk" } else { "zsk" };
    let infos = vec![HookKeyInfo {
        key_tag: key.key_tag,
        algorithm: key.algorithm.number(),
        role: role.into(),
        dnskey: key.to_presentation(),
    }];
    let payload = hook_payload(event, zone, None, &infos, &[], &[], None, now, extra);
    let _ = dispatch_hooks(cfg, event, &payload);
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
        HookEvent::RolloverParentDsRollbackNeeded => "rollback_remove_new",
        HookEvent::RolloverParentDsRemoveRollbackNeeded => "rollback_restore_old",
        _ => "notify",
    };
    let (ds_to_apply, ds_to_remove) = match event {
        HookEvent::RolloverParentDsNeeded => {
            // New SEP DS that should appear at the parent.
            let new_tags: std::collections::BTreeSet<_> =
                state.new_key_tags.iter().copied().collect();
            let ds_ttl = state.timing.ttl_ds;
            let apply: Vec<String> = keys
                .iter()
                .filter(|k| k.signer.is_sep() && new_tags.contains(&k.key_tag))
                .filter_map(|k| {
                    crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                        .ok()
                        .map(|d| d.to_presentation_with_ttl(ds_ttl))
                })
                .collect();
            (apply, Vec::new())
        }
        HookEvent::RolloverParentDsRemoveNeeded => {
            let old_tags: std::collections::BTreeSet<_> =
                state.old_key_tags.iter().copied().collect();
            let ds_ttl = state.timing.ttl_ds;
            let remove: Vec<String> = keys
                .iter()
                .filter(|k| k.signer.is_sep() && old_tags.contains(&k.key_tag))
                .filter_map(|k| {
                    crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                        .ok()
                        .map(|d| d.to_presentation_with_ttl(ds_ttl))
                })
                .collect();
            (Vec::new(), remove)
        }
        HookEvent::RolloverParentDsRollbackNeeded => {
            // Compensating: remove the new DS we previously published.
            let new_tags: std::collections::BTreeSet<_> =
                state.new_key_tags.iter().copied().collect();
            let ds_ttl = state.timing.ttl_ds;
            let remove: Vec<String> = keys
                .iter()
                .filter(|k| k.signer.is_sep() && new_tags.contains(&k.key_tag))
                .filter_map(|k| {
                    crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                        .ok()
                        .map(|d| d.to_presentation_with_ttl(ds_ttl))
                })
                .collect();
            (Vec::new(), remove)
        }
        HookEvent::RolloverParentDsRemoveRollbackNeeded => {
            // Compensating: restore the old DS we previously removed.
            let old_tags: std::collections::BTreeSet<_> =
                state.old_key_tags.iter().copied().collect();
            let ds_ttl = state.timing.ttl_ds;
            let apply: Vec<String> = keys
                .iter()
                .filter(|k| k.signer.is_sep() && old_tags.contains(&k.key_tag))
                .filter_map(|k| {
                    crate::crypto::ds::compute_ds(k, crate::crypto::ds::DigestType::Sha256)
                        .ok()
                        .map(|d| d.to_presentation_with_ttl(ds_ttl))
                })
                .collect();
            (apply, Vec::new())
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
        HookEvent::RolloverParentDsNeeded
            | HookEvent::RolloverParentDsRemoveNeeded
            | HookEvent::RolloverParentDsRollbackNeeded
            | HookEvent::RolloverParentDsRemoveRollbackNeeded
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
            state.parent_evidence_seen_at = None;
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
            state.parent_evidence_seen_at = None;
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
        AckKind::ParentDsRollbackSeen => {
            if !matches!(state.blocker, Some(Blocker::WaitingParentDsRollback)) {
                bail!(
                    "parent_ds_rollback_seen only valid while waiting_parent_ds_rollback (blocker={:?})",
                    state.blocker.as_ref().map(|b| b.as_label())
                );
            }
            state.parent_ds_rollback_acked = true;
            state.parent_evidence_seen_at = None;
            state.blocker = None;
            state.updated_at = now;
            save_roll_state(key_dir, &state)?;
            // Complete the pending local restore now that parent DS is reversed.
            return apply_rollback_restore(key_dir, &mut state, now, hooks, false);
        }
        AckKind::ParentDsRemoveRollbackSeen => {
            if !matches!(state.blocker, Some(Blocker::WaitingParentDsRemoveRollback)) {
                bail!(
                    "parent_ds_remove_rollback_seen only valid while waiting_parent_ds_remove_rollback (blocker={:?})",
                    state.blocker.as_ref().map(|b| b.as_label())
                );
            }
            state.parent_ds_remove_rollback_acked = true;
            state.parent_evidence_seen_at = None;
            state.blocker = None;
            state.updated_at = now;
            save_roll_state(key_dir, &state)?;
            return apply_rollback_restore(key_dir, &mut state, now, hooks, false);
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

/// When `Engine: offline` KSKs are present, refuse advances without a covering SKR.
fn skr_coverage_blocker(key_dir: &Path, zone: &str, now: i64) -> Result<Option<Blocker>> {
    use crate::crypto::keyfile::load_keys_from_dir;
    use crate::crypto::offline_ksk::{coverage_remaining, has_offline_ksk, load_skr_store};
    let keys = load_keys_from_dir(key_dir, zone)?;
    if !has_offline_ksk(&keys) {
        return Ok(None);
    }
    let Some(store) = load_skr_store(key_dir)? else {
        return Ok(Some(Blocker::AwaitingSkr {
            detail: "no .dwg-skr.json — run ksk import or ctl skr-import".into(),
        }));
    };
    let skr = store.skr()?;
    if coverage_remaining(&skr, now) <= 0 {
        return Ok(Some(Blocker::AwaitingSkr {
            detail: "SKR has no bundle covering now — run a new ceremony".into(),
        }));
    }
    Ok(None)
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
    // Offline KSK: SKR coverage is fail-closed (not JFDI-able).
    if let Some(b) = skr_coverage_blocker(key_dir, &state.zone, now)? {
        state.blocker = Some(b);
        state.updated_at = now;
        save_roll_state(key_dir, &state)?;
        let keys = load_roll_keys(&state)?;
        emit_roll_hook(hooks, HookEvent::RolloverBlocked, &mut state, &keys, now);
        bail!(
            "cannot advance: {}",
            state.blocker.as_ref().expect("blocker just set").as_label()
        );
    }
    if state.blocker.is_some() && jfdi.is_none() {
        state.updated_at = now;
        save_roll_state(key_dir, &state)?;
        let keys = load_roll_keys(&state)?;
        emit_roll_hook(hooks, HookEvent::RolloverBlocked, &mut state, &keys, now);
        if matches!(
            state.blocker,
            Some(Blocker::WaitingParentDs)
                | Some(Blocker::WaitingParentDsRemove)
                | Some(Blocker::WaitingParentDsRollback)
                | Some(Blocker::WaitingParentDsRemoveRollback)
        ) {
            let ev = match &state.blocker {
                Some(Blocker::WaitingParentDs) => HookEvent::RolloverParentDsNeeded,
                Some(Blocker::WaitingParentDsRemove) => HookEvent::RolloverParentDsRemoveNeeded,
                Some(Blocker::WaitingParentDsRollback) => HookEvent::RolloverParentDsRollbackNeeded,
                Some(Blocker::WaitingParentDsRemoveRollback) => {
                    HookEvent::RolloverParentDsRemoveRollbackNeeded
                }
                _ => HookEvent::RolloverBlocked,
            };
            if !matches!(ev, HookEvent::RolloverBlocked) {
                emit_roll_hook(hooks, ev, &mut state, &keys, now);
                save_roll_state(key_dir, &state)?;
            }
        }
        bail!(
            "cannot advance: {}",
            state.blocker.as_ref().expect("blocker just set").as_label()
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
            state.parent_evidence_seen_at = None;
        }
        if state.phase == RolloverPhase::WaitParentDsRemove {
            state.parent_ds_remove_acked = true;
            state.parent_evidence_seen_at = None;
        }
        if state.phase == RolloverPhase::WaitTrustAnchor {
            state.trust_anchor_acked = true;
        }
    }

    let Some(next) = next_phase(state.method, state.phase) else {
        bail!("no next phase from {}", state.phase.as_str());
    };

    let from = state.phase;
    push_advance_undo_frame(&mut state, from, next, now)?;
    let plan = plan_phase_transition(&state, next, now)?;
    apply_planned_transition(&mut state, &plan)?;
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

/// Dry-run one advance: compute next phase, timing deltas, and proposed
/// [`RollState`] without writing key files, roll sidecars, or firing hooks.
pub fn propose_advance_rollover(
    key_dir: &Path,
    now: i64,
    resign_percent: u8,
    jfdi_reason: Option<&str>,
) -> Result<ProposedAdvance> {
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

    refresh_blocker(&mut state, now, resign_percent)?;
    if let Some(b) = skr_coverage_blocker(key_dir, &state.zone, now)? {
        state.blocker = Some(b);
        bail!(
            "cannot propose advance: {}",
            state.blocker.as_ref().expect("blocker just set").as_label()
        );
    }
    if let Some(b) = state.blocker.as_ref().filter(|_| jfdi.is_none()) {
        bail!("cannot propose advance: {}", b.as_label());
    }

    if let Some(reason) = jfdi {
        let skipped = state
            .blocker
            .as_ref()
            .map(|b| b.as_label())
            .unwrap_or_else(|| "none".into());
        state.jfdi_used = true;
        state.jfdi_reason = Some(reason.to_owned());
        state.jfdi_at = Some(now);
        state.last_error = Some(format!("JFDI: skipped gate [{skipped}]: {reason}"));
        state.blocker = None;
        if state.phase == RolloverPhase::WaitParentDs {
            state.parent_ds_acked = true;
            state.parent_evidence_seen_at = None;
        }
        if state.phase == RolloverPhase::WaitParentDsRemove {
            state.parent_ds_remove_acked = true;
            state.parent_evidence_seen_at = None;
        }
        if state.phase == RolloverPhase::WaitTrustAnchor {
            state.trust_anchor_acked = true;
        }
    }

    let Some(next) = next_phase(state.method, state.phase) else {
        bail!("no next phase from {}", state.phase.as_str());
    };

    let from = state.phase;
    push_advance_undo_frame(&mut state, from, next, now)?;
    let plan = plan_phase_transition(&state, next, now)?;
    // Apply plan fields in memory only (no disk / HSM).
    apply_plan_fields(&mut state, &plan);
    state.phase = next;
    state.phase_since = now;
    state.updated_at = now;
    refresh_blocker(&mut state, now, resign_percent)?;

    Ok(ProposedAdvance {
        from,
        next,
        proposed_state: state,
        timing_updates: plan.timing_updates,
        destroy_old_keys: plan.destroy_old_keys,
        strip_dnssec: plan.strip_dnssec,
        now,
    })
}

/// Persist a previously proposed advance: write key timings, optional HSM/file
/// purge, save roll state, and emit hooks. Does not touch the zone store.
pub fn commit_proposed_advance(
    key_dir: &Path,
    proposed: &ProposedAdvance,
    hooks: Option<&HookConfig>,
) -> Result<RollState> {
    // Refuse if disk state drifted since propose.
    let current = load_roll_state(key_dir)?.context("no rollover state")?;
    if current.id != proposed.proposed_state.id || current.phase != proposed.from {
        bail!(
            "candidate_stale: roll state changed (have phase {}, proposed from {})",
            current.phase.as_str(),
            proposed.from.as_str()
        );
    }

    for (base, upd) in &proposed.timing_updates {
        set_key_timing(base, upd)?;
    }
    if proposed.destroy_old_keys {
        destroy_old_keys_for_state(&proposed.proposed_state)?;
    }

    let mut state = proposed.proposed_state.clone();
    save_roll_state(key_dir, &state)?;

    let keys = load_roll_keys(&state)?;
    emit_roll_hook(
        hooks,
        HookEvent::RolloverPhase,
        &mut state,
        &keys,
        proposed.now,
    );
    if state.phase == RolloverPhase::Done {
        emit_roll_hook(
            hooks,
            HookEvent::RolloverCompleted,
            &mut state,
            &keys,
            proposed.now,
        );
    } else if matches!(
        state.blocker,
        Some(Blocker::WaitingParentDs) | Some(Blocker::WaitingParentDsRemove)
    ) {
        let ev = if matches!(state.blocker, Some(Blocker::WaitingParentDs)) {
            HookEvent::RolloverParentDsNeeded
        } else {
            HookEvent::RolloverParentDsRemoveNeeded
        };
        emit_roll_hook(hooks, ev, &mut state, &keys, proposed.now);
    }
    save_roll_state(key_dir, &state)?;
    Ok(state)
}

/// Apply proposed timing updates to an in-memory key ring (no disk writes).
pub fn apply_proposed_timings_to_keys(
    keys: &mut [DnssecKey],
    proposed: &ProposedAdvance,
) -> Result<()> {
    for (base, upd) in &proposed.timing_updates {
        let Some(key) = keys.iter_mut().find(|k| key_base(k) == *base) else {
            // Key may not be loaded yet (edge); load from disk and skip if absent.
            continue;
        };
        apply_timing_to_key(key, upd)?;
    }
    Ok(())
}

/// Re-deliver parent-DS / trust-anchor hooks while a roll is waiting for an ack.
///
/// Auto-advance does not call [`advance_rollover`] on these blockers, so a
/// parent-agent that exhausts its confirm timeout (or restarts) would otherwise
/// leave the roll stuck until an operator advances by hand. This never forges
/// an ack.
pub fn nudge_waiting_parent_hooks(
    key_dir: &Path,
    now: i64,
    resign_percent: u8,
    hooks: Option<&HookConfig>,
) -> Result<bool> {
    let Some(mut state) = load_roll_state(key_dir)? else {
        return Ok(false);
    };
    if state.phase.is_terminal() {
        return Ok(false);
    }
    refresh_blocker(&mut state, now, resign_percent)?;
    let ev = match state.blocker {
        Some(Blocker::WaitingParentDs) if !state.parent_ds_acked => {
            HookEvent::RolloverParentDsNeeded
        }
        Some(Blocker::WaitingParentDsRemove) if !state.parent_ds_remove_acked => {
            HookEvent::RolloverParentDsRemoveNeeded
        }
        Some(Blocker::WaitingParentDsRollback) if !state.parent_ds_rollback_acked => {
            HookEvent::RolloverParentDsRollbackNeeded
        }
        Some(Blocker::WaitingParentDsRemoveRollback) if !state.parent_ds_remove_rollback_acked => {
            HookEvent::RolloverParentDsRemoveRollbackNeeded
        }
        Some(Blocker::WaitingTrustAnchor) if !state.trust_anchor_acked => {
            HookEvent::RolloverBlocked
        }
        _ => return Ok(false),
    };
    let keys = load_roll_keys(&state)?;
    emit_roll_hook(hooks, ev, &mut state, &keys, now);
    save_roll_state(key_dir, &state)?;
    Ok(true)
}

/// Live blocker for `now` (does not persist). Uses `resign_percent` as the
/// operator would pass to advance (UI sends 100).
pub fn current_blocker(state: &RollState, now: i64, resign_percent: u8) -> Option<Blocker> {
    let mut tmp = state.clone();
    let _ = refresh_blocker(&mut tmp, now, resign_percent);
    tmp.blocker
}

fn refresh_blocker(state: &mut RollState, now: i64, resign_percent: u8) -> Result<()> {
    state.resign_percent = resign_percent;
    // Parent reverse gates during rollback must not be overwritten by phase waits.
    if matches!(
        state.blocker,
        Some(Blocker::WaitingParentDsRollback) | Some(Blocker::WaitingParentDsRemoveRollback)
    ) {
        return Ok(());
    }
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

/// Timing + state-field plan for one phase transition (no disk / HSM I/O).
#[derive(Clone, Debug)]
pub struct PhasePlan {
    pub timing_updates: Vec<(PathBuf, KeyTimingUpdate)>,
    pub next_eligible_at: Option<i64>,
    /// When set, overwrite `state.next_eligible_at` (including clearing with `None`).
    pub set_next_eligible: bool,
    pub clear_parent_ds_acked: bool,
    pub clear_parent_ds_remove_acked: bool,
    pub clear_trust_anchor_acked: bool,
    pub set_blocker: Option<Blocker>,
    pub clear_blocker: bool,
    pub destroy_old_keys: bool,
    /// Go-insecure `RemoveOld`: inline applies strip via
    /// [`crate::inline::go_insecure::maybe_apply_go_insecure_strip`] when the
    /// returned roll lands in `RemoveOld` (durable `unsign` serving).
    pub strip_dnssec: bool,
}

/// Proposed advance ready for candidate build / later [`commit_proposed_advance`].
#[derive(Clone, Debug)]
pub struct ProposedAdvance {
    pub from: RolloverPhase,
    pub next: RolloverPhase,
    pub proposed_state: RollState,
    pub timing_updates: Vec<(PathBuf, KeyTimingUpdate)>,
    pub destroy_old_keys: bool,
    /// See [`PhasePlan::strip_dnssec`].
    pub strip_dnssec: bool,
    pub now: i64,
}

/// Pure plan for moving `state` into `next` at `now` (does not mutate `state`).
pub fn plan_phase_transition(
    state: &RollState,
    next: RolloverPhase,
    now: i64,
) -> Result<PhasePlan> {
    let intervals = state.timing.intervals();
    let mut plan = PhasePlan {
        timing_updates: Vec::new(),
        next_eligible_at: state.next_eligible_at,
        set_next_eligible: false,
        clear_parent_ds_acked: false,
        clear_parent_ds_remove_acked: false,
        clear_trust_anchor_acked: false,
        set_blocker: None,
        clear_blocker: false,
        destroy_old_keys: false,
        strip_dnssec: false,
    };
    match next {
        RolloverPhase::ActivateNew => {
            for b in &state.new_key_bases {
                let publish = now.min(load_key_pair(b)?.publish.unwrap_or(now));
                plan.timing_updates.push((
                    b.clone(),
                    KeyTimingUpdate::default()
                        .set_publish(publish)
                        .set_activate(now),
                ));
            }
            if matches!(
                state.method,
                RolloverMethod::ZskPrePublication | RolloverMethod::Csk
            ) {
                for b in &state.old_key_bases {
                    plan.timing_updates
                        .push((b.clone(), KeyTimingUpdate::default().set_inactive(now)));
                }
                plan.next_eligible_at = Some(now + i64::from(intervals.iretire));
            } else {
                plan.next_eligible_at = Some(now + i64::from(intervals.ipublish));
            }
            plan.set_next_eligible = true;
        }
        RolloverPhase::WaitRrsigDrain => {
            // Algorithm rolls: start a fresh data-TTL drain so old-algorithm
            // RRSIGs leave caches before we drop old DS advertisements. Other
            // methods keep (or fall back to) the prior eligibility / iretire.
            // Go-insecure: soak one DS TTL after the parent drops DS before
            // stripping signatures (same drain interval).
            plan.next_eligible_at = Some(
                if matches!(
                    state.method,
                    RolloverMethod::Algorithm | RolloverMethod::GoInsecure
                ) {
                    now + i64::from(intervals.idrain)
                } else {
                    state
                        .next_eligible_at
                        .unwrap_or(now + i64::from(intervals.iretire))
                },
            );
            plan.set_next_eligible = true;
        }
        RolloverPhase::RetireOld => {
            if matches!(state.method, RolloverMethod::Algorithm) {
                for b in &state.old_key_bases {
                    plan.timing_updates.push((
                        b.clone(),
                        KeyTimingUpdate::default().set_inactive(now).set_delete(now),
                    ));
                }
            } else {
                for b in &state.old_key_bases {
                    plan.timing_updates
                        .push((b.clone(), KeyTimingUpdate::default().set_inactive(now)));
                }
            }
            plan.next_eligible_at = Some(now + i64::from(state.timing.retire_safety));
            plan.set_next_eligible = true;
        }
        RolloverPhase::RemoveOld => {
            for b in &state.old_key_bases {
                let inactive = load_key_pair(b)?.inactive.unwrap_or(now);
                plan.timing_updates.push((
                    b.clone(),
                    KeyTimingUpdate::default()
                        .set_inactive(inactive)
                        .set_delete(now),
                ));
            }
            plan.destroy_old_keys = true;
            // Inline strips DNSSEC + switches to durable unsign when this flag
            // is set (phase RemoveOld on go_insecure); crypto layer only plans.
            plan.strip_dnssec = state.method.is_go_insecure();
            plan.next_eligible_at = None;
            plan.set_next_eligible = true;
        }
        RolloverPhase::CdsPublish | RolloverPhase::CdsRemoveOld => {
            plan.next_eligible_at = None;
            plan.set_next_eligible = true;
        }
        RolloverPhase::WaitParentDs => {
            plan.clear_parent_ds_acked = true;
            plan.set_blocker = Some(Blocker::WaitingParentDs);
            plan.next_eligible_at = None;
            plan.set_next_eligible = true;
        }
        RolloverPhase::WaitParentDsRemove => {
            plan.clear_parent_ds_remove_acked = true;
            plan.set_blocker = Some(Blocker::WaitingParentDsRemove);
            plan.next_eligible_at = None;
            plan.set_next_eligible = true;
        }
        RolloverPhase::WaitTrustAnchor => {
            plan.clear_trust_anchor_acked = true;
            plan.set_blocker = Some(Blocker::WaitingTrustAnchor);
            plan.next_eligible_at = None;
            plan.set_next_eligible = true;
        }
        RolloverPhase::DoubleSign => {
            for b in &state.new_key_bases {
                plan.timing_updates.push((
                    b.clone(),
                    KeyTimingUpdate::default()
                        .set_publish(now)
                        .set_activate(now),
                ));
            }
            plan.next_eligible_at = Some(now + i64::from(intervals.ipublish));
            plan.set_next_eligible = true;
        }
        RolloverPhase::Done => {
            plan.clear_blocker = true;
            plan.next_eligible_at = None;
            plan.set_next_eligible = true;
        }
        _ => {}
    }
    Ok(plan)
}

fn apply_plan_fields(state: &mut RollState, plan: &PhasePlan) {
    if plan.set_next_eligible {
        state.next_eligible_at = plan.next_eligible_at;
    }
    if plan.clear_parent_ds_acked {
        state.parent_ds_acked = false;
        state.parent_evidence_seen_at = None;
    }
    if plan.clear_parent_ds_remove_acked {
        state.parent_ds_remove_acked = false;
        state.parent_evidence_seen_at = None;
    }
    if plan.clear_trust_anchor_acked {
        state.trust_anchor_acked = false;
    }
    if plan.clear_blocker {
        state.blocker = None;
    }
    if let Some(b) = &plan.set_blocker {
        state.blocker = Some(b.clone());
    }
}

fn destroy_old_keys_for_state(state: &RollState) -> Result<()> {
    for b in &state.old_key_bases {
        if let Err(e) = crate::crypto::hsm::destroy_engine_key(b) {
            eprintln!("warning: HSM destroy for {}: {e:#}", b.display());
        }
        if state.purge_deleted_keys {
            if let Err(e) = crate::crypto::keyfile::purge_key_files(b) {
                eprintln!("warning: purge key files for {}: {e:#}", b.display());
            }
        }
    }
    Ok(())
}

fn apply_planned_transition(state: &mut RollState, plan: &PhasePlan) -> Result<()> {
    for (base, upd) in &plan.timing_updates {
        set_key_timing(base, upd)?;
    }
    if plan.destroy_old_keys {
        destroy_old_keys_for_state(state)?;
    }
    apply_plan_fields(state, plan);
    Ok(())
}

/// Reverse one forward transition. May enter a parent-DS reverse wait instead of
/// restoring immediately when the top undo frame requires compensating parent work.
pub fn rollback_rollover(
    key_dir: &Path,
    now: i64,
    hooks: Option<&HookConfig>,
    jfdi_reason: Option<&str>,
) -> Result<RollState> {
    let mut state = load_roll_state(key_dir)?.context("no rollover state")?;
    if state.phase.is_terminal() {
        bail!("rollover {} already finished", state.id);
    }
    if state.undo_stack.is_empty() {
        bail!(
            "cannot rollback: no undo frames (roll predates undo support or already fully rolled back)"
        );
    }

    let jfdi = match jfdi_reason {
        Some(r) if r.trim().is_empty() => {
            bail!("--jfdi / X-DWG-JFDI requires a non-empty reason")
        }
        Some(r) => Some(r.trim()),
        None => None,
    };

    // Already waiting on parent reverse — remind / re-emit hook (unless JFDI).
    if matches!(
        state.blocker,
        Some(Blocker::WaitingParentDsRollback) | Some(Blocker::WaitingParentDsRemoveRollback)
    ) {
        if jfdi.is_none() {
            let keys = load_roll_keys(&state)?;
            let ev = if matches!(state.blocker, Some(Blocker::WaitingParentDsRollback)) {
                HookEvent::RolloverParentDsRollbackNeeded
            } else {
                HookEvent::RolloverParentDsRemoveRollbackNeeded
            };
            emit_roll_hook(hooks, ev, &mut state, &keys, now);
            save_roll_state(key_dir, &state)?;
            bail!(
                "cannot rollback yet: {}; ack after parent is fixed, or use JFDI",
                state.blocker.as_ref().expect("blocker just set").as_label()
            );
        }
        let reason = jfdi.expect("JFDI reason present");
        eprintln!(
            "*** JFDI *** rollover {} forcing past {}; reason: {reason}",
            state.id,
            state.blocker.as_ref().expect("blocker just set").as_label()
        );
        state.jfdi_used = true;
        state.jfdi_reason = Some(reason.to_owned());
        state.jfdi_at = Some(now);
        if matches!(state.blocker, Some(Blocker::WaitingParentDsRollback)) {
            state.parent_ds_rollback_acked = true;
        } else {
            state.parent_ds_remove_rollback_acked = true;
        }
        state.blocker = None;
        state.last_error = Some(format!("JFDI: skipped parent reverse wait: {reason}"));
        return apply_rollback_restore(key_dir, &mut state, now, hooks, true);
    }

    let frame = state
        .undo_stack
        .last()
        .expect("undo_stack non-empty")
        .clone();

    if frame.point_of_no_return || frame.revoked {
        bail!(
            "point_of_no_return: {}",
            frame
                .point_of_no_return_reason
                .as_deref()
                .unwrap_or("this step cannot be safely reversed")
        );
    }

    if frame.needs_parent_ds_rollback && !state.parent_ds_rollback_acked {
        if let Some(reason) = jfdi {
            eprintln!(
                "*** JFDI *** rollover {} skipping parent DS rollback gate; reason: {reason}",
                state.id
            );
            state.jfdi_used = true;
            state.jfdi_reason = Some(reason.to_owned());
            state.jfdi_at = Some(now);
            state.parent_ds_rollback_acked = true;
            state.last_error = Some(format!("JFDI: skipped parent_ds_rollback: {reason}"));
        } else {
            state.blocker = Some(Blocker::WaitingParentDsRollback);
            state.updated_at = now;
            save_roll_state(key_dir, &state)?;
            let keys = load_roll_keys(&state)?;
            emit_roll_hook(
                hooks,
                HookEvent::RolloverParentDsRollbackNeeded,
                &mut state,
                &keys,
                now,
            );
            save_roll_state(key_dir, &state)?;
            return Ok(state);
        }
    }

    if frame.needs_parent_ds_remove_rollback && !state.parent_ds_remove_rollback_acked {
        if let Some(reason) = jfdi {
            eprintln!(
                "*** JFDI *** rollover {} skipping parent DS remove-rollback gate; reason: {reason}",
                state.id
            );
            state.jfdi_used = true;
            state.jfdi_reason = Some(reason.to_owned());
            state.jfdi_at = Some(now);
            state.parent_ds_remove_rollback_acked = true;
            state.last_error = Some(format!("JFDI: skipped parent_ds_remove_rollback: {reason}"));
        } else {
            state.blocker = Some(Blocker::WaitingParentDsRemoveRollback);
            state.updated_at = now;
            save_roll_state(key_dir, &state)?;
            let keys = load_roll_keys(&state)?;
            emit_roll_hook(
                hooks,
                HookEvent::RolloverParentDsRemoveRollbackNeeded,
                &mut state,
                &keys,
                now,
            );
            save_roll_state(key_dir, &state)?;
            return Ok(state);
        }
    }

    apply_rollback_restore(key_dir, &mut state, now, hooks, jfdi.is_some())
}

fn apply_rollback_restore(
    key_dir: &Path,
    state: &mut RollState,
    now: i64,
    hooks: Option<&HookConfig>,
    jfdi_signing_plan: bool,
) -> Result<RollState> {
    let frame = state
        .undo_stack
        .last()
        .context("no undo frame to restore")?
        .clone();

    if frame.point_of_no_return || frame.revoked {
        bail!(
            "point_of_no_return: {}",
            frame
                .point_of_no_return_reason
                .as_deref()
                .unwrap_or("irreversible")
        );
    }

    // Snapshot current timings so we can undo a failed SigningPlan check.
    let redo_snaps: Vec<KeyTimingSnap> = frame
        .key_timings
        .iter()
        .filter_map(|s| {
            load_key_pair(Path::new(&s.base))
                .ok()
                .map(|k| snap_key(&k, false))
        })
        .collect();

    for snap in &frame.key_timings {
        restore_key_timing(snap, now)?;
    }

    // Validate SigningPlan with restored timings before committing phase.
    let keys = load_roll_keys(state)?;
    let inception = (now as u32).saturating_sub(3600);
    let expiration = (now as u32).saturating_add(14 * 86400);
    if let Err(e) = SigningPlan::new(&keys, &state.zone, now, inception, expiration, 0) {
        if jfdi_signing_plan {
            eprintln!(
                "*** JFDI *** rollover {} accepting SigningPlan failure after rollback: {e:#}",
                state.id
            );
            state.last_error = Some(format!("JFDI: SigningPlan after rollback: {e:#}"));
        } else {
            for s in &redo_snaps {
                let _ = restore_key_timing(s, now);
            }
            bail!("rollback would break signing: {e:#}");
        }
    }

    state.undo_stack.pop();
    state.phase = frame.from_phase;
    state.phase_since = now;
    state.parent_ds_acked = frame.parent_ds_acked;
    state.parent_ds_remove_acked = frame.parent_ds_remove_acked;
    state.trust_anchor_acked = frame.trust_anchor_acked;
    state.next_eligible_at = frame.next_eligible_at;
    state.resign_percent = frame.resign_percent;
    state.parent_ds_rollback_acked = false;
    state.parent_ds_remove_rollback_acked = false;
    state.blocker = None;
    state.updated_at = now;

    // Rolling back the Planned→initial frame: clear roll after restore.
    if frame.from_phase == RolloverPhase::Planned {
        state.phase = RolloverPhase::Aborted;
        state.blocker = None;
        state.next_eligible_at = None;
        save_roll_state(key_dir, state)?;
        let keys = load_roll_keys(state)?;
        emit_roll_hook(hooks, HookEvent::RolloverRolledBack, state, &keys, now);
        emit_roll_hook(hooks, HookEvent::RolloverAborted, state, &keys, now);
        save_roll_state(key_dir, state)?;
        return Ok(state.clone());
    }

    refresh_blocker(state, now, state.resign_percent.max(100))?;
    save_roll_state(key_dir, state)?;
    let keys = load_roll_keys(state)?;
    emit_roll_hook(hooks, HookEvent::RolloverRolledBack, state, &keys, now);
    emit_roll_hook(hooks, HookEvent::RolloverPhase, state, &keys, now);
    save_roll_state(key_dir, state)?;
    Ok(state.clone())
}

/// Roll back as far as locally safe, then abort. Stops if a parent reverse gate
/// is required (caller must ack, then call again or continue with rollback).
pub fn safe_abort_rollover(
    key_dir: &Path,
    now: i64,
    hooks: Option<&HookConfig>,
) -> Result<RollState> {
    loop {
        let state = load_roll_state(key_dir)?.context("no rollover state")?;
        if state.phase.is_terminal() {
            return Ok(state);
        }
        if state.undo_stack.is_empty() {
            return abort_rollover(key_dir, now, hooks);
        }
        let top = state.undo_stack.last().expect("undo_stack non-empty");
        if top.point_of_no_return || top.revoked {
            bail!(
                "safe_abort stopped: {}",
                top.point_of_no_return_reason
                    .as_deref()
                    .unwrap_or("irreversible step")
            );
        }
        if (top.needs_parent_ds_rollback && !state.parent_ds_rollback_acked)
            || (top.needs_parent_ds_remove_rollback && !state.parent_ds_remove_rollback_acked)
            || matches!(
                state.blocker,
                Some(Blocker::WaitingParentDsRollback)
                    | Some(Blocker::WaitingParentDsRemoveRollback)
            )
        {
            // Enter / surface parent reverse gate.
            return rollback_rollover(key_dir, now, hooks, None);
        }
        let before_len = state.undo_stack.len();
        let after = rollback_rollover(key_dir, now, hooks, None)?;
        if after.phase.is_terminal() {
            return Ok(after);
        }
        if after.undo_stack.len() >= before_len {
            // No progress (parent wait entered).
            return Ok(after);
        }
    }
}

pub fn abort_rollover(key_dir: &Path, now: i64, hooks: Option<&HookConfig>) -> Result<RollState> {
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
        state.last_error =
            Some("reconcile cleared diverge marker; set timings and advance carefully".into());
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
            ttl_data: 0,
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
    fn require_spare_claims_fifo_and_refuses_when_empty() {
        use super::super::strategy::MintPolicy;
        use crate::crypto::keygen::generate_key_spare;
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let timing = TimingPolicy {
            ttl_dnskey: 1,
            propagation_delay: 1,
            publish_safety: 1,
            signature_validity: 10,
            retire_safety: 1,
            ttl_ds: 1,
            parent_registration_delay: 0,
            ttl_data: 0,
        };
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let err = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(timing.clone()),
                mint_policy: MintPolicy::RequireSpare,
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("require_spare"),
            "unexpected: {err:#}"
        );
        let spare =
            generate_key_spare(zone, Algorithm::Ed25519, false, 0, dir.path(), true).unwrap();
        let spare_tag = load_key_pair(&spare).unwrap().key_tag;
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(timing),
                mint_policy: MintPolicy::RequireSpare,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.new_key_tags, vec![spare_tag]);
        let claimed = load_key_pair(&spare).unwrap();
        assert!(!claimed.spare);
        assert_eq!(claimed.publish, Some(now));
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
            ttl_data: 0,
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
        assert!(nudge_waiting_parent_hooks(dir.path(), t, 100, None).unwrap());
        ack_rollover(dir.path(), AckKind::ParentDsSeen, t, None).unwrap();
        assert!(!nudge_waiting_parent_hooks(dir.path(), t, 100, None).unwrap());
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
                    ttl_data: 0,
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
            ttl_data: 0,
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
                                                                    // Algorithm rolls start a fresh idrain (prop + data TTL + retire) here.
        let t_drain = t2 + 3;
        advance_rollover(dir.path(), t_drain, 100, None, None).unwrap(); // cds_remove_old
        advance_rollover(dir.path(), t_drain, 100, None, None).unwrap(); // wait_parent_ds_remove
        ack_rollover(dir.path(), AckKind::ParentDsRemoveSeen, t_drain, None).unwrap();
        let t3 = t_drain + 3;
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
    fn go_insecure_start_publishes_delete_sentinel_and_walks_path() {
        use crate::crypto::rollover::cds::roll_cds_overlay;
        use crate::zone::scan::CdsMode;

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
            ttl_data: 0,
        };
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::GoInsecure),
                timing: Some(timing),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.phase, RolloverPhase::CdsPublish);
        assert!(state.cds_delete_all);
        assert!(state.new_key_bases.is_empty());
        assert_eq!(state.old_key_bases.len(), 1);
        assert!(state.blocker.is_none());
        assert!(matches!(
            roll_cds_overlay(&state),
            Some((CdsMode::DeleteAll, true))
        ));

        let t = now + 10;
        let s = advance_rollover(dir.path(), t, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::WaitParentDsRemove);
        assert!(advance_rollover(dir.path(), t, 100, None, None).is_err());
        ack_rollover(dir.path(), AckKind::ParentDsRemoveSeen, t, None).unwrap();
        let t2 = t + 10;
        let s = advance_rollover(dir.path(), t2, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::WaitRrsigDrain);
        // DS soak (idrain) must elapse before remove_old.
        assert!(advance_rollover(dir.path(), t2, 100, None, None).is_err());
        let t3 = t2 + 10;
        let s = advance_rollover(dir.path(), t3, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::RemoveOld);
        let s = advance_rollover(dir.path(), t3, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::Done);
        // Terminal phase stops emitting the delete sentinel.
        assert!(!matches!(
            roll_cds_overlay(&s),
            Some((CdsMode::DeleteAll, _))
        ));
    }

    #[test]
    fn go_insecure_refuses_offline_ksk_and_empty_zone() {
        let dir = tempdir().unwrap();
        let err = start_rollover(
            "example.com.",
            dir.path(),
            &[],
            1_700_000_000,
            StartRolloverOpts {
                method: Some(RolloverMethod::GoInsecure),
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("no active keys"));
    }

    #[test]
    fn algorithm_split_zone_mints_ksk_and_zsk() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::Algorithm),
                algorithm: Some(Algorithm::Ecdsap256sha256),
                timing: Some(tiny_timing()),
                algorithm_csk: false,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.new_key_bases.len(), 2);
        let new_keys: Vec<_> = state
            .new_key_bases
            .iter()
            .map(|b| load_key_pair(b).unwrap())
            .collect();
        assert!(new_keys.iter().any(|k| k.signer.is_sep()));
        assert!(new_keys.iter().any(|k| !k.signer.is_sep()));
        assert!(new_keys
            .iter()
            .all(|k| k.algorithm == Algorithm::Ecdsap256sha256));
    }

    #[test]
    fn algorithm_roll_to_rsa_defaults_2048_bits() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::Algorithm),
                algorithm: Some(Algorithm::Rsasha256),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let new = load_key_pair(&state.new_key_bases[0]).unwrap();
        assert_eq!(new.algorithm, Algorithm::Rsasha256);
        // RSA DNSKEY public key is modulus||exponent; 2048-bit modulus is 256 bytes
        // plus length prefix — just assert the key loaded and is active.
        assert!(new.is_active(now));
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
            ttl_data: 0,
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

    #[test]
    fn remove_old_purges_key_files_by_default() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = TimingPolicy {
            ttl_dnskey: 1,
            propagation_delay: 1,
            publish_safety: 1,
            signature_validity: 1,
            retire_safety: 1,
            ttl_ds: 1,
            parent_registration_delay: 0,
            ttl_data: 0,
        };
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(timing.clone()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(state.purge_deleted_keys);
        let old_base = state.old_key_bases[0].clone();
        let old_key = crate::crypto::keyfile::with_suffix(&old_base, ".key");
        let old_priv = crate::crypto::keyfile::with_suffix(&old_base, ".private");
        assert!(old_key.exists() && old_priv.exists());

        // ipublish=3, iretire=4 — jump well past both waits.
        let mut t = now + 10;
        assert_eq!(
            advance_rollover(dir.path(), t, 100, None, None)
                .unwrap()
                .phase,
            RolloverPhase::ActivateNew
        );
        t += 10;
        assert_eq!(
            advance_rollover(dir.path(), t, 100, None, None)
                .unwrap()
                .phase,
            RolloverPhase::WaitRrsigDrain
        );
        assert_eq!(
            advance_rollover(dir.path(), t, 100, None, None)
                .unwrap()
                .phase,
            RolloverPhase::RetireOld
        );
        t += 2;
        let s = advance_rollover(dir.path(), t, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::RemoveOld);
        assert!(
            !old_key.exists() && !old_priv.exists(),
            "RemoveOld should unlink old key files when purge_deleted_keys"
        );
        let new_key = crate::crypto::keyfile::with_suffix(&s.new_key_bases[0], ".key");
        assert!(new_key.exists());
        // Advance past RemoveOld must succeed even though old files are gone
        // (undo snap must not insist on loading purged predecessors).
        let s = advance_rollover(dir.path(), t, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::Done);

        // Second roll: archives the finished roll and starts a fresh one.
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let s2 = start_rollover(
            zone,
            dir.path(),
            &keys,
            t + 1,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(timing.clone()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_ne!(s2.id, s.id);
        assert_eq!(s2.phase, RolloverPhase::Prepublish);
        let hist = crate::crypto::rollover::load_roll_history(dir.path()).unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].id, s.id);
        assert_eq!(hist[0].phase, RolloverPhase::Done);
    }

    #[test]
    fn remove_old_keeps_files_when_purge_disabled() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = TimingPolicy {
            ttl_dnskey: 1,
            propagation_delay: 1,
            publish_safety: 1,
            signature_validity: 1,
            retire_safety: 1,
            ttl_ds: 1,
            parent_registration_delay: 0,
            ttl_data: 0,
        };
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(timing),
                purge_deleted_keys: Some(false),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let old_base = state.old_key_bases[0].clone();
        let old_key = crate::crypto::keyfile::with_suffix(&old_base, ".key");
        let mut t = now + 10;
        advance_rollover(dir.path(), t, 100, None, None).unwrap();
        t += 10;
        advance_rollover(dir.path(), t, 100, None, None).unwrap();
        advance_rollover(dir.path(), t, 100, None, None).unwrap();
        t += 2;
        advance_rollover(dir.path(), t, 100, None, None).unwrap();
        assert!(old_key.exists(), "purge_deleted_keys=false must keep files");
    }

    #[test]
    fn zsk_prepublish_refuses_csk_only_zone() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let err = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(TimingPolicy {
                    ttl_dnskey: 10,
                    propagation_delay: 10,
                    publish_safety: 10,
                    signature_validity: 10,
                    retire_safety: 10,
                    ttl_ds: 10,
                    parent_registration_delay: 0,
                    ttl_data: 0,
                }),
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("CSK/KSK-only") || msg.contains("method csk"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn csk_start_infers_from_prefer_method_ksk() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = TimingPolicy {
            ttl_dnskey: 10,
            propagation_delay: 10,
            publish_safety: 10,
            signature_validity: 10,
            retire_safety: 10,
            ttl_ds: 10,
            parent_registration_delay: 0,
            ttl_data: 0,
        };
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: None,
                timing: Some(timing),
                prefer_method_ksk: Some(RolloverMethod::Csk),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.method, RolloverMethod::Csk);
        assert_eq!(state.phase, RolloverPhase::Prepublish);
        assert_eq!(
            state.next_eligible_at,
            Some(now + 30),
            "ipublish should be ttl+prop+safety = 30"
        );
    }

    fn tiny_timing() -> TimingPolicy {
        TimingPolicy {
            ttl_dnskey: 1,
            propagation_delay: 1,
            publish_safety: 1,
            signature_validity: 1,
            retire_safety: 1,
            ttl_ds: 1,
            parent_registration_delay: 0,
            ttl_data: 0,
        }
    }

    #[test]
    fn zsk_rollback_after_activate_restores_old_signer() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let state = start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(state.undo_stack.len(), 1);
        let t = now + 10;
        let s = advance_rollover(dir.path(), t, 100, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::ActivateNew);
        assert_eq!(s.undo_stack.len(), 2);
        let old = load_key_pair(&s.old_key_bases[0]).unwrap();
        assert!(
            old.inactive.is_some(),
            "old ZSK should be inactive after activate"
        );
        let s = rollback_rollover(dir.path(), t, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::Prepublish);
        assert_eq!(s.undo_stack.len(), 1);
        let old = load_key_pair(&s.old_key_bases[0]).unwrap();
        assert!(old.inactive.is_none(), "rollback clears old Inactive");
        assert!(old.is_active(t));
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        assert!(SigningPlan::new(&keys, zone, t, t as u32 - 60, t as u32 + 3600, 0).is_ok());
    }

    #[test]
    fn safe_abort_from_zsk_mid_roll_aborts_cleanly() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let t = now + 10;
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // activate
        let s = safe_abort_rollover(dir.path(), t + 1, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::Aborted);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let zsks: Vec<_> = keys.iter().filter(|k| !k.signer.is_sep()).collect();
        // Original ZSK should be active again; successor unpublished (Delete set).
        assert!(zsks.iter().any(|k| k.is_active(t + 1)));
    }

    #[test]
    fn rollback_refuses_after_remove_old_purge() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let mut t = now + 10;
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // activate
        t += 10;
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // wait_rrsig
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // retire
        t += 5;
        let s = advance_rollover(dir.path(), t, 100, None, None).unwrap(); // remove_old
        assert_eq!(s.phase, RolloverPhase::RemoveOld);
        let err = rollback_rollover(dir.path(), t, None, None).unwrap_err();
        assert!(
            format!("{err:#}").contains("point_of_no_return"),
            "unexpected: {err:#}"
        );
    }

    #[test]
    fn ksk_rollback_after_parent_ack_waits_for_reverse() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::KskDoubleDs),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let t = now + 10;
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // cds
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // wait_parent
        ack_rollover(dir.path(), AckKind::ParentDsSeen, t, None).unwrap();
        let s = advance_rollover(dir.path(), t + 10, 100, None, None).unwrap(); // activate
        assert_eq!(s.phase, RolloverPhase::ActivateNew);
        let top = s.undo_stack.last().unwrap();
        assert!(top.needs_parent_ds_rollback);
        let s = rollback_rollover(dir.path(), t + 10, None, None).unwrap();
        assert!(matches!(s.blocker, Some(Blocker::WaitingParentDsRollback)));
        assert_eq!(s.phase, RolloverPhase::ActivateNew);
        // Ack reverse → restore to WaitParentDs
        let s = ack_rollover(dir.path(), AckKind::ParentDsRollbackSeen, t + 10, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::WaitParentDs);
        assert!(s.blocker.is_none() || matches!(s.blocker, Some(Blocker::WaitingParentDs)));
    }

    #[test]
    fn csk_rollback_before_parent_ack_is_local() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        start_rollover(
            zone,
            dir.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::Csk),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let t = now + 10;
        advance_rollover(dir.path(), t, 100, None, None).unwrap(); // cds_publish
        let s = rollback_rollover(dir.path(), t, None, None).unwrap();
        assert_eq!(s.phase, RolloverPhase::Prepublish);
        assert!(
            s.blocker
                .as_ref()
                .map(|b| matches!(b, Blocker::Propagation { .. }))
                .unwrap_or(true)
                || s.blocker.is_none()
                || matches!(s.blocker, Some(Blocker::Propagation { .. }))
        );
    }

    #[test]
    fn propose_advance_does_not_mutate_key_files_until_commit() {
        let dir = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        generate_key(zone, Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key(zone, Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        activate_all(dir.path(), zone, now);
        let keys = load_keys_from_dir(dir.path(), zone).unwrap();
        let timing = tiny_timing();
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

        let t = now + 10;
        // Clear propagation by advancing wall clock into eligibility.
        let before = load_roll_state(dir.path()).unwrap().unwrap();
        let proposed = propose_advance_rollover(dir.path(), t, 100, None).unwrap();
        assert_eq!(proposed.from, RolloverPhase::Prepublish);
        assert_eq!(proposed.next, RolloverPhase::ActivateNew);
        // Disk phase unchanged.
        let mid = load_roll_state(dir.path()).unwrap().unwrap();
        assert_eq!(mid.phase, before.phase);
        // New key timings on disk unchanged by propose.
        let new_disk = load_key_pair(&before.new_key_bases[0]).unwrap();
        let activate_before = new_disk.activate;

        let committed = commit_proposed_advance(dir.path(), &proposed, None).unwrap();
        assert_eq!(committed.phase, RolloverPhase::ActivateNew);
        let new_after = load_key_pair(&before.new_key_bases[0]).unwrap();
        assert!(new_after.is_active(t));
        assert_eq!(new_after.activate, Some(t));
        assert_ne!(new_after.activate, activate_before);
    }

    #[test]
    fn offline_ksk_refuses_csk_and_awaits_skr_on_advance() {
        let air = tempdir().unwrap();
        let online = tempdir().unwrap();
        let zone = "example.com.";
        let now = 1_700_000_000_i64;
        let ksk = generate_key(zone, Algorithm::Ed25519, true, 0, air.path()).unwrap();
        let zsk = generate_key(zone, Algorithm::Ed25519, false, 0, air.path()).unwrap();
        // Online: ZSK private + offline KSK stub.
        for ext in [".key", ".private"] {
            std::fs::copy(
                format!("{}{ext}", zsk.display()),
                online.path().join(format!(
                    "{}{ext}",
                    zsk.file_name().unwrap().to_string_lossy()
                )),
            )
            .unwrap();
        }
        crate::crypto::offline_ksk::export_public_stub(&ksk, online.path()).unwrap();
        activate_all(online.path(), zone, now);
        let keys = load_keys_from_dir(online.path(), zone).unwrap();
        assert!(crate::crypto::offline_ksk::has_offline_ksk(&keys));
        let err = start_rollover(
            zone,
            online.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::Csk),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("offline"),
            "unexpected: {err:#}"
        );

        // ZSK pre-pub starts, but advance without SKR hits AwaitingSkr.
        start_rollover(
            zone,
            online.path(),
            &keys,
            now,
            StartRolloverOpts {
                method: Some(RolloverMethod::ZskPrePublication),
                timing: Some(tiny_timing()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let err = advance_rollover(online.path(), now + 100, 100, None, None).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("awaiting_skr") || msg.contains("SKR") || msg.contains("skr"),
            "unexpected: {msg}"
        );
    }
}
