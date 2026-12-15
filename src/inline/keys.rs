//! Live key reload, apex DNSKEY/CDS sync, and key-schedule helpers.

use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::rollover::{
    load_roll_state, next_timing_boundary, project_status, save_roll_state, Blocker, HookConfig,
    HookEvent, ZoneKeyStatus,
};
use crate::crypto::DnssecKey;
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::observe::{emit_lifecycle, EVENT_KEYS_RELOADED, EVENT_KEYS_SWEEP};
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{InlineZone, OwnerData};
use crate::name::SortKey;
use crate::rr::types;
use crate::sign::rrsig::{
    rrsig_algorithm, rrsig_key_tag, SigningPlan,
};
use crate::zone::scan::{apex_dnssec_records, CdsMode};
use anyhow::{Context, Result};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Apex DNSSEC emission policy (daemon owns these RRsets).
#[derive(Clone, Debug)]
pub struct ApexDnssecPolicy {
    pub cds_mode: CdsMode,
    pub emit_cdnskey: bool,
    pub dnskey_ttl: u32,
}

impl Default for ApexDnssecPolicy {
    fn default() -> Self {
        Self {
            cds_mode: CdsMode::None,
            emit_cdnskey: false,
            dnskey_ttl: 3600,
        }
    }
}

/// Reload keys from `key_dir`, rebuild [`SigningPlan`], sync apex DNSKEY/CDS.
pub fn reload_keys(
    zone: &mut InlineZone,
    key_dir: &Path,
    now: i64,
    policy: &ApexDnssecPolicy,
) -> Result<ZoneKeyStatus> {
    let keys = load_keys_from_dir(key_dir, &zone.cfg.apex)
        .with_context(|| format!("reloading keys from {}", key_dir.display()))?;
    let plan = SigningPlan::new(
        &keys,
        &zone.cfg.apex,
        now,
        zone.cfg.inception,
        zone.cfg.expiration,
        0,
    )?;
    zone.keys = keys;
    zone.plan = plan;
    sync_apex_dnssec(zone, now, policy)?;
    emit_lifecycle(
        EVENT_KEYS_RELOADED,
        &[
            ("zone", json!(zone.cfg.apex.as_str())),
            ("key_count", json!(zone.keys.len())),
        ],
    );
    project_status(&zone.cfg.apex, &zone.keys, now, Some(key_dir))
}

/// Replace apex DNSKEY / CDS / CDNSKEY from the current key ring and update denial bitmaps.
pub fn sync_apex_dnssec(
    zone: &mut InlineZone,
    now: i64,
    policy: &ApexDnssecPolicy,
) -> Result<()> {
    let apex_key = zone.apex_key()?;
    let mut entry = zone.store.get_data(&apex_key)?.unwrap_or_else(|| OwnerData {
        owner: zone.cfg.apex.clone(),
        records: Vec::new(),
    });
    let before_types: BTreeSet<_> = entry
        .records
        .iter()
        .filter(|r| matches!(r.rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY))
        .map(|r| r.rtype)
        .collect();
    entry
        .records
        .retain(|r| !matches!(r.rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY));
    let extra = apex_dnssec_records(
        &zone.cfg.apex,
        &zone.keys,
        now,
        policy.cds_mode.clone(),
        policy.emit_cdnskey,
        policy.dnskey_ttl,
        policy.dnskey_ttl,
    )?;
    for (rtype, ttl, rdata) in extra {
        entry.upsert_rr(rtype, ttl, rdata);
    }
    let after_types: BTreeSet<_> = entry
        .records
        .iter()
        .filter(|r| matches!(r.rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY))
        .map(|r| r.rtype)
        .collect();
    zone.store.insert_data(apex_key.clone(), entry)?;

    let mut dummy = SignedDiff {
        from_serial: zone.soa_serial(),
        to_serial: zone.soa_serial(),
        changes: Vec::new(),
    };
    if before_types != after_types {
        let apex_name = zone.cfg.apex.clone();
        match zone.cfg.denial {
            crate::inline::state::DenialMode::Nsec => {
                nsec_incr::nsec_ensure(zone, &mut dummy, &apex_name)?;
            }
            crate::inline::state::DenialMode::Nsec3 => {
                nsec3_incr::nsec3_ensure(zone, &mut dummy, &apex_name)?;
            }
        }
    }
    // Always re-sign apex DNSSEC RRsets so RRSIGs cover current key material
    // (type set may be unchanged when only DNSKEY RDATA changes).
    for &rtype in &[types::T_DNSKEY, types::T_CDS, types::T_CDNSKEY] {
        if after_types.contains(&rtype) {
            resign_apex_dnssec_rrset(zone, &mut dummy, &apex_key, rtype)?;
        } else if before_types.contains(&rtype) {
            if let Some(old_sigs) = zone.store.remove_rrsigs(&apex_key, rtype)? {
                for s in old_sigs {
                    dummy.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
                }
            }
            sign_queue::unqueue(zone, &apex_key, rtype);
        }
    }
    sign_queue::flush_signatures(zone, &mut dummy)?;
    Ok(())
}

fn resign_apex_dnssec_rrset(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    apex_key: &SortKey,
    rtype: u16,
) -> Result<()> {
    let data = zone
        .store
        .get_data(apex_key)?
        .context("apex missing during DNSSEC resign")?;
    let owner = data.owner.clone();
    if let Some(old_sigs) = zone.store.remove_rrsigs(apex_key, rtype)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, apex_key, rtype);
    let rdatas: Vec<Vec<u8>> = data
        .records
        .iter()
        .filter(|r| r.rtype == rtype)
        .map(|r| r.rdata.clone())
        .collect();
    if rdatas.is_empty() {
        return Ok(());
    }
    let ttl = data
        .records
        .iter()
        .filter(|r| r.rtype == rtype)
        .map(|r| r.ttl)
        .min()
        .unwrap_or(3600);
    sign_queue::queue_rrset(
        zone,
        diff,
        QueuedRrset {
            key: apex_key.clone(),
            owner,
            rtype,
            ttl,
            rdatas,
        },
    )?;
    Ok(())
}

/// True when stored RRSIGs for this RRset are not exactly the current plan's signer set.
pub fn rrset_needs_keyset_resign(
    zone: &InlineZone,
    sigs: &[crate::inline::state::StoredRrsig],
    rtype: u16,
) -> Result<bool> {
    let expected: BTreeSet<(u8, u16)> = zone
        .plan
        .keys(&zone.keys, rtype)
        .map(|k| (k.algorithm.number(), k.key_tag))
        .collect();
    let mut actual = BTreeSet::new();
    for s in sigs {
        actual.insert((rrsig_algorithm(&s.rdata)?, rrsig_key_tag(&s.rdata)?));
    }
    Ok(actual != expected)
}

#[derive(Clone, Debug, Default)]
pub struct KeysetSweepStats {
    pub examined: usize,
    pub resigned: usize,
    pub mismatched: usize,
}

/// One budgeted pass that resigns RRsets whose signatures do not match the plan.
pub fn keyset_sweep_shard(
    zone: &mut InlineZone,
    policy: &crate::inline::resign::ResignPolicy,
    cursor: &mut Option<(crate::name::SortKey, u16)>,
    examine_budget: usize,
    resign_limit: usize,
    now: i64,
    bump_serial: bool,
) -> Result<(Option<SignedDiff>, KeysetSweepStats)> {
    crate::inline::resign::resign_shard_for_keyset(
        zone,
        policy,
        cursor,
        examine_budget,
        resign_limit,
        now,
        bump_serial,
    )
}

/// Update roll-state resign percent from a full scan estimate (examined sample).
pub fn update_roll_resign_progress(
    key_dir: &Path,
    percent: u8,
    now: i64,
) -> Result<()> {
    let Some(mut state) = load_roll_state(key_dir)? else {
        return Ok(());
    };
    state.resign_percent = percent.min(100);
    if percent >= 100 {
        if matches!(state.blocker, Some(Blocker::Resign { .. })) {
            state.blocker = None;
        }
    } else {
        state.blocker = Some(Blocker::Resign { percent });
    }
    state.updated_at = now;
    save_roll_state(key_dir, &state)?;
    emit_lifecycle(
        EVENT_KEYS_SWEEP,
        &[
            ("resign_percent", json!(percent)),
            ("zone", json!(state.zone.as_str())),
        ],
    );
    Ok(())
}

pub fn next_key_wake(keys: &[DnssecKey], now: i64) -> Option<i64> {
    next_timing_boundary(keys, now)
}

/// Phase-aware CDS/CDNSKEY emission for KSK/CSK parental signalling.
///
/// - Before `cds_publish`: no CDS.
/// - `cds_publish` … before `cds_remove_old`: advertise old+new SEP (double-DS).
/// - From `cds_remove_old` onward (while roll active): advertise **new SEP only**.
/// - `cds_delete_all` on roll state forces the RFC 8078 delete sentinel.
pub fn policy_for_roll(key_dir: &Path, base: ApexDnssecPolicy) -> Result<ApexDnssecPolicy> {
    let state = load_roll_state(key_dir)?;
    Ok(policy_for_roll_state(state.as_ref(), base))
}

/// Like [`policy_for_roll`], but takes an in-memory [`RollState`] (for propose/candidate).
pub fn policy_for_roll_state(
    state: Option<&crate::crypto::rollover::RollState>,
    base: ApexDnssecPolicy,
) -> ApexDnssecPolicy {
    use crate::crypto::rollover::RolloverPhase;
    let mut p = base;
    let Some(state) = state else {
        return p;
    };
    if state.cds_delete_all {
        p.cds_mode = CdsMode::DeleteAll;
        p.emit_cdnskey = true;
        return p;
    }
    if !state.method.requires_parent_ds_ack()
        || matches!(
            state.phase,
            RolloverPhase::Done
                | RolloverPhase::Aborted
                | RolloverPhase::Planned
                | RolloverPhase::Prepublish
                | RolloverPhase::DoubleSign
        )
    {
        return p;
    }
    let after_remove = matches!(
        state.phase,
        RolloverPhase::CdsRemoveOld
            | RolloverPhase::WaitParentDsRemove
            | RolloverPhase::RetireOld
            | RolloverPhase::RemoveOld
            | RolloverPhase::Revoking
            | RolloverPhase::WaitTrustAnchor
    );
    let tags = if after_remove {
        state.new_key_tags.clone()
    } else {
        let mut t = state.old_key_tags.clone();
        t.extend(state.new_key_tags.iter().copied());
        t.sort_unstable();
        t.dedup();
        t
    };
    p.cds_mode = CdsMode::SepKeys {
        include_tags: Some(tags),
    };
    p.emit_cdnskey = true;
    p
}

/// Install a prepared key ring + plan and sync apex DNSSEC (no disk key reload).
pub fn install_keys(
    zone: &mut InlineZone,
    keys: Vec<DnssecKey>,
    now: i64,
    policy: &ApexDnssecPolicy,
) -> Result<()> {
    let plan = SigningPlan::new(
        &keys,
        &zone.cfg.apex,
        now,
        zone.cfg.inception,
        zone.cfg.expiration,
        0,
    )?;
    zone.keys = keys;
    zone.plan = plan;
    sync_apex_dnssec(zone, now, policy)?;
    Ok(())
}

/// Reload key ring + plan from disk without rewriting apex RRsets.
///
/// Used after promoting a reviewed candidate so published bytes stay exact.
pub fn reload_key_ring(zone: &mut InlineZone, key_dir: &Path, now: i64) -> Result<()> {
    let keys = load_keys_from_dir(key_dir, &zone.cfg.apex)
        .with_context(|| format!("reloading keys from {}", key_dir.display()))?;
    let plan = SigningPlan::new(
        &keys,
        &zone.cfg.apex,
        now,
        zone.cfg.inception,
        zone.cfg.expiration,
        0,
    )?;
    zone.keys = keys;
    zone.plan = plan;
    Ok(())
}

/// Strip client-supplied apex DNSKEY/CDS/CDNSKEY/ZONEMD (daemon is authoritative).
pub fn strip_apex_dnssec_rrs(records: &mut Vec<(u16, u32, Vec<u8>)>) {
    records.retain(|(rtype, _, _)| {
        !matches!(
            *rtype,
            types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY | types::T_ZONEMD
        )
    });
}

pub fn key_dir_hint(zone_name: &str, keys_root: Option<&Path>, explicit: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p);
    }
    let root = keys_root?;
    let label = zone_name.trim_end_matches('.');
    Some(root.join(label))
}

/// Re-export hook event names used by observe.
pub fn emit_hook_event(cfg: &HookConfig, event: HookEvent, payload: &crate::crypto::rollover::HookPayload) {
    let _ = crate::crypto::rollover::dispatch_hooks(cfg, event, payload);
}
