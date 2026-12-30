//! Live key reload, apex DNSKEY/CDS sync, and key-schedule helpers.

use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::peer_dnskey::validate_peers_against_local;
use crate::crypto::rollover::{
    load_roll_state, next_timing_boundary, project_status, roll_cds_overlay, save_roll_state,
    Blocker, HookConfig, HookEvent, ZoneKeyStatus,
};
use crate::crypto::DnssecKey;
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::observe::{emit_lifecycle, EVENT_KEYS_RELOADED, EVENT_KEYS_SWEEP};
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{InlineZone, OwnerData, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types::{self, RrType};
use crate::sign::rrsig::{rrsig_algorithm, rrsig_key_tag, SigningPlan};
use crate::zone::scan::{apex_dnssec_records, CdsMode};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Apex DNSSEC emission policy (daemon owns these RRsets).
#[derive(Clone, Debug)]
pub struct ApexDnssecPolicy {
    pub cds_mode: CdsMode,
    pub emit_cdnskey: bool,
    pub dnskey_ttl: u32,
    /// CDS/CDNSKEY TTL; `0` matches `dnskey_ttl`.
    pub cds_ttl: u32,
    /// CDS digest types; empty means SHA-256 only.
    pub cds_digests: Vec<crate::crypto::ds::DigestType>,
}

impl Default for ApexDnssecPolicy {
    fn default() -> Self {
        Self {
            cds_mode: CdsMode::None,
            emit_cdnskey: false,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        }
    }
}

/// Reload keys from `key_dir`, rebuild [`SigningPlan`], sync apex DNSKEY/CDS.
///
/// Returns a [`SignedDiff`] when apex DNSKEY/CDS/CDNSKEY RDATA changed (SOA bumped).
/// Under redb (`memory_limit`), changes are committed before return so stream-mode
/// AXFR (committed tables only) can see the published successor during prepublish.
pub fn reload_keys(
    zone: &mut InlineZone,
    key_dir: &Path,
    now: i64,
    policy: &ApexDnssecPolicy,
    serial_policy: crate::serial::SerialPolicy,
) -> Result<(ZoneKeyStatus, Option<SignedDiff>)> {
    let keys = load_keys_from_dir(key_dir, &zone.cfg.apex)
        .with_context(|| format!("reloading keys from {}", key_dir.display()))?;
    validate_peers_against_local(&keys, &zone.peer_dnskeys, now, &zone.cfg.sign_alg)?;
    let plan = SigningPlan::with_opts(
        &keys,
        &zone.cfg.apex,
        now,
        zone.cfg.inception,
        zone.cfg.expiration,
        0,
        &zone.cfg.sign_alg,
    )?;
    zone.keys = keys;
    zone.plan = plan;

    zone.begin_write()?;
    let sync = (|| {
        let mut diff = sync_apex_dnssec(zone, now, policy)?;
        if !diff.is_empty() {
            let from = zone.soa_serial();
            let to = crate::serial::next_serial(serial_policy, from, now);
            crate::inline::apply::bump_soa_serial(zone, &mut diff, to)?;
            zone.set_soa_serial(to)?;
            // Re-sign SOA after serial bump.
            let apex_key = zone.apex_key()?;
            resign_apex_dnssec_rrset(zone, &mut diff, &apex_key, types::T_SOA)?;
            sign_queue::flush_signatures(zone, &mut diff)?;
            diff.from_serial = from;
            diff.to_serial = to;
        }
        Ok(diff)
    })();
    let diff = match sync {
        Ok(d) => {
            zone.commit_write()?;
            d
        }
        Err(e) => {
            zone.abort_write();
            return Err(e);
        }
    };

    emit_lifecycle(
        EVENT_KEYS_RELOADED,
        &[
            ("zone", json!(zone.cfg.apex.as_str())),
            ("key_count", json!(zone.keys.len())),
            ("apex_changed", json!(!diff.is_empty())),
            ("serial", json!(zone.soa_serial())),
        ],
    );
    let status = project_status(&zone.cfg.apex, &zone.keys, now, Some(key_dir))?;
    Ok((status, if diff.is_empty() { None } else { Some(diff) }))
}

/// Replace apex DNSKEY / CDS / CDNSKEY from the current key ring and update denial bitmaps.
///
/// Returns a [`SignedDiff`] of apex DNSSEC RR changes (empty when unchanged).
/// Caller must hold/commit a write batch for redb-backed stores.
pub fn sync_apex_dnssec(
    zone: &mut InlineZone,
    now: i64,
    policy: &ApexDnssecPolicy,
) -> Result<SignedDiff> {
    let apex_key = zone.apex_key()?;
    let apex_owner = zone.cfg.apex.clone();
    let serial = zone.soa_serial();
    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .unwrap_or_else(|| OwnerData {
            owner: apex_owner.clone(),
            records: Vec::new(),
        });

    let manage_csync = zone.csync.is_some();
    let before: Vec<(u16, u32, Vec<u8>)> = entry
        .records
        .iter()
        .filter(|r| {
            matches!(r.rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY)
                || (manage_csync && r.rtype == types::T_CSYNC)
        })
        .map(|r| (r.rtype, r.ttl, r.rdata.clone()))
        .collect();
    let before_types: BTreeSet<_> = before.iter().map(|(t, _, _)| *t).collect();

    entry.records.retain(|r| {
        !(matches!(r.rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY)
            || (manage_csync && r.rtype == types::T_CSYNC))
    });
    validate_peers_against_local(&zone.keys, &zone.peer_dnskeys, now, &zone.cfg.sign_alg)?;
    if matches!(policy.cds_mode, CdsMode::DeleteAll) && !zone.peer_dnskeys.is_empty() {
        anyhow::bail!(
            "CDS delete-all (RFC 8078 sentinel) refused while multi-signer peer keys are configured"
        );
    }
    // Model 2 steady state: peer SEPs imply continuous union CDS (local + peer).
    let mut policy = policy.clone();
    if zone.peer_dnskeys.iter().any(|p| p.is_sep()) && matches!(policy.cds_mode, CdsMode::None) {
        policy.cds_mode = CdsMode::SepKeys { include_tags: None };
        policy.emit_cdnskey = true;
    }
    // Offline KSK: the ceremony SKR covers DNSKEY/CDS/CDNSKEY. Publish CDS so
    // those pre-signed RRSIGs can be spliced (inline otherwise omits CDS until
    // a parent-DS roll phase).
    if zone.skr.is_some() && matches!(policy.cds_mode, CdsMode::None) {
        policy.cds_mode = CdsMode::SepKeys { include_tags: None };
        policy.emit_cdnskey = true;
    }
    let mut extra = apex_dnssec_records(
        &zone.cfg.apex,
        &zone.keys,
        now,
        policy.cds_mode.clone(),
        policy.emit_cdnskey,
        policy.dnskey_ttl,
        if policy.cds_ttl == 0 {
            policy.dnskey_ttl
        } else {
            policy.cds_ttl
        },
        &policy.cds_digests,
    )?;
    // RFC 8901 Model 2: ZSK peers → DNSKEY; SEP peers → CDS/CDNSKEY when emitting.
    for peer in &zone.peer_dnskeys {
        let rd = peer.dnskey_rdata();
        if peer.is_zsk() {
            if !extra
                .iter()
                .any(|(t, _, r)| *t == types::T_DNSKEY && r == &rd)
            {
                extra.push((types::T_DNSKEY, policy.dnskey_ttl, rd));
            }
        } else if peer.is_sep()
            && peer.publish_cds
            && matches!(policy.cds_mode, CdsMode::SepKeys { .. })
        {
            if policy.emit_cdnskey
                && !extra
                    .iter()
                    .any(|(t, _, r)| *t == types::T_CDNSKEY && r == &rd)
            {
                extra.push((
                    types::T_CDNSKEY,
                    if policy.cds_ttl == 0 {
                        policy.dnskey_ttl
                    } else {
                        policy.cds_ttl
                    },
                    rd.clone(),
                ));
            }
            for digest in crate::crypto::ds::cds_digests_or_default(&policy.cds_digests) {
                let ds = crate::crypto::ds::cds_rdata_from_dnskey(
                    &zone.cfg.apex,
                    peer.key_tag,
                    peer.algorithm,
                    &rd,
                    digest,
                )?;
                if !extra.iter().any(|(t, _, r)| *t == types::T_CDS && r == &ds) {
                    extra.push((
                        types::T_CDS,
                        if policy.cds_ttl == 0 {
                            policy.dnskey_ttl
                        } else {
                            policy.cds_ttl
                        },
                        ds,
                    ));
                }
            }
        }
    }
    // Signer-owned CSYNC (RFC 7477): single RR at apex; serial tracks SOA.
    if let Some(ref desire) = zone.csync {
        let rd = desire.to_rdata(serial)?;
        extra.push((types::T_CSYNC, desire.ttl, rd));
    }

    for (rtype, ttl, rdata) in &extra {
        entry.upsert_rr(*rtype, *ttl, rdata.clone());
    }
    let after_types: BTreeSet<_> = extra.iter().map(|(t, _, _)| *t).collect();

    // Unchanged published set — nothing to write (avoid resign/serial churn).
    // TTL is part of the published RRset: a timing change must rewrite DNSKEY/CDS.
    let before_set: BTreeSet<(u16, u32, Vec<u8>)> = before
        .iter()
        .map(|(t, ttl, r)| (*t, *ttl, r.clone()))
        .collect();
    let after_set: BTreeSet<(u16, u32, Vec<u8>)> = extra
        .iter()
        .map(|(t, ttl, r)| (*t, *ttl, r.clone()))
        .collect();
    if before_set == after_set {
        return Ok(SignedDiff {
            from_serial: serial,
            to_serial: serial,
            changes: Vec::new(),
        });
    }

    let mut diff = SignedDiff {
        from_serial: serial,
        to_serial: serial,
        changes: Vec::new(),
    };
    for (rtype, ttl, rdata) in &before {
        if !after_set.contains(&(*rtype, *ttl, rdata.clone())) {
            diff.push_delete(apex_owner.clone(), *rtype, *ttl, rdata.clone());
        }
    }
    for (rtype, ttl, rdata) in &extra {
        if !before_set.contains(&(*rtype, *ttl, rdata.clone())) {
            diff.push_add(apex_owner.clone(), *rtype, *ttl, rdata.clone());
        }
    }

    zone.store.insert_data(apex_key.clone(), entry)?;

    if before_types != after_types {
        match zone.cfg.denial {
            crate::inline::state::DenialMode::Nsec => {
                nsec_incr::nsec_ensure(zone, &mut diff, &apex_owner)?;
            }
            crate::inline::state::DenialMode::Nsec3
            | crate::inline::state::DenialMode::Nsec3OptOut => {
                nsec3_incr::nsec3_ensure(zone, &mut diff, &apex_owner)?;
            }
        }
    }
    // Re-sign apex DNSSEC RRsets so RRSIGs cover current key material.
    // Opt-in offline KSK: DNSKEY/CDS/CDNSKEY RRSIGs come from the SKR.
    let offline_dnskey = zone.plan.dnskey_is_offline();
    for &rtype in &[
        types::T_DNSKEY,
        types::T_CDS,
        types::T_CDNSKEY,
        types::T_CSYNC,
    ] {
        if after_types.contains(&rtype) {
            if offline_dnskey && matches!(rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY)
            {
                install_skr_rrsigs(zone, &mut diff, &apex_key, rtype, now)?;
            } else {
                resign_apex_dnssec_rrset(zone, &mut diff, &apex_key, rtype)?;
            }
        } else if before_types.contains(&rtype) {
            if let Some(old_sigs) = zone.store.remove_rrsigs(&apex_key, rtype)? {
                for s in old_sigs {
                    diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
                }
            }
            sign_queue::unqueue(zone, &apex_key, rtype);
        }
    }
    sign_queue::flush_signatures(zone, &mut diff)?;

    // Multi-signer NS merge: keep apex NS (+ in-bailiwick glue) aligned with
    // the ownership set after DNSKEY/CDS/CSYNC sync.
    if zone.ns_merge {
        let _ = crate::inline::peer_ns::ensure_local_seeded(zone)?;
        let ns_set = zone.peer_ns.clone();
        let ns_diff = crate::inline::peer_ns::sync_apex_ns(zone, &ns_set)?;
        for ch in ns_diff.changes {
            diff.changes.push(ch);
        }
    }
    Ok(diff)
}

/// Splice SKR RRSIGs for an apex DNSKEY/CDS/CDNSKEY RRset (fail closed).
fn install_skr_rrsigs(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    apex_key: &crate::name::SortKey,
    rtype: RrType,
    now: i64,
) -> Result<()> {
    use crate::crypto::offline_ksk::{match_bundle, ApexRrset, SkrRr};
    let entry = zone
        .store
        .get_data(apex_key)?
        .context("apex missing for SKR install")?;
    let mut dnskeys = Vec::new();
    let mut cds = Vec::new();
    let mut cdnskey = Vec::new();
    let mut dnskey_ttl = 0u32;
    let mut cds_ttl = 0u32;
    for r in &entry.records {
        match r.rtype {
            types::T_DNSKEY => {
                dnskey_ttl = r.ttl;
                dnskeys.push(SkrRr {
                    rtype: r.rtype,
                    ttl: r.ttl,
                    rdata: r.rdata.clone(),
                });
            }
            types::T_CDS => {
                cds_ttl = r.ttl;
                cds.push(SkrRr {
                    rtype: r.rtype,
                    ttl: r.ttl,
                    rdata: r.rdata.clone(),
                });
            }
            types::T_CDNSKEY => {
                cds_ttl = r.ttl;
                cdnskey.push(SkrRr {
                    rtype: r.rtype,
                    ttl: r.ttl,
                    rdata: r.rdata.clone(),
                });
            }
            _ => {}
        }
    }
    let want = ApexRrset {
        dnskey: {
            let mut v: Vec<_> = dnskeys.into_iter().map(|r| r.rdata).collect();
            v.sort();
            v.dedup();
            v
        },
        cds: {
            let mut v: Vec<_> = cds.into_iter().map(|r| r.rdata).collect();
            v.sort();
            v.dedup();
            v
        },
        cdnskey: {
            let mut v: Vec<_> = cdnskey.into_iter().map(|r| r.rdata).collect();
            v.sort();
            v.dedup();
            v
        },
        dnskey_ttl,
        cds_ttl,
    };
    let matched_sigs: Vec<_> = {
        let skr = zone
            .skr
            .as_ref()
            .context("offline KSK mode active but no SKR loaded")?;
        let bundle = match_bundle(skr, &want, now, 0).context("matching SKR for inline apex")?;
        bundle
            .rrsigs
            .iter()
            .filter(|s| s.rdata.len() >= 2 && u16::from_be_bytes([s.rdata[0], s.rdata[1]]) == rtype)
            .map(|s| (s.ttl, s.rdata.clone()))
            .collect()
    };
    if let Some(old_sigs) = zone.store.remove_rrsigs(apex_key, rtype)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, apex_key, rtype);
    let apex_owner = zone.cfg.apex.clone();
    let mut sigs: Vec<StoredRrsig> = Vec::new();
    for (ttl, rdata) in matched_sigs {
        sigs.push(StoredRrsig {
            owner: apex_owner.clone(),
            type_covered: rtype,
            ttl,
            rdata: rdata.clone(),
        });
        diff.push_add(apex_owner.clone(), types::T_RRSIG, ttl, rdata);
    }
    if sigs.is_empty() {
        bail!("SKR bundle has no RRSIG for type {rtype}");
    }
    zone.store.insert_rrsigs(apex_key.clone(), rtype, sigs)?;
    Ok(())
}

/// Remove signer-owned apex CSYNC (after clearing [`InlineZone::csync`]).
pub fn clear_apex_csync(zone: &mut InlineZone) -> Result<SignedDiff> {
    let apex_key = zone.apex_key()?;
    let apex_owner = zone.cfg.apex.clone();
    let serial = zone.soa_serial();
    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .unwrap_or_else(|| OwnerData {
            owner: apex_owner.clone(),
            records: Vec::new(),
        });
    let removed: Vec<_> = entry
        .records
        .iter()
        .filter(|r| r.rtype == types::T_CSYNC)
        .map(|r| (r.ttl, r.rdata.clone()))
        .collect();
    if removed.is_empty() {
        return Ok(SignedDiff {
            from_serial: serial,
            to_serial: serial,
            changes: Vec::new(),
        });
    }
    entry.records.retain(|r| r.rtype != types::T_CSYNC);
    zone.store.insert_data(apex_key.clone(), entry)?;
    let mut diff = SignedDiff {
        from_serial: serial,
        to_serial: serial,
        changes: Vec::new(),
    };
    for (ttl, rdata) in &removed {
        diff.push_delete(apex_owner.clone(), types::T_CSYNC, *ttl, rdata.clone());
    }
    if let Some(old_sigs) = zone.store.remove_rrsigs(&apex_key, types::T_CSYNC)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, &apex_key, types::T_CSYNC);
    match zone.cfg.denial {
        crate::inline::state::DenialMode::Nsec => {
            nsec_incr::nsec_ensure(zone, &mut diff, &apex_owner)?;
        }
        crate::inline::state::DenialMode::Nsec3 | crate::inline::state::DenialMode::Nsec3OptOut => {
            nsec3_incr::nsec3_ensure(zone, &mut diff, &apex_owner)?;
        }
    }
    sign_queue::flush_signatures(zone, &mut diff)?;
    Ok(diff)
}

/// Local published SEP key tags (for parent-agent `--cds-owned-tags`).
pub fn local_owned_sep_tags(keys: &[DnssecKey], now: i64) -> Vec<u16> {
    let mut tags: Vec<u16> = keys
        .iter()
        .filter(|k| k.is_published(now) && k.signer.is_sep())
        .map(|k| k.key_tag)
        .collect();
    tags.sort_unstable();
    tags.dedup();
    tags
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
    serial_policy: crate::serial::SerialPolicy,
) -> Result<(Option<SignedDiff>, KeysetSweepStats)> {
    crate::inline::resign::resign_shard_for_keyset(
        zone,
        policy,
        cursor,
        examine_budget,
        resign_limit,
        now,
        bump_serial,
        serial_policy,
    )
}

/// Update roll-state resign percent from a full scan estimate (examined sample).
pub fn update_roll_resign_progress(key_dir: &Path, percent: u8, now: i64) -> Result<()> {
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
    let mut p = base;
    let Some(state) = state else {
        return p;
    };
    // Early parent-DS phases: keep base (typically CdsMode::None). Overlay
    // `CdsMode::None` would also be fine; only apply when the phase wants CDS.
    match roll_cds_overlay(state) {
        None => p,
        Some((CdsMode::None, _)) => p,
        Some((mode, emit_cdnskey)) => {
            p.cds_mode = mode;
            p.emit_cdnskey = emit_cdnskey;
            p
        }
    }
}

/// Install a prepared key ring + plan and sync apex DNSSEC (no disk key reload).
///
/// Returns a diff when apex DNSKEY/CDS changed; caller should commit + publish.
pub fn install_keys(
    zone: &mut InlineZone,
    keys: Vec<DnssecKey>,
    now: i64,
    policy: &ApexDnssecPolicy,
) -> Result<SignedDiff> {
    let plan = SigningPlan::with_opts(
        &keys,
        &zone.cfg.apex,
        now,
        zone.cfg.inception,
        zone.cfg.expiration,
        0,
        &zone.cfg.sign_alg,
    )?;
    zone.keys = keys;
    zone.plan = plan;
    sync_apex_dnssec(zone, now, policy)
}

/// Reload key ring + plan from disk without rewriting apex RRsets.
///
/// Used after promoting a reviewed candidate so published bytes stay exact.
pub fn reload_key_ring(zone: &mut InlineZone, key_dir: &Path, now: i64) -> Result<()> {
    let keys = load_keys_from_dir(key_dir, &zone.cfg.apex)
        .with_context(|| format!("reloading keys from {}", key_dir.display()))?;
    validate_peers_against_local(&keys, &zone.peer_dnskeys, now, &zone.cfg.sign_alg)?;
    let plan = SigningPlan::with_opts(
        &keys,
        &zone.cfg.apex,
        now,
        zone.cfg.inception,
        zone.cfg.expiration,
        0,
        &zone.cfg.sign_alg,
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

pub fn key_dir_hint(
    zone_name: &str,
    keys_root: Option<&Path>,
    explicit: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p);
    }
    let root = keys_root?;
    let label = zone_name.trim_end_matches('.');
    Some(root.join(label))
}

/// Re-export hook event names used by observe.
pub fn emit_hook_event(
    cfg: &HookConfig,
    event: HookEvent,
    payload: &crate::crypto::rollover::HookPayload,
) {
    let _ = crate::crypto::rollover::dispatch_hooks(cfg, event, payload);
}
