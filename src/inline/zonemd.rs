//! ZONEMD (RFC 8976 SIMPLE) at periodic publish time.
//!
//! Hashing runs inside [`crate::inline::serve::ZoneRuntime::publish_now`] under the
//! serve lock. Stream mode refuses to start when `signing.zonemd` is set.

use crate::cli::ZonemdHash;
use crate::denial::nsec::NsecRecord;
use crate::denial::nsec3::{Nsec3Params, Nsec3Record};
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{DenialMode, InlineZone, OwnerData};
use crate::inline::store::ZoneStore;
use crate::name::key::encode_sort_key;
use crate::name::SortKey;
use crate::output::ZonemdHasher;
use crate::rr::types;
use anyhow::{ensure, Context, Result};
use std::time::Duration;

/// Feed every signed RR in RFC 8976 canonical order into `hasher`.
///
/// Merges data + denial + RRSIGs by owner `SortKey` without materializing the
/// whole zone. Call only after write batches are committed.
pub fn feed_canonical_signed_rrs(
    store: &dyn ZoneStore,
    apex: &str,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    hasher: &mut ZonemdHasher,
) -> Result<()> {
    match denial {
        DenialMode::Nsec => feed_nsec_zone(store, hasher),
        DenialMode::Nsec3 => {
            let p = nsec3.context("NSEC3 params required for ZONEMD")?;
            feed_nsec3_zone(store, apex, p, hasher)
        }
    }
}

fn feed_nsec_zone(store: &dyn ZoneStore, hasher: &mut ZonemdHasher) -> Result<()> {
    // Every NSEC owner has OwnerData in this codebase (see view.rs).
    let mut after: Option<SortKey> = None;
    while let Some(dk) = store.next_data_key(after.as_ref())? {
        emit_data_owner(store, &dk, DenialMode::Nsec, None, hasher)?;
        after = Some(dk);
    }
    Ok(())
}

fn feed_nsec3_zone(
    store: &dyn ZoneStore,
    apex: &str,
    params: &Nsec3Params,
    hasher: &mut ZonemdHasher,
) -> Result<()> {
    let mut data_after: Option<SortKey> = None;
    let mut nsec3_after: Option<[u8; 20]> = None;
    loop {
        let next_data = store.next_data_key(data_after.as_ref())?;
        let next_hash = store.next_nsec3_hash(nsec3_after.as_ref())?;
        let next_n3 = match &next_hash {
            Some(h) => {
                let node = store
                    .get_nsec3(h)?
                    .with_context(|| format!("missing NSEC3 node for hash {}", hex::encode(h)))?;
                let key = encode_sort_key(&node.owner, apex)
                    .with_context(|| format!("NSEC3 owner {} under {apex}", node.owner))?;
                Some((*h, key))
            }
            None => None,
        };
        match (next_data, next_n3) {
            (None, None) => break,
            (Some(dk), None) => {
                emit_data_owner(store, &dk, DenialMode::Nsec3, Some(params), hasher)?;
                data_after = Some(dk);
            }
            (None, Some((hash, _))) => {
                emit_nsec3_owner(store, &hash, params, hasher)?;
                nsec3_after = Some(hash);
            }
            (Some(dk), Some((hash, nk))) => {
                if dk <= nk {
                    emit_data_owner(store, &dk, DenialMode::Nsec3, Some(params), hasher)?;
                    data_after = Some(dk);
                } else {
                    emit_nsec3_owner(store, &hash, params, hasher)?;
                    nsec3_after = Some(hash);
                }
            }
        }
    }
    Ok(())
}

fn emit_data_owner(
    store: &dyn ZoneStore,
    key: &SortKey,
    denial: DenialMode,
    _nsec3: Option<&Nsec3Params>,
    hasher: &mut ZonemdHasher,
) -> Result<()> {
    let data = store
        .get_data(key)?
        .context("data owner missing during ZONEMD feed")?;
    let owner = data.owner.clone();
    let mut group: Vec<(u16, u32, Vec<u8>)> = data
        .records
        .iter()
        .map(|r| (r.rtype, r.ttl, r.rdata.clone()))
        .collect();

    if matches!(denial, DenialMode::Nsec) {
        if let Some(node) = store.get_nsec(key)? {
            let rec = NsecRecord {
                owner: owner.clone(),
                next: node.next.clone(),
                bitmap: node.bitmap.clone(),
            };
            group.push((types::T_NSEC, node.ttl, rec.rdata_wire()?));
        }
    }

    push_rrsigs(store, key, &mut group)?;
    feed_sorted_group(hasher, &owner, &mut group)
}

fn emit_nsec3_owner(
    store: &dyn ZoneStore,
    hash: &[u8; 20],
    params: &Nsec3Params,
    hasher: &mut ZonemdHasher,
) -> Result<()> {
    let node = store
        .get_nsec3(hash)?
        .with_context(|| format!("missing NSEC3 {}", hex::encode(hash)))?;
    let owner = node.owner.clone();
    let key = encode_sort_key(&owner, &params.apex)
        .with_context(|| format!("NSEC3 owner {owner}"))?;
    let rec = Nsec3Record {
        owner: owner.clone(),
        params: params.clone(),
        next_hash: node.next_hash,
        bitmap: node.bitmap.clone(),
    };
    let mut group = vec![(types::T_NSEC3, node.ttl, rec.rdata_wire())];
    push_rrsigs(store, &key, &mut group)?;
    feed_sorted_group(hasher, &owner, &mut group)
}

fn push_rrsigs(
    store: &dyn ZoneStore,
    key: &SortKey,
    group: &mut Vec<(u16, u32, Vec<u8>)>,
) -> Result<()> {
    for (ok, rtype) in store.rrsig_keys_for_owner(key)? {
        if let Some(sigs) = store.get_rrsigs(&ok, rtype)? {
            for s in sigs {
                group.push((types::T_RRSIG, s.ttl, s.rdata));
            }
        }
    }
    Ok(())
}

fn feed_sorted_group(
    hasher: &mut ZonemdHasher,
    owner: &str,
    group: &mut [(u16, u32, Vec<u8>)],
) -> Result<()> {
    group.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    for (rtype, ttl, rdata) in group.iter() {
        hasher.feed_rr(owner, *ttl, *rtype, rdata)?;
    }
    Ok(())
}

/// Ensure apex denial bitmap includes ZONEMD, hash the working store, write apex
/// ZONEMD + RRSIG. Returns elapsed hashing+signing wall time.
pub fn apply_zonemd_at_publish(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    hash: ZonemdHash,
    zonemd_ttl: Option<u32>,
) -> Result<Duration> {
    let start = std::time::Instant::now();
    let apex = zone.cfg.apex.clone();
    let apex_key = zone.apex_key()?;
    let serial = zone.soa_serial();

    // Ensure a ZONEMD RR exists so the apex NSEC/NSEC3 bitmap includes type 63
    // before hashing (digest covers denial RRs).
    ensure_apex_zonemd_placeholder(zone, diff, &apex_key, hash, zonemd_ttl)?;
    sign_queue::flush_signatures(zone, diff)?;

    let mut hasher = ZonemdHasher::new(hash, &apex);
    hasher.set_serial(serial);
    feed_canonical_signed_rrs(
        zone.store.as_ref(),
        &apex,
        zone.cfg.denial,
        zone.cfg.nsec3.as_ref(),
        &mut hasher,
    )?;
    let (serial_out, _scheme, _alg, digest) = hasher.finish();
    ensure!(
        serial_out == serial,
        "ZONEMD serial mismatch after hash ({serial_out} vs {serial})"
    );

    let ttl = resolve_zonemd_ttl(zone, &apex_key, zonemd_ttl)?;
    let rdata = ZonemdHasher::rdata(serial, hash, &digest);

    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .context("apex missing during ZONEMD apply")?;
    let old_zonemd: Vec<_> = entry
        .records
        .iter()
        .filter(|r| r.rtype == types::T_ZONEMD)
        .cloned()
        .collect();
    for r in &old_zonemd {
        diff.push_delete(apex.clone(), types::T_ZONEMD, r.ttl, r.rdata.clone());
    }
    entry.records.retain(|r| r.rtype != types::T_ZONEMD);
    entry.upsert_rr(types::T_ZONEMD, ttl, rdata.clone());
    zone.store.insert_data(apex_key.clone(), entry)?;
    diff.push_add(apex.clone(), types::T_ZONEMD, ttl, rdata.clone());

    if let Some(old_sigs) = zone.store.remove_rrsigs(&apex_key, types::T_ZONEMD)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, &apex_key, types::T_ZONEMD);
    sign_queue::queue_rrset(
        zone,
        diff,
        QueuedRrset {
            key: apex_key,
            owner: apex,
            rtype: types::T_ZONEMD,
            ttl,
            rdatas: vec![rdata],
        },
    )?;
    sign_queue::flush_signatures(zone, diff)?;
    Ok(start.elapsed())
}

fn resolve_zonemd_ttl(
    zone: &InlineZone,
    apex_key: &SortKey,
    override_ttl: Option<u32>,
) -> Result<u32> {
    if let Some(t) = override_ttl {
        return Ok(t);
    }
    let data = zone
        .store
        .get_data(apex_key)?
        .context("apex missing for ZONEMD TTL")?;
    let soa = data
        .records
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .context("apex SOA missing for ZONEMD TTL")?;
    Ok(soa.ttl)
}

fn ensure_apex_zonemd_placeholder(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    apex_key: &SortKey,
    hash: ZonemdHash,
    zonemd_ttl: Option<u32>,
) -> Result<()> {
    let mut entry = zone
        .store
        .get_data(apex_key)?
        .unwrap_or_else(|| OwnerData {
            owner: zone.cfg.apex.clone(),
            records: Vec::new(),
        });
    if entry.records.iter().any(|r| r.rtype == types::T_ZONEMD) {
        return Ok(());
    }
    let ttl = resolve_zonemd_ttl(zone, apex_key, zonemd_ttl).unwrap_or(3600);
    let serial = zone.soa_serial();
    let digest_len = match hash {
        ZonemdHash::Sha384 => 48,
        ZonemdHash::Sha512 => 64,
    };
    let placeholder = ZonemdHasher::rdata(serial, hash, &vec![0u8; digest_len]);
    entry.upsert_rr(types::T_ZONEMD, ttl, placeholder);
    zone.store.insert_data(apex_key.clone(), entry)?;

    let apex_name = zone.cfg.apex.clone();
    match zone.cfg.denial {
        DenialMode::Nsec => nsec_incr::nsec_ensure(zone, diff, &apex_name)?,
        DenialMode::Nsec3 => nsec3_incr::nsec3_ensure(zone, diff, &apex_name)?,
    }
    Ok(())
}

/// Strip apex ZONEMD from ingest (daemon owns the digest).
pub fn strip_apex_zonemd(records: &mut Vec<(u16, u32, Vec<u8>)>) {
    records.retain(|(rtype, _, _)| *rtype != types::T_ZONEMD);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_removes_zonemd_only() {
        let mut recs = vec![
            (types::T_A, 60, vec![1, 2, 3, 4]),
            (types::T_ZONEMD, 60, vec![0; 10]),
            (types::T_NS, 60, vec![0]),
        ];
        strip_apex_zonemd(&mut recs);
        assert_eq!(recs.len(), 2);
        assert!(!recs.iter().any(|(t, _, _)| *t == types::T_ZONEMD));
    }
}
