//! Incremental NSEC chain updates.

use crate::denial::nsec::NsecRecord;
use crate::inline::classify::{classify_owner, in_nsec_chain, owner_data_as_block};
use crate::inline::diff::SignedDiff;
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{InlineZone, NsecNode, OwnerData};
use crate::name::SortKey;
use crate::rr::types;
use crate::zone::{bitmap_for_block, sign_types_for, OwnerClass};
use anyhow::{bail, Context, Result};

fn last_owner_key(zone: &InlineZone) -> Result<Option<SortKey>> {
    zone.store.nsec_last_key()
}

fn owner_of(zone: &InlineZone, key: &SortKey) -> Result<String> {
    zone.store
        .get_data(key)?
        .map(|d| d.owner)
        .with_context(|| format!("missing owner data for sort key {key:?}"))
}

fn predecessor_key(zone: &InlineZone, key: &SortKey) -> Result<SortKey> {
    if let Some(pred) = zone.store.nsec_predecessor(key)? {
        return Ok(pred);
    }
    last_owner_key(zone)?.context("empty NSEC chain")
}

fn bitmap_for_owner(
    zone: &InlineZone,
    data: &OwnerData,
    class: OwnerClass,
) -> Result<crate::rr::TypeBitmap> {
    let block = owner_data_as_block(zone, data).context("owner block")?;
    Ok(bitmap_for_block(
        &block, class, /*nsec3*/ false, /*zonemd*/ false,
    ))
}

fn emit_nsec_replace(
    zone: &InlineZone,
    diff: &mut SignedDiff,
    key: &SortKey,
    old: Option<&NsecNode>,
    new: &NsecNode,
) -> Result<()> {
    let owner = owner_of(zone, key)?;
    if let Some(old) = old {
        let old_rec = NsecRecord {
            owner: owner.clone(),
            next: old.next.clone(),
            bitmap: old.bitmap.clone(),
        };
        diff.push_delete(owner.clone(), types::T_NSEC, old.ttl, old_rec.rdata_wire()?);
    }
    let new_rec = NsecRecord {
        owner: owner.clone(),
        next: new.next.clone(),
        bitmap: new.bitmap.clone(),
    };
    diff.push_add(owner, types::T_NSEC, new.ttl, new_rec.rdata_wire()?);
    Ok(())
}

pub(crate) fn resign_nsec(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    key: &SortKey,
) -> Result<()> {
    let node = zone
        .store
        .get_nsec(key)?
        .with_context(|| format!("NSEC missing for {key:?}"))?;
    let owner = owner_of(zone, key)?;
    let rec = NsecRecord {
        owner: owner.clone(),
        next: node.next.clone(),
        bitmap: node.bitmap.clone(),
    };
    let rdata = rec.rdata_wire()?;
    if let Some(old_sigs) = zone.store.remove_rrsigs(key, types::T_NSEC)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, key, types::T_NSEC);
    sign_queue::queue_rrset(
        zone,
        diff,
        QueuedRrset {
            key: key.clone(),
            owner,
            rtype: types::T_NSEC,
            ttl: node.ttl,
            rdatas: vec![rdata],
        },
    )?;
    Ok(())
}

/// Ensure `owner` is in the NSEC chain with an up-to-date bitmap.
pub fn nsec_ensure(zone: &mut InlineZone, diff: &mut SignedDiff, owner: &str) -> Result<()> {
    let owner = InlineZone::normalize_owner(owner);
    let key = zone.owner_key(&owner)?;
    let data = zone
        .store
        .get_data(&key)?
        .with_context(|| format!("no data for {owner}"))?;
    let class = classify_owner(zone, &data);
    if !in_nsec_chain(class) {
        if zone.store.contains_nsec(&key)? {
            nsec_remove(zone, diff, &owner)?;
        }
        return Ok(());
    }
    let bitmap = bitmap_for_owner(zone, &data, class)?;
    let ttl = zone.cfg.nsec_ttl;

    if zone.store.contains_nsec(&key)? {
        let old = zone.store.get_nsec(&key)?;
        let next = old.as_ref().map(|n| n.next.clone()).unwrap_or_default();
        let new = NsecNode {
            next: next.clone(),
            bitmap: bitmap.clone(),
            ttl,
        };
        if old.as_ref().map(|o| &o.bitmap) != Some(&bitmap) {
            emit_nsec_replace(zone, diff, &key, old.as_ref(), &new)?;
            zone.store.insert_nsec(key.clone(), new)?;
            resign_nsec(zone, diff, &key)?;
        }
        return Ok(());
    }

    if zone.store.nsecs_is_empty()? {
        let new = NsecNode {
            next: owner.clone(),
            bitmap,
            ttl,
        };
        emit_nsec_replace(zone, diff, &key, None, &new)?;
        zone.store.insert_nsec(key.clone(), new)?;
        resign_nsec(zone, diff, &key)?;
        return Ok(());
    }

    let pred_key = predecessor_key(zone, &key)?;
    let old_pred = zone
        .store
        .get_nsec(&pred_key)?
        .context("predecessor NSEC")?;
    let succ = old_pred.next.clone();

    let new_node = NsecNode {
        next: succ,
        bitmap,
        ttl,
    };
    let new_pred = NsecNode {
        next: owner.clone(),
        bitmap: old_pred.bitmap.clone(),
        ttl: old_pred.ttl,
    };

    emit_nsec_replace(zone, diff, &pred_key, Some(&old_pred), &new_pred)?;
    zone.store.insert_nsec(pred_key.clone(), new_pred)?;
    resign_nsec(zone, diff, &pred_key)?;

    emit_nsec_replace(zone, diff, &key, None, &new_node)?;
    zone.store.insert_nsec(key.clone(), new_node)?;
    resign_nsec(zone, diff, &key)?;
    Ok(())
}

/// Remove `owner` from the NSEC chain (owner data may already be gone).
pub fn nsec_remove(zone: &mut InlineZone, diff: &mut SignedDiff, owner: &str) -> Result<()> {
    let owner = InlineZone::normalize_owner(owner);
    let key = zone.owner_key(&owner)?;
    let Some(old) = zone.store.remove_nsec(&key)? else {
        return Ok(());
    };
    let old_rec = NsecRecord {
        owner: owner.clone(),
        next: old.next.clone(),
        bitmap: old.bitmap.clone(),
    };
    diff.push_delete(owner.clone(), types::T_NSEC, old.ttl, old_rec.rdata_wire()?);
    if let Some(sigs) = zone.store.remove_rrsigs(&key, types::T_NSEC)? {
        for s in sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, &key, types::T_NSEC);

    if zone.store.nsecs_is_empty()? {
        return Ok(());
    }

    let pred_key = if let Some(p) = zone.store.nsec_predecessor(&key)? {
        p
    } else {
        last_owner_key(zone)?.context("NSEC chain empty after remove")?
    };
    let old_pred = zone.store.get_nsec(&pred_key)?.context("pred")?;
    let new_pred = NsecNode {
        next: old.next.clone(),
        bitmap: old_pred.bitmap.clone(),
        ttl: old_pred.ttl,
    };
    emit_nsec_replace(zone, diff, &pred_key, Some(&old_pred), &new_pred)?;
    zone.store.insert_nsec(pred_key.clone(), new_pred)?;
    resign_nsec(zone, diff, &pred_key)?;
    Ok(())
}

/// Re-sign data RRsets at `owner` for types that should be signed.
pub fn resign_owner_data(zone: &mut InlineZone, diff: &mut SignedDiff, owner: &str) -> Result<()> {
    let owner = InlineZone::normalize_owner(owner);
    let key = zone.owner_key(&owner)?;
    let Some(data) = zone.store.get_data(&key)? else {
        let doomed = zone.store.rrsig_keys_for_owner(&key)?;
        for (k, t) in doomed {
            if t == types::T_NSEC || t == types::T_NSEC3 {
                continue;
            }
            if let Some(sigs) = zone.store.remove_rrsigs(&k, t)? {
                for s in sigs {
                    diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
                }
            }
            sign_queue::unqueue(zone, &k, t);
        }
        sign_queue::unqueue_owner_data(zone, &key);
        return Ok(());
    };
    let class = classify_owner(zone, &data);
    let block = owner_data_as_block(zone, &data).context("block")?;
    let sign_types = sign_types_for(&block, class);

    let doomed = zone.store.rrsig_keys_for_owner(&key)?;
    for (k, t) in &doomed {
        if *t == types::T_NSEC || *t == types::T_NSEC3 {
            continue;
        }
        if let Some(sigs) = zone.store.remove_rrsigs(k, *t)? {
            for s in sigs {
                diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
            }
        }
    }
    sign_queue::unqueue_owner_data(zone, &key);

    for rtype in sign_types {
        let rdatas: Vec<Vec<u8>> = data
            .records
            .iter()
            .filter(|r| r.rtype == rtype)
            .map(|r| r.rdata.clone())
            .collect();
        if rdatas.is_empty() {
            continue;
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
                key: key.clone(),
                owner: owner.clone(),
                rtype,
                ttl,
                rdatas,
            },
        )?;
    }
    Ok(())
}

fn rebuild_redb_batch(zone: &mut InlineZone, diff: &mut SignedDiff, n: &mut usize) -> Result<()> {
    *n = n.saturating_add(1);
    if zone.store.as_redb().is_some() && *n >= crate::inline::store::STREAM_COPY_BATCH {
        sign_queue::flush_signatures(zone, diff)?;
        zone.store.commit_write()?;
        zone.store.begin_write()?;
        *n = 0;
    }
    Ok(())
}

/// Bootstrap a complete NSEC chain from current `data` (cold start).
pub fn nsec_rebuild_all(zone: &mut InlineZone) -> Result<SignedDiff> {
    let serial = zone.soa_serial();
    let mut diff = SignedDiff {
        from_serial: serial,
        to_serial: serial,
        changes: Vec::new(),
    };
    crate::inline::apply::drop_dname_occluded(zone)?;
    zone.store.clear_nsecs()?;
    zone.store
        .retain_rrsigs(&mut |(_, t)| *t != types::T_NSEC && *t != types::T_NSEC3)?;
    sign_queue::clear(zone);

    let mut first_owner: Option<String> = None;
    let mut pending: Option<(SortKey, OwnerData, crate::rr::TypeBitmap)> = None;
    let mut after: Option<SortKey> = None;
    let mut inserted = 0usize;
    loop {
        let Some(key) = zone.store.next_data_key(after.as_ref())? else {
            break;
        };
        after = Some(key.clone());
        let data = zone
            .store
            .get_data(&key)?
            .with_context(|| format!("missing owner data for {key:?}"))?;
        let class = classify_owner(zone, &data);
        if !in_nsec_chain(class) {
            continue;
        }
        let bitmap = bitmap_for_owner(zone, &data, class)?;
        if first_owner.is_none() {
            first_owner = Some(data.owner.clone());
        }
        if let Some((prev_key, prev_data, prev_bitmap)) = pending.take() {
            let node = NsecNode {
                next: data.owner.clone(),
                bitmap: prev_bitmap,
                ttl: zone.cfg.nsec_ttl,
            };
            let rec = NsecRecord {
                owner: prev_data.owner.clone(),
                next: node.next.clone(),
                bitmap: node.bitmap.clone(),
            };
            diff.push_add(
                prev_data.owner.clone(),
                types::T_NSEC,
                node.ttl,
                rec.rdata_wire()?,
            );
            zone.store.insert_nsec(prev_key, node)?;
            rebuild_redb_batch(zone, &mut diff, &mut inserted)?;
        }
        pending = Some((key, data, bitmap));
    }
    let Some((last_key, last_data, last_bitmap)) = pending else {
        bail!("no NSEC owners");
    };
    let wrap = first_owner.context("no NSEC owners")?;
    let node = NsecNode {
        next: wrap,
        bitmap: last_bitmap,
        ttl: zone.cfg.nsec_ttl,
    };
    let rec = NsecRecord {
        owner: last_data.owner.clone(),
        next: node.next.clone(),
        bitmap: node.bitmap.clone(),
    };
    diff.push_add(
        last_data.owner.clone(),
        types::T_NSEC,
        node.ttl,
        rec.rdata_wire()?,
    );
    zone.store.insert_nsec(last_key, node)?;

    let mut nsec_after: Option<SortKey> = None;
    loop {
        let Some(key) = zone.store.next_nsec_key(nsec_after.as_ref())? else {
            break;
        };
        nsec_after = Some(key.clone());
        resign_nsec(zone, &mut diff, &key)?;
        let owner = owner_of(zone, &key)?;
        resign_owner_data(zone, &mut diff, &owner)?;
        rebuild_redb_batch(zone, &mut diff, &mut inserted)?;
    }
    sign_queue::flush_signatures(zone, &mut diff)?;
    Ok(diff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::state::{DenialMode, InlineConfig, OwnerData};
    use crate::rr::types::{T_A, T_NS, T_SOA};
    use crate::rr::RecordRef;
    use tempfile::TempDir;

    fn test_zone() -> (TempDir, InlineZone) {
        let dir = TempDir::new().unwrap();
        generate_key("example.", Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        let keys = crate::crypto::keyfile::load_keys_from_dir(dir.path(), "example.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let z = InlineZone::new(cfg, keys, now).unwrap();
        (dir, z)
    }

    fn soa_rdata() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[1, b'a', 0]);
        out.extend_from_slice(&[1, b'b', 0]);
        for v in [1u32, 3600, 600, 86400, 3600] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    #[test]
    fn nsec_insert_and_remove_owner() {
        let (_dir, mut zone) = test_zone();
        let apex_key = zone.owner_key("example.").unwrap();
        zone.store
            .insert_data(
                apex_key,
                OwnerData {
                    owner: "example.".into(),
                    records: vec![
                        RecordRef {
                            rtype: T_SOA,
                            ttl: 3600,
                            rdata: soa_rdata(),
                        },
                        RecordRef {
                            rtype: T_NS,
                            ttl: 3600,
                            rdata: crate::name::wire::to_wire_name("ns.example.").unwrap(),
                        },
                    ],
                },
            )
            .unwrap();
        let www_key = zone.owner_key("www.example.").unwrap();
        zone.store
            .insert_data(
                www_key,
                OwnerData {
                    owner: "www.example.".into(),
                    records: vec![RecordRef {
                        rtype: T_A,
                        ttl: 300,
                        rdata: vec![1, 2, 3, 4],
                    }],
                },
            )
            .unwrap();
        zone.set_soa_serial(1).unwrap();
        let diff = nsec_rebuild_all(&mut zone).unwrap();
        assert_eq!(zone.store.nsecs_len().unwrap(), 2);
        assert!(!diff.changes.is_empty());

        let mail_key = zone.owner_key("mail.example.").unwrap();
        zone.store
            .insert_data(
                mail_key.clone(),
                OwnerData {
                    owner: "mail.example.".into(),
                    records: vec![RecordRef {
                        rtype: T_A,
                        ttl: 300,
                        rdata: vec![5, 6, 7, 8],
                    }],
                },
            )
            .unwrap();
        let mut d2 = SignedDiff {
            from_serial: 1,
            to_serial: 2,
            changes: Vec::new(),
        };
        nsec_ensure(&mut zone, &mut d2, "mail.example.").unwrap();
        resign_owner_data(&mut zone, &mut d2, "mail.example.").unwrap();
        assert_eq!(zone.store.nsecs_len().unwrap(), 3);
        for (k, n) in zone.store.iter_nsecs().unwrap() {
            let _ = owner_of(&zone, &k).unwrap();
            assert!(!n.next.is_empty());
        }

        nsec_remove(&mut zone, &mut d2, "mail.example.").unwrap();
        zone.store.remove_data(&mail_key).unwrap();
        assert_eq!(zone.store.nsecs_len().unwrap(), 2);
    }
}
