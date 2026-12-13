//! Incremental NSEC chain updates.

use crate::denial::nsec::NsecRecord;
use crate::inline::classify::{classify_owner, in_nsec_chain, owner_data_as_block};
use crate::inline::diff::SignedDiff;
use crate::inline::state::{InlineZone, NsecNode, OwnerData, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types;
use crate::sign::rrsig::sign_rrset;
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
        diff.push_delete(
            owner.clone(),
            types::T_NSEC,
            old.ttl,
            old_rec.rdata_wire()?,
        );
    }
    let new_rec = NsecRecord {
        owner: owner.clone(),
        next: new.next.clone(),
        bitmap: new.bitmap.clone(),
    };
    diff.push_add(owner, types::T_NSEC, new.ttl, new_rec.rdata_wire()?);
    Ok(())
}

pub(crate) fn resign_nsec(zone: &mut InlineZone, diff: &mut SignedDiff, key: &SortKey) -> Result<()> {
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
    let mut new_sigs = Vec::new();
    for key_mat in zone.plan.keys(&zone.keys, types::T_NSEC) {
        let sig = sign_rrset(
            &owner,
            types::T_NSEC,
            node.ttl,
            &[&rdata],
            key_mat,
            zone.cfg.inception,
            zone.cfg.expiration,
        )?;
        diff.push_add(owner.clone(), types::T_RRSIG, node.ttl, sig.clone());
        new_sigs.push(StoredRrsig {
            owner: owner.clone(),
            type_covered: types::T_NSEC,
            ttl: node.ttl,
            rdata: sig,
        });
    }
    zone.store
        .insert_rrsigs(key.clone(), types::T_NSEC, new_sigs)?;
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
        }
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

    for rtype in sign_types {
        let members: Vec<&[u8]> = data
            .records
            .iter()
            .filter(|r| r.rtype == rtype)
            .map(|r| r.rdata.as_slice())
            .collect();
        if members.is_empty() {
            continue;
        }
        let ttl = data
            .records
            .iter()
            .filter(|r| r.rtype == rtype)
            .map(|r| r.ttl)
            .min()
            .unwrap_or(3600);
        let mut new_sigs = Vec::new();
        for key_mat in zone.plan.keys(&zone.keys, rtype) {
            let sig = sign_rrset(
                &owner,
                rtype,
                ttl,
                &members,
                key_mat,
                zone.cfg.inception,
                zone.cfg.expiration,
            )?;
            diff.push_add(owner.clone(), types::T_RRSIG, ttl, sig.clone());
            new_sigs.push(StoredRrsig {
                owner: owner.clone(),
                type_covered: rtype,
                ttl,
                rdata: sig,
            });
        }
        zone.store.insert_rrsigs(key.clone(), rtype, new_sigs)?;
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
    zone.store.clear_nsecs()?;
    zone.store
        .retain_rrsigs(&mut |(_, t)| *t != types::T_NSEC && *t != types::T_NSEC3)?;

    let mut keys: Vec<SortKey> = Vec::new();
    for (key, data) in zone.store.iter_data()? {
        let class = classify_owner(zone, &data);
        if in_nsec_chain(class) {
            keys.push(key);
        }
    }
    keys.sort();
    if keys.is_empty() {
        bail!("no NSEC owners");
    }
    for (i, key) in keys.iter().enumerate() {
        let next_key = &keys[(i + 1) % keys.len()];
        let data = zone.store.get_data(key)?.unwrap();
        let class = classify_owner(zone, &data);
        let bitmap = bitmap_for_owner(zone, &data, class)?;
        let next = zone.store.get_data(next_key)?.unwrap().owner;
        let node = NsecNode {
            next,
            bitmap,
            ttl: zone.cfg.nsec_ttl,
        };
        let owner = data.owner.clone();
        let rec = NsecRecord {
            owner: owner.clone(),
            next: node.next.clone(),
            bitmap: node.bitmap.clone(),
        };
        diff.push_add(owner, types::T_NSEC, node.ttl, rec.rdata_wire()?);
        zone.store.insert_nsec(key.clone(), node)?;
    }
    let chain_keys: Vec<_> = zone
        .store
        .iter_nsecs()?
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    for key in chain_keys {
        resign_nsec(zone, &mut diff, &key)?;
        let owner = owner_of(zone, &key)?;
        resign_owner_data(zone, &mut diff, &owner)?;
    }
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
