//! Incremental NSEC3 chain updates (opt-out aware).

use crate::denial::nsec3::hash::{base32hex_encode, nsec3_hash_owner};
use crate::denial::nsec3::{Nsec3Params, Nsec3Record};
use crate::inline::classify::{classify_owner, in_nsec3_chain, owner_data_as_block, parent_owner};
use crate::inline::diff::SignedDiff;
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{InlineZone, Nsec3Node, OwnerData};
use crate::rr::types;
use crate::rr::TypeBitmap;
use crate::zone::{bitmap_for_block, sign_types_for, OwnerClass};
use anyhow::{bail, Context, Result};

fn params(zone: &InlineZone) -> Result<&Nsec3Params> {
    zone.cfg.nsec3.as_ref().context("NSEC3 params missing")
}

fn opt_out(zone: &InlineZone) -> bool {
    zone.cfg
        .nsec3
        .as_ref()
        .map(|p| p.flags & 1 != 0)
        .unwrap_or(false)
}

fn hashed_owner(params: &Nsec3Params, hash: &[u8; 20]) -> String {
    format!(
        "{}.{}.",
        base32hex_encode(hash),
        params.apex.trim_end_matches('.')
    )
}

fn nsec3_rdata(params: &Nsec3Params, node: &Nsec3Node) -> Vec<u8> {
    Nsec3Record {
        owner: node.owner.clone(),
        params: params.clone(),
        next_hash: node.next_hash,
        bitmap: node.bitmap.clone(),
    }
    .rdata_wire()
}

fn predecessor_hash(zone: &InlineZone, hash: &[u8; 20]) -> Result<[u8; 20]> {
    if let Some(h) = zone.store.nsec3_predecessor(hash)? {
        return Ok(h);
    }
    zone.store.nsec3_last_hash()?.context("empty NSEC3 chain")
}

fn emit_nsec3_replace(
    zone: &InlineZone,
    diff: &mut SignedDiff,
    old: Option<&Nsec3Node>,
    new: &Nsec3Node,
) -> Result<()> {
    let p = params(zone)?;
    if let Some(old) = old {
        diff.push_delete(
            old.owner.clone(),
            types::T_NSEC3,
            old.ttl,
            nsec3_rdata(p, old),
        );
    }
    diff.push_add(
        new.owner.clone(),
        types::T_NSEC3,
        new.ttl,
        nsec3_rdata(p, new),
    );
    Ok(())
}

pub(crate) fn resign_nsec3(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    hash: &[u8; 20],
) -> Result<()> {
    let node = zone
        .store
        .get_nsec3(hash)?
        .with_context(|| format!("NSEC3 missing for {}", hex::encode(hash)))?;
    let p = params(zone)?.clone();
    let rdata = nsec3_rdata(&p, &node);
    let sk = zone
        .owner_key(&node.owner)
        .unwrap_or_else(|_| crate::name::SortKey(hash.to_vec()));
    if let Some(old_sigs) = zone.store.remove_rrsigs(&sk, types::T_NSEC3)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, &sk, types::T_NSEC3);
    sign_queue::queue_rrset(
        zone,
        diff,
        QueuedRrset {
            key: sk,
            owner: node.owner.clone(),
            rtype: types::T_NSEC3,
            ttl: node.ttl,
            rdatas: vec![rdata],
        },
    )?;
    Ok(())
}

fn bitmap_for(zone: &InlineZone, data: &OwnerData, class: OwnerClass) -> Result<TypeBitmap> {
    let block = owner_data_as_block(zone, data).context("block")?;
    Ok(bitmap_for_block(&block, class, /*nsec3*/ true, false))
}

fn empty_bitmap() -> TypeBitmap {
    // RFC 5155 §3.2.1 / §7.1: ENT bitmap lists types at the *original* name —
    // an empty non-terminal has none. NSEC3/RRSIG never describe the hashed
    // owner's own denial RR.
    TypeBitmap::from_types(&[])
}

/// Insert or refresh the NSEC3 for `owner` (and required ENTs toward apex).
pub fn nsec3_ensure(zone: &mut InlineZone, diff: &mut SignedDiff, owner: &str) -> Result<()> {
    let owner = InlineZone::normalize_owner(owner);
    let p = params(zone)?.clone();
    let key = zone.owner_key(&owner)?;
    let data = zone
        .store
        .get_data(&key)?
        .with_context(|| format!("no data for {owner}"))?;
    let class = classify_owner(zone, &data);
    if !in_nsec3_chain(class, opt_out(zone)) {
        nsec3_remove_owner(zone, diff, &owner)?;
        return Ok(());
    }
    let hash = nsec3_hash_owner(&owner, &p.salt, p.iterations)?;
    let bitmap = bitmap_for(zone, &data, class)?;
    upsert_hash(zone, diff, hash, &owner, bitmap, false)?;

    let mut cur = parent_owner(&owner);
    while let Some(parent) = cur {
        if parent == zone.cfg.apex || parent == "." {
            break;
        }
        if let Ok(pk) = zone.owner_key(&parent) {
            if zone.store.contains_data(&pk)? {
                cur = parent_owner(&parent);
                continue;
            }
        }
        if !ent_has_chain_descendant(zone, &parent)? {
            cur = parent_owner(&parent);
            continue;
        }
        let ph = nsec3_hash_owner(&parent, &p.salt, p.iterations)?;
        if !zone.store.contains_nsec3(&ph)? {
            upsert_hash(zone, diff, ph, &parent, empty_bitmap(), true)?;
        }
        cur = parent_owner(&parent);
    }
    Ok(())
}

fn ent_has_chain_descendant(zone: &InlineZone, parent: &str) -> Result<bool> {
    let oo = opt_out(zone);
    let Ok(pk) = zone.owner_key(parent) else {
        // Parent outside the zone apex (e.g. walking above apex) → no in-zone descendants.
        return Ok(false);
    };
    let mut found = false;
    zone.store.for_each_descendant(&pk, &mut |_k, data| {
        let class = classify_owner(zone, data);
        if in_nsec3_chain(class, oo) {
            found = true;
            return Ok(false);
        }
        Ok(true)
    })?;
    Ok(found)
}

fn upsert_hash(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    hash: [u8; 20],
    owner_name: &str,
    bitmap: TypeBitmap,
    ent: bool,
) -> Result<()> {
    let p = params(zone)?;
    let ttl = zone.cfg.nsec_ttl;
    let owner = hashed_owner(p, &hash);

    if let Some(old) = zone.store.get_nsec3(&hash)? {
        let new = Nsec3Node {
            hash,
            owner: owner.clone(),
            next_hash: old.next_hash,
            bitmap: bitmap.clone(),
            ttl,
            ent,
        };
        if old.bitmap != bitmap || old.ent != ent {
            emit_nsec3_replace(zone, diff, Some(&old), &new)?;
            zone.store.insert_nsec3(hash, new)?;
            resign_nsec3(zone, diff, &hash)?;
        }
        return Ok(());
    }

    if zone.store.nsec3s_is_empty()? {
        let new = Nsec3Node {
            hash,
            owner: owner.clone(),
            next_hash: hash,
            bitmap,
            ttl,
            ent,
        };
        emit_nsec3_replace(zone, diff, None, &new)?;
        zone.store.insert_nsec3(hash, new)?;
        resign_nsec3(zone, diff, &hash)?;
        let _ = owner_name;
        return Ok(());
    }

    let pred = predecessor_hash(zone, &hash)?;
    let old_pred = zone.store.get_nsec3(&pred)?.context("pred")?;
    let succ = old_pred.next_hash;

    let new = Nsec3Node {
        hash,
        owner: owner.clone(),
        next_hash: succ,
        bitmap,
        ttl,
        ent,
    };
    let new_pred = Nsec3Node {
        next_hash: hash,
        ..old_pred.clone()
    };

    emit_nsec3_replace(zone, diff, Some(&old_pred), &new_pred)?;
    zone.store.insert_nsec3(pred, new_pred)?;
    resign_nsec3(zone, diff, &pred)?;

    emit_nsec3_replace(zone, diff, None, &new)?;
    zone.store.insert_nsec3(hash, new)?;
    resign_nsec3(zone, diff, &hash)?;
    Ok(())
}

pub fn nsec3_remove_owner(zone: &mut InlineZone, diff: &mut SignedDiff, owner: &str) -> Result<()> {
    let owner = InlineZone::normalize_owner(owner);
    let p = params(zone)?.clone();
    let hash = nsec3_hash_owner(&owner, &p.salt, p.iterations)?;
    nsec3_remove_hash(zone, diff, &hash)?;
    prune_ents_toward_apex(zone, diff, &owner)?;
    Ok(())
}

fn prune_ents_toward_apex(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    removed_owner: &str,
) -> Result<()> {
    let p = params(zone)?.clone();
    let mut cur = parent_owner(removed_owner);
    while let Some(parent) = cur {
        if parent == zone.cfg.apex || parent == "." {
            break;
        }
        if let Ok(pk) = zone.owner_key(&parent) {
            if zone.store.contains_data(&pk)? {
                break;
            }
        }
        if ent_has_chain_descendant(zone, &parent)? {
            break;
        }
        let ph = nsec3_hash_owner(&parent, &p.salt, p.iterations)?;
        if zone.store.get_nsec3(&ph)?.map(|n| n.ent).unwrap_or(false) {
            nsec3_remove_hash(zone, diff, &ph)?;
        } else {
            break;
        }
        cur = parent_owner(&parent);
    }
    Ok(())
}

fn nsec3_remove_hash(zone: &mut InlineZone, diff: &mut SignedDiff, hash: &[u8; 20]) -> Result<()> {
    let Some(old) = zone.store.remove_nsec3(hash)? else {
        return Ok(());
    };
    let p = params(zone)?;
    diff.push_delete(
        old.owner.clone(),
        types::T_NSEC3,
        old.ttl,
        nsec3_rdata(p, &old),
    );
    if let Ok(sk) = zone.owner_key(&old.owner) {
        if let Some(sigs) = zone.store.remove_rrsigs(&sk, types::T_NSEC3)? {
            for s in sigs {
                diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
            }
        }
        sign_queue::unqueue(zone, &sk, types::T_NSEC3);
    }
    if zone.store.nsec3s_is_empty()? {
        return Ok(());
    }
    let pred = if let Some(h) = zone.store.nsec3_predecessor(hash)? {
        h
    } else {
        zone.store.nsec3_last_hash()?.context("empty")?
    };
    let old_pred = zone.store.get_nsec3(&pred)?.context("pred")?;
    let new_pred = Nsec3Node {
        next_hash: old.next_hash,
        ..old_pred.clone()
    };
    emit_nsec3_replace(zone, diff, Some(&old_pred), &new_pred)?;
    zone.store.insert_nsec3(pred, new_pred)?;
    resign_nsec3(zone, diff, &pred)?;
    Ok(())
}

/// Rebuild the entire NSEC3 chain from `data` (cold start).
pub fn nsec3_rebuild_all(zone: &mut InlineZone) -> Result<SignedDiff> {
    let serial = zone.soa_serial();
    let mut diff = SignedDiff {
        from_serial: serial,
        to_serial: serial,
        changes: Vec::new(),
    };
    zone.store.clear_nsec3s()?;
    zone.store
        .retain_rrsigs(&mut |(_, t)| *t != types::T_NSEC3)?;
    sign_queue::clear(zone);

    let p = params(zone)?.clone();
    let oo = opt_out(zone);
    let mut hashes: Vec<([u8; 20], String, TypeBitmap, bool)> = Vec::new();

    for (_key, data) in zone.store.iter_data()? {
        let class = classify_owner(zone, &data);
        if !in_nsec3_chain(class, oo) {
            continue;
        }
        let hash = nsec3_hash_owner(&data.owner, &p.salt, p.iterations)?;
        let bitmap = bitmap_for(zone, &data, class)?;
        hashes.push((hash, data.owner.clone(), bitmap, false));
    }
    let mut included: Vec<_> = hashes.iter().map(|(_, o, _, _)| o.clone()).collect();
    included.sort_by(|a, b| {
        let ka = zone.owner_key(a).unwrap();
        let kb = zone.owner_key(b).unwrap();
        ka.cmp(&kb)
    });
    for w in included.windows(2) {
        let prev = &w[0];
        let cur = &w[1];
        let pk = zone.owner_key(prev)?;
        let ck = zone.owner_key(cur)?;
        for (ent_owner, _) in crate::zone::scan::ents_between(
            prev,
            &pk,
            cur,
            &ck,
            &zone.cfg.apex,
            &zone.apex_key()?,
            oo,
            false,
        ) {
            let hash = nsec3_hash_owner(&ent_owner, &p.salt, p.iterations)?;
            if !hashes.iter().any(|(h, _, _, _)| h == &hash) {
                hashes.push((hash, ent_owner, empty_bitmap(), true));
            }
        }
    }

    hashes.sort_by(|a, b| a.0.cmp(&b.0));
    hashes.dedup_by(|a, b| a.0 == b.0);
    if hashes.is_empty() {
        bail!("no NSEC3 owners");
    }
    let n = hashes.len();
    for i in 0..n {
        let (hash, _name, bitmap, ent) = &hashes[i];
        let next = hashes[(i + 1) % n].0;
        let owner = hashed_owner(&p, hash);
        let node = Nsec3Node {
            hash: *hash,
            owner: owner.clone(),
            next_hash: next,
            bitmap: bitmap.clone(),
            ttl: zone.cfg.nsec_ttl,
            ent: *ent,
        };
        diff.push_add(owner, types::T_NSEC3, node.ttl, nsec3_rdata(&p, &node));
        zone.store.insert_nsec3(*hash, node)?;
    }
    let all = zone.store.nsec3_keys()?;
    for h in all {
        resign_nsec3(zone, &mut diff, &h)?;
    }
    let owners: Vec<_> = zone
        .store
        .iter_data()?
        .into_iter()
        .map(|(_, d)| d.owner)
        .collect();
    for o in owners {
        crate::inline::nsec_incr::resign_owner_data(zone, &mut diff, &o)?;
    }
    sign_queue::flush_signatures(zone, &mut diff)?;
    let _ = sign_types_for;
    Ok(diff)
}
