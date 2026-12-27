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
use std::cmp::Ordering as CmpOrdering;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

fn params(zone: &InlineZone) -> Result<&Nsec3Params> {
    zone.cfg.nsec3.as_ref().context("NSEC3 params missing")
}

fn opt_out(zone: &InlineZone) -> bool {
    zone.cfg.denial.opt_out()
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

const NSEC3_SORT_RUN: usize = 4096;

#[derive(Clone)]
struct Nsec3Tuple {
    hash: [u8; 20],
    ent: bool,
    bitmap: TypeBitmap,
    owner: String,
}

fn write_nsec3_tuple(w: &mut impl Write, t: &Nsec3Tuple) -> Result<()> {
    w.write_all(&t.hash)?;
    w.write_all(&[u8::from(t.ent)])?;
    let bm = &t.bitmap.0;
    if bm.len() > u16::MAX as usize {
        bail!("NSEC3 bitmap too long");
    }
    w.write_all(&(bm.len() as u16).to_be_bytes())?;
    w.write_all(bm)?;
    let owner = t.owner.as_bytes();
    if owner.len() > u16::MAX as usize {
        bail!("NSEC3 owner too long");
    }
    w.write_all(&(owner.len() as u16).to_be_bytes())?;
    w.write_all(owner)?;
    Ok(())
}

fn read_nsec3_tuple(r: &mut impl Read) -> Result<Option<Nsec3Tuple>> {
    let mut hash = [0u8; 20];
    match r.read_exact(&mut hash) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let mut ent = [0u8; 1];
    r.read_exact(&mut ent)?;
    let mut lb = [0u8; 2];
    r.read_exact(&mut lb)?;
    let blen = u16::from_be_bytes(lb) as usize;
    let mut bm = vec![0u8; blen];
    r.read_exact(&mut bm)?;
    r.read_exact(&mut lb)?;
    let olen = u16::from_be_bytes(lb) as usize;
    let mut owner = vec![0u8; olen];
    r.read_exact(&mut owner)?;
    Ok(Some(Nsec3Tuple {
        hash,
        ent: ent[0] != 0,
        bitmap: TypeBitmap(bm),
        owner: String::from_utf8(owner).context("NSEC3 spill owner utf-8")?,
    }))
}

fn write_tuple_file(path: &Path, tuples: &[Nsec3Tuple]) -> Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    for t in tuples {
        write_nsec3_tuple(&mut w, t)?;
    }
    w.flush()?;
    Ok(())
}

struct RunHead {
    tuple: Nsec3Tuple,
    run: usize,
}

impl PartialEq for RunHead {
    fn eq(&self, other: &Self) -> bool {
        self.tuple.hash == other.tuple.hash && self.run == other.run
    }
}
impl Eq for RunHead {}
impl PartialOrd for RunHead {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}
impl Ord for RunHead {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // Reverse so BinaryHeap is a min-heap on hash.
        other
            .tuple
            .hash
            .cmp(&self.tuple.hash)
            .then_with(|| other.tuple.ent.cmp(&self.tuple.ent))
            .then_with(|| other.run.cmp(&self.run))
    }
}

fn sort_nsec3_spill(unsorted: &Path, sorted: &Path) -> Result<usize> {
    let mut reader = BufReader::new(File::open(unsorted)?);
    let mut runs: Vec<PathBuf> = Vec::new();
    let mut buf: Vec<Nsec3Tuple> = Vec::with_capacity(NSEC3_SORT_RUN);
    loop {
        buf.clear();
        while buf.len() < NSEC3_SORT_RUN {
            match read_nsec3_tuple(&mut reader)? {
                Some(t) => buf.push(t),
                None => break,
            }
        }
        if buf.is_empty() {
            break;
        }
        buf.sort_by(|a, b| a.hash.cmp(&b.hash).then_with(|| a.ent.cmp(&b.ent)));
        let run_path = unsorted.with_extension(format!("run{}", runs.len()));
        write_tuple_file(&run_path, &buf)?;
        runs.push(run_path);
        if buf.len() < NSEC3_SORT_RUN {
            break;
        }
    }

    let mut readers: Vec<BufReader<File>> = Vec::new();
    let mut heap = BinaryHeap::new();
    for (i, path) in runs.iter().enumerate() {
        let mut r = BufReader::new(File::open(path)?);
        if let Some(tuple) = read_nsec3_tuple(&mut r)? {
            heap.push(RunHead { tuple, run: i });
        }
        readers.push(r);
    }

    let mut out = BufWriter::new(File::create(sorted)?);
    let mut n = 0usize;
    let mut last_hash: Option<[u8; 20]> = None;
    while let Some(head) = heap.pop() {
        if last_hash != Some(head.tuple.hash) {
            write_nsec3_tuple(&mut out, &head.tuple)?;
            last_hash = Some(head.tuple.hash);
            n += 1;
        }
        if let Some(tuple) = read_nsec3_tuple(&mut readers[head.run])? {
            heap.push(RunHead {
                tuple,
                run: head.run,
            });
        }
    }
    out.flush()?;
    for path in runs {
        let _ = std::fs::remove_file(path);
    }
    Ok(n)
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

/// Rebuild the entire NSEC3 chain from `data` (cold start).
pub fn nsec3_rebuild_all(zone: &mut InlineZone) -> Result<SignedDiff> {
    let serial = zone.soa_serial();
    let mut diff = SignedDiff {
        from_serial: serial,
        to_serial: serial,
        changes: Vec::new(),
    };
    crate::inline::apply::drop_dname_occluded(zone)?;
    zone.store.clear_nsec3s()?;
    zone.store
        .retain_rrsigs(&mut |(_, t)| *t != types::T_NSEC3)?;
    sign_queue::clear(zone);

    let p = params(zone)?.clone();
    let oo = opt_out(zone);
    let apex_key = zone.apex_key()?;

    let unsorted = tempfile::Builder::new()
        .prefix("dwg-nsec3-")
        .suffix(".unsorted")
        .tempfile()
        .context("NSEC3 rebuild spill")?;
    let unsorted_path = unsorted.path().to_path_buf();
    let mut writer = BufWriter::new(unsorted.as_file().try_clone()?);

    let mut prev_included: Option<(String, crate::name::SortKey)> = None;
    let mut after: Option<crate::name::SortKey> = None;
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
        if !in_nsec3_chain(class, oo) {
            continue;
        }
        if let Some((prev, pk)) = prev_included.as_ref() {
            for (ent_owner, _) in crate::zone::scan::ents_between(
                prev,
                pk,
                &data.owner,
                &key,
                &zone.cfg.apex,
                &apex_key,
                oo,
                false,
            ) {
                let hash = nsec3_hash_owner(&ent_owner, &p.salt, p.iterations)?;
                write_nsec3_tuple(
                    &mut writer,
                    &Nsec3Tuple {
                        hash,
                        ent: true,
                        bitmap: empty_bitmap(),
                        owner: ent_owner,
                    },
                )?;
            }
        }
        let hash = nsec3_hash_owner(&data.owner, &p.salt, p.iterations)?;
        let bitmap = bitmap_for(zone, &data, class)?;
        write_nsec3_tuple(
            &mut writer,
            &Nsec3Tuple {
                hash,
                ent: false,
                bitmap,
                owner: data.owner.clone(),
            },
        )?;
        prev_included = Some((data.owner.clone(), key));
    }
    writer.flush()?;
    drop(writer);

    let sorted = tempfile::Builder::new()
        .prefix("dwg-nsec3-")
        .suffix(".sorted")
        .tempfile()
        .context("NSEC3 rebuild sorted spill")?;
    let n = sort_nsec3_spill(&unsorted_path, sorted.path())?;
    if n == 0 {
        bail!("no NSEC3 owners");
    }

    let mut first_hash: Option<[u8; 20]> = None;
    let mut pending: Option<Nsec3Tuple> = None;
    let mut reader = BufReader::new(File::open(sorted.path())?);
    let mut inserted = 0usize;
    while let Some(tuple) = read_nsec3_tuple(&mut reader)? {
        if first_hash.is_none() {
            first_hash = Some(tuple.hash);
        }
        if let Some(prev) = pending.take() {
            let owner = hashed_owner(&p, &prev.hash);
            let node = Nsec3Node {
                hash: prev.hash,
                owner: owner.clone(),
                next_hash: tuple.hash,
                bitmap: prev.bitmap,
                ttl: zone.cfg.nsec_ttl,
                ent: prev.ent,
            };
            diff.push_add(owner, types::T_NSEC3, node.ttl, nsec3_rdata(&p, &node));
            zone.store.insert_nsec3(prev.hash, node)?;
            rebuild_redb_batch(zone, &mut diff, &mut inserted)?;
        }
        pending = Some(tuple);
    }
    let last = pending.context("no NSEC3 owners")?;
    let wrap = first_hash.context("no NSEC3 owners")?;
    let owner = hashed_owner(&p, &last.hash);
    let node = Nsec3Node {
        hash: last.hash,
        owner: owner.clone(),
        next_hash: wrap,
        bitmap: last.bitmap,
        ttl: zone.cfg.nsec_ttl,
        ent: last.ent,
    };
    diff.push_add(owner, types::T_NSEC3, node.ttl, nsec3_rdata(&p, &node));
    zone.store.insert_nsec3(last.hash, node)?;

    let mut hash_after: Option<[u8; 20]> = None;
    loop {
        let Some(h) = zone.store.next_nsec3_hash(hash_after.as_ref())? else {
            break;
        };
        hash_after = Some(h);
        resign_nsec3(zone, &mut diff, &h)?;
        rebuild_redb_batch(zone, &mut diff, &mut inserted)?;
    }
    let mut data_after: Option<crate::name::SortKey> = None;
    loop {
        let Some(key) = zone.store.next_data_key(data_after.as_ref())? else {
            break;
        };
        data_after = Some(key.clone());
        let owner = zone
            .store
            .get_data(&key)?
            .map(|d| d.owner)
            .with_context(|| format!("missing owner data for {key:?}"))?;
        crate::inline::nsec_incr::resign_owner_data(zone, &mut diff, &owner)?;
        rebuild_redb_batch(zone, &mut diff, &mut inserted)?;
    }
    sign_queue::flush_signatures(zone, &mut diff)?;
    let _ = sign_types_for;
    Ok(diff)
}
