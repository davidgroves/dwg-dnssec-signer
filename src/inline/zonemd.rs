//! ZONEMD at publish time (RFC 8976 SIMPLE and experimental MERKLE3).
//!
//! SIMPLE always full-scans the store. MERKLE3 keeps a [`Merkle3ZoneState`] and
//! refreshes only dirty owners when possible.

use crate::cli::{ZonemdHash, ZonemdScheme};
use crate::denial::nsec::NsecRecord;
use crate::denial::nsec3::{base32hex_decode, Nsec3Params, Nsec3Record};
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{DenialMode, InlineZone, OwnerData};
use crate::inline::store::ZoneStore;
use crate::name::key::encode_sort_key;
use crate::name::SortKey;
use crate::output::merkle3::{
    hash_owner_batch_parallel, owner_rrset_digest_map, Merkle3Acc, OwnerGroupOwned,
};
use crate::output::ZonemdHasher;
use crate::rr::types;
use anyhow::{ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Per-zone MERKLE3 leaf index for incremental publish.
#[derive(Clone, Debug)]
pub struct Merkle3ZoneState {
    pub hash: ZonemdHash,
    acc: Merkle3Acc,
    /// owner SortKey → (rtype → leaf digest). RRSIG is one rtype (46).
    by_owner: BTreeMap<SortKey, BTreeMap<u16, Vec<u8>>>,
    pub valid: bool,
}

impl Merkle3ZoneState {
    pub fn new(hash: ZonemdHash) -> Self {
        Self {
            hash,
            acc: Merkle3Acc::new(hash),
            by_owner: BTreeMap::new(),
            valid: false,
        }
    }

    pub fn root(&mut self) -> Result<Vec<u8>> {
        self.acc.root()
    }

    pub fn leaf_count(&self) -> u64 {
        self.acc.leaf_count()
    }

    /// Encode leaves for durable meta storage.
    pub fn encode(&self) -> Vec<u8> {
        let dlen = crate::output::merkle3::digest_len(self.hash);
        let mut out = Vec::new();
        out.push(match self.hash {
            ZonemdHash::Sha384 => 1,
            ZonemdHash::Sha512 => 2,
        });
        out.extend_from_slice(&(self.acc.leaf_count() as u32).to_be_bytes());
        for d in self.acc.iter_leaves() {
            debug_assert_eq!(d.len(), dlen);
            out.extend_from_slice(d);
        }
        // Owner map for incremental resume.
        out.extend_from_slice(&(self.by_owner.len() as u32).to_be_bytes());
        for (key, types_map) in &self.by_owner {
            let kb = key.as_bytes();
            out.extend_from_slice(&(kb.len() as u16).to_be_bytes());
            out.extend_from_slice(kb);
            out.extend_from_slice(&(types_map.len() as u16).to_be_bytes());
            for (rtype, digest) in types_map {
                out.extend_from_slice(&rtype.to_be_bytes());
                out.extend_from_slice(digest);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() >= 5, "truncated MERKLE3 meta");
        let hash = match bytes[0] {
            1 => ZonemdHash::Sha384,
            2 => ZonemdHash::Sha512,
            _ => anyhow::bail!("bad MERKLE3 hash alg in meta"),
        };
        let dlen = crate::output::merkle3::digest_len(hash);
        let n = u32::from_be_bytes(bytes[1..5].try_into()?) as usize;
        let mut off = 5;
        let mut digests = Vec::with_capacity(n);
        for _ in 0..n {
            ensure!(off + dlen <= bytes.len(), "truncated MERKLE3 leaves");
            digests.push(bytes[off..off + dlen].to_vec());
            off += dlen;
        }
        let mut state = Self {
            hash,
            acc: Merkle3Acc::from_leaves(hash, &digests)?,
            by_owner: BTreeMap::new(),
            valid: false,
        };
        if off + 4 > bytes.len() {
            return Ok(state);
        }
        let n_owners = u32::from_be_bytes(bytes[off..off + 4].try_into()?) as usize;
        off += 4;
        for _ in 0..n_owners {
            ensure!(off + 2 <= bytes.len(), "truncated MERKLE3 owner map");
            let klen = u16::from_be_bytes(bytes[off..off + 2].try_into()?) as usize;
            off += 2;
            ensure!(off + klen + 2 <= bytes.len(), "truncated MERKLE3 owner key");
            let key = SortKey(bytes[off..off + klen].to_vec());
            off += klen;
            let n_types = u16::from_be_bytes(bytes[off..off + 2].try_into()?) as usize;
            off += 2;
            let mut map = BTreeMap::new();
            for _ in 0..n_types {
                ensure!(
                    off + 2 + dlen <= bytes.len(),
                    "truncated MERKLE3 type digest"
                );
                let rtype = u16::from_be_bytes(bytes[off..off + 2].try_into()?);
                off += 2;
                let digest = bytes[off..off + dlen].to_vec();
                off += dlen;
                map.insert(rtype, digest);
            }
            state.by_owner.insert(key, map);
        }
        state.valid = !state.by_owner.is_empty() || state.acc.is_empty();
        // If we have leaves but no owner map, incremental is unsafe.
        if state.acc.leaf_count() > 0 && state.by_owner.is_empty() {
            state.valid = false;
        }
        Ok(state)
    }

    fn clear_owner(&mut self, key: &SortKey) -> Result<()> {
        if let Some(map) = self.by_owner.remove(key) {
            for digest in map.values() {
                self.acc.remove(digest)?;
            }
        }
        Ok(())
    }

    fn set_owner_digests(&mut self, key: SortKey, digests: BTreeMap<u16, Vec<u8>>) -> Result<()> {
        for d in digests.values() {
            self.acc.insert(d)?;
        }
        if digests.is_empty() {
            self.by_owner.remove(&key);
        } else {
            self.by_owner.insert(key, digests);
        }
        Ok(())
    }
}

/// Feed every signed RR in RFC 8976 canonical order into a SIMPLE hasher.
pub fn feed_canonical_signed_rrs(
    store: &dyn ZoneStore,
    apex: &str,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    hasher: &mut ZonemdHasher,
) -> Result<()> {
    walk_signed_owners(store, apex, denial, nsec3, &mut |owner, group| {
        for (rtype, ttl, rdata) in group {
            hasher.feed_rr(owner, *ttl, *rtype, rdata)?;
        }
        Ok(())
    })
}

#[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
fn walk_signed_owners(
    store: &dyn ZoneStore,
    apex: &str,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    f: &mut dyn FnMut(&str, &mut [(u16, u32, Vec<u8>)]) -> Result<()>,
) -> Result<()> {
    match denial {
        DenialMode::Nsec => {
            let mut after: Option<SortKey> = None;
            while let Some(dk) = store.next_data_key(after.as_ref())? {
                let mut group = collect_data_owner(store, &dk, DenialMode::Nsec, None)?;
                let owner = group_owner(&group, store, &dk)?;
                f(&owner, &mut group)?;
                after = Some(dk);
            }
        }
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            let p = nsec3.context("NSEC3 params required for ZONEMD")?;
            let mut data_after: Option<SortKey> = None;
            let mut nsec3_after: Option<[u8; 20]> = None;
            loop {
                let next_data = store.next_data_key(data_after.as_ref())?;
                let next_hash = store.next_nsec3_hash(nsec3_after.as_ref())?;
                let next_n3 = match &next_hash {
                    Some(h) => {
                        let node = store.get_nsec3(h)?.with_context(|| {
                            format!("missing NSEC3 node for hash {}", hex::encode(h))
                        })?;
                        let key = encode_sort_key(&node.owner, apex)
                            .with_context(|| format!("NSEC3 owner {} under {apex}", node.owner))?;
                        Some((*h, key))
                    }
                    None => None,
                };
                match (next_data, next_n3) {
                    (None, None) => break,
                    (Some(dk), None) => {
                        let mut group = collect_data_owner(store, &dk, DenialMode::Nsec3, Some(p))?;
                        let owner = group_owner(&group, store, &dk)?;
                        f(&owner, &mut group)?;
                        data_after = Some(dk);
                    }
                    (None, Some((hash, _))) => {
                        let group = collect_nsec3_owner(store, &hash, p)?;
                        let owner = group[0].3.clone();
                        let mut rows: Vec<(u16, u32, Vec<u8>)> = group
                            .into_iter()
                            .map(|(t, ttl, rd, _)| (t, ttl, rd))
                            .collect();
                        f(&owner, &mut rows)?;
                        nsec3_after = Some(hash);
                    }
                    (Some(dk), Some((hash, nk))) => {
                        if dk <= nk {
                            let mut group =
                                collect_data_owner(store, &dk, DenialMode::Nsec3, Some(p))?;
                            let owner = group_owner(&group, store, &dk)?;
                            f(&owner, &mut group)?;
                            data_after = Some(dk);
                        } else {
                            let group = collect_nsec3_owner(store, &hash, p)?;
                            let owner = group[0].3.clone();
                            let mut rows: Vec<(u16, u32, Vec<u8>)> = group
                                .into_iter()
                                .map(|(t, ttl, rd, _)| (t, ttl, rd))
                                .collect();
                            f(&owner, &mut rows)?;
                            nsec3_after = Some(hash);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn group_owner(
    group: &[(u16, u32, Vec<u8>)],
    store: &dyn ZoneStore,
    key: &SortKey,
) -> Result<String> {
    let _ = group;
    Ok(store
        .get_data(key)?
        .context("data owner missing during ZONEMD feed")?
        .owner)
}

fn collect_data_owner(
    store: &dyn ZoneStore,
    key: &SortKey,
    denial: DenialMode,
    _nsec3: Option<&Nsec3Params>,
) -> Result<Vec<(u16, u32, Vec<u8>)>> {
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
    Ok(group)
}

#[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
fn collect_nsec3_owner(
    store: &dyn ZoneStore,
    hash: &[u8; 20],
    params: &Nsec3Params,
) -> Result<Vec<(u16, u32, Vec<u8>, String)>> {
    let node = store
        .get_nsec3(hash)?
        .with_context(|| format!("missing NSEC3 {}", hex::encode(hash)))?;
    let owner = node.owner.clone();
    let key =
        encode_sort_key(&owner, &params.apex).with_context(|| format!("NSEC3 owner {owner}"))?;
    let rec = Nsec3Record {
        owner: owner.clone(),
        params: params.clone(),
        next_hash: node.next_hash,
        bitmap: node.bitmap.clone(),
    };
    let mut group = vec![(types::T_NSEC3, node.ttl, rec.rdata_wire(), owner.clone())];
    let mut rows: Vec<(u16, u32, Vec<u8>)> = Vec::new();
    push_rrsigs(store, &key, &mut rows)?;
    for (t, ttl, rd) in rows {
        group.push((t, ttl, rd, owner.clone()));
    }
    Ok(group)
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

fn apply_leaf_batch(
    state: &mut Merkle3ZoneState,
    apex: &str,
    leaves: Vec<crate::output::merkle3::LeafDigest>,
) -> Result<()> {
    let mut by_name: BTreeMap<String, BTreeMap<u16, Vec<u8>>> = BTreeMap::new();
    for leaf in leaves {
        by_name
            .entry(leaf.owner)
            .or_default()
            .insert(leaf.rtype, leaf.digest);
    }
    for (owner, digests) in by_name {
        let key =
            encode_sort_key(&owner, apex).with_context(|| format!("MERKLE3 owner {owner}"))?;
        state.set_owner_digests(key, digests)?;
    }
    Ok(())
}

fn rebuild_merkle3(zone: &InlineZone, state: &mut Merkle3ZoneState) -> Result<()> {
    /// Soft cap on owner-group batch heap before a parallel hash wave.
    const BATCH_BYTES: usize = 16 << 20;

    let apex = zone.cfg.apex.as_str();
    let hash = state.hash;
    *state = Merkle3ZoneState::new(hash);

    let mut batch: Vec<OwnerGroupOwned> = Vec::new();
    let mut batch_bytes = 0usize;

    walk_signed_owners(
        zone.store.as_ref(),
        apex,
        zone.cfg.denial,
        zone.cfg.nsec3.as_ref(),
        &mut |owner, group| {
            let og = OwnerGroupOwned {
                owner: owner.to_owned(),
                rows: group.to_vec(),
            };
            let sz = og.estimated_bytes();
            if !batch.is_empty() && batch_bytes.saturating_add(sz) > BATCH_BYTES {
                let leaves = hash_owner_batch_parallel(hash, apex, &mut batch)?;
                apply_leaf_batch(state, apex, leaves)?;
                batch.clear();
                batch_bytes = 0;
            }
            batch_bytes = batch_bytes.saturating_add(sz);
            batch.push(og);
            Ok(())
        },
    )?;
    if !batch.is_empty() {
        let leaves = hash_owner_batch_parallel(hash, apex, &mut batch)?;
        apply_leaf_batch(state, apex, leaves)?;
    }
    state.valid = true;
    Ok(())
}

/// If `owner` is an NSEC3 owner name (`{base32hex}.{apex}`), return the hash.
fn nsec3_hash_from_owner_label(owner: &str, apex: &str) -> Option<[u8; 20]> {
    let owner = owner.trim().to_ascii_lowercase();
    let apex = apex.trim().to_ascii_lowercase();
    let label = owner.strip_suffix(&format!(".{apex}"))?;
    if label.is_empty() || label.contains('.') {
        return None;
    }
    let bytes = base32hex_decode(label).ok()?;
    <[u8; 20]>::try_from(bytes.as_slice()).ok()
}

fn refresh_merkle3_owners(
    zone: &InlineZone,
    state: &mut Merkle3ZoneState,
    owners: &BTreeSet<String>,
) -> Result<()> {
    let apex = zone.cfg.apex.as_str();
    for owner in owners {
        let Some(key) = encode_sort_key(owner, apex) else {
            continue;
        };
        state.clear_owner(&key)?;

        // Data owner path.
        if zone.store.contains_data(&key)? {
            let mut group = collect_data_owner(
                zone.store.as_ref(),
                &key,
                zone.cfg.denial,
                zone.cfg.nsec3.as_ref(),
            )?;
            let digests = owner_rrset_digest_map(state.hash, apex, owner, &mut group)?;
            state.set_owner_digests(key.clone(), digests)?;
        }

        // NSEC3-only owner: direct hash lookup from base32hex label.
        if zone.cfg.denial.is_nsec3() {
            if let Some(params) = zone.cfg.nsec3.as_ref() {
                if let Some(h) = nsec3_hash_from_owner_label(owner, apex) {
                    if zone.store.contains_nsec3(&h)? && !zone.store.contains_data(&key)? {
                        let group = collect_nsec3_owner(zone.store.as_ref(), &h, params)?;
                        let mut rows: Vec<(u16, u32, Vec<u8>)> = group
                            .into_iter()
                            .map(|(t, ttl, rd, _)| (t, ttl, rd))
                            .collect();
                        let digests = owner_rrset_digest_map(state.hash, apex, owner, &mut rows)?;
                        state.set_owner_digests(key, digests)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Ensure apex denial bitmap includes ZONEMD, hash the working store, write apex
/// ZONEMD + RRSIG. Returns elapsed hashing+signing wall time.
pub fn apply_zonemd_at_publish(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    hash: ZonemdHash,
    scheme: ZonemdScheme,
    zonemd_ttl: Option<u32>,
    merkle3: &mut Option<Merkle3ZoneState>,
    dirty_owners: &BTreeSet<String>,
    force_rebuild: bool,
) -> Result<Duration> {
    #[cfg(test)]
    if test_fail::take() {
        anyhow::bail!("injected stream ZONEMD failure");
    }
    let start = std::time::Instant::now();
    let apex = zone.cfg.apex.clone();
    let apex_key = zone.apex_key()?;
    let serial = zone.soa_serial();

    ensure_apex_zonemd_placeholder(zone, diff, &apex_key, hash, scheme, zonemd_ttl)?;
    sign_queue::flush_signatures(zone, diff)?;

    let digest = match scheme {
        ZonemdScheme::Simple => {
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
            digest
        }
        ZonemdScheme::Merkle3 => {
            let state = merkle3.get_or_insert_with(|| Merkle3ZoneState::new(hash));
            if state.hash != hash {
                *state = Merkle3ZoneState::new(hash);
            }
            // Publish always dirties apex (SOA serial + ZONEMD placeholder/sigs).
            let mut owners = dirty_owners.clone();
            owners.insert(apex.clone());
            // Also include owners touched by this publish's own diff so far.
            for c in &diff.changes {
                owners.insert(c.owner.clone());
            }

            if force_rebuild || !state.valid {
                rebuild_merkle3(zone, state)?;
            } else {
                refresh_merkle3_owners(zone, state, &owners)?;
            }
            // Apex ZONEMD / RRSIG(ZONEMD) must stay excluded — refresh already
            // skips them via exclude_apex_rr. Re-read apex after placeholder
            // flush so SOA + denial + other apex RRsets are current.
            state.clear_owner(&apex_key)?;
            let mut apex_group = collect_data_owner(
                zone.store.as_ref(),
                &apex_key,
                zone.cfg.denial,
                zone.cfg.nsec3.as_ref(),
            )?;
            let digests = owner_rrset_digest_map(hash, &apex, &apex, &mut apex_group)?;
            state.set_owner_digests(apex_key.clone(), digests)?;
            state.valid = true;
            state.root()?
        }
    };

    let ttl = resolve_zonemd_ttl(zone, &apex_key, zonemd_ttl)?;
    let rdata = ZonemdHasher::rdata_scheme(serial, scheme, hash, &digest);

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
    scheme: ZonemdScheme,
    zonemd_ttl: Option<u32>,
) -> Result<()> {
    let mut entry = zone.store.get_data(apex_key)?.unwrap_or_else(|| OwnerData {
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
    let placeholder = ZonemdHasher::rdata_scheme(serial, scheme, hash, &vec![0u8; digest_len]);
    entry.upsert_rr(types::T_ZONEMD, ttl, placeholder);
    zone.store.insert_data(apex_key.clone(), entry)?;

    let apex_name = zone.cfg.apex.clone();
    match zone.cfg.denial {
        DenialMode::Nsec => nsec_incr::nsec_ensure(zone, diff, &apex_name)?,
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            nsec3_incr::nsec3_ensure(zone, diff, &apex_name)?
        }
    }
    Ok(())
}

/// Strip apex ZONEMD from ingest (daemon owns the digest).
pub fn strip_apex_zonemd(records: &mut Vec<(u16, u32, Vec<u8>)>) {
    records.retain(|(rtype, _, _)| *rtype != types::T_ZONEMD);
}

/// Collect unique owner names from RR changes (for MERKLE3 dirty set).
pub fn owners_from_changes(changes: &[crate::inline::diff::RrChange]) -> BTreeSet<String> {
    changes.iter().map(|c| c.owner.clone()).collect()
}

/// Recompute the ZONEMD digest for the current store (test / verify helper).
pub fn compute_digest(
    store: &dyn ZoneStore,
    apex: &str,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    hash: ZonemdHash,
    scheme: ZonemdScheme,
) -> Result<Vec<u8>> {
    match scheme {
        ZonemdScheme::Simple => {
            let mut hasher = ZonemdHasher::new(hash, apex);
            feed_canonical_signed_rrs(store, apex, denial, nsec3, &mut hasher)?;
            Ok(hasher.finish().3)
        }
        ZonemdScheme::Merkle3 => {
            let mut state = Merkle3ZoneState::new(hash);
            let mut batch: Vec<OwnerGroupOwned> = Vec::new();
            walk_signed_owners(store, apex, denial, nsec3, &mut |owner, group| {
                batch.push(OwnerGroupOwned {
                    owner: owner.to_owned(),
                    rows: group.to_vec(),
                });
                Ok(())
            })?;
            let leaves = hash_owner_batch_parallel(hash, apex, &mut batch)?;
            apply_leaf_batch(&mut state, apex, leaves)?;
            state.root()
        }
    }
}

/// Test-only fail-next hook for stream ZONEMD rollback coverage.
#[cfg(test)]
pub mod test_fail {
    use std::sync::atomic::{AtomicBool, Ordering};

    static FAIL_NEXT: AtomicBool = AtomicBool::new(false);

    pub fn arm() {
        FAIL_NEXT.store(true, Ordering::SeqCst);
    }

    pub fn take() -> bool {
        FAIL_NEXT.swap(false, Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::merkle3::hash_rrset_owned;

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

    #[test]
    fn merkle3_state_roundtrip() -> Result<()> {
        let mut st = Merkle3ZoneState::new(ZonemdHash::Sha384);
        let d = hash_rrset_owned(
            ZonemdHash::Sha384,
            "a.example.",
            types::T_A,
            &[(60, vec![1, 2, 3, 4])],
        )?;
        st.acc.insert(&d)?;
        let key = encode_sort_key("a.example.", "example.").context("sort key")?;
        st.by_owner
            .insert(key, BTreeMap::from([(types::T_A, d.clone())]));
        st.valid = true;
        let bytes = st.encode();
        let mut st2 = Merkle3ZoneState::decode(&bytes)?;
        assert!(st2.valid);
        assert_eq!(st2.leaf_count(), 1);
        assert_eq!(st2.acc.root()?, st.acc.root()?);
        Ok(())
    }
}
