//! MERKLE3 ZONEMD collation ([draft-aklpdw-dnsop-zonemd-incremental-00]).
//!
//! Fixed 256-ary depth-3 Merkle tree over RRset digests. Scheme number is
//! private-use 240 until IANA assigns MERKLE3. Cold builds hash RRsets in
//! parallel (rayon) and fold L1 buckets concurrently under an RSS budget.

use crate::cli::ZonemdHash;
use crate::name::wire::to_wire_name;
use crate::rr::types::RrType;
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::digest::{Context as DigestCtx, SHA384, SHA512};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Experimental ZONEMD scheme value (RFC 8976 private-use range) for MERKLE3.
pub const SCHEME_MERKLE3: u8 = 240;

/// Digest length for a ZONEMD hash algorithm.
pub fn digest_len(hash: ZonemdHash) -> usize {
    match hash {
        ZonemdHash::Sha384 => 48,
        ZonemdHash::Sha512 => 64,
    }
}

fn hash_concat(hash: ZonemdHash, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut ctx = match hash {
        ZonemdHash::Sha384 => DigestCtx::new(&SHA384),
        ZonemdHash::Sha512 => DigestCtx::new(&SHA512),
    };
    for p in parts {
        ctx.update(p);
    }
    ctx.finish().as_ref().to_vec()
}

/// Hash one RRset: RRs in DNSSEC canonical order, each in canonical wire form,
/// concatenated, then hashed once with the ZONEMD hash algorithm.
pub fn hash_rrset(
    hash: ZonemdHash,
    owner: &str,
    rtype: RrType,
    rrs: &[(u32, &[u8])],
) -> Result<Vec<u8>> {
    let owner_wire = to_wire_name(owner)?;
    hash_rrset_with_wire(hash, &owner_wire, rtype, rrs)
}

/// Like [`hash_rrset`] but reuses a precomputed owner wire name.
pub fn hash_rrset_with_wire(
    hash: ZonemdHash,
    owner_wire: &[u8],
    rtype: RrType,
    rrs: &[(u32, &[u8])],
) -> Result<Vec<u8>> {
    ensure!(!rrs.is_empty(), "empty RRset");
    let mut ordered: Vec<(u32, &[u8])> = rrs.to_vec();
    ordered.sort_unstable_by(|a, b| a.1.cmp(b.1));
    let mut ctx = match hash {
        ZonemdHash::Sha384 => DigestCtx::new(&SHA384),
        ZonemdHash::Sha512 => DigestCtx::new(&SHA512),
    };
    for (ttl, rdata) in ordered {
        let rdlen = u16::try_from(rdata.len())?;
        ctx.update(owner_wire);
        ctx.update(&rtype.to_be_bytes());
        ctx.update(&1u16.to_be_bytes()); // class IN
        ctx.update(&ttl.to_be_bytes());
        ctx.update(&rdlen.to_be_bytes());
        ctx.update(rdata);
    }
    Ok(ctx.finish().as_ref().to_vec())
}

/// Owned variant of [`hash_rrset`].
pub fn hash_rrset_owned(
    hash: ZonemdHash,
    owner: &str,
    rtype: RrType,
    rrs: &[(u32, Vec<u8>)],
) -> Result<Vec<u8>> {
    let refs: Vec<(u32, &[u8])> = rrs.iter().map(|(t, r)| (*t, r.as_slice())).collect();
    hash_rrset(hash, owner, rtype, &refs)
}

/// One owner’s RRs collected for a cold-hash batch (`rtype`, `ttl`, `rdata`).
#[derive(Clone, Debug)]
pub struct OwnerGroupOwned {
    pub owner: String,
    pub rows: Vec<(u16, u32, Vec<u8>)>,
}

impl OwnerGroupOwned {
    pub fn estimated_bytes(&self) -> usize {
        self.owner.len()
            + self
                .rows
                .iter()
                .map(|(_, _, rd)| 8 + rd.len())
                .sum::<usize>()
    }
}

/// Leaf digest produced by [`hash_owner_batch_parallel`].
#[derive(Clone, Debug)]
pub struct LeafDigest {
    pub owner: String,
    pub rtype: u16,
    pub digest: Vec<u8>,
}

/// Hash every RRset in `owners` in parallel. Rows may be unsorted; each owner
/// is sorted internally. Apex ZONEMD / RRSIG(ZONEMD) are excluded.
pub fn hash_owner_batch_parallel(
    hash: ZonemdHash,
    apex: &str,
    owners: &mut [OwnerGroupOwned],
) -> Result<Vec<LeafDigest>> {
    let parts: Vec<Result<Vec<LeafDigest>>> = owners
        .par_iter_mut()
        .map(|og| hash_one_owner_group(hash, apex, og))
        .collect();
    let mut out = Vec::new();
    for part in parts {
        out.extend(part?);
    }
    Ok(out)
}

fn hash_one_owner_group(
    hash: ZonemdHash,
    apex: &str,
    og: &mut OwnerGroupOwned,
) -> Result<Vec<LeafDigest>> {
    let owner_wire = to_wire_name(&og.owner)?;
    og.rows
        .sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));
    let mut out = Vec::new();
    let mut i = 0;
    while i < og.rows.len() {
        let rtype = og.rows[i].0;
        let mut j = i + 1;
        while j < og.rows.len() && og.rows[j].0 == rtype {
            j += 1;
        }
        let mut refs: Vec<(u32, &[u8])> = Vec::with_capacity(j - i);
        for item in &og.rows[i..j] {
            if exclude_apex_rr(apex, &og.owner, rtype, &item.2) {
                continue;
            }
            refs.push((item.1, item.2.as_slice()));
        }
        if !refs.is_empty() {
            let digest = hash_rrset_with_wire(hash, &owner_wire, rtype, &refs)?;
            out.push(LeafDigest {
                owner: og.owner.clone(),
                rtype,
                digest,
            });
        }
        i = j;
    }
    Ok(out)
}

/// Per-rtype digests for one owner (inline leaf index).
pub fn owner_rrset_digest_map(
    hash: ZonemdHash,
    apex: &str,
    owner: &str,
    group: &mut [(u16, u32, Vec<u8>)],
) -> Result<BTreeMap<u16, Vec<u8>>> {
    let mut og = OwnerGroupOwned {
        owner: owner.to_owned(),
        rows: group.to_vec(),
    };
    let leaves = hash_one_owner_group(hash, apex, &mut og)?;
    let mut out = BTreeMap::new();
    for leaf in leaves {
        out.insert(leaf.rtype, leaf.digest);
    }
    Ok(out)
}

/// In-memory MERKLE3 accumulator (leaf multiset + cached inner digests).
#[derive(Clone, Debug)]
pub struct Merkle3Acc {
    hash: ZonemdHash,
    /// (l1, l2) → multiset of leaf digests (BTreeMap digest → count).
    leaves: BTreeMap<(u8, u8), BTreeMap<Vec<u8>, u64>>,
    dirty_l2: BTreeMap<(u8, u8), ()>,
    dirty_l1: BTreeMap<u8, ()>,
    l2: BTreeMap<(u8, u8), Vec<u8>>,
    l1: BTreeMap<u8, Vec<u8>>,
    root: Option<Vec<u8>>,
    root_dirty: bool,
    leaf_count: u64,
}

impl Merkle3Acc {
    pub fn new(hash: ZonemdHash) -> Self {
        Self {
            hash,
            leaves: BTreeMap::new(),
            dirty_l2: BTreeMap::new(),
            dirty_l1: BTreeMap::new(),
            l2: BTreeMap::new(),
            l1: BTreeMap::new(),
            root: None,
            root_dirty: true,
            leaf_count: 0,
        }
    }

    pub fn hash(&self) -> ZonemdHash {
        self.hash
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    pub fn is_empty(&self) -> bool {
        self.leaf_count == 0
    }

    /// Insert a leaf digest (multiset: duplicates allowed).
    pub fn insert(&mut self, digest: &[u8]) -> Result<()> {
        ensure!(
            digest.len() == digest_len(self.hash),
            "MERKLE3 leaf digest length mismatch"
        );
        let l1 = digest[0];
        let l2 = digest[1];
        let cell = self.leaves.entry((l1, l2)).or_default();
        *cell.entry(digest.to_vec()).or_insert(0) += 1;
        self.leaf_count += 1;
        self.mark_dirty(l1, l2);
        Ok(())
    }

    /// Remove one instance of a leaf digest.
    pub fn remove(&mut self, digest: &[u8]) -> Result<()> {
        ensure!(
            digest.len() == digest_len(self.hash),
            "MERKLE3 leaf digest length mismatch"
        );
        let l1 = digest[0];
        let l2 = digest[1];
        let Some(cell) = self.leaves.get_mut(&(l1, l2)) else {
            bail!("MERKLE3 remove: leaf not present");
        };
        let Some(count) = cell.get_mut(digest) else {
            bail!("MERKLE3 remove: leaf not present");
        };
        *count -= 1;
        if *count == 0 {
            cell.remove(digest);
        }
        if cell.is_empty() {
            self.leaves.remove(&(l1, l2));
        }
        self.leaf_count = self.leaf_count.saturating_sub(1);
        self.mark_dirty(l1, l2);
        Ok(())
    }

    fn mark_dirty(&mut self, l1: u8, l2: u8) {
        self.dirty_l2.insert((l1, l2), ());
        self.dirty_l1.insert(l1, ());
        self.root_dirty = true;
    }

    fn rehash_dirty(&mut self) {
        let dirty_l2: Vec<(u8, u8)> = self.dirty_l2.keys().copied().collect();
        self.dirty_l2.clear();
        for (l1, l2) in dirty_l2 {
            match self.leaves.get(&(l1, l2)) {
                None => {
                    self.l2.remove(&(l1, l2));
                }
                Some(cell) => {
                    let mut parts: Vec<Vec<u8>> = Vec::new();
                    for (d, count) in cell {
                        for _ in 0..*count {
                            parts.push(d.clone());
                        }
                    }
                    // BTreeMap iteration is already lexicographic by digest.
                    self.l2.insert((l1, l2), hash_concat(self.hash, &parts));
                }
            }
        }

        let dirty_l1: Vec<u8> = self.dirty_l1.keys().copied().collect();
        self.dirty_l1.clear();
        for l1 in dirty_l1 {
            let mut parts: Vec<Vec<u8>> = Vec::new();
            for l2 in 0u8..=255 {
                if let Some(h) = self.l2.get(&(l1, l2)) {
                    parts.push(h.clone());
                }
            }
            if parts.is_empty() {
                self.l1.remove(&l1);
            } else {
                // Children ordered by index (l2), which matches iteration order.
                self.l1.insert(l1, hash_concat(self.hash, &parts));
            }
        }

        if self.root_dirty {
            let mut parts: Vec<Vec<u8>> = Vec::new();
            for l1 in 0u8..=255 {
                if let Some(h) = self.l1.get(&l1) {
                    parts.push(h.clone());
                }
            }
            self.root = if parts.is_empty() {
                None
            } else {
                Some(hash_concat(self.hash, &parts))
            };
            self.root_dirty = false;
        }
    }

    /// Final zone digest (root hash). Empty zone returns an error.
    pub fn root(&mut self) -> Result<Vec<u8>> {
        self.rehash_dirty();
        self.root
            .clone()
            .context("MERKLE3 root undefined for empty zone")
    }

    /// Iterate all leaf digests (with multiplicity) for persistence.
    pub fn iter_leaves(&self) -> impl Iterator<Item = &[u8]> {
        self.leaves.values().flat_map(|cell| {
            cell.iter()
                .flat_map(|(d, c)| std::iter::repeat_n(d.as_slice(), *c as usize))
        })
    }

    /// Rebuild from a list of leaf digests.
    pub fn from_leaves(hash: ZonemdHash, digests: &[Vec<u8>]) -> Result<Self> {
        let mut acc = Self::new(hash);
        for d in digests {
            acc.insert(d)?;
        }
        Ok(acc)
    }

    /// Insert many leaf digests (e.g. after a parallel batch hash).
    pub fn extend_leaves<'a, I>(&mut self, digests: I) -> Result<()>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        for d in digests {
            self.insert(d)?;
        }
        Ok(())
    }
}

/// Out-of-core cold build: spill leaf digests into 256 L1 bucket files, then fold.
pub struct Merkle3ColdBuilder {
    hash: ZonemdHash,
    dir: PathBuf,
    direct: bool,
    writers: Vec<Option<std::io::BufWriter<crate::mem::SpillWriter>>>,
    counts: [u64; 256],
    total: u64,
}

impl Merkle3ColdBuilder {
    pub fn create(hash: ZonemdHash, dir: impl Into<PathBuf>, direct: bool) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            hash,
            dir,
            direct,
            writers: (0..256).map(|_| None).collect(),
            counts: [0; 256],
            total: 0,
        })
    }

    fn path_l1(&self, l1: u8) -> PathBuf {
        self.dir.join(format!("m3-{l1:02x}.bin"))
    }

    pub fn push_digest(&mut self, digest: &[u8]) -> Result<()> {
        ensure!(
            digest.len() == digest_len(self.hash),
            "MERKLE3 leaf digest length mismatch"
        );
        let l1 = digest[0];
        let l2 = digest[1];
        let idx = l1 as usize;
        if self.writers[idx].is_none() {
            let w = crate::mem::SpillWriter::create(&self.path_l1(l1), self.direct)?;
            self.writers[idx] = Some(std::io::BufWriter::new(w));
        }
        let w = self.writers[idx].as_mut().unwrap();
        w.write_all(&[l2])?;
        w.write_all(digest)?;
        self.counts[idx] += 1;
        self.total += 1;
        Ok(())
    }

    pub fn push_rrset(
        &mut self,
        owner: &str,
        rtype: RrType,
        rrs: &[(u32, Vec<u8>)],
    ) -> Result<()> {
        let d = hash_rrset_owned(self.hash, owner, rtype, rrs)?;
        self.push_digest(&d)
    }

    /// Fold L1 buckets into the zone root. Concurrent L1 reads are capped so
    /// resident bucket buffers stay near `max_fold_bytes` (default 512 MiB).
    pub fn finish(self) -> Result<Vec<u8>> {
        self.finish_with_budget(512 << 20)
    }

    pub fn finish_with_budget(mut self, max_fold_bytes: usize) -> Result<Vec<u8>> {
        for w in self.writers.iter_mut().flatten() {
            w.flush()?;
        }
        self.writers.clear();
        ensure!(self.total > 0, "MERKLE3 cold build: no RRsets");

        let dlen = digest_len(self.hash);
        let rec_len = 1 + dlen;
        let hash = self.hash;
        let direct = self.direct;
        let dir = self.dir.clone();
        let counts = self.counts;

        let non_empty: Vec<u8> = (0u8..=255)
            .filter(|&l1| counts[l1 as usize] > 0)
            .collect();

        let mut l1_hashes: Vec<(u8, Vec<u8>)> = Vec::with_capacity(non_empty.len());
        let mut i = 0;
        while i < non_empty.len() {
            let mut wave: Vec<u8> = Vec::new();
            let mut wave_bytes = 0usize;
            while i < non_empty.len() {
                let l1 = non_empty[i];
                let sz = counts[l1 as usize] as usize * rec_len;
                if !wave.is_empty() && wave_bytes.saturating_add(sz) > max_fold_bytes {
                    break;
                }
                wave.push(l1);
                wave_bytes = wave_bytes.saturating_add(sz);
                i += 1;
            }

            let folded: Vec<Result<(u8, Vec<u8>)>> = wave
                .into_par_iter()
                .map(|l1| {
                    fold_l1_bucket(
                        hash,
                        &dir.join(format!("m3-{l1:02x}.bin")),
                        direct,
                        rec_len,
                        counts[l1 as usize],
                    )
                    .map(|h| (l1, h))
                })
                .collect();
            for item in folded {
                let (l1, h) = item?;
                l1_hashes.push((l1, h));
            }
        }

        l1_hashes.sort_unstable_by_key(|(l1, _)| *l1);
        let parts: Vec<Vec<u8>> = l1_hashes.into_iter().map(|(_, h)| h).collect();
        Ok(hash_concat(hash, &parts))
    }

    pub fn cleanup_dir(dir: &Path) {
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn fold_l1_bucket(
    hash: ZonemdHash,
    path: &Path,
    direct: bool,
    rec_len: usize,
    expected_count: u64,
) -> Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(expected_count as usize * rec_len);
    {
        let mut r = crate::mem::SpillReader::open(path, direct)?;
        r.read_to_end(&mut raw)?;
    }
    ensure!(
        raw.len() % rec_len == 0,
        "corrupt MERKLE3 L1 spill {}",
        path.display()
    );
    ensure!(
        (raw.len() / rec_len) as u64 == expected_count,
        "MERKLE3 L1 spill count mismatch {}",
        path.display()
    );
    let n = raw.len() / rec_len;
    // Sort fixed-size records in place via index permutation.
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_unstable_by(|&a, &b| {
        raw[a * rec_len..(a + 1) * rec_len].cmp(&raw[b * rec_len..(b + 1) * rec_len])
    });

    let mut l2_parts: Vec<Vec<u8>> = Vec::new();
    let mut i = 0;
    while i < order.len() {
        let rec0 = &raw[order[i] * rec_len..(order[i] + 1) * rec_len];
        let l2 = rec0[0];
        let mut leaf_ctx = match hash {
            ZonemdHash::Sha384 => DigestCtx::new(&SHA384),
            ZonemdHash::Sha512 => DigestCtx::new(&SHA512),
        };
        while i < order.len() {
            let rec = &raw[order[i] * rec_len..(order[i] + 1) * rec_len];
            if rec[0] != l2 {
                break;
            }
            leaf_ctx.update(&rec[1..]);
            i += 1;
        }
        l2_parts.push(leaf_ctx.finish().as_ref().to_vec());
    }
    let _ = std::fs::remove_file(path);
    Ok(hash_concat(hash, &l2_parts))
}

/// True when this apex RR must be excluded from ZONEMD (SIMPLE and MERKLE3).
pub fn exclude_apex_rr(apex: &str, owner: &str, rtype: RrType, rdata: &[u8]) -> bool {
    use crate::rr::types;
    if !owner.eq_ignore_ascii_case(apex) {
        return false;
    }
    if rtype == types::T_ZONEMD {
        return true;
    }
    rtype == types::T_RRSIG && rdata.starts_with(&types::T_ZONEMD.to_be_bytes())
}

/// Group `(rtype, ttl, rdata)` rows into RRsets and hash each into `out`.
pub fn feed_owner_rrsets_to_digests(
    hash: ZonemdHash,
    apex: &str,
    owner: &str,
    group: &mut [(u16, u32, Vec<u8>)],
    out: &mut dyn FnMut(Vec<u8>) -> Result<()>,
) -> Result<()> {
    let mut og = OwnerGroupOwned {
        owner: owner.to_owned(),
        rows: group.to_vec(),
    };
    for leaf in hash_one_owner_group(hash, apex, &mut og)? {
        out(leaf.digest)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rr::types;

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    #[test]
    fn draft_worked_example_sha384() -> Result<()> {
        let hash = ZonemdHash::Sha384;
        // NS
        let ns = hash_rrset(
            hash,
            "example.com.",
            types::T_NS,
            &[(60, &hex("036e733103666f6f076578616d706c6500")[..])],
        )?;
        assert_eq!(
            hex::encode(&ns).to_uppercase(),
            "089AAD19F7AE6D16D4BBA103E784AA8F0E2818E56921C4395F59EC80A3C4C85610D50D7D5B3A1DD78C51C0ED5A9F45CC"
        );

        // SOA
        let soa_rdata = hex(
            "056d6e616d65076578616d706c6503636f6d00\
             05726e616d65076578616d706c6503636f6d00\
             0000000100000e1000001c200000a8c00000012c",
        );
        let soa = hash_rrset(hash, "example.com.", 6, &[(300, soa_rdata.as_slice())])?;
        assert_eq!(
            hex::encode(&soa).to_uppercase(),
            "B5EE62F73B9094B4B0E1FCF899FADBD55972359A355C82C924CEA28A1B73959ECA9D6D00670FF32A873B8AD03721A181"
        );

        // AAAA RRset (canonical RDATA order)
        let a1 = hex("2606470000100000000000006814179a");
        let a2 = hex("260647000010000000000000ac4293f3");
        let aaaa = hash_rrset(
            hash,
            "example.com.",
            28,
            &[(300, a1.as_slice()), (300, a2.as_slice())],
        )?;
        assert_eq!(
            hex::encode(&aaaa).to_uppercase(),
            "9CDD7D2DB2C820F54DF2F64690A68665D3459BEACC09F21657D01848B2D195A95C0E24C3E7458B95B03EFBDC8B252DEF"
        );

        let mut acc = Merkle3Acc::new(hash);
        acc.insert(&ns)?;
        acc.insert(&soa)?;
        acc.insert(&aaaa)?;
        let root = acc.root()?;
        assert_eq!(
            hex::encode(&root).to_uppercase(),
            "5F0AD47C76A59B6E287E221C296EA5C899AE5D473E4AE0E3FF0FCEDF3E2345BE7FC9F27CA13077754C98BB53B6288B64"
        );

        // Incremental: remove + re-add yields same root.
        acc.remove(&aaaa)?;
        acc.insert(&aaaa)?;
        assert_eq!(acc.root()?, root);
        Ok(())
    }

    #[test]
    fn cold_builder_matches_acc() -> Result<()> {
        let hash = ZonemdHash::Sha384;
        let dir = tempfile::tempdir()?;
        let mut cold = Merkle3ColdBuilder::create(hash, dir.path().join("m3"), false)?;
        let mut acc = Merkle3Acc::new(hash);

        let pairs = [
            ("a.example.", 1u16, vec![1u8, 2, 3, 4]),
            ("b.example.", 1, vec![5, 6, 7, 8]),
            ("c.example.", 16, vec![0; 16]),
        ];
        for (owner, rtype, rdata) in &pairs {
            let d = hash_rrset_owned(hash, owner, *rtype, &[(300, rdata.clone())])?;
            acc.insert(&d)?;
            cold.push_digest(&d)?;
        }
        let root_acc = acc.root()?;
        let root_cold = cold.finish()?;
        assert_eq!(root_acc, root_cold);
        Ok(())
    }

    #[test]
    fn duplicate_leaf_hashes_not_deduped() -> Result<()> {
        let hash = ZonemdHash::Sha384;
        // Two identical A RRsets at different owners can collide only in theory;
        // force duplicate by inserting the same digest twice.
        let d = hash_rrset(hash, "x.example.", 1, &[(60, &[1, 2, 3, 4][..])])?;
        let mut acc = Merkle3Acc::new(hash);
        acc.insert(&d)?;
        acc.insert(&d)?;
        assert_eq!(acc.leaf_count(), 2);
        let root2 = acc.root()?;
        acc.remove(&d)?;
        assert_eq!(acc.leaf_count(), 1);
        let root1 = acc.root()?;
        assert_ne!(root1, root2);
        Ok(())
    }

    #[test]
    fn parallel_batch_matches_serial() -> Result<()> {
        let hash = ZonemdHash::Sha384;
        let mut owners = vec![
            OwnerGroupOwned {
                owner: "a.example.".into(),
                rows: vec![(1, 300, vec![1, 2, 3, 4])],
            },
            OwnerGroupOwned {
                owner: "b.example.".into(),
                rows: vec![
                    (1, 300, vec![5, 6, 7, 8]),
                    (16, 300, vec![0; 16]),
                ],
            },
            OwnerGroupOwned {
                owner: "example.".into(),
                rows: vec![
                    (6, 300, vec![0; 22]),
                    (crate::rr::types::T_ZONEMD, 300, vec![0; 54]),
                ],
            },
        ];
        let mut serial_acc = Merkle3Acc::new(hash);
        for og in &mut owners.clone() {
            for leaf in hash_one_owner_group(hash, "example.", og)? {
                serial_acc.insert(&leaf.digest)?;
            }
        }
        let parallel = hash_owner_batch_parallel(hash, "example.", &mut owners)?;
        let mut par_acc = Merkle3Acc::new(hash);
        for leaf in &parallel {
            par_acc.insert(&leaf.digest)?;
        }
        assert_eq!(serial_acc.root()?, par_acc.root()?);
        // Apex ZONEMD excluded.
        assert!(!parallel.iter().any(|l| l.rtype == crate::rr::types::T_ZONEMD));
        Ok(())
    }

    #[test]
    fn parallel_finish_matches_serial_acc() -> Result<()> {
        let hash = ZonemdHash::Sha384;
        let dir = tempfile::tempdir()?;
        let mut cold = Merkle3ColdBuilder::create(hash, dir.path().join("m3p"), false)?;
        let mut acc = Merkle3Acc::new(hash);
        for i in 0u16..512 {
            let owner = format!("n{i}.example.");
            let d = hash_rrset_owned(hash, &owner, 1, &[(60, vec![i as u8, 0, 0, 1])])?;
            acc.insert(&d)?;
            cold.push_digest(&d)?;
        }
        // Tiny budget forces many waves — still correct.
        let root_cold = cold.finish_with_budget(64 * 1024)?;
        assert_eq!(acc.root()?, root_cold);
        Ok(())
    }
}
