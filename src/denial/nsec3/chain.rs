//! NSEC3 parameter set and chain assembly.

use crate::denial::nsec3::hash::base32hex_encode;
use crate::denial::nsec3::tuples::{Nsec3Tuple, TupleIter, TupleStore};
use crate::rr::TypeBitmap;
use anyhow::{ensure, Context, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Nsec3Params {
    pub hash_alg: u8, // 1 = SHA-1
    pub flags: u8,    // 1 = opt-out
    pub iterations: u16,
    pub salt: Vec<u8>,
    pub apex: String,
}

impl Nsec3Params {
    pub fn nsec3param_rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.salt.len());
        out.push(self.hash_alg);
        out.push(0); // flags in NSEC3PARAM are 0 per RFC
        out.extend_from_slice(&self.iterations.to_be_bytes());
        out.push(self.salt.len() as u8);
        out.extend_from_slice(&self.salt);
        out
    }

    pub fn to_presentation_param(&self, ttl: u32) -> String {
        let salt = if self.salt.is_empty() {
            "-".to_string()
        } else {
            hex::encode(&self.salt)
        };
        format!(
            "{} {ttl} IN NSEC3PARAM {} 0 {} {salt}",
            self.apex, self.hash_alg, self.iterations
        )
    }
}

pub struct Nsec3Record {
    pub owner: String, // hashed.base32hex.apex
    pub params: Nsec3Params,
    pub next_hash: [u8; 20],
    pub bitmap: TypeBitmap,
}

impl Nsec3Record {
    pub fn rdata_wire(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.params.hash_alg);
        out.push(self.params.flags);
        out.extend_from_slice(&self.params.iterations.to_be_bytes());
        out.push(self.params.salt.len() as u8);
        out.extend_from_slice(&self.params.salt);
        out.push(20);
        out.extend_from_slice(&self.next_hash);
        out.extend_from_slice(self.bitmap.as_bytes());
        out
    }

    pub fn to_presentation(&self, ttl: u32) -> String {
        let next = base32hex_encode(&self.next_hash);
        let salt = if self.params.salt.is_empty() {
            "-".to_string()
        } else {
            hex::encode(&self.params.salt)
        };
        let types = self.bitmap.to_presentation_list().join(" ");
        format!(
            "{} {ttl} IN NSEC3 {} {} {} {salt} {next} {types}",
            self.owner, self.params.hash_alg, self.params.flags, self.params.iterations
        )
    }
}

pub struct Nsec3ChainBuilder {
    pub params: Nsec3Params,
    interner: Bitmaps,
    store: TupleStore,
    names_added: usize,
    /// Intern before batching: only a bounded wire name and ID per entry.
    pending: Vec<(Box<[u8]>, u32)>,
    batch_size: usize,
}

/// Keep a single copy of each bitmap, transferring ownership from the
/// build-time index to the iterator's lookup table at finish. Unlike a
/// growing hash table, the tree doesn't require an overlapping rehash.
struct Bitmaps {
    ids: BTreeMap<Box<[u8]>, u32>,
    remaining: usize,
}

impl Bitmaps {
    fn intern(&mut self, bitmap: TypeBitmap) -> Result<u32> {
        // At most 256 windows of a two-byte header and 32 data octets.
        ensure!(
            bitmap.as_bytes().len() <= 256 * 34,
            "oversized NSEC3 type bitmap"
        );
        if let Some(&id) = self.ids.get(bitmap.as_bytes()) {
            return Ok(id);
        }
        // Allow for tree nodes, ID table (including overlap at finish),
        // small allocation overhead and allocator size classes. The root
        // and transient node splits are covered by the fixed workspace.
        let charge = 256 + bitmap.as_bytes().len().next_power_of_two();
        self.remaining = self
            .remaining
            .checked_sub(charge)
            .context("NSEC3 distinct type bitmaps exceed memory budget")?;
        let id = u32::try_from(self.ids.len()).context("too many NSEC3 bitmap IDs")?;
        self.ids.insert(bitmap.0.into_boxed_slice(), id);
        Ok(id)
    }

    fn into_table(self) -> Vec<TypeBitmap> {
        let mut by_id = vec![TypeBitmap(Vec::new()); self.ids.len()];
        for (bitmap, id) in self.ids {
            by_id[id as usize] = TypeBitmap(bitmap.into_vec());
        }
        by_id
    }
}

impl Nsec3ChainBuilder {
    pub fn new(params: Nsec3Params, spill_dir: PathBuf, memory: usize) -> Self {
        Self::with_io(params, spill_dir, memory, false)
    }

    pub fn with_io(
        params: Nsec3Params,
        spill_dir: PathBuf,
        memory: usize,
        direct_io: bool,
    ) -> Self {
        if params.iterations != 0 || !params.salt.is_empty() {
            eprintln!(
                "warning: NSEC3 iterations={} salt_len={} deviate from RFC 9276 best practice (0 iterations, empty salt)",
                params.iterations,
                params.salt.len()
            );
        }
        // Reserve scratch for a record (including a maximum-size bitmap),
        // hashing and tree operations. A batch slot covers a wire name, its
        // borrowed slice and digest plus temporary salted SHA-1 input.
        let available =
            memory.saturating_sub(16 * 1024 + params.apex.capacity() + params.salt.capacity());
        let bitmap_bytes = available / 8;
        const SLOT: usize = 1024;
        let batch_size = (available / 16 / SLOT).min(4096);
        let tuple_bytes = (available - bitmap_bytes).saturating_sub(batch_size * SLOT);
        Self {
            params,
            interner: Bitmaps {
                ids: BTreeMap::new(),
                remaining: bitmap_bytes,
            },
            store: TupleStore::with_io(spill_dir, tuple_bytes, direct_io),
            names_added: 0,
            pending: Vec::with_capacity(batch_size),
            batch_size,
        }
    }

    pub fn names_added(&self) -> u64 {
        self.names_added as u64
    }

    pub fn add_name(&mut self, owner: &str, bitmap: TypeBitmap) -> Result<()> {
        ensure!(owner.len() <= 4 * 255, "NSEC3 owner name too long");
        let wire = crate::name::wire::to_wire_name(owner)?;
        ensure!(
            wire.len() <= 255 && self.params.salt.len() <= 255,
            "invalid NSEC3 wire name or salt length"
        );
        if self.batch_size == 0 {
            let hash =
                crate::simd::sha1::sha1_nsec3(&wire, &self.params.salt, self.params.iterations);
            return self.add_hashed(hash, bitmap);
        }
        let id = self.interner.intern(bitmap)?;
        self.pending.push((wire.into_boxed_slice(), id));
        self.names_added += 1;
        if self.pending.len() >= self.batch_size {
            self.flush_pending()?;
        }
        Ok(())
    }

    /// Insert a name whose NSEC3 hash was computed by the caller (segmented
    /// scan workers hash in parallel, so the producer only interns/pushes).
    pub fn add_hashed(
        &mut self,
        hash: crate::simd::sha1::Sha1Digest,
        bitmap: TypeBitmap,
    ) -> Result<()> {
        let id = self.interner.intern(bitmap)?;
        self.store.push(Nsec3Tuple {
            hash,
            bitmap_id: id,
        })?;
        self.names_added += 1;
        Ok(())
    }

    fn flush_pending(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let wires: Vec<&[u8]> = self.pending.iter().map(|(w, _)| w.as_ref()).collect();
        let hashes =
            crate::simd::sha1::sha1_nsec3_batch(&wires, &self.params.salt, self.params.iterations);
        for ((_, bitmap_id), hash) in self.pending.drain(..).zip(hashes) {
            self.store.push(Nsec3Tuple { hash, bitmap_id })?;
        }
        Ok(())
    }

    /// Consume the full iterator to validate all fragments and collisions.
    pub fn finish(mut self) -> Result<Nsec3ChainIter> {
        self.flush_pending()?;
        drop(self.pending);
        let mut tuples = self.store.into_sorted_iter()?;
        let current = tuples.next().transpose()?;
        ensure!(
            current.is_some() == (self.names_added != 0),
            "NSEC3 tuple count mismatch"
        );
        Ok(Nsec3ChainIter {
            params: self.params,
            bitmaps: self.interner.into_table(),
            tuples,
            current,
            first_hash: current.map(|t| t.hash).unwrap_or_default(),
            remaining: self.names_added,
        })
    }
}

/// One tuple of lookahead and only the first hash for circular linkage.
pub struct Nsec3ChainIter {
    params: Nsec3Params,
    bitmaps: Vec<TypeBitmap>,
    tuples: TupleIter,
    current: Option<Nsec3Tuple>,
    first_hash: [u8; 20],
    remaining: usize,
}

impl Nsec3ChainIter {
    /// Remaining records on success. On error the iterator stops immediately.
    pub fn len(&self) -> usize {
        self.remaining
    }

    pub fn is_empty(&self) -> bool {
        self.remaining == 0
    }

    fn record(&mut self, cur: Nsec3Tuple) -> Result<Nsec3Record> {
        let next = self.tuples.next().transpose()?;
        ensure!(
            next.is_some() == (self.remaining > 1),
            "NSEC3 tuple count mismatch"
        );
        let bitmap = self
            .bitmaps
            .get(cur.bitmap_id as usize)
            .context("invalid NSEC3 bitmap ID")?;
        self.current = next;
        self.remaining -= 1;
        Ok(Nsec3Record {
            owner: format!("{}.{}", base32hex_encode(&cur.hash), self.params.apex),
            params: self.params.clone(),
            next_hash: next.map_or(self.first_hash, |t| t.hash),
            bitmap: bitmap.clone(),
        })
    }
}

impl Iterator for Nsec3ChainIter {
    type Item = Result<Nsec3Record>;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.current.take()?;
        let result = self.record(current);
        if result.is_err() {
            self.remaining = 0;
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::denial::nsec3::nsec3_hash_owner;
    use crate::rr::types::{T_A, T_NS};
    use std::path::Path;
    use tempfile::tempdir;

    fn params() -> Nsec3Params {
        Nsec3Params {
            hash_alg: 1,
            flags: 1,
            iterations: 0,
            salt: vec![],
            apex: "example.".into(),
        }
    }

    #[test]
    fn empty_singleton_and_cross_bucket_wrap() -> Result<()> {
        fn assert_send<T: Send>() {}
        assert_send::<Nsec3ChainIter>();
        let dir = tempdir()?;
        let builder = || Nsec3ChainBuilder::new(params(), dir.path().into(), 1024 * 1024);
        let mut empty = builder().finish()?;
        assert!(empty.is_empty());
        assert!(empty.next().is_none());

        let mut one = builder();
        one.add_name("example.", TypeBitmap::from_types(&[T_NS]))?;
        let mut records = one.finish()?;
        let rec = records.next().unwrap()?;
        assert_eq!(rec.next_hash, nsec3_hash_owner("example.", &[], 0)?);
        assert_eq!(
            rec.owner,
            format!("{}.example.", base32hex_encode(&rec.next_hash))
        );
        assert!(records.is_empty());

        let mut several = builder();
        for b in [255, 0, 127] {
            several.add_hashed([b; 20], TypeBitmap::from_types(&[b as u16]))?;
        }
        let mut records = several.finish()?;
        for (remaining, cur, next) in [(3, 0, 127), (2, 127, 255), (1, 255, 0)] {
            assert_eq!(records.len(), remaining);
            let rec = records.next().unwrap()?;
            assert_eq!(
                rec.owner,
                format!("{}.example.", base32hex_encode(&[cur; 20]))
            );
            assert_eq!(rec.next_hash, [next; 20]);
            assert!(rec.bitmap.contains(cur as u16));
        }
        assert!(records.next().is_none());
        Ok(())
    }

    #[test]
    fn collision_fails_before_wrapping() -> Result<()> {
        let dir = tempdir()?;
        let mut builder = Nsec3ChainBuilder::new(params(), dir.path().into(), 128 * 1024);
        builder.add_name("example.", TypeBitmap::from_types(&[T_NS]))?;
        builder.add_hashed(
            nsec3_hash_owner("example.", &[], 0)?,
            TypeBitmap::from_types(&[]),
        )?;
        let mut records = builder.finish()?;
        assert!(records
            .next()
            .unwrap()
            .err()
            .unwrap()
            .to_string()
            .contains("collision"));
        assert!(records.next().is_none());
        assert_eq!(records.len(), 0);
        Ok(())
    }

    #[test]
    fn invalid_bitmap_id_and_premature_end_do_not_wrap() -> Result<()> {
        let dir = tempdir()?;
        for (id, count, expected) in [(1, 1, "bitmap ID"), (0, 2, "tuple count")] {
            let mut builder = Nsec3ChainBuilder::new(params(), dir.path().into(), 128 * 1024);
            builder.interner.intern(TypeBitmap::from_types(&[T_A]))?;
            builder.store.push(Nsec3Tuple {
                hash: [0; 20],
                bitmap_id: id,
            })?;
            builder.names_added = count;
            let mut records = builder.finish()?;
            let err = records.next().unwrap().err().unwrap();
            assert!(err.to_string().contains(expected));
            assert!(records.next().is_none());
        }
        Ok(())
    }

    #[test]
    fn bitmap_budget_only_charges_distinct_values() -> Result<()> {
        let dir = tempdir()?;
        let mut builder = Nsec3ChainBuilder::new(params(), dir.path().into(), 128 * 1024);
        let bitmap = TypeBitmap::from_types(&[T_A]);
        builder.add_hashed([0; 20], bitmap.clone())?;
        let remaining = builder.interner.remaining;
        for b in 1..=255 {
            builder.add_hashed([b; 20], bitmap.clone())?;
        }
        assert_eq!(builder.interner.remaining, remaining);
        let err = (2..=255)
            .try_for_each(|t| builder.add_hashed([t as u8; 20], TypeBitmap::from_types(&[t])))
            .unwrap_err();
        assert!(err.to_string().contains("bitmaps exceed memory budget"));
        Ok(())
    }

    fn chain(dir: &Path, memory: usize, direct_io: bool) -> Result<Nsec3ChainIter> {
        let mut builder = Nsec3ChainBuilder::with_io(params(), dir.into(), memory, direct_io);
        for i in 0..6000 {
            let owner = format!("h{i}.example.");
            let bitmap = if i % 3 == 0 {
                TypeBitmap::from_types(&[])
            } else {
                TypeBitmap::from_types(&[T_A])
            };
            if i % 2 == 0 {
                builder.add_name(&owner, bitmap)?;
            } else {
                builder.add_hashed(nsec3_hash_owner(&owner, &[], 0)?, bitmap)?;
            }
        }
        assert_eq!(builder.names_added(), 6000);
        builder.finish()
    }

    fn parity(dir: &Path, direct_io: bool) -> Result<()> {
        let expected = chain(dir, 2 * 1024 * 1024, false)?;
        let mut actual = chain(dir, 128 * 1024, direct_io)?;
        assert_eq!(actual.len(), 6000);
        assert!(
            std::fs::read_dir(dir)?.next().is_some(),
            "expected spilled fragments"
        );
        for record in expected {
            let a = record?;
            let b = actual.next().context("short spilled chain")??;
            assert_eq!(a.owner, b.owner);
            assert_eq!(a.rdata_wire(), b.rdata_wire());
        }
        assert!(actual.next().is_none());
        assert!(actual.is_empty());
        Ok(())
    }

    #[test]
    fn buffered_spill_matches_in_memory() -> Result<()> {
        parity(tempdir()?.path(), false)
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn direct_spill_matches_in_memory_when_supported() -> Result<()> {
        for dir in [tempdir(), tempfile::tempdir_in(".")] {
            let Ok(dir) = dir else { continue };
            let probe = dir.path().join("probe");
            match crate::mem::SpillWriter::create(&probe, true) {
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => continue,
                Err(e) => return Err(e.into()),
                Ok(writer) => drop(writer),
            }
            std::fs::remove_file(probe)?;
            return parity(dir.path(), true);
        }
        eprintln!("skipping NSEC3 direct spill parity: no supported writable filesystem");
        Ok(())
    }
}
