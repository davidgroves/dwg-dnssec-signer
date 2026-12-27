//! Ordered zone indexes: in-memory or on-disk (redb).

mod codec;
mod memory;
mod redb_store;

#[cfg(test)]
mod parity_tests;
#[cfg(test)]
mod redb_scale_tests;

pub use codec::{decode_signed_diff, encode_signed_diff};
pub use memory::MemoryStore;
pub use redb_store::{RedbSnap, RedbStore, SharedRedb};

#[cfg(test)]
pub(crate) fn fail_next_journal_save() {
    redb_store::FAIL_SAVE_JOURNAL.with(|f| f.set(true));
}

use crate::inline::journal::DiffJournal;
use crate::inline::state::{Nsec3Node, NsecNode, OwnerData, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types::RrType;
use anyhow::Result;

/// Persistent / ephemeral ordered indexes for unsigned data, denial, and RRSIGs.
pub trait ZoneStore: Send + Sync {
    /// Start a write batch (nested calls are no-ops after the first).
    fn begin_write(&mut self) -> Result<()>;
    /// Commit the open write batch.
    fn commit_write(&mut self) -> Result<()>;
    /// Discard the open write batch.
    fn abort_write(&mut self);

    /// Restore durable IXFR journal (no-op / empty for memory backend).
    fn load_journal(&self, capacity: usize) -> Result<DiffJournal> {
        Ok(DiffJournal::new(capacity))
    }
    /// Persist IXFR journal (no-op for memory backend).
    fn save_journal(&self, _journal: &DiffJournal) -> Result<()> {
        Ok(())
    }
    /// True when the backing DB has no owner data (fresh open).
    fn backend_is_empty(&self) -> Result<bool> {
        self.data_is_empty()
    }

    fn get_data(&self, key: &SortKey) -> Result<Option<OwnerData>>;
    fn insert_data(&mut self, key: SortKey, data: OwnerData) -> Result<()>;
    fn remove_data(&mut self, key: &SortKey) -> Result<Option<OwnerData>>;
    fn contains_data(&self, key: &SortKey) -> Result<bool>;
    fn data_is_empty(&self) -> Result<bool>;
    fn data_len(&self) -> Result<usize>;
    fn clear_data(&mut self) -> Result<()>;
    fn iter_data(&self) -> Result<Vec<(SortKey, OwnerData)>>;
    /// Walk all owner data without collecting; stop early by returning `false` from `f`.
    fn for_each_data(&self, f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>) -> Result<()> {
        for (k, v) in self.iter_data()? {
            if !f(&k, &v)? {
                break;
            }
        }
        Ok(())
    }
    /// Next data owner key strictly after `after` (or first when `None`). O(log n) preferred.
    fn next_data_key(&self, after: Option<&SortKey>) -> Result<Option<SortKey>> {
        let mut found = None;
        self.for_each_data(&mut |k, _| {
            if after.map(|a| k > a).unwrap_or(true) {
                found = Some(k.clone());
                return Ok(false);
            }
            Ok(true)
        })?;
        Ok(found)
    }
    /// Next NSEC key strictly after `after` (or first when `None`).
    fn next_nsec_key(&self, after: Option<&SortKey>) -> Result<Option<SortKey>> {
        let mut found = None;
        self.for_each_nsec(&mut |k, _| {
            if after.map(|a| k > a).unwrap_or(true) {
                found = Some(k.clone());
                return Ok(false);
            }
            Ok(true)
        })?;
        Ok(found)
    }
    /// Next NSEC3 hash strictly after `after` (or first when `None`).
    fn next_nsec3_hash(&self, after: Option<&[u8; 20]>) -> Result<Option<[u8; 20]>> {
        let mut found = None;
        self.for_each_nsec3(&mut |h, _| {
            if after.map(|a| h > a).unwrap_or(true) {
                found = Some(*h);
                return Ok(false);
            }
            Ok(true)
        })?;
        Ok(found)
    }
    /// True if any owner under `key` (strict descendants) exists.
    fn has_descendants(&self, key: &SortKey) -> Result<bool>;
    /// Walk descendants under `key` (prefix range); stop early by returning false from `f`.
    fn for_each_descendant(
        &self,
        key: &SortKey,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()>;

    fn get_nsec(&self, key: &SortKey) -> Result<Option<NsecNode>>;
    fn insert_nsec(&mut self, key: SortKey, node: NsecNode) -> Result<()>;
    fn remove_nsec(&mut self, key: &SortKey) -> Result<Option<NsecNode>>;
    fn contains_nsec(&self, key: &SortKey) -> Result<bool>;
    fn nsecs_is_empty(&self) -> Result<bool>;
    fn nsecs_len(&self) -> Result<usize>;
    fn clear_nsecs(&mut self) -> Result<()>;
    fn iter_nsecs(&self) -> Result<Vec<(SortKey, NsecNode)>>;
    fn for_each_nsec(&self, f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>) -> Result<()> {
        for (k, v) in self.iter_nsecs()? {
            if !f(&k, &v)? {
                break;
            }
        }
        Ok(())
    }
    fn nsec_predecessor(&self, key: &SortKey) -> Result<Option<SortKey>>;
    fn nsec_last_key(&self) -> Result<Option<SortKey>>;
    fn nsec_first_key(&self) -> Result<Option<SortKey>>;

    fn get_nsec3(&self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>>;
    fn insert_nsec3(&mut self, hash: [u8; 20], node: Nsec3Node) -> Result<()>;
    fn remove_nsec3(&mut self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>>;
    fn contains_nsec3(&self, hash: &[u8; 20]) -> Result<bool>;
    fn nsec3s_is_empty(&self) -> Result<bool>;
    fn nsec3s_len(&self) -> Result<usize>;
    fn clear_nsec3s(&mut self) -> Result<()>;
    fn iter_nsec3s(&self) -> Result<Vec<([u8; 20], Nsec3Node)>>;
    fn for_each_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        for (h, v) in self.iter_nsec3s()? {
            if !f(&h, &v)? {
                break;
            }
        }
        Ok(())
    }
    fn nsec3_predecessor(&self, hash: &[u8; 20]) -> Result<Option<[u8; 20]>>;
    fn nsec3_last_hash(&self) -> Result<Option<[u8; 20]>>;
    fn nsec3_keys(&self) -> Result<Vec<[u8; 20]>>;

    fn get_rrsigs(&self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>>;
    fn insert_rrsigs(&mut self, key: SortKey, rtype: RrType, sigs: Vec<StoredRrsig>) -> Result<()>;
    fn remove_rrsigs(&mut self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>>;
    fn clear_rrsigs(&mut self) -> Result<()>;
    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    fn iter_rrsigs(&self) -> Result<Vec<((SortKey, RrType), Vec<StoredRrsig>)>>;
    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    fn for_each_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        for (k, v) in self.iter_rrsigs()? {
            if !f(&k, &v)? {
                break;
            }
        }
        Ok(())
    }
    /// Walk RRSIG index in key order starting after `after` (or from the start).
    /// Callback returns `false` to stop early. Used by sharded signature refresh.
    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    fn for_each_rrsig_from(
        &self,
        after: Option<&(SortKey, RrType)>,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        let all = self.iter_rrsigs()?;
        let mut started = after.is_none();
        for (k, v) in &all {
            if !started {
                if after == Some(k) {
                    started = true;
                }
                continue;
            }
            if !f(k, v)? {
                break;
            }
        }
        Ok(())
    }
    /// Remove RRSIG entries matching the predicate.
    fn retain_rrsigs(&mut self, f: &mut dyn FnMut(&(SortKey, RrType)) -> bool) -> Result<()>;
    fn rrsig_keys_for_owner(&self, key: &SortKey) -> Result<Vec<(SortKey, RrType)>>;

    fn clear_all(&mut self) -> Result<()>;

    fn soa_serial(&self) -> Result<u32>;
    fn set_soa_serial(&mut self, serial: u32) -> Result<()>;

    /// Last unsigned upstream SOA serial (0 = unknown / never ingested).
    fn unsigned_soa_serial(&self) -> Result<u32>;
    fn set_unsigned_soa_serial(&mut self, serial: u32) -> Result<()>;

    /// Durable block/freeze gates (`(blocked, frozen)`). Default: not persisted.
    fn load_publish_gates(&self) -> Result<(bool, bool)> {
        Ok((false, false))
    }
    /// Persist block/freeze gates. Default: no-op (memory backend).
    fn save_publish_gates(&mut self, _blocked: bool, _frozen: bool) -> Result<()> {
        Ok(())
    }

    /// True when periodic working content was unpublished at last persist.
    fn load_publish_dirty(&self) -> Result<bool> {
        Ok(false)
    }
    /// Persist the periodic unpublished flag. Default: no-op (memory backend).
    fn save_publish_dirty(&mut self, _dirty: bool) -> Result<()> {
        Ok(())
    }

    /// Persist MERKLE3 leaf index. Default: no-op.
    fn save_merkle3_blob(&mut self, _bytes: &[u8]) -> Result<()> {
        Ok(())
    }
    /// Load MERKLE3 leaf index. Default: none.
    fn load_merkle3_blob(&self) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// Downcast to [`RedbStore`] when the backend is durable.
    fn as_redb(&self) -> Option<&RedbStore> {
        None
    }
    fn as_redb_mut(&mut self) -> Option<&mut RedbStore> {
        None
    }
}

/// Deep-copy store tables into an in-RAM [`MemoryStore`] (published snapshots).
pub fn snapshot_memory(store: &dyn ZoneStore) -> Result<MemoryStore> {
    let mut mem = MemoryStore::new();
    mem.begin_write()?;
    for (k, v) in store.iter_data()? {
        mem.insert_data(k, v)?;
    }
    for (k, v) in store.iter_nsecs()? {
        mem.insert_nsec(k, v)?;
    }
    for (h, v) in store.iter_nsec3s()? {
        mem.insert_nsec3(h, v)?;
    }
    for ((k, rtype), sigs) in store.iter_rrsigs()? {
        mem.insert_rrsigs(k, rtype, sigs)?;
    }
    mem.set_soa_serial(store.soa_serial()?)?;
    mem.set_unsigned_soa_serial(store.unsigned_soa_serial()?)?;
    mem.commit_write()?;
    Ok(mem)
}

/// Default insert batch size for [`stream_copy_zone`] under a memory cap.
pub const STREAM_COPY_BATCH: usize = 256;

/// Commit and reopen a redb write every [`STREAM_COPY_BATCH`] inserts.
/// MemoryStore keeps a single open write.
pub fn commit_redb_batch(store: &mut dyn ZoneStore, inserted: &mut usize) -> anyhow::Result<()> {
    *inserted = inserted.saturating_add(1);
    if store.as_redb().is_some() && *inserted >= STREAM_COPY_BATCH {
        store.commit_write()?;
        store.begin_write()?;
        *inserted = 0;
    }
    Ok(())
}

/// Stream-copy all working tables from `src` into `dst`, committing every
/// `batch` inserts so redb staging stays bounded (required under `memory_limit`).
pub fn stream_copy_zone(src: &dyn ZoneStore, dst: &mut dyn ZoneStore, batch: usize) -> Result<()> {
    let batch = batch.max(1);
    dst.begin_write()?;
    dst.clear_all()?;
    dst.commit_write()?;

    // Owner data
    let mut after: Option<SortKey> = None;
    loop {
        dst.begin_write()?;
        let mut n = 0usize;
        let mut last = after.clone();
        while n < batch {
            let Some(k) = src.next_data_key(last.as_ref())? else {
                break;
            };
            let Some(v) = src.get_data(&k)? else {
                break;
            };
            dst.insert_data(k.clone(), v)?;
            last = Some(k);
            n += 1;
        }
        dst.commit_write()?;
        if n == 0 {
            break;
        }
        after = last;
    }

    // NSEC
    after = None;
    loop {
        dst.begin_write()?;
        let mut n = 0usize;
        let mut last = after.clone();
        while n < batch {
            let Some(k) = src.next_nsec_key(last.as_ref())? else {
                break;
            };
            let Some(v) = src.get_nsec(&k)? else {
                break;
            };
            dst.insert_nsec(k.clone(), v)?;
            last = Some(k);
            n += 1;
        }
        dst.commit_write()?;
        if n == 0 {
            break;
        }
        after = last;
    }

    // NSEC3
    let mut after_h: Option<[u8; 20]> = None;
    loop {
        dst.begin_write()?;
        let mut n = 0usize;
        let mut last = after_h;
        while n < batch {
            let Some(h) = src.next_nsec3_hash(last.as_ref())? else {
                break;
            };
            let Some(v) = src.get_nsec3(&h)? else {
                break;
            };
            dst.insert_nsec3(h, v)?;
            last = Some(h);
            n += 1;
        }
        dst.commit_write()?;
        if n == 0 {
            break;
        }
        after_h = last;
    }

    // RRSIGs — cursor via for_each_rrsig_from
    let mut after_sig: Option<(SortKey, RrType)> = None;
    loop {
        dst.begin_write()?;
        let mut n = 0usize;
        let mut last = after_sig.clone();
        let mut stopped_early = false;
        src.for_each_rrsig_from(after_sig.as_ref(), &mut |k, sigs| {
            dst.insert_rrsigs(k.0.clone(), k.1, sigs.to_vec())?;
            last = Some(k.clone());
            n += 1;
            if n >= batch {
                stopped_early = true;
                return Ok(false);
            }
            Ok(true)
        })?;
        dst.commit_write()?;
        if n == 0 {
            break;
        }
        after_sig = last;
        if !stopped_early {
            break;
        }
    }

    dst.begin_write()?;
    dst.set_soa_serial(src.soa_serial()?)?;
    dst.set_unsigned_soa_serial(src.unsigned_soa_serial()?)?;
    dst.commit_write()?;
    Ok(())
}

/// Stream-copy committed working tables from a [`SharedRedb`] into `dst`.
pub fn stream_copy_from_shared(
    src: &SharedRedb,
    dst: &mut dyn ZoneStore,
    batch: usize,
    soa_serial: u32,
    unsigned_soa_serial: u32,
) -> Result<()> {
    let batch = batch.max(1);
    dst.begin_write()?;
    dst.clear_all()?;
    dst.commit_write()?;

    let mut buf_data: Vec<(SortKey, crate::inline::state::OwnerData)> = Vec::with_capacity(batch);
    src.for_each_working_data(&mut |k, v| {
        buf_data.push((k.clone(), v.clone()));
        if buf_data.len() >= batch {
            dst.begin_write()?;
            for (k, v) in buf_data.drain(..) {
                dst.insert_data(k, v)?;
            }
            dst.commit_write()?;
        }
        Ok(true)
    })?;
    if !buf_data.is_empty() {
        dst.begin_write()?;
        for (k, v) in buf_data.drain(..) {
            dst.insert_data(k, v)?;
        }
        dst.commit_write()?;
    }

    let mut buf_nsec: Vec<(SortKey, crate::inline::state::NsecNode)> = Vec::with_capacity(batch);
    src.for_each_working_nsec(&mut |k, v| {
        buf_nsec.push((k.clone(), v.clone()));
        if buf_nsec.len() >= batch {
            dst.begin_write()?;
            for (k, v) in buf_nsec.drain(..) {
                dst.insert_nsec(k, v)?;
            }
            dst.commit_write()?;
        }
        Ok(true)
    })?;
    if !buf_nsec.is_empty() {
        dst.begin_write()?;
        for (k, v) in buf_nsec.drain(..) {
            dst.insert_nsec(k, v)?;
        }
        dst.commit_write()?;
    }

    let mut buf_n3: Vec<([u8; 20], crate::inline::state::Nsec3Node)> = Vec::with_capacity(batch);
    src.for_each_working_nsec3(&mut |h, v| {
        buf_n3.push((*h, v.clone()));
        if buf_n3.len() >= batch {
            dst.begin_write()?;
            for (h, v) in buf_n3.drain(..) {
                dst.insert_nsec3(h, v)?;
            }
            dst.commit_write()?;
        }
        Ok(true)
    })?;
    if !buf_n3.is_empty() {
        dst.begin_write()?;
        for (h, v) in buf_n3.drain(..) {
            dst.insert_nsec3(h, v)?;
        }
        dst.commit_write()?;
    }

    let mut buf_sig: Vec<((SortKey, RrType), Vec<crate::inline::state::StoredRrsig>)> =
        Vec::with_capacity(batch);
    src.for_each_working_rrsig(&mut |k, sigs| {
        buf_sig.push((k.clone(), sigs.to_vec()));
        if buf_sig.len() >= batch {
            dst.begin_write()?;
            for (k, sigs) in buf_sig.drain(..) {
                dst.insert_rrsigs(k.0, k.1, sigs)?;
            }
            dst.commit_write()?;
        }
        Ok(true)
    })?;
    if !buf_sig.is_empty() {
        dst.begin_write()?;
        for (k, sigs) in buf_sig.drain(..) {
            dst.insert_rrsigs(k.0, k.1, sigs)?;
        }
        dst.commit_write()?;
    }

    dst.begin_write()?;
    dst.set_soa_serial(soa_serial)?;
    dst.set_unsigned_soa_serial(unsigned_soa_serial)?;
    dst.commit_write()?;
    Ok(())
}

/// Candidate redb path under `data_dir` for apex `zone` (filesystem-safe label).
pub fn candidate_redb_path(data_dir: &std::path::Path, apex: &str) -> std::path::PathBuf {
    let label = apex.trim_end_matches('.').replace('.', "_");
    data_dir.join("candidate").join(format!("{label}.redb"))
}

/// Remove orphan candidate DB files under `{data_dir}/candidate/` (startup cleanup).
pub fn purge_candidate_dir(data_dir: &std::path::Path) -> Result<()> {
    let dir = data_dir.join("candidate");
    if !dir.is_dir() {
        return Ok(());
    }
    for ent in std::fs::read_dir(&dir)? {
        let ent = ent?;
        let path = ent.path();
        if path.extension().and_then(|e| e.to_str()) == Some("redb") {
            let _ = std::fs::remove_file(&path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod stream_copy_tests {
    use super::*;
    use crate::inline::state::OwnerData;
    use crate::name::key::encode_sort_key;
    use tempfile::tempdir;

    #[test]
    fn stream_copy_memory_to_redb_and_back() {
        let mut src = MemoryStore::new();
        src.begin_write().unwrap();
        let key = encode_sort_key("a.example.", "example.").unwrap();
        src.insert_data(
            key.clone(),
            OwnerData {
                owner: "a.example.".into(),
                records: vec![],
            },
        )
        .unwrap();
        src.set_soa_serial(7).unwrap();
        src.set_unsigned_soa_serial(6).unwrap();
        src.commit_write().unwrap();

        let dir = tempdir().unwrap();
        let path = dir.path().join("c.redb");
        let mut dst = RedbStore::open(&path).unwrap();
        stream_copy_zone(&src, &mut dst, 2).unwrap();
        assert_eq!(dst.soa_serial().unwrap(), 7);
        assert_eq!(dst.unsigned_soa_serial().unwrap(), 6);
        assert!(dst.get_data(&key).unwrap().is_some());

        let mut back = MemoryStore::new();
        stream_copy_zone(&dst, &mut back, 2).unwrap();
        assert_eq!(back.soa_serial().unwrap(), 7);
        assert!(back.get_data(&key).unwrap().is_some());
    }
}
