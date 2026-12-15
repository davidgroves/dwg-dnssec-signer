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
pub use redb_store::{RedbStore, SharedRedb};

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
    fn for_each_data(
        &self,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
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
    fn for_each_nsec(
        &self,
        f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>,
    ) -> Result<()> {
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
    fn iter_rrsigs(&self) -> Result<Vec<((SortKey, RrType), Vec<StoredRrsig>)>>;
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
