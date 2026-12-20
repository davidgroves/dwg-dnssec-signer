//! In-RAM ZoneStore (BTreeMaps).

use super::ZoneStore;
use crate::inline::state::{Nsec3Node, NsecNode, OwnerData, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types::RrType;
use anyhow::Result;
use std::collections::BTreeMap;
use std::ops::Bound;

#[derive(Clone, Default)]
struct MemoryUndo {
    data: BTreeMap<SortKey, OwnerData>,
    nsecs: BTreeMap<SortKey, NsecNode>,
    nsec3s: BTreeMap<[u8; 20], Nsec3Node>,
    rrsigs: BTreeMap<(SortKey, RrType), Vec<StoredRrsig>>,
    soa_serial: u32,
    unsigned_soa_serial: u32,
}

#[derive(Clone, Default)]
pub struct MemoryStore {
    pub(crate) data: BTreeMap<SortKey, OwnerData>,
    pub(crate) nsecs: BTreeMap<SortKey, NsecNode>,
    pub(crate) nsec3s: BTreeMap<[u8; 20], Nsec3Node>,
    pub(crate) rrsigs: BTreeMap<(SortKey, RrType), Vec<StoredRrsig>>,
    pub(crate) soa_serial: u32,
    pub(crate) unsigned_soa_serial: u32,
    writing: bool,
    undo: Option<MemoryUndo>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn snapshot_undo(&self) -> MemoryUndo {
        MemoryUndo {
            data: self.data.clone(),
            nsecs: self.nsecs.clone(),
            nsec3s: self.nsec3s.clone(),
            rrsigs: self.rrsigs.clone(),
            soa_serial: self.soa_serial,
            unsigned_soa_serial: self.unsigned_soa_serial,
        }
    }
}

impl ZoneStore for MemoryStore {
    fn begin_write(&mut self) -> Result<()> {
        if !self.writing {
            self.undo = Some(self.snapshot_undo());
            self.writing = true;
        }
        Ok(())
    }

    fn commit_write(&mut self) -> Result<()> {
        self.undo = None;
        self.writing = false;
        Ok(())
    }

    fn abort_write(&mut self) {
        if let Some(undo) = self.undo.take() {
            self.data = undo.data;
            self.nsecs = undo.nsecs;
            self.nsec3s = undo.nsec3s;
            self.rrsigs = undo.rrsigs;
            self.soa_serial = undo.soa_serial;
            self.unsigned_soa_serial = undo.unsigned_soa_serial;
        }
        self.writing = false;
    }

    fn get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        Ok(self.data.get(key).cloned())
    }

    fn insert_data(&mut self, key: SortKey, data: OwnerData) -> Result<()> {
        self.data.insert(key, data);
        Ok(())
    }

    fn remove_data(&mut self, key: &SortKey) -> Result<Option<OwnerData>> {
        Ok(self.data.remove(key))
    }

    fn contains_data(&self, key: &SortKey) -> Result<bool> {
        Ok(self.data.contains_key(key))
    }

    fn data_is_empty(&self) -> Result<bool> {
        Ok(self.data.is_empty())
    }

    fn data_len(&self) -> Result<usize> {
        Ok(self.data.len())
    }

    fn clear_data(&mut self) -> Result<()> {
        self.data.clear();
        Ok(())
    }

    fn iter_data(&self) -> Result<Vec<(SortKey, OwnerData)>> {
        Ok(self
            .data
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    fn for_each_data(&self, f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>) -> Result<()> {
        for (k, v) in &self.data {
            if !f(k, v)? {
                break;
            }
        }
        Ok(())
    }

    fn next_data_key(&self, after: Option<&SortKey>) -> Result<Option<SortKey>> {
        Ok(match after {
            None => self.data.keys().next().cloned(),
            Some(a) => self
                .data
                .range((Bound::Excluded(a.clone()), Bound::Unbounded))
                .next()
                .map(|(k, _)| k.clone()),
        })
    }

    fn next_nsec_key(&self, after: Option<&SortKey>) -> Result<Option<SortKey>> {
        Ok(match after {
            None => self.nsecs.keys().next().cloned(),
            Some(a) => self
                .nsecs
                .range((Bound::Excluded(a.clone()), Bound::Unbounded))
                .next()
                .map(|(k, _)| k.clone()),
        })
    }

    fn next_nsec3_hash(&self, after: Option<&[u8; 20]>) -> Result<Option<[u8; 20]>> {
        Ok(match after {
            None => self.nsec3s.keys().next().copied(),
            Some(a) => self
                .nsec3s
                .range((Bound::Excluded(*a), Bound::Unbounded))
                .next()
                .map(|(h, _)| *h),
        })
    }

    fn has_descendants(&self, key: &SortKey) -> Result<bool> {
        let mut found = false;
        self.for_each_descendant(key, &mut |_, _| {
            found = true;
            Ok(false) // stop
        })?;
        Ok(found)
    }

    fn for_each_descendant(
        &self,
        key: &SortKey,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        let prefix = key.as_bytes();
        for (k, v) in self.data.range(key.clone()..) {
            if k == key {
                continue;
            }
            if !k.as_bytes().starts_with(prefix) {
                break;
            }
            if !f(k, v)? {
                break;
            }
        }
        Ok(())
    }

    fn get_nsec(&self, key: &SortKey) -> Result<Option<NsecNode>> {
        Ok(self.nsecs.get(key).cloned())
    }

    fn insert_nsec(&mut self, key: SortKey, node: NsecNode) -> Result<()> {
        self.nsecs.insert(key, node);
        Ok(())
    }

    fn remove_nsec(&mut self, key: &SortKey) -> Result<Option<NsecNode>> {
        Ok(self.nsecs.remove(key))
    }

    fn contains_nsec(&self, key: &SortKey) -> Result<bool> {
        Ok(self.nsecs.contains_key(key))
    }

    fn nsecs_is_empty(&self) -> Result<bool> {
        Ok(self.nsecs.is_empty())
    }

    fn nsecs_len(&self) -> Result<usize> {
        Ok(self.nsecs.len())
    }

    fn clear_nsecs(&mut self) -> Result<()> {
        self.nsecs.clear();
        Ok(())
    }

    fn iter_nsecs(&self) -> Result<Vec<(SortKey, NsecNode)>> {
        Ok(self
            .nsecs
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    fn for_each_nsec(&self, f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>) -> Result<()> {
        for (k, v) in &self.nsecs {
            if !f(k, v)? {
                break;
            }
        }
        Ok(())
    }

    fn nsec_predecessor(&self, key: &SortKey) -> Result<Option<SortKey>> {
        Ok(self
            .nsecs
            .range(..key.clone())
            .next_back()
            .map(|(k, _)| k.clone()))
    }

    fn nsec_last_key(&self) -> Result<Option<SortKey>> {
        Ok(self.nsecs.keys().next_back().cloned())
    }

    fn nsec_first_key(&self) -> Result<Option<SortKey>> {
        Ok(self.nsecs.keys().next().cloned())
    }

    fn get_nsec3(&self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>> {
        Ok(self.nsec3s.get(hash).cloned())
    }

    fn insert_nsec3(&mut self, hash: [u8; 20], node: Nsec3Node) -> Result<()> {
        self.nsec3s.insert(hash, node);
        Ok(())
    }

    fn remove_nsec3(&mut self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>> {
        Ok(self.nsec3s.remove(hash))
    }

    fn contains_nsec3(&self, hash: &[u8; 20]) -> Result<bool> {
        Ok(self.nsec3s.contains_key(hash))
    }

    fn nsec3s_is_empty(&self) -> Result<bool> {
        Ok(self.nsec3s.is_empty())
    }

    fn nsec3s_len(&self) -> Result<usize> {
        Ok(self.nsec3s.len())
    }

    fn clear_nsec3s(&mut self) -> Result<()> {
        self.nsec3s.clear();
        Ok(())
    }

    fn iter_nsec3s(&self) -> Result<Vec<([u8; 20], Nsec3Node)>> {
        Ok(self.nsec3s.iter().map(|(k, v)| (*k, v.clone())).collect())
    }

    fn for_each_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        for (h, v) in &self.nsec3s {
            if !f(h, v)? {
                break;
            }
        }
        Ok(())
    }

    fn nsec3_predecessor(&self, hash: &[u8; 20]) -> Result<Option<[u8; 20]>> {
        Ok(self.nsec3s.range(..*hash).next_back().map(|(h, _)| *h))
    }

    fn nsec3_last_hash(&self) -> Result<Option<[u8; 20]>> {
        Ok(self.nsec3s.keys().next_back().copied())
    }

    fn nsec3_keys(&self) -> Result<Vec<[u8; 20]>> {
        Ok(self.nsec3s.keys().copied().collect())
    }

    fn get_rrsigs(&self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>> {
        Ok(self.rrsigs.get(&(key.clone(), rtype)).cloned())
    }

    fn insert_rrsigs(&mut self, key: SortKey, rtype: RrType, sigs: Vec<StoredRrsig>) -> Result<()> {
        self.rrsigs.insert((key, rtype), sigs);
        Ok(())
    }

    fn remove_rrsigs(&mut self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>> {
        Ok(self.rrsigs.remove(&(key.clone(), rtype)))
    }

    fn clear_rrsigs(&mut self) -> Result<()> {
        self.rrsigs.clear();
        Ok(())
    }

    fn iter_rrsigs(&self) -> Result<Vec<((SortKey, RrType), Vec<StoredRrsig>)>> {
        Ok(self
            .rrsigs
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    fn for_each_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        for (k, v) in &self.rrsigs {
            if !f(k, v)? {
                break;
            }
        }
        Ok(())
    }

    fn for_each_rrsig_from(
        &self,
        after: Option<&(SortKey, RrType)>,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        let iter = match after {
            Some(a) => self.rrsigs.range((
                std::ops::Bound::Excluded(a.clone()),
                std::ops::Bound::Unbounded,
            )),
            None => self.rrsigs.range(..),
        };
        for (k, v) in iter {
            if !f(k, v)? {
                break;
            }
        }
        Ok(())
    }

    fn retain_rrsigs(&mut self, f: &mut dyn FnMut(&(SortKey, RrType)) -> bool) -> Result<()> {
        self.rrsigs.retain(|k, _| f(k));
        Ok(())
    }

    fn rrsig_keys_for_owner(&self, key: &SortKey) -> Result<Vec<(SortKey, RrType)>> {
        Ok(self
            .rrsigs
            .range((key.clone(), 0)..=(key.clone(), u16::MAX))
            .map(|(k, _)| k.clone())
            .collect())
    }

    fn clear_all(&mut self) -> Result<()> {
        self.data.clear();
        self.nsecs.clear();
        self.nsec3s.clear();
        self.rrsigs.clear();
        Ok(())
    }

    fn soa_serial(&self) -> Result<u32> {
        Ok(self.soa_serial)
    }

    fn set_soa_serial(&mut self, serial: u32) -> Result<()> {
        self.soa_serial = serial;
        Ok(())
    }

    fn unsigned_soa_serial(&self) -> Result<u32> {
        Ok(self.unsigned_soa_serial)
    }

    fn set_unsigned_soa_serial(&mut self, serial: u32) -> Result<()> {
        self.unsigned_soa_serial = serial;
        Ok(())
    }
}
