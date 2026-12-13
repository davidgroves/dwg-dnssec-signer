//! On-disk ZoneStore backed by redb.

use super::codec::{
    decode_nsec3_node, decode_nsec_node, decode_owner_data, decode_rrsig_key, decode_rrsigs,
    decode_signed_diff, encode_nsec3_node, encode_nsec_node, encode_owner_data, encode_rrsig_key,
    encode_rrsigs, encode_signed_diff, encode_sort_key,
};
use super::memory::MemoryStore;
use super::ZoneStore;
use crate::inline::diff::SignedDiff;
use crate::inline::journal::DiffJournal;
use crate::inline::state::{Nsec3Node, NsecNode, OwnerData, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types::RrType;
use anyhow::{bail, Context, Result};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

const T_DATA: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("data");
const T_NSECS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("nsecs");
const T_NSEC3S: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("nsec3s");
const T_RRSIGS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("rrsigs");
const T_META: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("meta");
const T_JOURNAL: TableDefinition<'_, u32, &[u8]> = TableDefinition::new("journal");

const META_SOA: &[u8] = b"soa_serial";
const META_JOURNAL_CAP: &[u8] = b"journal_cap";

/// Staging overlay for an open write batch.
#[derive(Default)]
struct Staging {
    mem: MemoryStore,
    del_data: BTreeSet<SortKey>,
    del_nsecs: BTreeSet<SortKey>,
    del_nsec3s: BTreeSet<[u8; 20]>,
    del_rrsigs: BTreeSet<(SortKey, RrType)>,
    clear_data: bool,
    clear_nsecs: bool,
    clear_nsec3s: bool,
    clear_rrsigs: bool,
    clear_all: bool,
    soa: Option<u32>,
}

pub struct RedbStore {
    db: Arc<Database>,
    staging: Option<Staging>,
}

impl RedbStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let db = Database::create(path)
            .with_context(|| format!("open redb {}", path.display()))?;
        // Ensure tables exist.
        {
            let txn = db.begin_write().context("init write")?;
            let _ = txn.open_table(T_DATA)?;
            let _ = txn.open_table(T_NSECS)?;
            let _ = txn.open_table(T_NSEC3S)?;
            let _ = txn.open_table(T_RRSIGS)?;
            let _ = txn.open_table(T_META)?;
            let _ = txn.open_table(T_JOURNAL)?;
            txn.commit()?;
        }
        Ok(Self {
            db: Arc::new(db),
            staging: None,
        })
    }

    pub fn is_empty_db(&self) -> Result<bool> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        Ok(table.is_empty()?)
    }

    /// Load journal entries from disk into an in-memory DiffJournal.
    pub fn load_journal(&self, capacity: usize) -> Result<DiffJournal> {
        let mut journal = DiffJournal::new(capacity);
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_JOURNAL)?;
        let mut entries: Vec<(u32, SignedDiff)> = Vec::new();
        for item in table.iter()? {
            let (k, v) = item?;
            let diff = decode_signed_diff(v.value())?;
            entries.push((k.value(), diff));
        }
        entries.sort_by_key(|(from, _)| *from);
        // Keep only the last `capacity` by from_serial order.
        let start = entries.len().saturating_sub(capacity.max(1));
        for (_, diff) in entries.into_iter().skip(start) {
            journal.push(diff);
        }
        Ok(journal)
    }

    /// Replace on-disk journal with the in-memory window.
    pub fn save_journal(&self, journal: &DiffJournal) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(T_JOURNAL)?;
            // Clear existing.
            let keys: Vec<u32> = table.iter()?.map(|r| r.map(|(k, _)| k.value())).collect::<std::result::Result<_, _>>()?;
            for k in keys {
                let _ = table.remove(k)?;
            }
            for diff in journal.iter_diffs() {
                let bytes = encode_signed_diff(diff);
                table.insert(diff.from_serial, bytes.as_slice())?;
            }
            let mut meta = txn.open_table(T_META)?;
            meta.insert(META_JOURNAL_CAP, journal.capacity().to_be_bytes().as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    fn db_get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        match table.get(encode_sort_key(key))? {
            Some(v) => Ok(Some(decode_owner_data(v.value())?)),
            None => Ok(None),
        }
    }

    fn db_get_nsec(&self, key: &SortKey) -> Result<Option<NsecNode>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        match table.get(encode_sort_key(key))? {
            Some(v) => Ok(Some(decode_nsec_node(v.value())?)),
            None => Ok(None),
        }
    }

    fn db_get_nsec3(&self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        match table.get(hash.as_slice())? {
            Some(v) => Ok(Some(decode_nsec3_node(v.value())?)),
            None => Ok(None),
        }
    }

    fn db_get_rrsigs(&self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_RRSIGS)?;
        let k = encode_rrsig_key(key, rtype);
        match table.get(k.as_slice())? {
            Some(v) => Ok(Some(decode_rrsigs(v.value())?)),
            None => Ok(None),
        }
    }

    fn db_soa(&self) -> Result<u32> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_META)?;
        match table.get(META_SOA)? {
            Some(v) => {
                let b = v.value();
                if b.len() != 4 {
                    bail!("bad soa_serial meta");
                }
                Ok(u32::from_be_bytes(b.try_into().unwrap()))
            }
            None => Ok(0),
        }
    }

    fn flush_staging(&mut self) -> Result<()> {
        let staging = self.staging.take().context("no staging to commit")?;
        let txn = self.db.begin_write()?;
        {
            if staging.clear_all {
                clear_table(&txn, T_DATA)?;
                clear_table(&txn, T_NSECS)?;
                clear_table(&txn, T_NSEC3S)?;
                clear_table(&txn, T_RRSIGS)?;
            } else {
                if staging.clear_data {
                    clear_table(&txn, T_DATA)?;
                }
                if staging.clear_nsecs {
                    clear_table(&txn, T_NSECS)?;
                }
                if staging.clear_nsec3s {
                    clear_table(&txn, T_NSEC3S)?;
                }
                if staging.clear_rrsigs {
                    clear_table(&txn, T_RRSIGS)?;
                }
            }

            {
                let mut table = txn.open_table(T_DATA)?;
                for k in &staging.del_data {
                    let _ = table.remove(encode_sort_key(k))?;
                }
                for (k, v) in staging.mem.data.iter() {
                    let bytes = encode_owner_data(v);
                    table.insert(encode_sort_key(k), bytes.as_slice())?;
                }
            }
            {
                let mut table = txn.open_table(T_NSECS)?;
                for k in &staging.del_nsecs {
                    let _ = table.remove(encode_sort_key(k))?;
                }
                for (k, v) in staging.mem.nsecs.iter() {
                    let bytes = encode_nsec_node(v);
                    table.insert(encode_sort_key(k), bytes.as_slice())?;
                }
            }
            {
                let mut table = txn.open_table(T_NSEC3S)?;
                for h in &staging.del_nsec3s {
                    let _ = table.remove(h.as_slice())?;
                }
                for (h, v) in staging.mem.nsec3s.iter() {
                    let bytes = encode_nsec3_node(v);
                    table.insert(h.as_slice(), bytes.as_slice())?;
                }
            }
            {
                let mut table = txn.open_table(T_RRSIGS)?;
                for (k, t) in &staging.del_rrsigs {
                    let key = encode_rrsig_key(k, *t);
                    let _ = table.remove(key.as_slice())?;
                }
                for ((k, t), v) in staging.mem.rrsigs.iter() {
                    let key = encode_rrsig_key(k, *t);
                    let bytes = encode_rrsigs(v);
                    table.insert(key.as_slice(), bytes.as_slice())?;
                }
            }
            if let Some(serial) = staging.soa.or(Some(staging.mem.soa_serial)) {
                let mut meta = txn.open_table(T_META)?;
                meta.insert(META_SOA, serial.to_be_bytes().as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }
}

fn clear_table(
    txn: &redb::WriteTransaction,
    def: TableDefinition<'_, &[u8], &[u8]>,
) -> Result<()> {
    let mut table = txn.open_table(def)?;
    let keys: Vec<Vec<u8>> = table
        .iter()?
        .map(|r| r.map(|(k, _)| k.value().to_vec()))
        .collect::<std::result::Result<_, _>>()?;
    for k in keys {
        let _ = table.remove(k.as_slice())?;
    }
    Ok(())
}

impl ZoneStore for RedbStore {
    fn begin_write(&mut self) -> Result<()> {
        if self.staging.is_none() {
            let mut mem = MemoryStore::new();
            mem.soa_serial = self.db_soa()?;
            self.staging = Some(Staging {
                mem,
                ..Staging::default()
            });
        }
        Ok(())
    }

    fn commit_write(&mut self) -> Result<()> {
        if self.staging.is_some() {
            self.flush_staging()?;
        }
        Ok(())
    }

    fn abort_write(&mut self) {
        self.staging = None;
    }

    fn get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_data {
                return st.mem.get_data(key);
            }
            if st.del_data.contains(key) {
                return Ok(None);
            }
            if let Some(v) = st.mem.data.get(key) {
                return Ok(Some(v.clone()));
            }
        }
        self.db_get_data(key)
    }

    fn insert_data(&mut self, key: SortKey, data: OwnerData) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.del_data.remove(&key);
        st.mem.insert_data(key, data)
    }

    fn remove_data(&mut self, key: &SortKey) -> Result<Option<OwnerData>> {
        let old = self.get_data(key)?;
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.mem.data.remove(key);
        st.del_data.insert(key.clone());
        Ok(old)
    }

    fn contains_data(&self, key: &SortKey) -> Result<bool> {
        Ok(self.get_data(key)?.is_some())
    }

    fn data_is_empty(&self) -> Result<bool> {
        Ok(self.data_len()? == 0)
    }

    fn data_len(&self) -> Result<usize> {
        Ok(self.iter_data()?.len())
    }

    fn clear_data(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.clear_data = true;
        st.del_data.clear();
        st.mem.data.clear();
        Ok(())
    }

    fn iter_data(&self) -> Result<Vec<(SortKey, OwnerData)>> {
        let mut map: std::collections::BTreeMap<SortKey, OwnerData> = BTreeMap::new();
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_data {
                return st.mem.iter_data();
            }
        }
        {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(T_DATA)?;
            for item in table.iter()? {
                let (k, v) = item?;
                let key = SortKey(k.value().to_vec());
                map.insert(key, decode_owner_data(v.value())?);
            }
        }
        if let Some(st) = &self.staging {
            for k in &st.del_data {
                map.remove(k);
            }
            for (k, v) in &st.mem.data {
                map.insert(k.clone(), v.clone());
            }
        }
        Ok(map.into_iter().collect())
    }

    fn has_descendants(&self, key: &SortKey) -> Result<bool> {
        let mut found = false;
        self.for_each_descendant(key, &mut |_, _| {
            found = true;
            Ok(false)
        })?;
        Ok(found)
    }

    fn for_each_descendant(
        &self,
        key: &SortKey,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        for (k, v) in self.iter_data()? {
            if key.is_ancestor_of(&k) && !f(&k, &v)? {
                break;
            }
        }
        Ok(())
    }

    fn load_journal(&self, capacity: usize) -> Result<DiffJournal> {
        RedbStore::load_journal(self, capacity)
    }

    fn save_journal(&self, journal: &DiffJournal) -> Result<()> {
        RedbStore::save_journal(self, journal)
    }

    fn backend_is_empty(&self) -> Result<bool> {
        self.is_empty_db()
    }

    fn get_nsec(&self, key: &SortKey) -> Result<Option<NsecNode>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return st.mem.get_nsec(key);
            }
            if st.del_nsecs.contains(key) {
                return Ok(None);
            }
            if let Some(v) = st.mem.nsecs.get(key) {
                return Ok(Some(v.clone()));
            }
        }
        self.db_get_nsec(key)
    }

    fn insert_nsec(&mut self, key: SortKey, node: NsecNode) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.del_nsecs.remove(&key);
        st.mem.insert_nsec(key, node)
    }

    fn remove_nsec(&mut self, key: &SortKey) -> Result<Option<NsecNode>> {
        let old = self.get_nsec(key)?;
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.mem.nsecs.remove(key);
        st.del_nsecs.insert(key.clone());
        Ok(old)
    }

    fn contains_nsec(&self, key: &SortKey) -> Result<bool> {
        Ok(self.get_nsec(key)?.is_some())
    }

    fn nsecs_is_empty(&self) -> Result<bool> {
        Ok(self.nsecs_len()? == 0)
    }

    fn nsecs_len(&self) -> Result<usize> {
        Ok(self.iter_nsecs()?.len())
    }

    fn clear_nsecs(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.clear_nsecs = true;
        st.del_nsecs.clear();
        st.mem.nsecs.clear();
        Ok(())
    }

    fn iter_nsecs(&self) -> Result<Vec<(SortKey, NsecNode)>> {
        let mut map = BTreeMap::new();
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return st.mem.iter_nsecs();
            }
        }
        {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(T_NSECS)?;
            for item in table.iter()? {
                let (k, v) = item?;
                map.insert(SortKey(k.value().to_vec()), decode_nsec_node(v.value())?);
            }
        }
        if let Some(st) = &self.staging {
            for k in &st.del_nsecs {
                map.remove(k);
            }
            for (k, v) in &st.mem.nsecs {
                map.insert(k.clone(), v.clone());
            }
        }
        Ok(map.into_iter().collect())
    }

    fn nsec_predecessor(&self, key: &SortKey) -> Result<Option<SortKey>> {
        let keys: Vec<_> = self.iter_nsecs()?.into_iter().map(|(k, _)| k).collect();
        Ok(keys.iter().rev().find(|k| *k < key).cloned())
    }

    fn nsec_last_key(&self) -> Result<Option<SortKey>> {
        Ok(self.iter_nsecs()?.into_iter().map(|(k, _)| k).next_back())
    }

    fn nsec_first_key(&self) -> Result<Option<SortKey>> {
        Ok(self.iter_nsecs()?.into_iter().map(|(k, _)| k).next())
    }

    fn get_nsec3(&self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsec3s {
                return st.mem.get_nsec3(hash);
            }
            if st.del_nsec3s.contains(hash) {
                return Ok(None);
            }
            if let Some(v) = st.mem.nsec3s.get(hash) {
                return Ok(Some(v.clone()));
            }
        }
        self.db_get_nsec3(hash)
    }

    fn insert_nsec3(&mut self, hash: [u8; 20], node: Nsec3Node) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.del_nsec3s.remove(&hash);
        st.mem.insert_nsec3(hash, node)
    }

    fn remove_nsec3(&mut self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>> {
        let old = self.get_nsec3(hash)?;
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.mem.nsec3s.remove(hash);
        st.del_nsec3s.insert(*hash);
        Ok(old)
    }

    fn contains_nsec3(&self, hash: &[u8; 20]) -> Result<bool> {
        Ok(self.get_nsec3(hash)?.is_some())
    }

    fn nsec3s_is_empty(&self) -> Result<bool> {
        Ok(self.nsec3s_len()? == 0)
    }

    fn nsec3s_len(&self) -> Result<usize> {
        Ok(self.iter_nsec3s()?.len())
    }

    fn clear_nsec3s(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.clear_nsec3s = true;
        st.del_nsec3s.clear();
        st.mem.nsec3s.clear();
        Ok(())
    }

    fn iter_nsec3s(&self) -> Result<Vec<([u8; 20], Nsec3Node)>> {
        let mut map = BTreeMap::new();
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsec3s {
                return st.mem.iter_nsec3s();
            }
        }
        {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(T_NSEC3S)?;
            for item in table.iter()? {
                let (k, v) = item?;
                let kb = k.value();
                ensure_hash(kb)?;
                let mut hash = [0u8; 20];
                hash.copy_from_slice(kb);
                map.insert(hash, decode_nsec3_node(v.value())?);
            }
        }
        if let Some(st) = &self.staging {
            for h in &st.del_nsec3s {
                map.remove(h);
            }
            for (h, v) in &st.mem.nsec3s {
                map.insert(*h, v.clone());
            }
        }
        Ok(map.into_iter().collect())
    }

    fn nsec3_predecessor(&self, hash: &[u8; 20]) -> Result<Option<[u8; 20]>> {
        let keys = self.nsec3_keys()?;
        Ok(keys.iter().rev().find(|h| *h < hash).copied())
    }

    fn nsec3_last_hash(&self) -> Result<Option<[u8; 20]>> {
        Ok(self.nsec3_keys()?.into_iter().next_back())
    }

    fn nsec3_keys(&self) -> Result<Vec<[u8; 20]>> {
        Ok(self.iter_nsec3s()?.into_iter().map(|(h, _)| h).collect())
    }

    fn get_rrsigs(&self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_rrsigs {
                return st.mem.get_rrsigs(key, rtype);
            }
            if st.del_rrsigs.contains(&(key.clone(), rtype)) {
                return Ok(None);
            }
            if let Some(v) = st.mem.rrsigs.get(&(key.clone(), rtype)) {
                return Ok(Some(v.clone()));
            }
        }
        self.db_get_rrsigs(key, rtype)
    }

    fn insert_rrsigs(&mut self, key: SortKey, rtype: RrType, sigs: Vec<StoredRrsig>) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.del_rrsigs.remove(&(key.clone(), rtype));
        st.mem.insert_rrsigs(key, rtype, sigs)
    }

    fn remove_rrsigs(&mut self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>> {
        let old = self.get_rrsigs(key, rtype)?;
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.mem.rrsigs.remove(&(key.clone(), rtype));
        st.del_rrsigs.insert((key.clone(), rtype));
        Ok(old)
    }

    fn clear_rrsigs(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.clear_rrsigs = true;
        st.del_rrsigs.clear();
        st.mem.rrsigs.clear();
        Ok(())
    }

    fn iter_rrsigs(&self) -> Result<Vec<((SortKey, RrType), Vec<StoredRrsig>)>> {
        let mut map = BTreeMap::new();
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_rrsigs {
                return st.mem.iter_rrsigs();
            }
        }
        {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(T_RRSIGS)?;
            for item in table.iter()? {
                let (k, v) = item?;
                let key = decode_rrsig_key(k.value())?;
                map.insert(key, decode_rrsigs(v.value())?);
            }
        }
        if let Some(st) = &self.staging {
            for k in &st.del_rrsigs {
                map.remove(k);
            }
            for (k, v) in &st.mem.rrsigs {
                map.insert(k.clone(), v.clone());
            }
        }
        Ok(map.into_iter().collect())
    }

    fn retain_rrsigs(&mut self, f: &mut dyn FnMut(&(SortKey, RrType)) -> bool) -> Result<()> {
        let all = self.iter_rrsigs()?;
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.clear_rrsigs = true;
        st.del_rrsigs.clear();
        st.mem.rrsigs.clear();
        for (k, v) in all {
            if f(&k) {
                st.mem.rrsigs.insert(k, v);
            }
        }
        Ok(())
    }

    fn rrsig_keys_for_owner(&self, key: &SortKey) -> Result<Vec<(SortKey, RrType)>> {
        Ok(self
            .iter_rrsigs()?
            .into_iter()
            .map(|(k, _)| k)
            .filter(|(k, _)| k == key)
            .collect())
    }

    fn clear_all(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.clear_all = true;
        st.del_data.clear();
        st.del_nsecs.clear();
        st.del_nsec3s.clear();
        st.del_rrsigs.clear();
        st.mem.clear_all()?;
        Ok(())
    }

    fn soa_serial(&self) -> Result<u32> {
        if let Some(st) = &self.staging {
            if let Some(s) = st.soa {
                return Ok(s);
            }
            return Ok(st.mem.soa_serial);
        }
        self.db_soa()
    }

    fn set_soa_serial(&mut self, serial: u32) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().unwrap();
        st.soa = Some(serial);
        st.mem.soa_serial = serial;
        Ok(())
    }
}

fn ensure_hash(b: &[u8]) -> Result<()> {
    if b.len() != 20 {
        bail!("nsec3 key len {}", b.len());
    }
    Ok(())
}

use std::collections::BTreeMap;
