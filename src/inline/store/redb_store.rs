//! On-disk ZoneStore backed by redb.

use super::codec::{
    decode_nsec3_node, decode_nsec_node, decode_owner_data, decode_rrsig_key, decode_rrsigs,
    decode_signed_diff, encode_nsec3_node, encode_nsec_node, encode_owner_data, encode_rrsig_key,
    encode_rrsigs, encode_signed_diff, encode_sort_key,
};
use super::memory::MemoryStore;
use super::ZoneStore;
use crate::inline::diff::{RrChange, SignedDiff};
use crate::inline::journal::DiffJournal;
use crate::inline::state::{Nsec3Node, NsecNode, OwnerData, StoredRrsig};
use crate::name::{encode_sort_key as name_sort_key, SortKey};
use crate::rr::types::{self, RrType};
use anyhow::{bail, ensure, Context, Result};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

#[cfg(test)]
thread_local! {
    pub(crate) static FAIL_SAVE_JOURNAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

const T_DATA: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("data");
const T_NSECS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("nsecs");
const T_NSEC3S: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("nsec3s");
const T_RRSIGS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("rrsigs");
const T_META: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("meta");
const T_JOURNAL: TableDefinition<'_, u32, &[u8]> = TableDefinition::new("journal");
/// Published generation (periodic publish under memory cap).
const T_PDATA: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("pdata");
const T_PNSECS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("pnsecs");
const T_PNSEC3S: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("pnsec3s");
const T_PRRSIGS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("prrsigs");

const META_SOA: &[u8] = b"soa_serial";
const META_UNSIGNED_SOA: &[u8] = b"unsigned_soa_serial";
const META_PUBLISHED_SOA: &[u8] = b"published_soa";
const META_JOURNAL_CAP: &[u8] = b"journal_cap";
const META_BLOCKED: &[u8] = b"publish_blocked";
const META_FROZEN: &[u8] = b"publish_frozen";
const META_PUBLISH_DIRTY: &[u8] = b"publish_dirty";
const META_ZONEMD_M3: &[u8] = b"zonemd_m3_v1";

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
    unsigned_soa: Option<u32>,
}

pub struct RedbStore {
    db: Arc<Database>,
    staging: Option<Staging>,
}

/// Read-only handle sharing the same redb [`Database`] (published + working tables).
///
/// Cheap to clone; safe to use after dropping [`crate::inline::serve::ServeState`]
/// so AXFR can stream without holding the global serve lock.
#[derive(Clone)]
pub struct SharedRedb {
    db: Arc<Database>,
}

impl SharedRedb {
    pub fn from_store(store: &RedbStore) -> Self {
        Self {
            db: Arc::clone(&store.db),
        }
    }

    pub fn for_each_published_data(
        &self,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_PDATA)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let data = decode_owner_data(v.value())?;
            if !f(&key, &data)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_published_nsec(
        &self,
        f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_PNSECS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let node = decode_nsec_node(v.value())?;
            if !f(&key, &node)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_published_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_PNSEC3S)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(kb);
            let node = decode_nsec3_node(v.value())?;
            if !f(&hash, &node)? {
                break;
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    pub fn for_each_published_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_PRRSIGS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = decode_rrsig_key(k.value())?;
            let sigs = decode_rrsigs(v.value())?;
            if !f(&key, &sigs)? {
                break;
            }
        }
        Ok(())
    }

    pub fn published_get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_PDATA)?;
        let out = match table.get(encode_sort_key(key))? {
            Some(v) => Some(decode_owner_data(v.value())?),
            None => None,
        };
        Ok(out)
    }

    /// Committed working `data` table (no staging overlay).
    pub fn for_each_working_data(
        &self,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let data = decode_owner_data(v.value())?;
            if !f(&key, &data)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_working_nsec(
        &self,
        f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let node = decode_nsec_node(v.value())?;
            if !f(&key, &node)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_working_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(kb);
            let node = decode_nsec3_node(v.value())?;
            if !f(&hash, &node)? {
                break;
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    pub fn for_each_working_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_RRSIGS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = decode_rrsig_key(k.value())?;
            let sigs = decode_rrsigs(v.value())?;
            if !f(&key, &sigs)? {
                break;
            }
        }
        Ok(())
    }

    pub fn working_get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        let out = match table.get(encode_sort_key(key))? {
            Some(v) => Some(decode_owner_data(v.value())?),
            None => None,
        };
        Ok(out)
    }

    /// Open one read transaction covering the whole AXFR / zonefile walk.
    pub fn begin_snap(&self) -> Result<RedbSnap> {
        Ok(RedbSnap {
            txn: self.db.begin_read()?,
        })
    }
}

/// Point-in-time redb snapshot. Walks reuse this [`redb::ReadTransaction`]
/// so concurrent writes cannot mix generations mid-AXFR.
pub struct RedbSnap {
    txn: redb::ReadTransaction,
}

impl RedbSnap {
    pub fn for_each_published_data(
        &self,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_PDATA)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let data = decode_owner_data(v.value())?;
            if !f(&key, &data)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_published_nsec(
        &self,
        f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_PNSECS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let node = decode_nsec_node(v.value())?;
            if !f(&key, &node)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_published_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_PNSEC3S)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(kb);
            let node = decode_nsec3_node(v.value())?;
            if !f(&hash, &node)? {
                break;
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn for_each_published_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_PRRSIGS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = decode_rrsig_key(k.value())?;
            let sigs = decode_rrsigs(v.value())?;
            if !f(&key, &sigs)? {
                break;
            }
        }
        Ok(())
    }

    pub fn published_get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        let table = self.txn.open_table(T_PDATA)?;
        let out = match table.get(encode_sort_key(key))? {
            Some(v) => Some(decode_owner_data(v.value())?),
            None => None,
        };
        Ok(out)
    }

    pub fn for_each_working_data(
        &self,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_DATA)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let data = decode_owner_data(v.value())?;
            if !f(&key, &data)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_working_nsec(
        &self,
        f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_NSECS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let node = decode_nsec_node(v.value())?;
            if !f(&key, &node)? {
                break;
            }
        }
        Ok(())
    }

    pub fn for_each_working_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_NSEC3S)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(kb);
            let node = decode_nsec3_node(v.value())?;
            if !f(&hash, &node)? {
                break;
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn for_each_working_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        let table = self.txn.open_table(T_RRSIGS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = decode_rrsig_key(k.value())?;
            let sigs = decode_rrsigs(v.value())?;
            if !f(&key, &sigs)? {
                break;
            }
        }
        Ok(())
    }

    pub fn working_get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        let table = self.txn.open_table(T_DATA)?;
        let out = match table.get(encode_sort_key(key))? {
            Some(v) => Some(decode_owner_data(v.value())?),
            None => None,
        };
        Ok(out)
    }
}

impl RedbStore {
    /// Share the underlying database for lock-free AXFR (published or working tables).
    pub fn share(&self) -> SharedRedb {
        SharedRedb::from_store(self)
    }
}

impl RedbStore {
    fn for_each_data_merged(
        &self,
        st: &Staging,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        let mut db_iter = table.iter()?;
        let mut db_next = next_data_item(&mut db_iter)?;
        let mut ov_iter = st.mem.data.iter();
        let mut ov_next = ov_iter.next();
        loop {
            match (&db_next, ov_next) {
                (None, None) => break,
                (Some((dk, dv)), None) => {
                    if !st.del_data.contains(dk) && !f(dk, dv)? {
                        break;
                    }
                    db_next = next_data_item(&mut db_iter)?;
                }
                (None, Some((ok, ov))) => {
                    if !f(ok, ov)? {
                        break;
                    }
                    ov_next = ov_iter.next();
                }
                (Some((dk, dv)), Some((ok, ov))) => match dk.cmp(ok) {
                    std::cmp::Ordering::Less => {
                        if !st.del_data.contains(dk) && !f(dk, dv)? {
                            break;
                        }
                        db_next = next_data_item(&mut db_iter)?;
                    }
                    std::cmp::Ordering::Greater => {
                        if !f(ok, ov)? {
                            break;
                        }
                        ov_next = ov_iter.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if !f(ok, ov)? {
                            break;
                        }
                        db_next = next_data_item(&mut db_iter)?;
                        ov_next = ov_iter.next();
                    }
                },
            }
        }
        Ok(())
    }

    fn for_each_nsec3_merged(
        &self,
        st: &Staging,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        let mut db_iter = table.iter()?;
        let mut db_next = next_nsec3_item(&mut db_iter)?;
        let mut ov_iter = st.mem.nsec3s.iter();
        let mut ov_next = ov_iter.next();
        loop {
            match (&db_next, ov_next) {
                (None, None) => break,
                (Some((dh, dn)), None) => {
                    if !st.del_nsec3s.contains(dh) && !f(dh, dn)? {
                        break;
                    }
                    db_next = next_nsec3_item(&mut db_iter)?;
                }
                (None, Some((oh, on))) => {
                    if !f(oh, on)? {
                        break;
                    }
                    ov_next = ov_iter.next();
                }
                (Some((dh, dn)), Some((oh, on))) => match dh.cmp(oh) {
                    std::cmp::Ordering::Less => {
                        if !st.del_nsec3s.contains(dh) && !f(dh, dn)? {
                            break;
                        }
                        db_next = next_nsec3_item(&mut db_iter)?;
                    }
                    std::cmp::Ordering::Greater => {
                        if !f(oh, on)? {
                            break;
                        }
                        ov_next = ov_iter.next();
                    }
                    std::cmp::Ordering::Equal => {
                        if !f(oh, on)? {
                            break;
                        }
                        db_next = next_nsec3_item(&mut db_iter)?;
                        ov_next = ov_iter.next();
                    }
                },
            }
        }
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let db = match Database::create(path) {
            Ok(db) => db,
            Err(redb::DatabaseError::UpgradeRequired(ver)) => {
                bail!(
                    "open redb {}: file format v{ver} needs a wipe/rebootstrap \
                     (redb 5 cannot open stores written by redb 2); delete this \
                     file or its data_dir and restart",
                    path.display()
                );
            }
            Err(e) => {
                return Err(e).with_context(|| format!("open redb {}", path.display()));
            }
        };
        // Ensure tables exist.
        {
            let txn = db.begin_write().context("init write")?;
            let _ = txn.open_table(T_DATA)?;
            let _ = txn.open_table(T_NSECS)?;
            let _ = txn.open_table(T_NSEC3S)?;
            let _ = txn.open_table(T_RRSIGS)?;
            let _ = txn.open_table(T_PDATA)?;
            let _ = txn.open_table(T_PNSECS)?;
            let _ = txn.open_table(T_PNSEC3S)?;
            let _ = txn.open_table(T_PRRSIGS)?;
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
        #[cfg(test)]
        if FAIL_SAVE_JOURNAL.with(|f| f.replace(false)) {
            bail!("injected journal save failure");
        }
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(T_JOURNAL)?;
            // Clear existing.
            let keys: Vec<u32> = table
                .iter()?
                .map(|r| r.map(|(k, _)| k.value()))
                .collect::<std::result::Result<_, _>>()?;
            for k in keys {
                let _ = table.remove(k)?;
            }
            for diff in journal.iter_diffs() {
                let bytes = encode_signed_diff(diff);
                table.insert(diff.from_serial, bytes.as_slice())?;
            }
            let mut meta = txn.open_table(T_META)?;
            meta.insert(
                META_JOURNAL_CAP,
                journal.capacity().to_be_bytes().as_slice(),
            )?;
        }
        txn.commit()?;
        Ok(())
    }

    fn db_get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        let out = match table.get(encode_sort_key(key))? {
            Some(v) => Some(decode_owner_data(v.value())?),
            None => None,
        };
        Ok(out)
    }

    fn db_get_nsec(&self, key: &SortKey) -> Result<Option<NsecNode>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        let out = match table.get(encode_sort_key(key))? {
            Some(v) => Some(decode_nsec_node(v.value())?),
            None => None,
        };
        Ok(out)
    }

    fn db_get_nsec3(&self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        let out = match table.get(hash.as_slice())? {
            Some(v) => Some(decode_nsec3_node(v.value())?),
            None => None,
        };
        Ok(out)
    }

    fn db_get_rrsigs(&self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_RRSIGS)?;
        let k = encode_rrsig_key(key, rtype);
        let out = match table.get(k.as_slice())? {
            Some(v) => Some(decode_rrsigs(v.value())?),
            None => None,
        };
        Ok(out)
    }

    fn db_soa(&self) -> Result<u32> {
        self.db_meta_u32(META_SOA, "soa_serial")
    }

    fn db_unsigned_soa(&self) -> Result<u32> {
        self.db_meta_u32(META_UNSIGNED_SOA, "unsigned_soa_serial")
    }

    fn db_meta_u32(&self, key: &[u8], label: &str) -> Result<u32> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_META)?;
        let out = match table.get(key)? {
            Some(v) => {
                let b = v.value();
                if b.len() != 4 {
                    bail!("bad {label} meta");
                }
                u32::from_be_bytes(b.try_into().expect("meta serial is 4 bytes"))
            }
            None => 0,
        };
        Ok(out)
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
            {
                let mut meta = txn.open_table(T_META)?;
                if let Some(serial) = staging.soa.or(Some(staging.mem.soa_serial)) {
                    meta.insert(META_SOA, serial.to_be_bytes().as_slice())?;
                }
                if let Some(serial) = staging
                    .unsigned_soa
                    .or(Some(staging.mem.unsigned_soa_serial))
                {
                    meta.insert(META_UNSIGNED_SOA, serial.to_be_bytes().as_slice())?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }
}

fn clear_table(txn: &redb::WriteTransaction, def: TableDefinition<'_, &[u8], &[u8]>) -> Result<()> {
    let mut table = txn.open_table(def)?;
    const BATCH: usize = 8192;
    loop {
        let mut keys = Vec::with_capacity(BATCH);
        for item in table.iter()? {
            let (k, _) = item?;
            keys.push(k.value().to_vec());
            if keys.len() >= BATCH {
                break;
            }
        }
        if keys.is_empty() {
            break;
        }
        for k in keys {
            let _ = table.remove(k.as_slice())?;
        }
    }
    Ok(())
}

fn next_data_item(
    iter: &mut redb::Range<'_, &[u8], &[u8]>,
) -> Result<Option<(SortKey, OwnerData)>> {
    match iter.next() {
        Some(item) => {
            let (k, v) = item?;
            Ok(Some((
                SortKey(k.value().to_vec()),
                decode_owner_data(v.value())?,
            )))
        }
        None => Ok(None),
    }
}

fn next_nsec3_item(
    iter: &mut redb::Range<'_, &[u8], &[u8]>,
) -> Result<Option<([u8; 20], Nsec3Node)>> {
    match iter.next() {
        Some(item) => {
            let (k, v) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(kb);
            Ok(Some((hash, decode_nsec3_node(v.value())?)))
        }
        None => Ok(None),
    }
}

impl ZoneStore for RedbStore {
    fn begin_write(&mut self) -> Result<()> {
        if self.staging.is_none() {
            let mut mem = MemoryStore::new();
            mem.soa_serial = self.db_soa()?;
            mem.unsigned_soa_serial = self.db_unsigned_soa()?;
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
        let st = self.staging.as_mut().expect("write staging");
        st.del_data.remove(&key);
        st.mem.insert_data(key, data)
    }

    fn remove_data(&mut self, key: &SortKey) -> Result<Option<OwnerData>> {
        let old = self.get_data(key)?;
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
        st.mem.data.remove(key);
        st.del_data.insert(key.clone());
        Ok(old)
    }

    fn contains_data(&self, key: &SortKey) -> Result<bool> {
        Ok(self.get_data(key)?.is_some())
    }

    fn data_is_empty(&self) -> Result<bool> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_data {
                return Ok(st.mem.data.is_empty());
            }
            if !st.mem.data.is_empty() {
                return Ok(false);
            }
        }
        // Probe first key (O(log n)); respects dels via next_data_key.
        Ok(self.next_data_key(None)?.is_none())
    }

    fn data_len(&self) -> Result<usize> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_data {
                return Ok(st.mem.data.len());
            }
            let db = self.table_len(T_DATA)? as usize;
            let mut n = db;
            for k in st.mem.data.keys() {
                // Inserts that are new (not already in DB) — approximate via contains.
                if self.db_get_data(k)?.is_none() {
                    n += 1;
                }
            }
            for k in &st.del_data {
                if !st.mem.data.contains_key(k) && self.db_get_data(k)?.is_some() {
                    n = n.saturating_sub(1);
                }
            }
            return Ok(n);
        }
        Ok(self.table_len(T_DATA)? as usize)
    }

    fn clear_data(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
        st.clear_data = true;
        st.del_data.clear();
        st.mem.data.clear();
        Ok(())
    }

    fn iter_data(&self) -> Result<Vec<(SortKey, OwnerData)>> {
        let mut out = Vec::new();
        self.for_each_data(&mut |k, v| {
            out.push((k.clone(), v.clone()));
            Ok(true)
        })?;
        Ok(out)
    }

    fn for_each_data(&self, f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>) -> Result<()> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_data {
                return st.mem.for_each_data(f);
            }
        }
        // Merge DB + staging in key order without cloning the whole table.
        if let Some(st) = &self.staging {
            if !st.del_data.is_empty() || !st.mem.data.is_empty() {
                return self.for_each_data_merged(st, f);
            }
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let data = decode_owner_data(v.value())?;
            if !f(&key, &data)? {
                break;
            }
        }
        Ok(())
    }

    fn next_data_key(&self, after: Option<&SortKey>) -> Result<Option<SortKey>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_data {
                return st.mem.next_data_key(after);
            }
            // Staging Δ + DB range (no full-table merge).
            let mem_next = st.mem.next_data_key(after)?;
            let db_next = self.db_next_data_key_skipping(after, |k| {
                st.del_data.contains(k) || st.mem.data.contains_key(k)
            })?;
            return Ok(match (mem_next, db_next) {
                (Some(m), Some(d)) => Some(if m < d { m } else { d }),
                (Some(m), None) => Some(m),
                (None, Some(d)) => Some(d),
                (None, None) => None,
            });
        }
        self.db_next_data_key_skipping(after, |_| false)
    }

    fn next_nsec_key(&self, after: Option<&SortKey>) -> Result<Option<SortKey>> {
        if self.staging.is_some() {
            let mut found = None;
            self.for_each_nsec(&mut |k, _| {
                if after.map(|a| k > a).unwrap_or(true) {
                    found = Some(k.clone());
                    return Ok(false);
                }
                Ok(true)
            })?;
            return Ok(found);
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        let range = match after {
            Some(a) => table.range(encode_sort_key(a)..)?,
            None => table.range(..)?,
        };
        let mut skip_exact = after.is_some();
        for item in range {
            let (k, _) = item?;
            let key = SortKey(k.value().to_vec());
            if skip_exact {
                skip_exact = false;
                if after == Some(&key) {
                    continue;
                }
            }
            return Ok(Some(key));
        }
        Ok(None)
    }

    fn next_nsec3_hash(&self, after: Option<&[u8; 20]>) -> Result<Option<[u8; 20]>> {
        if self.staging.is_some() {
            let mut found = None;
            self.for_each_nsec3(&mut |h, _| {
                if after.map(|a| h > a).unwrap_or(true) {
                    found = Some(*h);
                    return Ok(false);
                }
                Ok(true)
            })?;
            return Ok(found);
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        let range = match after {
            Some(a) => table.range(a.as_slice()..)?,
            None => table.range(..)?,
        };
        let mut skip_exact = after.is_some();
        for item in range {
            let (k, _) = item?;
            let bytes = k.value();
            ensure!(bytes.len() == 20, "bad nsec3 key len");
            let mut hash = [0u8; 20];
            hash.copy_from_slice(bytes);
            if skip_exact {
                skip_exact = false;
                if after == Some(&hash) {
                    continue;
                }
            }
            return Ok(Some(hash));
        }
        Ok(None)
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
        // SortKey ancestry is a byte-prefix; range from `key` and stop at the first
        // non-descendant — never scan the whole data table.
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_data {
                return st.mem.for_each_descendant(key, f);
            }
        }
        self.for_each_descendant_range(key, f)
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
        let st = self.staging.as_mut().expect("write staging");
        st.del_nsecs.remove(&key);
        st.mem.insert_nsec(key, node)
    }

    fn remove_nsec(&mut self, key: &SortKey) -> Result<Option<NsecNode>> {
        let old = self.get_nsec(key)?;
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
        st.mem.nsecs.remove(key);
        st.del_nsecs.insert(key.clone());
        Ok(old)
    }

    fn contains_nsec(&self, key: &SortKey) -> Result<bool> {
        Ok(self.get_nsec(key)?.is_some())
    }

    fn nsecs_is_empty(&self) -> Result<bool> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return Ok(st.mem.nsecs.is_empty());
            }
            if !st.mem.nsecs.is_empty() {
                return Ok(false);
            }
        }
        Ok(self.next_nsec_key(None)?.is_none())
    }

    fn nsecs_len(&self) -> Result<usize> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return Ok(st.mem.nsecs.len());
            }
            let db = self.table_len(T_NSECS)? as usize;
            let mut n = db;
            for k in st.mem.nsecs.keys() {
                if self.db_get_nsec(k)?.is_none() {
                    n += 1;
                }
            }
            for k in &st.del_nsecs {
                if !st.mem.nsecs.contains_key(k) && self.db_get_nsec(k)?.is_some() {
                    n = n.saturating_sub(1);
                }
            }
            return Ok(n);
        }
        Ok(self.table_len(T_NSECS)? as usize)
    }

    fn clear_nsecs(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
        st.clear_nsecs = true;
        st.del_nsecs.clear();
        st.mem.nsecs.clear();
        Ok(())
    }

    fn iter_nsecs(&self) -> Result<Vec<(SortKey, NsecNode)>> {
        let mut out = Vec::new();
        self.for_each_nsec(&mut |k, v| {
            out.push((k.clone(), v.clone()));
            Ok(true)
        })?;
        Ok(out)
    }

    fn for_each_nsec(&self, f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>) -> Result<()> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return st.mem.for_each_nsec(f);
            }
            if !st.del_nsecs.is_empty() || !st.mem.nsecs.is_empty() {
                let all = self.iter_nsecs_collect()?;
                for (k, v) in &all {
                    if !f(k, v)? {
                        break;
                    }
                }
                return Ok(());
            }
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let key = SortKey(k.value().to_vec());
            let node = decode_nsec_node(v.value())?;
            if !f(&key, &node)? {
                break;
            }
        }
        Ok(())
    }

    fn nsec_predecessor(&self, key: &SortKey) -> Result<Option<SortKey>> {
        self.nsec_pred_range(key)
    }

    fn nsec_last_key(&self) -> Result<Option<SortKey>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return st.mem.nsec_last_key();
            }
            if let Some(k) = st.mem.nsecs.keys().next_back() {
                // Prefer staging max; still check DB if staging is a partial overlay.
                let db_last = self.db_nsec_last()?;
                return Ok(match db_last {
                    Some(ref d)
                        if !st.del_nsecs.contains(d) && !st.mem.nsecs.contains_key(d) && d > k =>
                    {
                        Some(d.clone())
                    }
                    _ => Some(k.clone()),
                });
            }
            // Staging may only delete — walk DB skipping dels.
            return self.db_nsec_last_skipping(|k| st.del_nsecs.contains(k));
        }
        self.db_nsec_last()
    }

    fn nsec_first_key(&self) -> Result<Option<SortKey>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return st.mem.nsec_first_key();
            }
            if let Some(k) = st.mem.nsecs.keys().next() {
                let db_first = self.db_nsec_first()?;
                return Ok(match db_first {
                    Some(ref d)
                        if !st.del_nsecs.contains(d) && !st.mem.nsecs.contains_key(d) && d < k =>
                    {
                        Some(d.clone())
                    }
                    _ => Some(k.clone()),
                });
            }
            return self.db_nsec_first_skipping(|k| st.del_nsecs.contains(k));
        }
        self.db_nsec_first()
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
        let st = self.staging.as_mut().expect("write staging");
        st.del_nsec3s.remove(&hash);
        st.mem.insert_nsec3(hash, node)
    }

    fn remove_nsec3(&mut self, hash: &[u8; 20]) -> Result<Option<Nsec3Node>> {
        let old = self.get_nsec3(hash)?;
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
        st.mem.nsec3s.remove(hash);
        st.del_nsec3s.insert(*hash);
        Ok(old)
    }

    fn contains_nsec3(&self, hash: &[u8; 20]) -> Result<bool> {
        Ok(self.get_nsec3(hash)?.is_some())
    }

    fn nsec3s_is_empty(&self) -> Result<bool> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsec3s {
                return Ok(st.mem.nsec3s.is_empty());
            }
            if !st.mem.nsec3s.is_empty() {
                return Ok(false);
            }
        }
        Ok(self.next_nsec3_hash(None)?.is_none())
    }

    fn nsec3s_len(&self) -> Result<usize> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsec3s {
                return Ok(st.mem.nsec3s.len());
            }
            let db = self.table_len(T_NSEC3S)? as usize;
            let mut n = db;
            for h in st.mem.nsec3s.keys() {
                if self.db_get_nsec3(h)?.is_none() {
                    n += 1;
                }
            }
            for h in &st.del_nsec3s {
                if !st.mem.nsec3s.contains_key(h) && self.db_get_nsec3(h)?.is_some() {
                    n = n.saturating_sub(1);
                }
            }
            return Ok(n);
        }
        Ok(self.table_len(T_NSEC3S)? as usize)
    }

    fn clear_nsec3s(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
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

    fn for_each_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsec3s {
                return st.mem.for_each_nsec3(f);
            }
            if !st.del_nsec3s.is_empty() || !st.mem.nsec3s.is_empty() {
                return self.for_each_nsec3_merged(st, f);
            }
        }
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        for item in table.iter()? {
            let (k, v) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut hash = [0u8; 20];
            hash.copy_from_slice(kb);
            let node = decode_nsec3_node(v.value())?;
            if !f(&hash, &node)? {
                break;
            }
        }
        Ok(())
    }

    fn for_each_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        self.for_each_rrsig_from(None, f)
    }

    fn nsec3_predecessor(&self, hash: &[u8; 20]) -> Result<Option<[u8; 20]>> {
        self.nsec3_pred_range(hash)
    }

    fn nsec3_last_hash(&self) -> Result<Option<[u8; 20]>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsec3s {
                return st.mem.nsec3_last_hash();
            }
            if let Some(h) = st.mem.nsec3s.keys().next_back() {
                let db_last = self.db_nsec3_last()?;
                return Ok(match db_last {
                    Some(d)
                        if !st.del_nsec3s.contains(&d)
                            && !st.mem.nsec3s.contains_key(&d)
                            && d > *h =>
                    {
                        Some(d)
                    }
                    _ => Some(*h),
                });
            }
            return self.db_nsec3_last_skipping(|h| st.del_nsec3s.contains(h));
        }
        self.db_nsec3_last()
    }

    fn nsec3_keys(&self) -> Result<Vec<[u8; 20]>> {
        // Prefer streaming when there is no staging overlay.
        if self.staging.is_none() {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(T_NSEC3S)?;
            let mut out = Vec::new();
            for item in table.iter()? {
                let (k, _) = item?;
                let kb = k.value();
                ensure_hash(kb)?;
                let mut hash = [0u8; 20];
                hash.copy_from_slice(kb);
                out.push(hash);
            }
            return Ok(out);
        }
        Ok(self.iter_nsec3s()?.into_iter().map(|(h, _)| h).collect())
    }

    fn for_each_rrsig_from(
        &self,
        after: Option<&(SortKey, RrType)>,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        self.rrsig_walk_from(after, f)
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
        let st = self.staging.as_mut().expect("write staging");
        st.del_rrsigs.remove(&(key.clone(), rtype));
        st.mem.insert_rrsigs(key, rtype, sigs)
    }

    fn remove_rrsigs(&mut self, key: &SortKey, rtype: RrType) -> Result<Option<Vec<StoredRrsig>>> {
        let old = self.get_rrsigs(key, rtype)?;
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
        st.mem.rrsigs.remove(&(key.clone(), rtype));
        st.del_rrsigs.insert((key.clone(), rtype));
        Ok(old)
    }

    fn clear_rrsigs(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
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
        let st = self.staging.as_mut().expect("write staging");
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
        self.rrsig_keys_for_owner_range(key)
    }

    fn clear_all(&mut self) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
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
        let st = self.staging.as_mut().expect("write staging");
        st.soa = Some(serial);
        st.mem.soa_serial = serial;
        Ok(())
    }

    fn unsigned_soa_serial(&self) -> Result<u32> {
        if let Some(st) = &self.staging {
            if let Some(s) = st.unsigned_soa {
                return Ok(s);
            }
            return Ok(st.mem.unsigned_soa_serial);
        }
        self.db_unsigned_soa()
    }

    fn set_unsigned_soa_serial(&mut self, serial: u32) -> Result<()> {
        self.begin_write()?;
        let st = self.staging.as_mut().expect("write staging");
        st.unsigned_soa = Some(serial);
        st.mem.unsigned_soa_serial = serial;
        Ok(())
    }

    fn load_publish_gates(&self) -> Result<(bool, bool)> {
        RedbStore::load_publish_gates(self)
    }

    fn save_publish_gates(&mut self, blocked: bool, frozen: bool) -> Result<()> {
        RedbStore::save_publish_gates(self, blocked, frozen)
    }

    fn load_publish_dirty(&self) -> Result<bool> {
        RedbStore::load_publish_dirty(self)
    }

    fn save_publish_dirty(&mut self, dirty: bool) -> Result<()> {
        RedbStore::save_publish_dirty(self, dirty)
    }

    fn save_merkle3_blob(&mut self, bytes: &[u8]) -> Result<()> {
        RedbStore::save_merkle3_blob(self, bytes)
    }

    fn load_merkle3_blob(&self) -> Result<Option<Vec<u8>>> {
        RedbStore::load_merkle3_blob(self)
    }

    fn as_redb(&self) -> Option<&RedbStore> {
        Some(self)
    }

    fn as_redb_mut(&mut self) -> Option<&mut RedbStore> {
        Some(self)
    }
}

fn ensure_hash(b: &[u8]) -> Result<()> {
    if b.len() != 20 {
        bail!("nsec3 key len {}", b.len());
    }
    Ok(())
}

impl RedbStore {
    /// Prefix-range descendants (O(log n + k)); staging Δ only, never full-table merge.
    fn for_each_descendant_range(
        &self,
        key: &SortKey,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        let prefix = key.as_bytes();
        let staging_under: Vec<(SortKey, OwnerData)> = if let Some(st) = &self.staging {
            st.mem
                .data
                .range(key.clone()..)
                .filter(|(k, _)| *k != key && k.as_bytes().starts_with(prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            Vec::new()
        };
        let del = self.staging.as_ref().map(|st| &st.del_data);

        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        let mut si = 0usize;

        for item in table.range(encode_sort_key(key)..)? {
            let (kb, vb) = item?;
            let sk = SortKey(kb.value().to_vec());
            if &sk == key {
                continue;
            }
            if !sk.as_bytes().starts_with(prefix) {
                break;
            }
            while si < staging_under.len() && staging_under[si].0 < sk {
                if !f(&staging_under[si].0, &staging_under[si].1)? {
                    return Ok(());
                }
                si += 1;
            }
            if del.map(|d| d.contains(&sk)).unwrap_or(false) {
                continue;
            }
            if si < staging_under.len() && staging_under[si].0 == sk {
                if !f(&staging_under[si].0, &staging_under[si].1)? {
                    return Ok(());
                }
                si += 1;
                continue;
            }
            let data = decode_owner_data(vb.value())?;
            if !f(&sk, &data)? {
                return Ok(());
            }
        }
        while si < staging_under.len() {
            if !f(&staging_under[si].0, &staging_under[si].1)? {
                return Ok(());
            }
            si += 1;
        }
        Ok(())
    }

    /// Owner-scoped RRSIG keys via contiguous `sortkey||rtype` range.
    fn rrsig_keys_for_owner_range(&self, key: &SortKey) -> Result<Vec<(SortKey, RrType)>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_rrsigs {
                return st.mem.rrsig_keys_for_owner(key);
            }
        }

        let start = encode_rrsig_key(key, 0);
        let mut out: BTreeSet<(SortKey, RrType)> = BTreeSet::new();
        {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(T_RRSIGS)?;
            for item in table.range(start.as_slice()..)? {
                let (kb, _) = item?;
                let (sk, rtype) = decode_rrsig_key(kb.value())?;
                if &sk != key {
                    break;
                }
                out.insert((sk, rtype));
            }
        }
        if let Some(st) = &self.staging {
            for (k, t) in &st.del_rrsigs {
                if k == key {
                    out.remove(&(k.clone(), *t));
                }
            }
            for (k, t) in st.mem.rrsigs.keys() {
                if k == key {
                    out.insert((k.clone(), *t));
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    fn table_len(&self, table: redb::TableDefinition<'_, &[u8], &[u8]>) -> Result<u64> {
        let txn = self.db.begin_read()?;
        let t = txn.open_table(table)?;
        Ok(t.len()?)
    }

    fn db_next_data_key_skipping(
        &self,
        after: Option<&SortKey>,
        skip: impl Fn(&SortKey) -> bool,
    ) -> Result<Option<SortKey>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_DATA)?;
        let range = match after {
            Some(a) => table.range(encode_sort_key(a)..)?,
            None => table.range(..)?,
        };
        let mut skip_exact = after.is_some();
        for item in range {
            let (k, _) = item?;
            let key = SortKey(k.value().to_vec());
            if skip_exact {
                skip_exact = false;
                if after == Some(&key) {
                    continue;
                }
            }
            if skip(&key) {
                continue;
            }
            return Ok(Some(key));
        }
        Ok(None)
    }

    /// O(log n) NSEC predecessor via redb range (plus small staging overlay).
    fn nsec_pred_range(&self, key: &SortKey) -> Result<Option<SortKey>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsecs {
                return st.mem.nsec_predecessor(key);
            }
            let mem_pred = st
                .mem
                .nsecs
                .range(..key.clone())
                .next_back()
                .map(|(k, _)| k.clone());
            let db_pred = self.db_nsec_pred_skipping(key, |k| {
                st.del_nsecs.contains(k) || st.mem.nsecs.contains_key(k)
            })?;
            return Ok(match (mem_pred, db_pred) {
                (Some(m), Some(d)) => Some(if m > d { m } else { d }),
                (Some(m), None) => Some(m),
                (None, Some(d)) => Some(d),
                (None, None) => None,
            });
        }
        self.db_nsec_pred_skipping(key, |_| false)
    }

    fn db_nsec_pred_skipping(
        &self,
        key: &SortKey,
        skip: impl Fn(&SortKey) -> bool,
    ) -> Result<Option<SortKey>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        let mut range = table.range(..encode_sort_key(key))?;
        while let Some(item) = range.next_back() {
            let (k, _) = item?;
            let sk = SortKey(k.value().to_vec());
            if skip(&sk) {
                continue;
            }
            return Ok(Some(sk));
        }
        Ok(None)
    }

    fn db_nsec_first(&self) -> Result<Option<SortKey>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        let out = table.first()?.map(|(k, _)| SortKey(k.value().to_vec()));
        Ok(out)
    }

    fn db_nsec_last(&self) -> Result<Option<SortKey>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        let out = table.last()?.map(|(k, _)| SortKey(k.value().to_vec()));
        Ok(out)
    }

    fn db_nsec_first_skipping(&self, skip: impl Fn(&SortKey) -> bool) -> Result<Option<SortKey>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        for item in table.iter()? {
            let (k, _) = item?;
            let sk = SortKey(k.value().to_vec());
            if skip(&sk) {
                continue;
            }
            return Ok(Some(sk));
        }
        Ok(None)
    }

    fn db_nsec_last_skipping(&self, skip: impl Fn(&SortKey) -> bool) -> Result<Option<SortKey>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSECS)?;
        let mut range = table.range(..)?;
        while let Some(item) = range.next_back() {
            let (k, _) = item?;
            let sk = SortKey(k.value().to_vec());
            if skip(&sk) {
                continue;
            }
            return Ok(Some(sk));
        }
        Ok(None)
    }

    fn nsec3_pred_range(&self, hash: &[u8; 20]) -> Result<Option<[u8; 20]>> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_nsec3s {
                return st.mem.nsec3_predecessor(hash);
            }
            let mem_pred = st.mem.nsec3s.range(..*hash).next_back().map(|(h, _)| *h);
            let db_pred = self.db_nsec3_pred_skipping(hash, |h| {
                st.del_nsec3s.contains(h) || st.mem.nsec3s.contains_key(h)
            })?;
            return Ok(match (mem_pred, db_pred) {
                (Some(m), Some(d)) => Some(if m > d { m } else { d }),
                (Some(m), None) => Some(m),
                (None, Some(d)) => Some(d),
                (None, None) => None,
            });
        }
        self.db_nsec3_pred_skipping(hash, |_| false)
    }

    fn db_nsec3_pred_skipping(
        &self,
        hash: &[u8; 20],
        skip: impl Fn(&[u8; 20]) -> bool,
    ) -> Result<Option<[u8; 20]>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        let mut range = table.range(..hash.as_slice())?;
        while let Some(item) = range.next_back() {
            let (k, _) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut h = [0u8; 20];
            h.copy_from_slice(kb);
            if skip(&h) {
                continue;
            }
            return Ok(Some(h));
        }
        Ok(None)
    }

    fn db_nsec3_last(&self) -> Result<Option<[u8; 20]>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        let out = match table.last()? {
            Some((k, _)) => {
                let kb = k.value();
                ensure_hash(kb)?;
                let mut h = [0u8; 20];
                h.copy_from_slice(kb);
                Some(h)
            }
            None => None,
        };
        Ok(out)
    }

    fn db_nsec3_last_skipping(&self, skip: impl Fn(&[u8; 20]) -> bool) -> Result<Option<[u8; 20]>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_NSEC3S)?;
        let mut range = table.range(..)?;
        while let Some(item) = range.next_back() {
            let (k, _) = item?;
            let kb = k.value();
            ensure_hash(kb)?;
            let mut h = [0u8; 20];
            h.copy_from_slice(kb);
            if skip(&h) {
                continue;
            }
            return Ok(Some(h));
        }
        Ok(None)
    }

    /// Walk RRSIG index from `after` without materializing the full map when clean.
    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    fn rrsig_walk_from(
        &self,
        after: Option<&(SortKey, RrType)>,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        if let Some(st) = &self.staging {
            if st.clear_all || st.clear_rrsigs {
                return st.mem.for_each_rrsig_from(after, f);
            }
            // Dirty overlay: merge via collected map (staging batches are small).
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
            return Ok(());
        }

        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_RRSIGS)?;
        let after_key = after.map(|(k, t)| encode_rrsig_key(k, *t));
        let range = match &after_key {
            Some(bound) => table.range(bound.as_slice()..)?,
            None => table.range(..)?,
        };
        let mut skip_exact = after.is_some();
        for item in range {
            let (k, v) = item?;
            let key = decode_rrsig_key(k.value())?;
            if skip_exact {
                // Inclusive lower bound from `bound..` — skip the cursor key itself.
                skip_exact = false;
                if after == Some(&key) {
                    continue;
                }
            }
            let sigs = decode_rrsigs(v.value())?;
            if !f(&key, &sigs)? {
                break;
            }
        }
        Ok(())
    }

    /// Collect NSEC map with staging overlay (used when staging is dirty).
    fn iter_nsecs_collect(&self) -> Result<Vec<(SortKey, NsecNode)>> {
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

    /// Copy committed working tables into the published generation (same DB).
    pub fn copy_working_to_published(&mut self) -> Result<()> {
        ensure!(
            self.staging.is_none(),
            "cannot copy to published while a write batch is open"
        );
        let soa = self.db_soa()?;
        let txn = self.db.begin_write().context("publish write")?;
        {
            clear_table(&txn, T_PDATA)?;
            clear_table(&txn, T_PNSECS)?;
            clear_table(&txn, T_PNSEC3S)?;
            clear_table(&txn, T_PRRSIGS)?;
            copy_table(&txn, T_DATA, T_PDATA)?;
            copy_table(&txn, T_NSECS, T_PNSECS)?;
            copy_table(&txn, T_NSEC3S, T_PNSEC3S)?;
            copy_table(&txn, T_RRSIGS, T_PRRSIGS)?;
            let mut meta = txn.open_table(T_META)?;
            meta.insert(META_PUBLISHED_SOA, soa.to_be_bytes().as_slice())?;
        }
        txn.commit().context("publish commit")?;
        Ok(())
    }

    /// Apply a periodic-publish change set into published tables by syncing the
    /// touched working rows (O(changes) instead of a full table copy).
    ///
    /// Falls back to [`Self::copy_working_to_published`] when `force_full` is set
    /// (ingress replace / journal reset), when no published generation exists yet,
    /// or when `changes` is empty (e.g. restart recovery with working ahead of
    /// published and no in-RAM pending diff).
    pub fn apply_changes_to_published(
        &mut self,
        apex: &str,
        changes: &[RrChange],
        force_full: bool,
    ) -> Result<()> {
        ensure!(
            self.staging.is_none(),
            "cannot publish while a write batch is open"
        );
        if force_full || changes.is_empty() || self.published_soa_serial()?.is_none() {
            return self.copy_working_to_published();
        }

        let mut data_keys: BTreeSet<SortKey> = BTreeSet::new();
        let mut nsec_keys: BTreeSet<SortKey> = BTreeSet::new();
        let mut nsec3_hashes: BTreeSet<[u8; 20]> = BTreeSet::new();
        let mut rrsig_slots: BTreeSet<(SortKey, RrType)> = BTreeSet::new();

        for c in changes {
            let Some(sk) = name_sort_key(&c.owner, apex) else {
                // Out-of-zone owner in a change is unexpected; refuse so we do
                // not silently leave published stale.
                bail!("publish diff owner {} is outside apex {}", c.owner, apex);
            };
            match c.rtype {
                types::T_NSEC => {
                    nsec_keys.insert(sk.clone());
                    rrsig_slots.insert((sk, types::T_NSEC));
                }
                types::T_NSEC3 => {
                    let hash = nsec3_hash_from_owner(&c.owner, apex).with_context(|| {
                        format!("NSEC3 publish touch missing hash for {}", c.owner)
                    })?;
                    nsec3_hashes.insert(hash);
                    rrsig_slots.insert((sk, types::T_NSEC3));
                }
                types::T_RRSIG => {
                    let covered = type_covered_from_rrsig_rdata(&c.rdata)?;
                    rrsig_slots.insert((sk, covered));
                }
                types::T_NSEC3PARAM => {
                    // NSEC3PARAM lives in apex owner data.
                    data_keys.insert(sk);
                }
                _ => {
                    data_keys.insert(sk);
                }
            }
        }

        let soa = self.db_soa()?;
        let txn = self.db.begin_write().context("publish diff write")?;
        {
            sync_keys(
                &txn,
                T_DATA,
                T_PDATA,
                data_keys.iter().map(|k| k.as_bytes()),
            )?;
            sync_keys(
                &txn,
                T_NSECS,
                T_PNSECS,
                nsec_keys.iter().map(|k| k.as_bytes()),
            )?;
            sync_keys(
                &txn,
                T_NSEC3S,
                T_PNSEC3S,
                nsec3_hashes.iter().map(|h| h.as_slice()),
            )?;
            {
                let src = txn.open_table(T_RRSIGS)?;
                let mut dst = txn.open_table(T_PRRSIGS)?;
                for (k, rtype) in &rrsig_slots {
                    let key = encode_rrsig_key(k, *rtype);
                    match src.get(key.as_slice())? {
                        Some(v) => {
                            dst.insert(key.as_slice(), v.value())?;
                        }
                        None => {
                            let _ = dst.remove(key.as_slice())?;
                        }
                    }
                }
            }
            let mut meta = txn.open_table(T_META)?;
            meta.insert(META_PUBLISHED_SOA, soa.to_be_bytes().as_slice())?;
        }
        txn.commit().context("publish diff commit")?;
        Ok(())
    }

    pub fn published_soa_serial(&self) -> Result<Option<u32>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_META)?;
        let out = match table.get(META_PUBLISHED_SOA)? {
            Some(v) => {
                let b = v.value();
                if b.len() != 4 {
                    bail!("bad published_soa meta");
                }
                Some(u32::from_be_bytes(
                    b.try_into().expect("published SOA serial is 4 bytes"),
                ))
            }
            None => None,
        };
        Ok(out)
    }

    fn db_meta_flag(&self, key: &[u8]) -> Result<bool> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_META)?;
        let out = match table.get(key)? {
            Some(v) => !v.value().is_empty() && v.value()[0] != 0,
            None => false,
        };
        Ok(out)
    }

    pub fn load_publish_gates(&self) -> Result<(bool, bool)> {
        Ok((
            self.db_meta_flag(META_BLOCKED)?,
            self.db_meta_flag(META_FROZEN)?,
        ))
    }

    pub fn save_publish_gates(&self, blocked: bool, frozen: bool) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(T_META)?;
            meta.insert(META_BLOCKED, [u8::from(blocked)].as_slice())?;
            meta.insert(META_FROZEN, [u8::from(frozen)].as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn load_publish_dirty(&self) -> Result<bool> {
        self.db_meta_flag(META_PUBLISH_DIRTY)
    }

    pub fn save_publish_dirty(&self, dirty: bool) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(T_META)?;
            meta.insert(META_PUBLISH_DIRTY, [u8::from(dirty)].as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Persist MERKLE3 leaf index blob (see [`crate::inline::zonemd::Merkle3ZoneState::encode`]).
    pub fn save_merkle3_blob(&self, bytes: &[u8]) -> Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(T_META)?;
            meta.insert(META_ZONEMD_M3, bytes)?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn load_merkle3_blob(&self) -> Result<Option<Vec<u8>>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(T_META)?;
        let out = table.get(META_ZONEMD_M3)?.map(|v| v.value().to_vec());
        Ok(out)
    }

    pub fn for_each_published_data(
        &self,
        f: &mut dyn FnMut(&SortKey, &OwnerData) -> Result<bool>,
    ) -> Result<()> {
        self.share().for_each_published_data(f)
    }

    pub fn for_each_published_nsec(
        &self,
        f: &mut dyn FnMut(&SortKey, &NsecNode) -> Result<bool>,
    ) -> Result<()> {
        self.share().for_each_published_nsec(f)
    }

    pub fn for_each_published_nsec3(
        &self,
        f: &mut dyn FnMut(&[u8; 20], &Nsec3Node) -> Result<bool>,
    ) -> Result<()> {
        self.share().for_each_published_nsec3(f)
    }

    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    pub fn for_each_published_rrsig(
        &self,
        f: &mut dyn FnMut(&(SortKey, RrType), &[StoredRrsig]) -> Result<bool>,
    ) -> Result<()> {
        self.share().for_each_published_rrsig(f)
    }

    pub fn published_get_data(&self, key: &SortKey) -> Result<Option<OwnerData>> {
        self.share().published_get_data(key)
    }
}

fn copy_table(
    txn: &redb::WriteTransaction,
    src: TableDefinition<'_, &[u8], &[u8]>,
    dst: TableDefinition<'_, &[u8], &[u8]>,
) -> Result<()> {
    let source = txn.open_table(src)?;
    let mut dest = txn.open_table(dst)?;
    for item in source.iter()? {
        let (k, v) = item?;
        dest.insert(k.value(), v.value())?;
    }
    Ok(())
}

/// Copy or delete one key at a time from a working table into its published twin.
fn sync_keys<'a, I>(
    txn: &redb::WriteTransaction,
    src: TableDefinition<'_, &[u8], &[u8]>,
    dst: TableDefinition<'_, &[u8], &[u8]>,
    keys: I,
) -> Result<()>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let source = txn.open_table(src)?;
    let mut dest = txn.open_table(dst)?;
    for key in keys {
        match source.get(key)? {
            Some(v) => {
                dest.insert(key, v.value())?;
            }
            None => {
                let _ = dest.remove(key)?;
            }
        }
    }
    Ok(())
}

fn type_covered_from_rrsig_rdata(rdata: &[u8]) -> Result<RrType> {
    ensure!(rdata.len() >= 2, "short RRSIG rdata in publish diff");
    Ok(u16::from_be_bytes([rdata[0], rdata[1]]))
}

/// NSEC3 owner is `{base32hex-hash}.{apex}`; recover the 20-byte hash.
fn nsec3_hash_from_owner(owner: &str, apex: &str) -> Option<[u8; 20]> {
    let owner = owner.trim_end_matches('.').to_ascii_lowercase();
    let apex = apex.trim_end_matches('.').to_ascii_lowercase();
    let label = if apex.is_empty() {
        owner.as_str()
    } else {
        owner.strip_suffix(&format!(".{apex}"))?
    };
    if label.is_empty() || label.contains('.') {
        return None;
    }
    let bytes = crate::denial::nsec3::base32hex_decode(label).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&bytes);
    Some(hash)
}
