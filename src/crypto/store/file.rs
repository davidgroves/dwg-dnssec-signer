//! File-backed key store (BIND `key_dir` layout).

use super::record::{KeyRecord, KeyStoreId};
use super::traits::{KeyBackend, KeyStore};
use crate::crypto::keyfile::{load_key_pair, load_keys_from_dir, purge_key_files, DnssecKey};
use crate::crypto::settime::{set_key_timing, KeyTimingUpdate};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl KeyStore for FileKeyStore {
    fn backend(&self) -> KeyBackend {
        KeyBackend::Files
    }

    fn key_dir(&self) -> Option<PathBuf> {
        Some(self.dir.clone())
    }

    fn list(&self, zone: &str) -> Result<Vec<DnssecKey>> {
        load_keys_from_dir(&self.dir, zone)
    }

    fn get(&self, id: &KeyStoreId) -> Result<Option<DnssecKey>> {
        let base = self.dir.join(id.bind_base_name());
        let key_path = crate::crypto::keyfile::with_suffix_pub(&base, ".key");
        if !key_path.exists() {
            return Ok(None);
        }
        let key = load_key_pair(&base)?;
        if KeyStoreId::from_key(&key) != *id {
            bail!(
                "key at {} does not match id {}",
                base.display(),
                id.encode_key()
            );
        }
        Ok(Some(key))
    }

    fn put_record(&self, record: &KeyRecord) -> Result<()> {
        // Deny zone-wide keytag clashes (any algorithm), same as peer/local gate.
        if let Some(existing) = self.find_id_by_key_tag(&record.id.zone, record.id.key_tag)? {
            if existing != record.id {
                bail!(
                    "local keytag collision {}: already held by {} (keytags must be unique per zone)",
                    record.id.key_tag,
                    existing.encode_key()
                );
            }
        }
        let _base = record.write_files(&self.dir)?;
        Ok(())
    }

    fn delete(&self, id: &KeyStoreId) -> Result<()> {
        let base = self.dir.join(id.bind_base_name());
        if crate::crypto::keyfile::with_suffix_pub(&base, ".key").exists() {
            purge_key_files(&base)?;
        }
        Ok(())
    }

    fn set_timing(&self, id: &KeyStoreId, update: &KeyTimingUpdate) -> Result<DnssecKey> {
        let base = self.dir.join(id.bind_base_name());
        set_key_timing(&base, update)
    }

    fn export_records(&self, zone: &str) -> Result<Vec<KeyRecord>> {
        let keys = self.list(zone)?;
        keys.iter().map(KeyRecord::from_dnssec_key).collect()
    }
}
