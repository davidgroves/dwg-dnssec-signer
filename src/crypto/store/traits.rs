//! KeyStore trait and open options.

use super::record::{KeyRecord, KeyStoreId};
use crate::crypto::keyfile::DnssecKey;
use crate::crypto::settime::KeyTimingUpdate;
use anyhow::Result;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyBackend {
    #[default]
    Files,
    Database,
}

impl KeyBackend {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "files" | "file" | "disk" => Some(Self::Files),
            "database" | "db" | "redb" => Some(Self::Database),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Database => "database",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct OpenStoreOpts {
    pub backend: KeyBackend,
    pub key_dir: Option<PathBuf>,
    pub store_path: Option<PathBuf>,
    pub kek_file: Option<PathBuf>,
    pub kek_passphrase: Option<String>,
    /// TPM-sealed KEK blob for `backend=database`.
    pub kek_tpm: Option<PathBuf>,
    /// `[[hsm.tpm]]` id used to seal/unseal `kek_tpm`.
    pub kek_tpm_server: Option<String>,
}

/// Pluggable DNSSEC key inventory.
pub trait KeyStore: Send + Sync {
    fn backend(&self) -> KeyBackend;

    /// Optional filesystem directory (file backend, or export mirror).
    fn key_dir(&self) -> Option<PathBuf>;

    fn list(&self, zone: &str) -> Result<Vec<DnssecKey>>;

    fn get(&self, id: &KeyStoreId) -> Result<Option<DnssecKey>>;

    /// Insert or replace a record (caller applies conflict policy).
    fn put_record(&self, record: &KeyRecord) -> Result<()>;

    fn delete(&self, id: &KeyStoreId) -> Result<()>;

    fn set_timing(&self, id: &KeyStoreId, update: &KeyTimingUpdate) -> Result<DnssecKey>;

    /// Export serializable records (includes software secrets when present).
    fn export_records(&self, zone: &str) -> Result<Vec<KeyRecord>>;

    /// Whether the store holds an existing id.
    fn contains(&self, id: &KeyStoreId) -> Result<bool> {
        Ok(self.get(id)?.is_some())
    }

    /// Find any key in `zone` that already uses `key_tag` (any algorithm).
    ///
    /// Key tags must be unique across the zone's local inventory — same rule as
    /// [`crate::crypto::peer_dnskey::validate_peers_against_local`]. A match with
    /// a *different* algorithm is still a clash.
    fn find_id_by_key_tag(&self, zone: &str, key_tag: u16) -> Result<Option<KeyStoreId>> {
        for rec in self.export_records(zone)? {
            if rec.id.key_tag == key_tag {
                return Ok(Some(rec.id));
            }
        }
        Ok(None)
    }
}
