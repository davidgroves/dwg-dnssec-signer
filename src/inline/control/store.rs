//! Durable control-plane store (API keys) in a dedicated redb file.

use anyhow::{bail, Context, Result};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::privs::Privs;

const T_API_KEYS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("api_keys");
const T_API_HASH: TableDefinition<'_, &str, &str> = TableDefinition::new("api_key_hash");

/// Persisted API key metadata (never includes the raw secret).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub name: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub owner_id: String,
    pub owner_email: String,
    pub privs: Privs,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub retire_at: Option<i64>,
}

pub struct ControlStore {
    path: PathBuf,
    db: Mutex<Database>,
}

impl ControlStore {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create control store dir {}", dir.display()))?;
        let path = dir.join("control.redb");
        let db = Database::create(&path)
            .with_context(|| format!("open control store {}", path.display()))?;
        {
            let txn = db.begin_write().context("control store init txn")?;
            {
                let _ = txn.open_table(T_API_KEYS)?;
                let _ = txn.open_table(T_API_HASH)?;
            }
            txn.commit()?;
        }
        Ok(Self {
            path,
            db: Mutex::new(db),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn insert_api_key(&self, rec: &ApiKeyRecord) -> Result<()> {
        let bytes = serde_json::to_vec(rec).context("serialize api key")?;
        let db = self.db.lock().expect("poison");
        let txn = db.begin_write().context("api key insert txn")?;
        {
            let mut keys = txn.open_table(T_API_KEYS)?;
            if keys.get(rec.id.as_str())?.is_some() {
                bail!("api_key_exists");
            }
            keys.insert(rec.id.as_str(), bytes.as_slice())?;
            let mut by_hash = txn.open_table(T_API_HASH)?;
            if by_hash.get(rec.key_hash.as_str())?.is_some() {
                bail!("api_key_hash_collision");
            }
            by_hash.insert(rec.key_hash.as_str(), rec.id.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        let db = self.db.lock().expect("poison");
        let txn = db.begin_read().context("api key get txn")?;
        let keys = txn.open_table(T_API_KEYS)?;
        Ok(match keys.get(id)? {
            Some(v) => Some(serde_json::from_slice(v.value()).context("decode api key")?),
            None => None,
        })
    }

    pub fn get_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRecord>> {
        let db = self.db.lock().expect("poison");
        let txn = db.begin_read().context("api key by hash txn")?;
        let by_hash = txn.open_table(T_API_HASH)?;
        let Some(id_guard) = by_hash.get(key_hash)? else {
            return Ok(None);
        };
        let id = id_guard.value().to_string();
        drop(id_guard);
        let keys = txn.open_table(T_API_KEYS)?;
        Ok(match keys.get(id.as_str())? {
            Some(v) => Some(serde_json::from_slice(v.value()).context("decode api key")?),
            None => None,
        })
    }

    pub fn list_all(&self) -> Result<Vec<ApiKeyRecord>> {
        let db = self.db.lock().expect("poison");
        let txn = db.begin_read().context("api key list txn")?;
        let keys = txn.open_table(T_API_KEYS)?;
        let mut out: Vec<ApiKeyRecord> = Vec::new();
        for item in keys.iter()? {
            let (_, v) = item?;
            out.push(serde_json::from_slice(v.value()).context("decode api key")?);
        }
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(out)
    }

    pub fn list_for_owner(&self, owner_id: &str) -> Result<Vec<ApiKeyRecord>> {
        Ok(self
            .list_all()?
            .into_iter()
            .filter(|k| k.owner_id == owner_id)
            .collect())
    }

    pub fn revoke(&self, id: &str, now: i64) -> Result<bool> {
        let db = self.db.lock().expect("poison");
        let txn = db.begin_write().context("api key revoke txn")?;
        let mut changed = false;
        {
            let mut keys = txn.open_table(T_API_KEYS)?;
            let existing = match keys.get(id)? {
                Some(v) => {
                    let bytes = v.value().to_vec();
                    Some(bytes)
                }
                None => None,
            };
            let Some(bytes) = existing else {
                return Ok(false);
            };
            let mut rec: ApiKeyRecord =
                serde_json::from_slice(&bytes).context("decode api key")?;
            if rec.revoked_at.is_none() {
                rec.revoked_at = Some(now);
                let bytes = serde_json::to_vec(&rec)?;
                keys.insert(id, bytes.as_slice())?;
                changed = true;
            }
        }
        txn.commit()?;
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn insert_lookup_revoke() {
        let dir = tempdir().unwrap();
        let store = ControlStore::open(dir.path()).unwrap();
        let rec = ApiKeyRecord {
            id: "k1".into(),
            name: "test".into(),
            key_prefix: "dwg_abcd".into(),
            key_hash: "hash1".into(),
            owner_id: "u1".into(),
            owner_email: "u1@example.com".into(),
            privs: Privs {
                read: true,
                operator: false,
                admin: false,
            },
            created_at: 1,
            revoked_at: None,
            retire_at: None,
        };
        store.insert_api_key(&rec).unwrap();
        assert_eq!(store.get_by_hash("hash1").unwrap().unwrap().id, "k1");
        assert!(store.revoke("k1", 99).unwrap());
        assert!(store.get_by_id("k1").unwrap().unwrap().revoked_at.is_some());
    }
}
