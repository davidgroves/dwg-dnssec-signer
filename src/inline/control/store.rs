//! Durable control-plane store — thin façade over [`LiveStateStore`] API keys.

use crate::inline::live_state_store::LiveStateStore;
use anyhow::Result;
use std::path::Path;
use std::sync::Arc;

pub use crate::inline::control::groups::AuthzGroup;
pub use crate::inline::live_state_store::ApiKeyRecord;

/// API key store backed by `state.redb` (same file as zone live state).
pub struct ControlStore {
    inner: Arc<LiveStateStore>,
}

impl ControlStore {
    /// Open (or create) `state.redb` in `dir`.
    pub fn open(dir: &Path) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(LiveStateStore::open(dir)?),
        })
    }

    pub fn from_live(inner: Arc<LiveStateStore>) -> Self {
        Self { inner }
    }

    pub fn live(&self) -> Arc<LiveStateStore> {
        Arc::clone(&self.inner)
    }

    pub fn path(&self) -> &Path {
        self.inner.path()
    }

    pub fn insert_api_key(&self, rec: &ApiKeyRecord) -> Result<()> {
        self.inner.insert_api_key(rec)
    }

    pub fn get_by_id(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        self.inner.get_api_key_by_id(id)
    }

    pub fn get_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRecord>> {
        self.inner.get_api_key_by_hash(key_hash)
    }

    pub fn list_all(&self) -> Result<Vec<ApiKeyRecord>> {
        self.inner.list_api_keys()
    }

    pub fn list_for_owner(&self, owner_id: &str) -> Result<Vec<ApiKeyRecord>> {
        self.inner.list_api_keys_for_owner(owner_id)
    }

    pub fn revoke(&self, id: &str, now: i64) -> Result<bool> {
        self.inner.revoke_api_key(id, now)
    }

    pub fn list_authz_groups(&self) -> Result<Vec<AuthzGroup>> {
        self.inner.list_authz_groups()
    }

    pub fn get_authz_group(&self, name: &str) -> Result<Option<AuthzGroup>> {
        self.inner.get_authz_group(name)
    }

    pub fn put_authz_group(&self, group: &AuthzGroup) -> Result<()> {
        self.inner.insert_authz_group(group)
    }

    pub fn delete_authz_group(&self, name: &str) -> Result<bool> {
        self.inner.delete_authz_group(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::control::Privs;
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
            groups: Vec::new(),
            created_at: 1,
            revoked_at: None,
            retire_at: None,
        };
        store.insert_api_key(&rec).unwrap();
        assert_eq!(store.get_by_hash("hash1").unwrap().unwrap().id, "k1");
        assert!(store.revoke("k1", 99).unwrap());
        assert!(store.get_by_id("k1").unwrap().unwrap().revoked_at.is_some());
        assert!(store.path().ends_with("state.redb"));
    }
}
