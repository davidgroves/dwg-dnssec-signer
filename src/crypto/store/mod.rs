//! Pluggable DNSSEC key inventory: file `key_dir` and encrypted `keys.redb`.
//!
//! Also provides dual-credential sealed [`KeyBundle`] transport (Mode A split /
//! Mode B destination wrap).

mod aead_util;
mod bundle;
mod db;
mod file;
mod import;
mod record;
mod traits;
mod wrap;

pub use bundle::{
    backup_keys, open_bundle, restore_keys, BundleMode, KeyBundle, OpenCredentials,
    SealCredentials, SealOpts,
};
pub use db::{DbKeyStore, DbKeyStoreOpts, KekSource};
pub use file::FileKeyStore;
pub use import::{
    ensure_no_keytag_clash, export_keys_to_dir, import_key_pair_files, import_key_records,
    import_keys_from_dir, import_signer_dump_keys, ConflictPolicy, ImportReport,
};
pub use record::{EngineKind, KeyMaterial, KeyRecord, KeyStoreId};
pub use traits::{KeyBackend, KeyStore, OpenStoreOpts};
pub use wrap::{
    b64encode, generate_x25519_keypair, load_x25519_private, X25519Keypair, X25519Private,
    X25519Public,
};

use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

/// Open a store from backend + paths (offline CLI / tests).
pub fn open_store(opts: &OpenStoreOpts) -> Result<Arc<dyn KeyStore>> {
    match opts.backend {
        KeyBackend::Files => {
            let dir = opts
                .key_dir
                .as_ref()
                .context("key_dir required for files backend")?;
            Ok(Arc::new(FileKeyStore::open(dir)?))
        }
        KeyBackend::Database => {
            let path = opts
                .store_path
                .as_ref()
                .context("store_path / --keys-db required for database backend")?;
            let kek = match &opts.kek_file {
                Some(p) => KekSource::File(p.clone()),
                None => match &opts.kek_passphrase {
                    Some(p) => KekSource::Passphrase(p.clone()),
                    None => KekSource::EphemeralGenerate,
                },
            };
            Ok(Arc::new(DbKeyStore::open(
                path,
                DbKeyStoreOpts { kek, create: true },
            )?))
        }
    }
}

/// Migrate all keys for `zone` from one store into another.
pub fn migrate_zone(
    from: &dyn KeyStore,
    to: &dyn KeyStore,
    zone: &str,
    policy: ConflictPolicy,
) -> Result<ImportReport> {
    let records = from.export_records(zone)?;
    import_key_records(to, &records, policy)
}

/// Convenience: stage key/private/pem bytes under `dir` as a BIND pair and return base path.
pub fn write_pair_bytes(
    dir: &Path,
    base_name: &str,
    key_bytes: &[u8],
    private_bytes: &[u8],
    pem_bytes: Option<&[u8]>,
) -> Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let base = dir.join(base_name);
    let key_path = crate::crypto::keyfile::with_suffix_pub(&base, ".key");
    let priv_path = crate::crypto::keyfile::with_suffix_pub(&base, ".private");
    std::fs::write(&key_path, key_bytes)
        .with_context(|| format!("write {}", key_path.display()))?;
    std::fs::write(&priv_path, private_bytes)
        .with_context(|| format!("write {}", priv_path.display()))?;
    if let Some(pem) = pem_bytes {
        let pem_path = crate::crypto::keyfile::with_suffix_pub(&base, ".pem");
        std::fs::write(&pem_path, pem).with_context(|| format!("write {}", pem_path.display()))?;
    }
    Ok(base)
}
