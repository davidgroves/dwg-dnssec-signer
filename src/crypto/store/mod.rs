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
            let sources = [
                opts.kek_file.is_some(),
                opts.kek_passphrase.is_some(),
                opts.kek_tpm.is_some(),
            ]
            .into_iter()
            .filter(|v| *v)
            .count();
            if sources > 1 {
                anyhow::bail!("use only one of --kek-file, --kek-passphrase, or --kek-tpm");
            }
            let kek = if let Some(blob) = &opts.kek_tpm {
                KekSource::Tpm {
                    blob: blob.clone(),
                    server: opts.kek_tpm_server.clone(),
                }
            } else {
                match &opts.kek_file {
                    Some(p) => KekSource::File(p.clone()),
                    None => match &opts.kek_passphrase {
                        Some(p) => KekSource::Passphrase(p.clone()),
                        None => KekSource::EphemeralGenerate,
                    },
                }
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

/// Write `bytes` to `path`. Secret files are owner-only (`0600`) on Unix.
pub fn write_key_file(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("write {}", path.display()))?;
    if secret {
        set_owner_only(path)?;
    }
    Ok(())
}

/// Restrict a path to the owner on Unix (`0600` for files).
pub fn set_owner_only(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    let _ = path;
    Ok(())
}

/// True when a restored/exported key filename holds private material.
pub fn is_secret_key_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".private") || lower.ends_with(".pem") || lower.ends_with(".tpm")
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
    write_key_file(&key_path, key_bytes, false)?;
    write_key_file(&priv_path, private_bytes, true)?;
    if let Some(pem) = pem_bytes {
        let pem_path = crate::crypto::keyfile::with_suffix_pub(&base, ".pem");
        write_key_file(&pem_path, pem, true)?;
    }
    Ok(base)
}

#[cfg(test)]
mod write_pair_tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn exported_private_and_pem_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let base = write_pair_bytes(
            dir.path(),
            "Kexample.+015+00001",
            b"public",
            b"secret",
            Some(b"pem"),
        )
        .unwrap();
        let mode = |suffix: &str| {
            let path = crate::crypto::keyfile::with_suffix_pub(&base, suffix);
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode(".private"), 0o600);
        assert_eq!(mode(".pem"), 0o600);
    }
}
