//! Import / export between files, dumps, and key stores.

use super::record::{KeyRecord, KeyStoreId};
use super::traits::KeyStore;
use crate::crypto::keyfile::{load_key_pair, load_keys_from_dir};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Refuse if the key id already exists.
    Error,
    /// Overwrite existing material for the same id (zone+alg+tag).
    /// Still refuses a key-tag clash with a *different* algorithm.
    Replace,
    /// Skip existing ids.
    Skip,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped: usize,
    pub replaced: usize,
}

/// Refuse when `key_tag` is already used in `zone` by a different key id.
///
/// Matches the hard uniqueness gate in
/// [`crate::crypto::peer_dnskey::validate_peers_against_local`]: tags must not
/// collide locally across algorithms.
pub fn ensure_no_keytag_clash(store: &dyn KeyStore, id: &KeyStoreId) -> Result<()> {
    if let Some(existing) = store.find_id_by_key_tag(&id.zone, id.key_tag)? {
        if existing != *id {
            bail!(
                "local keytag collision {}: already held by {} (keytags must be unique per zone)",
                id.key_tag,
                existing.encode_key()
            );
        }
    }
    Ok(())
}

pub fn import_key_records(
    store: &dyn KeyStore,
    records: &[KeyRecord],
    policy: ConflictPolicy,
) -> Result<ImportReport> {
    // Detect clashes inside the import batch itself (same tag, different alg).
    let mut batch_tags: BTreeMap<u16, KeyStoreId> = BTreeMap::new();
    for rec in records {
        if let Some(prev) = batch_tags.insert(rec.id.key_tag, rec.id.clone()) {
            if prev != rec.id {
                bail!(
                    "local keytag collision {}: import batch has both {} and {}",
                    rec.id.key_tag,
                    prev.encode_key(),
                    rec.id.encode_key()
                );
            }
        }
    }

    let mut report = ImportReport::default();
    let mut accepted_tags: BTreeSet<u16> = BTreeSet::new();
    for rec in records {
        ensure_no_keytag_clash(store, &rec.id)?;

        let exists = store.contains(&rec.id)?;
        if exists {
            match policy {
                ConflictPolicy::Error => {
                    bail!(
                        "key {} already exists in store (use --replace to overwrite)",
                        rec.id.encode_key()
                    );
                }
                ConflictPolicy::Skip => {
                    report.skipped += 1;
                    accepted_tags.insert(rec.id.key_tag);
                    continue;
                }
                ConflictPolicy::Replace => {
                    store.put_record(rec)?;
                    report.replaced += 1;
                    accepted_tags.insert(rec.id.key_tag);
                    continue;
                }
            }
        }
        store.put_record(rec)?;
        report.imported += 1;
        accepted_tags.insert(rec.id.key_tag);
    }
    let _ = accepted_tags;
    Ok(report)
}

pub fn import_keys_from_dir(
    store: &dyn KeyStore,
    dir: &Path,
    zone: &str,
    policy: ConflictPolicy,
) -> Result<ImportReport> {
    let keys = load_keys_from_dir(dir, zone)
        .with_context(|| format!("loading keys from {}", dir.display()))?;
    let records: Result<Vec<_>, _> = keys.iter().map(KeyRecord::from_dnssec_key).collect();
    import_key_records(store, &records?, policy)
}

pub fn import_key_pair_files(
    store: &dyn KeyStore,
    base: &Path,
    policy: ConflictPolicy,
) -> Result<ImportReport> {
    let key = load_key_pair(base)?;
    let rec = KeyRecord::from_dnssec_key(&key)?;
    import_key_records(store, &[rec], policy)
}

/// Import the `keys` map from a [`SignerDump`](crate::inline::backup::SignerDump)-shaped JSON object.
pub fn import_signer_dump_keys(
    store: &dyn KeyStore,
    keys: &BTreeMap<String, BTreeMap<String, String>>,
    zone: Option<&str>,
    policy: ConflictPolicy,
    scratch: &Path,
) -> Result<ImportReport> {
    use base64::Engine;
    std::fs::create_dir_all(scratch)?;
    let mut report = ImportReport::default();
    for (apex, files) in keys {
        if let Some(z) = zone {
            let mut z = z.to_ascii_lowercase();
            if !z.ends_with('.') {
                z.push('.');
            }
            let mut a = apex.to_ascii_lowercase();
            if !a.ends_with('.') {
                a.push('.');
            }
            if a != z {
                continue;
            }
        }
        let zone_dir = scratch.join(apex.trim_end_matches('.'));
        std::fs::create_dir_all(&zone_dir)?;
        for (name, b64) in files {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .with_context(|| format!("decode dump key file {name}"))?;
            let path = zone_dir.join(name);
            crate::crypto::store::write_key_file(
                &path,
                &bytes,
                crate::crypto::store::is_secret_key_filename(name),
            )?;
        }
        let sub = import_keys_from_dir(store, &zone_dir, apex, policy)?;
        report.imported += sub.imported;
        report.skipped += sub.skipped;
        report.replaced += sub.replaced;
    }
    Ok(report)
}

pub fn export_keys_to_dir(store: &dyn KeyStore, zone: &str, out_dir: &Path) -> Result<usize> {
    std::fs::create_dir_all(out_dir)?;
    let records = store.export_records(zone)?;
    for rec in &records {
        rec.write_files(out_dir)?;
    }
    Ok(records.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::{generate_key_format, KeyFormat};
    use crate::crypto::store::file::FileKeyStore;
    use crate::crypto::store::record::{EngineKind, KeyMaterial, KeyStoreId};
    use tempfile::TempDir;

    #[test]
    fn denies_keytag_clash_across_algorithms() {
        let dir = TempDir::new().unwrap();
        let key_dir = dir.path().join("keys");
        std::fs::create_dir_all(&key_dir).unwrap();
        let base = generate_key_format(
            "example.com.",
            Algorithm::Ed25519,
            true,
            0,
            &key_dir,
            KeyFormat::Bind,
            false,
        )
        .unwrap();
        let store = FileKeyStore::open(&key_dir).unwrap();
        let existing = KeyRecord::from_dnssec_key(&load_key_pair(&base).unwrap()).unwrap();
        let tag = existing.id.key_tag;

        // Synthetic record: same zone+tag, different algorithm number.
        let clash = KeyRecord {
            id: KeyStoreId::new("example.com.", 13, tag),
            flags: existing.flags,
            protocol: existing.protocol,
            public_key: existing.public_key.clone(),
            ttl: existing.ttl,
            publish: existing.publish,
            activate: existing.activate,
            inactive: existing.inactive,
            delete: existing.delete,
            created: existing.created,
            spare: existing.spare,
            engine: EngineKind::Disk,
            engine_fields: Default::default(),
            has_software_secret: false,
            material: KeyMaterial {
                key_text: existing.material.key_text.clone(),
                private_text: existing.material.private_text.clone(),
                pkcs8_pem: None,
                tpm_blob: None,
            },
            source_base: String::new(),
        };
        let err = import_key_records(&store, &[clash], ConflictPolicy::Error).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("local keytag collision"),
            "expected keytag collision error, got: {msg}"
        );
    }

    #[test]
    fn denies_keytag_clash_inside_import_batch() {
        let dir = TempDir::new().unwrap();
        let store = FileKeyStore::open(dir.path().join("empty")).unwrap();
        let a = KeyRecord {
            id: KeyStoreId::new("example.com.", 13, 100),
            flags: 256,
            protocol: 3,
            public_key: vec![1, 2, 3],
            ttl: None,
            publish: None,
            activate: None,
            inactive: None,
            delete: None,
            created: None,
            spare: false,
            engine: EngineKind::Offline,
            engine_fields: Default::default(),
            has_software_secret: false,
            material: KeyMaterial {
                key_text: "example.com. IN DNSKEY 256 3 13 AA==\n".into(),
                private_text: "Algorithm: 13\nEngine: offline\n".into(),
                pkcs8_pem: None,
                tpm_blob: None,
            },
            source_base: String::new(),
        };
        let mut b = a.clone();
        b.id = KeyStoreId::new("example.com.", 15, 100);
        b.material.key_text = "example.com. IN DNSKEY 256 3 15 AA==\n".into();
        b.material.private_text = "Algorithm: 15\nEngine: offline\n".into();
        let err = import_key_records(&store, &[a, b], ConflictPolicy::Error).unwrap_err();
        assert!(format!("{err:#}").contains("local keytag collision"));
    }
}
