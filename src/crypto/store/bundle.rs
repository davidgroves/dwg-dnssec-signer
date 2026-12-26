//! Dual-credential sealed KeyBundle (Mode A1 split / Mode B1 dest wrap).

use super::aead_util::{aead_open, aead_seal, random_dek, DEK_LEN};
use super::import::{import_key_records, ConflictPolicy, ImportReport};
use super::record::KeyRecord;
use super::traits::KeyStore;
use super::wrap::{
    b64decode, b64encode, combine_dek_xor, open_passphrase, open_x25519, seal_to_x25519,
    seal_with_passphrase, split_dek_xor, WrapRecord, X25519Private, X25519Public,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const BUNDLE_VERSION: u32 = 1;
const AAD_BUNDLE: &[u8] = b"dwg-dnssec-signer/keybundle/payload/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleMode {
    /// Two-operator split: both wrap records required (XOR shares).
    SplitA1,
    /// Destination X25519 + passphrase (both required).
    DestB1,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyBundle {
    pub version: u32,
    pub mode: BundleMode,
    pub created_at: i64,
    /// Zone apexes included.
    pub zones: Vec<String>,
    /// AEAD(nonce||ct) of canonical JSON payload (b64).
    pub ciphertext_b64: String,
    /// Wrap records that recover the DEK (Mode A: 2 shares; Mode B: dest + passphrase).
    pub wraps: Vec<WrapRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BundlePayload {
    records: Vec<KeyRecord>,
}

#[derive(Clone, Debug)]
pub struct SealOpts {
    pub mode: BundleMode,
}

#[derive(Clone)]
pub enum SealCredentials {
    /// Mode A1: two operator X25519 public keys.
    SplitA1 {
        operator_a: X25519Public,
        operator_b: X25519Public,
    },
    /// Mode B1: destination transport pubkey + passphrase.
    DestB1 {
        destination: X25519Public,
        passphrase: String,
    },
}

#[derive(Clone)]
pub enum OpenCredentials {
    SplitA1 {
        operator_a: X25519Private,
        operator_b: X25519Private,
    },
    DestB1 {
        destination: X25519Private,
        passphrase: String,
    },
}

pub fn backup_keys(
    store: &dyn KeyStore,
    zones: &[&str],
    creds: &SealCredentials,
) -> Result<KeyBundle> {
    let mut records = Vec::new();
    let mut zone_names = Vec::new();
    for z in zones {
        zone_names.push({
            let mut s = z.to_ascii_lowercase();
            if !s.ends_with('.') {
                s.push('.');
            }
            s
        });
        for rec in store.export_records(z)? {
            records.push(rec.for_bundle_transport());
        }
    }
    // Tag uniqueness inside the sealed set (belt and braces).
    {
        use std::collections::BTreeMap;
        let mut tags: BTreeMap<(String, u16), u8> = BTreeMap::new();
        for r in &records {
            let key = (r.id.zone.clone(), r.id.key_tag);
            if let Some(prev_alg) = tags.insert(key, r.id.algorithm) {
                if prev_alg != r.id.algorithm {
                    bail!(
                        "local keytag collision {} in zone {} across algorithms {} and {}",
                        r.id.key_tag,
                        r.id.zone,
                        prev_alg,
                        r.id.algorithm
                    );
                }
            }
        }
    }

    let payload = BundlePayload { records };
    let plain = Zeroizing::new(serde_json::to_vec(&payload).context("serialize bundle payload")?);
    let dek = Zeroizing::new(random_dek()?);
    let sealed = aead_seal(dek.as_slice(), AAD_BUNDLE, plain.as_slice())?;

    let wraps = match creds {
        SealCredentials::SplitA1 {
            operator_a,
            operator_b,
        } => {
            let (share_a, share_b) = split_dek_xor(&dek)?;
            let share_a = Zeroizing::new(share_a);
            let share_b = Zeroizing::new(share_b);
            vec![
                seal_to_x25519(operator_a, share_a.as_slice())?,
                seal_to_x25519(operator_b, share_b.as_slice())?,
            ]
        }
        SealCredentials::DestB1 {
            destination,
            passphrase,
        } => {
            vec![
                seal_to_x25519(destination, dek.as_slice())?,
                seal_with_passphrase(passphrase, dek.as_slice())?,
            ]
        }
    };

    let mode = match creds {
        SealCredentials::SplitA1 { .. } => BundleMode::SplitA1,
        SealCredentials::DestB1 { .. } => BundleMode::DestB1,
    };

    Ok(KeyBundle {
        version: BUNDLE_VERSION,
        mode,
        created_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        zones: zone_names,
        ciphertext_b64: b64encode(&sealed),
        wraps,
    })
}

pub fn open_bundle(bundle: &KeyBundle, creds: &OpenCredentials) -> Result<Vec<KeyRecord>> {
    if bundle.version != BUNDLE_VERSION {
        bail!("unsupported KeyBundle version {}", bundle.version);
    }
    let dek = recover_dek(bundle, creds)?;
    let sealed = b64decode(&bundle.ciphertext_b64)?;
    let plain = aead_open(dek.as_slice(), AAD_BUNDLE, &sealed)?;
    let payload: BundlePayload = serde_json::from_slice(&plain).context("parse bundle payload")?;
    Ok(payload.records)
}

pub fn restore_keys(
    store: &dyn KeyStore,
    bundle: &KeyBundle,
    creds: &OpenCredentials,
    policy: ConflictPolicy,
) -> Result<ImportReport> {
    let records = open_bundle(bundle, creds)?;
    import_key_records(store, &records, policy)
}

fn recover_dek(bundle: &KeyBundle, creds: &OpenCredentials) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    match (bundle.mode, creds) {
        (
            BundleMode::SplitA1,
            OpenCredentials::SplitA1 {
                operator_a,
                operator_b,
            },
        ) => {
            if bundle.wraps.len() != 2 {
                bail!("Mode A1 requires exactly two wrap records");
            }
            let share_a = open_x25519(operator_a, &bundle.wraps[0])
                .or_else(|_| open_x25519(operator_a, &bundle.wraps[1]))
                .context("unwrap operator A share")?;
            let share_b = open_x25519(operator_b, &bundle.wraps[0])
                .or_else(|_| open_x25519(operator_b, &bundle.wraps[1]))
                .context("unwrap operator B share")?;
            if share_a.len() != DEK_LEN || share_b.len() != DEK_LEN {
                bail!("invalid DEK share length");
            }
            let mut a = Zeroizing::new([0u8; DEK_LEN]);
            let mut b = Zeroizing::new([0u8; DEK_LEN]);
            a.copy_from_slice(&share_a);
            b.copy_from_slice(&share_b);
            // If both operators opened the same wrap, combine would be wrong —
            // require the two shares to differ (XOR shares are independent).
            if a == b {
                bail!("both operators recovered the same share; need both wrap records");
            }
            Ok(Zeroizing::new(combine_dek_xor(&a, &b)))
        }
        (
            BundleMode::DestB1,
            OpenCredentials::DestB1 {
                destination,
                passphrase,
            },
        ) => {
            if bundle.wraps.len() != 2 {
                bail!("Mode B1 requires destination + passphrase wraps");
            }
            let mut from_dest: Option<Zeroizing<[u8; DEK_LEN]>> = None;
            let mut from_pass: Option<Zeroizing<[u8; DEK_LEN]>> = None;
            for w in &bundle.wraps {
                if from_dest.is_none() {
                    if let Ok(v) = open_x25519(destination, w) {
                        if v.len() == DEK_LEN {
                            let mut d = Zeroizing::new([0u8; DEK_LEN]);
                            d.copy_from_slice(&v);
                            from_dest = Some(d);
                            continue;
                        }
                    }
                }
                if from_pass.is_none() {
                    if let Ok(v) = open_passphrase(passphrase, w) {
                        if v.len() == DEK_LEN {
                            let mut d = Zeroizing::new([0u8; DEK_LEN]);
                            d.copy_from_slice(&v);
                            from_pass = Some(d);
                        }
                    }
                }
            }
            let d = from_dest.context("destination X25519 unwrap failed")?;
            let p = from_pass.context("passphrase unwrap failed")?;
            if d != p {
                bail!("destination and passphrase wraps disagree on DEK");
            }
            Ok(d)
        }
        _ => bail!("credentials do not match bundle mode {:?}", bundle.mode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::{generate_key_format, KeyFormat};
    use crate::crypto::store::file::FileKeyStore;
    use crate::crypto::store::wrap::generate_x25519_keypair;
    use tempfile::TempDir;

    #[test]
    fn mode_a1_roundtrip() {
        let dir = TempDir::new().unwrap();
        let key_dir = dir.path().join("keys");
        std::fs::create_dir_all(&key_dir).unwrap();
        generate_key_format(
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
        let a = generate_x25519_keypair().unwrap();
        let b = generate_x25519_keypair().unwrap();
        let bundle = backup_keys(
            &store,
            &["example.com."],
            &SealCredentials::SplitA1 {
                operator_a: a.public.clone(),
                operator_b: b.public.clone(),
            },
        )
        .unwrap();
        let out_dir = dir.path().join("out");
        let dest = FileKeyStore::open(&out_dir).unwrap();
        let report = restore_keys(
            &dest,
            &bundle,
            &OpenCredentials::SplitA1 {
                operator_a: a.private,
                operator_b: b.private,
            },
            ConflictPolicy::Error,
        )
        .unwrap();
        assert_eq!(report.imported, 1);
        assert_eq!(dest.list("example.com.").unwrap().len(), 1);
    }

    #[test]
    fn mode_b1_roundtrip() {
        let dir = TempDir::new().unwrap();
        let key_dir = dir.path().join("keys");
        std::fs::create_dir_all(&key_dir).unwrap();
        generate_key_format(
            "example.com.",
            Algorithm::Ed25519,
            false,
            0,
            &key_dir,
            KeyFormat::Bind,
            false,
        )
        .unwrap();
        let store = FileKeyStore::open(&key_dir).unwrap();
        let dest_kp = generate_x25519_keypair().unwrap();
        let bundle = backup_keys(
            &store,
            &["example.com."],
            &SealCredentials::DestB1 {
                destination: dest_kp.public.clone(),
                passphrase: "transport-secret".into(),
            },
        )
        .unwrap();
        let out = FileKeyStore::open(dir.path().join("out")).unwrap();
        restore_keys(
            &out,
            &bundle,
            &OpenCredentials::DestB1 {
                destination: dest_kp.private,
                passphrase: "transport-secret".into(),
            },
            ConflictPolicy::Error,
        )
        .unwrap();
        assert_eq!(out.list("example.com.").unwrap().len(), 1);
        assert!(open_bundle(
            &bundle,
            &OpenCredentials::DestB1 {
                destination: generate_x25519_keypair().unwrap().private,
                passphrase: "transport-secret".into(),
            },
        )
        .is_err());
    }
}
