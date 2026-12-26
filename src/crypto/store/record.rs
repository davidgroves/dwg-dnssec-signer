//! Serializable key inventory records (engine + material).

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keyfile::{load_key_pair, parse_private_file, DnssecKey, StorageAffinity};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Stable identity inside a multi-zone database.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyStoreId {
    pub zone: String,
    pub algorithm: u8,
    pub key_tag: u16,
}

impl KeyStoreId {
    pub fn new(zone: &str, algorithm: u8, key_tag: u16) -> Self {
        let mut zone = zone.to_ascii_lowercase();
        if !zone.ends_with('.') {
            zone.push('.');
        }
        Self {
            zone,
            algorithm,
            key_tag,
        }
    }

    pub fn from_key(key: &DnssecKey) -> Self {
        Self::new(&key.name, key.algorithm.number(), key.key_tag)
    }

    pub fn encode_key(&self) -> String {
        format!("{}|{:03}|{:05}", self.zone, self.algorithm, self.key_tag)
    }

    pub fn bind_base_name(&self) -> String {
        let label = self.zone.trim_end_matches('.');
        format!("K{label}+{:03}+{:05}", self.algorithm, self.key_tag)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    Disk,
    Pkcs8,
    Pkcs11,
    Kmip,
    Tpm,
    Offline,
}

impl EngineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Disk => "disk",
            Self::Pkcs8 => "pkcs8",
            Self::Pkcs11 => "pkcs11",
            Self::Kmip => "kmip",
            Self::Tpm => "tpm",
            Self::Offline => "offline",
        }
    }
}

/// Private material carried in store / bundle (software only).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyMaterial {
    /// Full `.key` file text.
    pub key_text: String,
    /// Full `.private` file text (may be Engine stub without secrets).
    pub private_text: String,
    /// Optional PKCS#8 PEM/DER sidecar bytes (base64 in JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkcs8_pem: Option<String>,
    /// Optional TPM wrapped-key sidecar bytes (base64 in JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_blob: Option<String>,
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("key_text", &self.key_text)
            .field("private_text", &"<redacted>")
            .field("pkcs8_pem", &self.pkcs8_pem.as_ref().map(|_| "<redacted>"))
            .field("tpm_blob", &self.tpm_blob.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Full inventory row (public metadata always present; software secrets optional).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyRecord {
    pub id: KeyStoreId,
    pub flags: u16,
    pub protocol: u8,
    pub public_key: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activate: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delete: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<i64>,
    #[serde(default)]
    pub spare: bool,
    pub engine: EngineKind,
    /// Extra Engine fields (Server, Label, Path, …) when not embeddable in private_text alone.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub engine_fields: BTreeMap<String, String>,
    /// When true, private_text / pkcs8 contain secrets suitable for dual-cred transport.
    #[serde(default)]
    pub has_software_secret: bool,
    pub material: KeyMaterial,
    /// Origin path hint (file backend); empty for DB-native rows.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_base: String,
}

impl KeyRecord {
    pub fn from_dnssec_key(key: &DnssecKey) -> Result<Self> {
        let key_text = std::fs::read_to_string(&key.key_file)
            .with_context(|| format!("reading {}", key.key_file.display()))?;
        let private_text = std::fs::read_to_string(&key.private_file)
            .with_context(|| format!("reading {}", key.private_file.display()))?;
        let fields = parse_private_file(&private_text)?;
        let affinity = StorageAffinity::from_key(key)?;
        let (engine, has_software_secret) = match &affinity {
            StorageAffinity::Disk => (EngineKind::Disk, true),
            StorageAffinity::Pkcs8 => (EngineKind::Pkcs8, true),
            StorageAffinity::Hsm { engine, .. } => {
                let kind = match engine.as_str() {
                    "pkcs11" => EngineKind::Pkcs11,
                    "kmip" => EngineKind::Kmip,
                    "tpm" => EngineKind::Tpm,
                    other => bail!("unknown HSM engine {other}"),
                };
                (kind, false)
            }
        };
        let engine = if fields
            .get("Engine")
            .map(|s| s.eq_ignore_ascii_case("offline"))
            .unwrap_or(false)
        {
            EngineKind::Offline
        } else {
            engine
        };
        let has_software_secret = match engine {
            EngineKind::Disk | EngineKind::Pkcs8 => has_software_secret,
            EngineKind::Pkcs11 | EngineKind::Kmip | EngineKind::Tpm | EngineKind::Offline => false,
        };

        let mut pkcs8_pem = None;
        if matches!(engine, EngineKind::Pkcs8) {
            if let Some(path_field) = fields.get("Path").or_else(|| fields.get("Pkcs8File")) {
                let pem_path =
                    crate::crypto::pkcs8::resolve_pkcs8_path(&key.private_file, path_field)?;
                if pem_path.exists() {
                    let bytes = std::fs::read(&pem_path)
                        .with_context(|| format!("reading {}", pem_path.display()))?;
                    pkcs8_pem = Some(base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &bytes,
                    ));
                }
            } else {
                let pem_path = key.base_path().with_extension("pem");
                if pem_path.exists() {
                    let bytes = std::fs::read(&pem_path)?;
                    pkcs8_pem = Some(base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &bytes,
                    ));
                }
            }
        }

        let mut tpm_blob = None;
        if matches!(engine, EngineKind::Tpm) {
            if let Some(path_field) = fields.get("Path") {
                let blob_path =
                    crate::crypto::pkcs8::resolve_pkcs8_path(&key.private_file, path_field)?;
                if blob_path.exists() {
                    let bytes = std::fs::read(&blob_path)
                        .with_context(|| format!("reading {}", blob_path.display()))?;
                    tpm_blob = Some(base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &bytes,
                    ));
                }
            } else {
                let blob_path = crate::crypto::keyfile::with_suffix_pub(&key.base_path(), ".tpm");
                if blob_path.exists() {
                    let bytes = std::fs::read(&blob_path)?;
                    tpm_blob = Some(base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &bytes,
                    ));
                }
            }
        }

        // Bundle export for HSM/offline: strip nothing from stub private_text (no secrets).
        Ok(Self {
            id: KeyStoreId::from_key(key),
            flags: key.flags,
            protocol: key.protocol,
            public_key: key.public_key.clone(),
            ttl: key.ttl,
            publish: key.publish,
            activate: key.activate,
            inactive: key.inactive,
            delete: key.delete,
            created: key.created,
            spare: key.spare,
            engine,
            engine_fields: fields
                .into_iter()
                .filter(|(k, _)| {
                    matches!(
                        k.as_str(),
                        "Engine"
                            | "Server"
                            | "Label"
                            | "Id"
                            | "PrivateId"
                            | "PublicId"
                            | "Module"
                            | "Slot"
                            | "TokenLabel"
                            | "Endpoint"
                            | "Path"
                            | "Pkcs8File"
                    )
                })
                .collect(),
            has_software_secret,
            material: KeyMaterial {
                key_text,
                private_text,
                pkcs8_pem,
                tpm_blob,
            },
            source_base: key.base_path().display().to_string(),
        })
    }

    /// For sealed transport: drop software secrets from HSM/offline rows (refs only).
    pub fn for_bundle_transport(&self) -> Self {
        let mut out = self.clone();
        if !out.has_software_secret {
            // Keep stub private_text as-is (Engine pointers). TPM wrapped
            // sidecars travel with the bundle; they are unusable off this TPM.
            out.material.pkcs8_pem = None;
        }
        out
    }

    /// Write material into `dir` and load a [`DnssecKey`].
    pub fn materialize_and_load(&self, dir: &Path) -> Result<DnssecKey> {
        let base = self.write_files(dir)?;
        load_key_pair(&base)
    }

    pub fn write_files(&self, dir: &Path) -> Result<PathBuf> {
        let pem = self
            .material
            .pkcs8_pem
            .as_ref()
            .map(|b64| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
                    .context("decode pkcs8 pem b64")
            })
            .transpose()?;
        let tpm = self
            .material
            .tpm_blob
            .as_ref()
            .map(|b64| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
                    .context("decode tpm blob b64")
            })
            .transpose()?;
        // Rewrite Path: to local basename when we drop a sidecar.
        let mut private_text = self.material.private_text.clone();
        if pem.is_some() && matches!(self.engine, EngineKind::Pkcs8) {
            let pem_name = format!("{}.pem", self.id.bind_base_name());
            private_text = rewrite_path_field(&private_text, &pem_name);
        }
        if tpm.is_some() && matches!(self.engine, EngineKind::Tpm) {
            let tpm_name = format!("{}.tpm", self.id.bind_base_name());
            private_text = rewrite_path_field(&private_text, &tpm_name);
        }
        let base = super::write_pair_bytes(
            dir,
            &self.id.bind_base_name(),
            self.material.key_text.as_bytes(),
            private_text.as_bytes(),
            pem.as_deref(),
        )?;
        if let Some(blob) = tpm {
            let tpm_path = crate::crypto::keyfile::with_suffix_pub(&base, ".tpm");
            super::write_key_file(&tpm_path, &blob, true)?;
        }
        Ok(base)
    }

    pub fn algorithm(&self) -> Result<Algorithm> {
        Algorithm::from_number(self.id.algorithm)
    }
}

fn rewrite_path_field(private_text: &str, pem_name: &str) -> String {
    let mut out = String::new();
    let mut saw_path = false;
    for line in private_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Path:") {
            let _ = rest;
            out.push_str("Path: ");
            out.push_str(pem_name);
            out.push('\n');
            saw_path = true;
        } else if trimmed.to_ascii_lowercase().starts_with("pkcs8file:") {
            out.push_str("Path: ");
            out.push_str(pem_name);
            out.push('\n');
            saw_path = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    let lower = private_text.to_ascii_lowercase();
    if !saw_path && (lower.contains("engine: pkcs8") || lower.contains("engine: tpm")) {
        out.push_str("Path: ");
        out.push_str(pem_name);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_material_debug_redacts_secrets() {
        let material = KeyMaterial {
            key_text: "public".into(),
            private_text: "PrivateKey: SUPERSECRET\n".into(),
            pkcs8_pem: Some("c2VjcmV0".into()),
            tpm_blob: Some("dHBtYmxvYg==".into()),
        };
        let dbg = format!("{material:?}");
        assert!(dbg.contains("public"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("SUPERSECRET"), "{dbg}");
        assert!(!dbg.contains("c2VjcmV0"), "{dbg}");
        assert!(!dbg.contains("dHBtYmxvYg=="), "{dbg}");
    }
}
