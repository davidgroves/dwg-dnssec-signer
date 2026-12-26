//! Create BIND `.key` / Engine `.private` pairs for HSM-backed keys.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keyfile::{compute_key_tag, parse_private_file, with_suffix};
use anyhow::{bail, Context, Result};
use base64::Engine;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use time::OffsetDateTime;

/// Engine metadata written into a BIND `.private` (no secret material).
#[derive(Debug, Clone)]
pub struct EngineFields {
    pub engine: String,
    pub server: Option<String>,
    pub label: Option<String>,
    pub id_hex: Option<String>,
    pub private_id: Option<String>,
    pub public_id: Option<String>,
    pub module: Option<String>,
    pub token_label: Option<String>,
    pub slot: Option<u64>,
    /// Sidecar path (`Path:`) for `Engine: tpm` wrapped blobs.
    pub path: Option<String>,
}

impl EngineFields {
    pub fn from_private_map(fields: &BTreeMap<String, String>) -> Option<Self> {
        let engine = fields.get("Engine")?.to_ascii_lowercase();
        if engine != "pkcs11" && engine != "kmip" && engine != "tpm" {
            return None;
        }
        Some(Self {
            engine,
            server: fields.get("Server").cloned(),
            label: fields.get("Label").cloned(),
            id_hex: fields.get("Id").cloned(),
            private_id: fields.get("PrivateId").cloned(),
            public_id: fields.get("PublicId").cloned(),
            module: fields.get("Module").cloned(),
            token_label: fields.get("TokenLabel").cloned(),
            slot: fields.get("Slot").and_then(|s| s.parse().ok()),
            path: fields.get("Path").cloned(),
        })
    }

    pub fn read_from_base(base: &Path) -> Result<Option<Self>> {
        let priv_path = with_suffix(base, ".private");
        let txt = std::fs::read_to_string(&priv_path)
            .with_context(|| format!("reading {}", priv_path.display()))?;
        let fields = parse_private_file(&txt)?;
        Ok(Self::from_private_map(&fields))
    }
}

/// Write public DNSKEY + Engine private pointer files; returns key base path.
pub fn write_engine_key_pair(
    out_dir: &Path,
    zone: &str,
    alg: Algorithm,
    flags: u16,
    public_key: &[u8],
    engine: &EngineFields,
) -> Result<PathBuf> {
    write_engine_key_pair_spare(out_dir, zone, alg, flags, public_key, engine, false)
}

/// Like [`write_engine_key_pair`], optionally marking the key as a spare.
pub fn write_engine_key_pair_spare(
    out_dir: &Path,
    zone: &str,
    alg: Algorithm,
    flags: u16,
    public_key: &[u8],
    engine: &EngineFields,
    spare: bool,
) -> Result<PathBuf> {
    if zone.contains(std::path::is_separator) || zone.contains(char::is_whitespace) {
        bail!("invalid zone for key file name");
    }
    crate::name::wire::to_wire_name(zone)?;
    let mut name = zone.to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    let key_tag = compute_key_tag(flags, 3, alg.number(), public_key);
    if crate::crypto::keygen::local_keytag_taken(out_dir, &name, key_tag)? {
        bail!(
            "local keytag collision {key_tag}: already held in {}",
            out_dir.display()
        );
    }
    let label = name.trim_end_matches('.');
    let base_name = format!("K{label}+{:03}+{key_tag:05}", alg.number());
    let base = out_dir.join(&base_name);
    if with_suffix(&base, ".key").exists() || with_suffix(&base, ".private").exists() {
        bail!("local keytag collision {key_tag}: {}", base.display());
    }

    let now = OffsetDateTime::now_utc();
    let ts = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let b64pub = base64::engine::general_purpose::STANDARD.encode(public_key);
    let sep = flags & 0x0001 != 0;
    let key_body = format!(
        "; This is a {} key, keyid {key_tag}, for {name}\n\
         ; Created: {ts}\n\
         {name} IN DNSKEY {flags} 3 {} {b64pub}\n",
        if sep { "key-signing" } else { "zone-signing" },
        alg.number()
    );

    let mut priv_body = format!(
        "Private-key-format: v1.3\n\
         Algorithm: {} ({})\n\
         Engine: {}\n",
        alg.number(),
        alg.mnemonic(),
        engine.engine
    );
    if let Some(s) = &engine.server {
        priv_body.push_str(&format!("Server: {s}\n"));
    }
    if let Some(s) = &engine.module {
        priv_body.push_str(&format!("Module: {s}\n"));
    }
    if let Some(s) = &engine.token_label {
        priv_body.push_str(&format!("TokenLabel: {s}\n"));
    }
    if let Some(s) = engine.slot {
        priv_body.push_str(&format!("Slot: {s}\n"));
    }
    if let Some(s) = &engine.label {
        priv_body.push_str(&format!("Label: {s}\n"));
    }
    if let Some(s) = &engine.id_hex {
        priv_body.push_str(&format!("Id: {s}\n"));
    }
    if let Some(s) = &engine.private_id {
        priv_body.push_str(&format!("PrivateId: {s}\n"));
    }
    if let Some(s) = &engine.public_id {
        priv_body.push_str(&format!("PublicId: {s}\n"));
    }
    if let Some(s) = &engine.path {
        priv_body.push_str(&format!("Path: {s}\n"));
    }
    if spare {
        priv_body.push_str(&format!("Created: {ts}\nSpare: yes\n"));
    } else {
        priv_body.push_str(&format!("Created: {ts}\nPublish: {ts}\nActivate: {ts}\n"));
    }

    write_pair(&base, key_body.as_bytes(), priv_body.as_bytes())?;
    Ok(base)
}

fn write_pair(base: &Path, public: &[u8], private: &[u8]) -> Result<()> {
    let dir = base.parent().context("key base has no parent")?;
    let key_path = with_suffix(base, ".key");
    let priv_path = with_suffix(base, ".private");
    let stage = |bytes: &[u8]| -> Result<NamedTempFile> {
        let mut file = NamedTempFile::new_in(dir)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        Ok(file)
    };
    let secret = stage(private).with_context(|| format!("writing {}", priv_path.display()))?;
    let publ = stage(public).with_context(|| format!("writing {}", key_path.display()))?;
    if key_path.exists() || priv_path.exists() {
        bail!("refusing to overwrite existing key {}", base.display());
    }
    publ.persist(&key_path)
        .map_err(|e| e.error)
        .with_context(|| format!("publishing {}", key_path.display()))?;
    secret
        .persist(&priv_path)
        .map_err(|e| e.error)
        .with_context(|| format!("publishing {}", priv_path.display()))?;
    Ok(())
}

/// Append or replace `Path:` on an existing Engine `.private` file.
pub fn set_private_path(base: &Path, path_field: &str) -> Result<()> {
    let priv_path = with_suffix(base, ".private");
    let txt = std::fs::read_to_string(&priv_path)
        .with_context(|| format!("reading {}", priv_path.display()))?;
    let mut out = String::new();
    let mut saw = false;
    for line in txt.lines() {
        if line.trim().starts_with("Path:") {
            out.push_str("Path: ");
            out.push_str(path_field);
            out.push('\n');
            saw = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !saw {
        // Keep Path with the Engine pointers, before Created/Publish timing.
        if let Some(idx) = out.find("Created:") {
            out.insert_str(idx, &format!("Path: {path_field}\n"));
        } else {
            out.push_str(&format!("Path: {path_field}\n"));
        }
    }
    std::fs::write(&priv_path, out).with_context(|| format!("writing {}", priv_path.display()))?;
    Ok(())
}

/// Unique SoftHSM/KMIP object label for a successor key.
pub fn successor_label(zone: &str, alg: Algorithm, sep: bool) -> String {
    use std::hash::{Hash, Hasher};
    let z = zone.trim_end_matches('.').replace('.', "-");
    let role = if sep { "ksk" } else { "zsk" };
    let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
    // SoftHSM allows duplicate CKA_LABELs; find-by-label then becomes ambiguous.
    let mut h = std::collections::hash_map::DefaultHasher::new();
    nanos.hash(&mut h);
    std::thread::current().id().hash(&mut h);
    let salt = h.finish() as u32;
    format!("dwg-{z}-{}-{role}-{nanos:x}-{salt:08x}", alg.number())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn engine_fields_accept_tpm_path() {
        let mut fields = BTreeMap::new();
        fields.insert("Engine".into(), "tpm".into());
        fields.insert("Server".into(), "local".into());
        fields.insert("Label".into(), "dwg-example.com-013-zsk".into());
        fields.insert("Path".into(), "Kexample.com.+013+12345.tpm".into());
        let parsed = EngineFields::from_private_map(&fields).expect("tpm engine");
        assert_eq!(parsed.engine, "tpm");
        assert_eq!(parsed.server.as_deref(), Some("local"));
        assert_eq!(parsed.path.as_deref(), Some("Kexample.com.+013+12345.tpm"));
    }
}
