//! Atomically update BIND `.private` key timing fields (dnssec-settime analogue).

use crate::crypto::keyfile::{
    format_bind_time, load_key_pair, parse_private_file, with_suffix, DnssecKey,
};
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::Path;
use tempfile::NamedTempFile;

/// Timing fields to write. `None` leaves the existing value; `Some(None)` clears.
#[derive(Clone, Debug, Default)]
pub struct KeyTimingUpdate {
    pub publish: Option<Option<i64>>,
    pub activate: Option<Option<i64>>,
    pub inactive: Option<Option<i64>>,
    pub delete: Option<Option<i64>>,
    /// When `Some(true)`, remove `Spare:` (claim a for-later key).
    pub clear_spare: Option<bool>,
}

impl KeyTimingUpdate {
    pub fn set_publish(mut self, t: i64) -> Self {
        self.publish = Some(Some(t));
        self
    }
    pub fn set_activate(mut self, t: i64) -> Self {
        self.activate = Some(Some(t));
        self
    }
    pub fn set_inactive(mut self, t: i64) -> Self {
        self.inactive = Some(Some(t));
        self
    }
    pub fn set_delete(mut self, t: i64) -> Self {
        self.delete = Some(Some(t));
        self
    }
    pub fn clear_publish(mut self) -> Self {
        self.publish = Some(None);
        self
    }
    pub fn clear_activate(mut self) -> Self {
        self.activate = Some(None);
        self
    }
    pub fn clear_inactive(mut self) -> Self {
        self.inactive = Some(None);
        self
    }
    pub fn clear_delete(mut self) -> Self {
        self.delete = Some(None);
        self
    }
    pub fn clear_spare(mut self) -> Self {
        self.clear_spare = Some(true);
        self
    }
}

fn apply_field(
    map: &mut std::collections::BTreeMap<String, String>,
    name: &str,
    v: Option<i64>,
) -> Result<()> {
    match v {
        Some(t) => {
            map.insert(name.to_owned(), format_bind_time(t)?);
        }
        None => {
            map.remove(name);
        }
    }
    Ok(())
}

/// Apply a timing update to an in-memory [`DnssecKey`] (no disk I/O).
///
/// Used by roll propose/candidate builds so timings can be previewed without
/// rewriting `.private` files. Call [`set_key_timing`] to persist.
pub fn apply_timing_to_key(key: &mut DnssecKey, update: &KeyTimingUpdate) -> Result<()> {
    if let Some(v) = update.publish {
        key.publish = v;
    }
    if let Some(v) = update.activate {
        key.activate = v;
    }
    if let Some(v) = update.inactive {
        key.inactive = v;
    }
    if let Some(v) = update.delete {
        key.delete = v;
    }
    if update.clear_spare == Some(true) {
        key.spare = false;
    }
    key.validate_lifecycle()
        .with_context(|| format!("invalid timing for {}", key.private_file.display()))?;
    Ok(())
}

/// Rewrite Publish/Activate/Inactive/Delete on the key's `.private` file.
///
/// Validates the resulting lifecycle before replacing the file. Staging uses
/// exclusive temp files (mode 0600 on Unix) then rename into place.
pub fn set_key_timing(base: &Path, update: &KeyTimingUpdate) -> Result<DnssecKey> {
    let key = load_key_pair(base)?;
    let priv_path = key.private_file.clone();
    let txt = std::fs::read_to_string(&priv_path)
        .with_context(|| format!("reading {}", priv_path.display()))?;
    let mut fields = parse_private_file(&txt)?;

    if let Some(v) = update.publish {
        apply_field(&mut fields, "Publish", v)?;
    }
    if let Some(v) = update.activate {
        apply_field(&mut fields, "Activate", v)?;
    }
    if let Some(v) = update.inactive {
        apply_field(&mut fields, "Inactive", v)?;
    }
    if let Some(v) = update.delete {
        apply_field(&mut fields, "Delete", v)?;
    }
    if update.clear_spare == Some(true) {
        fields.remove("Spare");
    } else if update.publish.is_some() || update.activate.is_some() {
        // Claiming a spare into the live timeline: drop Spare: when publish/activate land.
        if fields.contains_key("Spare") {
            fields.remove("Spare");
        }
    }

    // Rebuild body: keep Private-key-format and Algorithm first, then other
    // material fields, then timing in BIND order.
    let fmt = fields
        .remove("Private-key-format")
        .unwrap_or_else(|| "v1.3".into());
    let alg = fields
        .remove("Algorithm")
        .context("private key missing Algorithm")?;

    let timing_names = [
        "Created", "Publish", "Activate", "Inactive", "Delete", "Revoke",
    ];
    let mut timing = Vec::new();
    for name in timing_names {
        if let Some(v) = fields.remove(name) {
            timing.push((name.to_owned(), v));
        }
    }
    // Remaining crypto material fields (Modulus, PrivateKey, …).
    let material: Vec<_> = fields.into_iter().collect();

    let mut body = format!("Private-key-format: {fmt}\nAlgorithm: {alg}\n");
    for (k, v) in &material {
        body.push_str(&format!("{k}: {v}\n"));
    }
    for (k, v) in &timing {
        body.push_str(&format!("{k}: {v}\n"));
    }

    let timing_of = |name: &str| {
        timing
            .iter()
            .find(|(k, _)| *k == name)
            .and_then(|(_, v)| crate::crypto::keyfile::parse_bind_time(v))
    };
    let spare = if update.clear_spare == Some(true)
        || ((update.publish.is_some() || update.activate.is_some()) && key.spare)
    {
        false
    } else {
        key.spare
    };
    let check = DnssecKey {
        algorithm: key.algorithm,
        flags: key.flags,
        protocol: key.protocol,
        key_tag: key.key_tag,
        name: key.name.clone(),
        public_key: key.public_key.clone(),
        ttl: key.ttl,
        signer: key.signer.clone(),
        publish: timing_of("Publish"),
        activate: timing_of("Activate"),
        inactive: timing_of("Inactive"),
        delete: timing_of("Delete"),
        created: key.created,
        spare,
        key_file: key.key_file.clone(),
        private_file: priv_path.clone(),
    };
    check
        .validate_lifecycle()
        .with_context(|| format!("invalid timing for {}", priv_path.display()))?;

    let dir = priv_path.parent().context("private path has no parent")?;
    let mut tmp =
        NamedTempFile::new_in(dir).with_context(|| format!("staging {}", priv_path.display()))?;
    tmp.write_all(body.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&priv_path)
        .with_context(|| format!("replacing {}", priv_path.display()))?;

    load_key_pair(base)
}

/// Set the RFC 5011 REVOKE bit (flags |= 0x80) on the `.key` file and rewrite
/// the key tag comment. Reloading afterwards yields a new key tag.
pub fn revoke_key(base: &Path) -> Result<DnssecKey> {
    let key = load_key_pair(base)?;
    if key.flags & 0x80 != 0 {
        bail!("key already has REVOKE bit set");
    }
    let new_flags = key.flags | 0x80;
    let key_path = with_suffix(base, ".key");
    let txt = std::fs::read_to_string(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?;
    let mut out = String::new();
    for line in txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            // Update keyid comment if present.
            if trimmed.contains("keyid") {
                let new_tag = crate::crypto::keyfile::compute_key_tag(
                    new_flags,
                    key.protocol,
                    key.algorithm.number(),
                    &key.public_key,
                );
                out.push_str(&format!(
                    "; This is a revoked key, keyid {new_tag}, for {}\n",
                    key.name
                ));
            } else {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        // Rewrite DNSKEY flags field.
        let parts: Vec<&str> = trimmed
            .split(';')
            .next()
            .expect("split always yields at least one item")
            .split_whitespace()
            .collect();
        let mut i = 0;
        if parts.len() < 6 {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let name = parts[i];
        i += 1;
        let mut ttl_tok = None;
        if parts[i].parse::<u32>().is_ok() {
            ttl_tok = Some(parts[i]);
            i += 1;
        }
        let class = if parts[i].eq_ignore_ascii_case("IN") {
            i += 1;
            "IN"
        } else {
            "IN"
        };
        if !parts[i].eq_ignore_ascii_case("DNSKEY") {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        i += 1;
        let protocol = parts[i + 1];
        let alg = parts[i + 2];
        let b64 = parts[i + 3..].join(" ");
        if let Some(ttl) = ttl_tok {
            out.push_str(&format!(
                "{name} {ttl} {class} DNSKEY {new_flags} {protocol} {alg} {b64}\n"
            ));
        } else {
            out.push_str(&format!(
                "{name} {class} DNSKEY {new_flags} {protocol} {alg} {b64}\n"
            ));
        }
    }
    let dir = key_path.parent().context("key path has no parent")?;
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(out.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(&key_path)
        .with_context(|| format!("replacing {}", key_path.display()))?;
    load_key_pair(base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keygen::generate_key;
    use crate::crypto::Algorithm;
    use tempfile::tempdir;

    #[test]
    fn revoke_round_trip() {
        let dir = tempdir().unwrap();
        let base = generate_key("example.com.", Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        let before = load_key_pair(&base).unwrap();
        assert_eq!(before.flags, 257);
        let after = revoke_key(&base).unwrap();
        assert_eq!(after.flags, 385);
        assert_ne!(after.key_tag, before.key_tag);
        // Directory still loads (revoked + any other keys).
        let keys = crate::crypto::keyfile::load_keys_from_dir(dir.path(), "example.com.").unwrap();
        assert!(keys.iter().any(|k| k.flags == 385));
    }

    #[test]
    fn settime_round_trip() {
        let dir = tempdir().unwrap();
        let base = generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        let t0 = 1_700_000_000_i64;
        let updated = set_key_timing(
            &base,
            &KeyTimingUpdate::default()
                .set_publish(t0)
                .set_activate(t0 + 3600)
                .set_inactive(t0 + 86400)
                .set_delete(t0 + 90000),
        )
        .unwrap();
        assert_eq!(updated.publish, Some(t0));
        assert_eq!(updated.activate, Some(t0 + 3600));
        assert_eq!(updated.inactive, Some(t0 + 86400));
        assert_eq!(updated.delete, Some(t0 + 90000));
    }

    #[test]
    fn settime_preserves_engine_like_fields() {
        // set_key_timing rebuilds from remaining non-timing fields; Engine/Server/Label
        // (and any other pointer fields) must survive. Use a software key with those
        // lines injected so we do not need a live HSM to load the signer.
        let dir = tempdir().unwrap();
        let base = generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        let priv_path = with_suffix(&base, ".private");
        let mut txt = std::fs::read_to_string(&priv_path).unwrap();
        // Insert after Algorithm line (before material) — same shape as Engine privates.
        let insert = "Server: softhsm\nLabel: keep-me\nObject: obj-1\nPrivateId: pid-1\n";
        if let Some(idx) = txt.find("Algorithm:") {
            let eol = txt[idx..].find('\n').map(|i| idx + i + 1).unwrap();
            txt.insert_str(eol, insert);
        } else {
            panic!("missing Algorithm");
        }
        std::fs::write(&priv_path, &txt).unwrap();
        let t0 = 1_700_000_000_i64;
        set_key_timing(&base, &KeyTimingUpdate::default().set_publish(t0)).unwrap();
        let after = std::fs::read_to_string(&priv_path).unwrap();
        assert!(after.contains("Server: softhsm"), "{after}");
        assert!(after.contains("Label: keep-me"), "{after}");
        assert!(after.contains("Object: obj-1"), "{after}");
        assert!(after.contains("PrivateId: pid-1"), "{after}");
        assert!(after.contains("Publish:"), "{after}");
    }

    #[test]
    fn settime_preserves_pkcs8_engine_path() {
        use crate::crypto::keygen::{generate_key_format, KeyFormat};
        let dir = tempdir().unwrap();
        let base = generate_key_format(
            "example.com.",
            Algorithm::Ed25519,
            false,
            0,
            dir.path(),
            KeyFormat::Pkcs8,
            false,
        )
        .unwrap();
        let priv_path = with_suffix(&base, ".private");
        let before = std::fs::read_to_string(&priv_path).unwrap();
        assert!(before.contains("Engine: pkcs8"), "{before}");
        assert!(before.contains("Path:"), "{before}");
        let t0 = 1_700_000_000_i64;
        set_key_timing(&base, &KeyTimingUpdate::default().set_publish(t0)).unwrap();
        let after = std::fs::read_to_string(&priv_path).unwrap();
        assert!(after.contains("Engine: pkcs8"), "{after}");
        assert!(after.contains("Path:"), "{after}");
        // Still loadable after settime.
        let key = load_key_pair(&base).unwrap();
        assert_eq!(key.publish, Some(t0));
        key.signer.sign(b"settime-pkcs8").unwrap();
    }

    #[test]
    fn settime_rejects_inverted_lifecycle() {
        let dir = tempdir().unwrap();
        let base = generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        let err = set_key_timing(
            &base,
            &KeyTimingUpdate::default().set_publish(100).set_activate(50),
        );
        assert!(err.is_err());
    }
}
