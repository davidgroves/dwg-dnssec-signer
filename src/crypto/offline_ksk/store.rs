//! Online SKR store and public stub export.

use super::skr::{parse_skr, Skr};
use crate::crypto::keyfile::{load_key_pair, with_suffix, DnssecKey};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

pub const SKR_STORE_FILE: &str = ".dwg-skr.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SkrStore {
    /// Most recently imported SKR (presentation text).
    #[serde(default)]
    pub skr_text: String,
    pub skr_id: String,
    pub imported_at: i64,
    #[serde(default)]
    pub previous_hash: String,
}

pub fn skr_store_path(key_dir: &Path) -> PathBuf {
    key_dir.join(SKR_STORE_FILE)
}

pub fn load_skr_store(key_dir: &Path) -> Result<Option<SkrStore>> {
    let path = skr_store_path(key_dir);
    if !path.exists() {
        return Ok(None);
    }
    let txt = std::fs::read_to_string(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    let store: SkrStore =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(store))
}

pub fn save_skr_store(key_dir: &Path, store: &SkrStore) -> Result<()> {
    let path = skr_store_path(key_dir);
    let txt = serde_json::to_string_pretty(store)?;
    std::fs::write(&path, txt).with_context(|| format!("writing {}", path.display()))
}

impl SkrStore {
    pub fn skr(&self) -> Result<Skr> {
        parse_skr(&self.skr_text)
    }

    pub fn from_skr(skr: &Skr, previous_hash: &str) -> Result<Self> {
        Ok(Self {
            skr_text: skr.to_text()?,
            skr_id: skr.id.clone(),
            imported_at: OffsetDateTime::now_utc().unix_timestamp(),
            previous_hash: previous_hash.to_string(),
        })
    }
}

/// Write a public `.key` + secret-free `Engine: offline` `.private` stub for
/// use on the online host. Source must be a real KSK (not already offline).
pub fn export_public_stub(source_base: &Path, out_dir: &Path) -> Result<PathBuf> {
    let key = load_key_pair(source_base)?;
    ensure!(
        key.signer.is_sep(),
        "export-public requires a SEP (KSK) key; {} is a ZSK",
        source_base.display()
    );
    ensure!(
        !key.signer.is_offline(),
        "source key is already Engine: offline"
    );
    std::fs::create_dir_all(out_dir)
        .with_context(|| format!("creating {}", out_dir.display()))?;

    let label = key.name.trim_end_matches('.');
    let base_name = format!(
        "K{label}+{:03}+{:05}",
        key.algorithm.number(),
        key.key_tag
    );
    let base = out_dir.join(&base_name);
    let key_path = with_suffix(&base, ".key");
    let priv_path = with_suffix(&base, ".private");
    if key_path.exists() || priv_path.exists() {
        bail!(
            "refusing to overwrite existing stub {}",
            base.display()
        );
    }

    let key_txt = std::fs::read_to_string(with_suffix(source_base, ".key"))
        .with_context(|| format!("reading source .key"))?;
    std::fs::write(&key_path, key_txt)
        .with_context(|| format!("writing {}", key_path.display()))?;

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
    let publish = format_opt_time(key.publish);
    let activate = format_opt_time(key.activate);
    let mut priv_body = format!(
        "Private-key-format: v1.3\n\
         Algorithm: {} ({})\n\
         Engine: offline\n\
         Created: {ts}\n",
        key.algorithm.number(),
        key.algorithm.mnemonic()
    );
    if let Some(p) = publish {
        priv_body.push_str(&format!("Publish: {p}\n"));
    }
    if let Some(a) = activate {
        priv_body.push_str(&format!("Activate: {a}\n"));
    }
    if let Some(i) = format_opt_time(key.inactive) {
        priv_body.push_str(&format!("Inactive: {i}\n"));
    }
    if let Some(d) = format_opt_time(key.delete) {
        priv_body.push_str(&format!("Delete: {d}\n"));
    }
    std::fs::write(&priv_path, priv_body)
        .with_context(|| format!("writing {}", priv_path.display()))?;
    Ok(base)
}

fn format_opt_time(t: Option<i64>) -> Option<String> {
    let t = t?;
    let dt = OffsetDateTime::from_unix_timestamp(t).ok()?;
    Some(format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// Coverage remaining (seconds) until the last matching bundle expires, or 0.
pub fn coverage_remaining(skr: &Skr, now: i64) -> i64 {
    skr.bundles
        .iter()
        .filter(|b| b.inception <= now && b.expiration > now)
        .map(|b| b.expiration - now)
        .max()
        .unwrap_or(0)
}

/// Convenience: load offline stubs from a key dir (public keys only semantics).
pub fn offline_keys_in_ring(keys: &[DnssecKey]) -> Vec<&DnssecKey> {
    keys.iter().filter(|k| k.signer.is_offline()).collect()
}
