//! Encrypted multi-zone key registry (`keys.redb`).

use super::aead_util::{aead_open, aead_seal, random_dek, DEK_LEN};
use super::record::{KeyRecord, KeyStoreId};
use super::traits::{KeyBackend, KeyStore};
use super::wrap::{b64decode, b64encode};
use crate::crypto::keyfile::DnssecKey;
use crate::crypto::settime::{apply_timing_to_key, KeyTimingUpdate};
use anyhow::{bail, Context, Result};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const T_META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const T_KEYS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("keys");
const T_SECRET: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("secrets");

const META_SCHEMA: &str = "schema_version";
const META_WRAPPED_DEK: &str = "wrapped_dek";
const SCHEMA_VERSION: u32 = 1;
const AAD_SECRET: &[u8] = b"dwg-keys-redb/secret/v1";
const AAD_DEK: &[u8] = b"dwg-keys-redb/dek/v1";

#[derive(Clone)]
pub enum KekSource {
    /// Raw 32-byte KEK file (or base64 text).
    File(PathBuf),
    /// Derive KEK from passphrase (stored wrapped DEK uses this).
    Passphrase(String),
    /// Generate a new DEK and write KEK file beside the DB on first open.
    EphemeralGenerate,
    /// Seal the KEK to a TPM. The blob is unusable without that chip.
    Tpm {
        blob: PathBuf,
        server: Option<String>,
    },
}

impl fmt::Debug for KekSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(path) => f.debug_tuple("File").field(path).finish(),
            Self::Passphrase(_) => f.write_str("Passphrase(<redacted>)"),
            Self::EphemeralGenerate => f.write_str("EphemeralGenerate"),
            Self::Tpm { blob, server } => f
                .debug_struct("Tpm")
                .field("blob", blob)
                .field("server", server)
                .finish(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DbKeyStoreOpts {
    pub kek: KekSource,
    pub create: bool,
}

/// Public metadata stored plaintext for inventory without unlock... actually we still need DEK
/// to read secrets; public fields live in `keys` table unencrypted.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredKeyMeta {
    record: KeyRecord,
}

pub struct DbKeyStore {
    path: PathBuf,
    db: Mutex<Database>,
    dek: Zeroizing<[u8; DEK_LEN]>,
    scratch: PathBuf,
}

impl DbKeyStore {
    pub fn open(path: impl Into<PathBuf>, opts: DbKeyStoreOpts) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let db_existed = path.exists();
        let db = if db_existed {
            Database::open(&path).with_context(|| format!("open {}", path.display()))?
        } else if opts.create {
            Database::create(&path).with_context(|| format!("create {}", path.display()))?
        } else {
            bail!("keys database {} does not exist", path.display());
        };

        let kek = load_or_create_kek(&path, &opts.kek, db_existed)?;
        let dek = {
            let txn = db.begin_write().context("keys.redb init txn")?;
            let existing: Option<Vec<u8>> = {
                let meta = txn.open_table(T_META)?;
                // Bind before drop(meta): AccessGuard must not outlive the table.
                let copied = {
                    let guard = meta.get(META_WRAPPED_DEK).context("read wrapped DEK")?;
                    let out = guard.map(|v| v.value().to_vec());
                    out
                };
                drop(meta);
                copied
            };
            let dek = if let Some(sealed) = existing {
                let opened = aead_open(kek.as_slice(), AAD_DEK, &sealed)
                    .context("unwrap database DEK (wrong KEK?)")?;
                if opened.len() != DEK_LEN {
                    bail!("invalid unwrapped DEK length");
                }
                let mut d = [0u8; DEK_LEN];
                d.copy_from_slice(&opened);
                Zeroizing::new(d)
            } else {
                let d = Zeroizing::new(random_dek()?);
                let sealed = aead_seal(kek.as_slice(), AAD_DEK, d.as_slice())?;
                {
                    let mut meta = txn.open_table(T_META)?;
                    let ver = SCHEMA_VERSION.to_le_bytes();
                    meta.insert(META_SCHEMA, ver.as_slice())?;
                    meta.insert(META_WRAPPED_DEK, sealed.as_slice())?;
                }
                d
            };
            {
                let mut meta = txn.open_table(T_META)?;
                let ver = SCHEMA_VERSION.to_le_bytes();
                meta.insert(META_SCHEMA, ver.as_slice())?;
                let _ = txn.open_table(T_KEYS)?;
                let _ = txn.open_table(T_SECRET)?;
            }
            txn.commit()?;
            dek
        };

        let scratch = path.with_extension("scratch");
        std::fs::create_dir_all(&scratch)
            .with_context(|| format!("create scratch {}", scratch.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("chmod 0700 {}", scratch.display()))?;
        }

        Ok(Self {
            path,
            db: Mutex::new(db),
            dek,
            scratch,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn put_inner(&self, record: &KeyRecord) -> Result<()> {
        let key = record.id.encode_key();
        // Public inventory: store record with secrets stripped from material for the
        // keys table? Keep full record in keys but encrypt private_text+pem in secrets.
        let mut public_rec = record.clone();
        let secret_payload = if record.has_software_secret || record.material.tpm_blob.is_some() {
            let secret = SecretBlobRef {
                private_text: &record.material.private_text,
                pkcs8_pem: record.material.pkcs8_pem.as_deref(),
                tpm_blob: record.material.tpm_blob.as_deref(),
            };
            let json = Zeroizing::new(serde_json::to_vec(&secret)?);
            let sealed = aead_seal(self.dek.as_slice(), AAD_SECRET, json.as_slice())?;
            // Redact from public row.
            public_rec.material.private_text = redact_private_stub(&record.material.private_text);
            public_rec.material.pkcs8_pem = None;
            public_rec.material.tpm_blob = None;
            Some(sealed)
        } else {
            None
        };

        let meta = StoredKeyMeta { record: public_rec };
        let meta_bytes = serde_json::to_vec(&meta)?;

        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_write().context("keys put txn")?;
        {
            let mut keys = txn.open_table(T_KEYS)?;
            keys.insert(key.as_str(), meta_bytes.as_slice())?;
            let mut secrets = txn.open_table(T_SECRET)?;
            if let Some(sealed) = secret_payload {
                secrets.insert(key.as_str(), sealed.as_slice())?;
            } else {
                let _ = secrets.remove(key.as_str())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    fn load_record(&self, id: &KeyStoreId) -> Result<Option<KeyRecord>> {
        let key = id.encode_key();
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_read().context("keys get txn")?;
        let keys = txn.open_table(T_KEYS)?;
        let Some(v) = keys.get(key.as_str())? else {
            return Ok(None);
        };
        let meta: StoredKeyMeta = serde_json::from_slice(v.value()).context("decode key meta")?;
        let mut record = meta.record;
        let secrets = txn.open_table(T_SECRET)?;
        if let Some(sv) = secrets.get(key.as_str())? {
            let plain = aead_open(self.dek.as_slice(), AAD_SECRET, sv.value())?;
            let mut secret: SecretBlob = serde_json::from_slice(&plain).context("decode secret")?;
            record.material.private_text = std::mem::take(&mut secret.private_text);
            record.material.pkcs8_pem = secret.pkcs8_pem.take();
            record.material.tpm_blob = secret.tpm_blob.take();
            if matches!(
                record.engine,
                crate::crypto::store::record::EngineKind::Disk
                    | crate::crypto::store::record::EngineKind::Pkcs8
            ) {
                record.has_software_secret = true;
            }
        }
        Ok(Some(record))
    }

    fn materialize(&self, record: &KeyRecord) -> Result<DnssecKey> {
        let zone_scratch = self.scratch.join(record.id.zone.trim_end_matches('.'));
        std::fs::create_dir_all(&zone_scratch)?;
        record.materialize_and_load(&zone_scratch)
    }
}

#[derive(Serialize)]
struct SecretBlobRef<'a> {
    private_text: &'a str,
    pkcs8_pem: Option<&'a str>,
    tpm_blob: Option<&'a str>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct SecretBlob {
    private_text: String,
    pkcs8_pem: Option<String>,
    #[serde(default)]
    tpm_blob: Option<String>,
}

fn redact_private_stub(private_text: &str) -> String {
    // Keep Algorithm / Engine / timing / Path stub lines; drop known secret field names.
    const DROP: &[&str] = &[
        "PrivateKey",
        "PublicKey",
        "PrivateExponent",
        "Prime1",
        "Prime2",
        "Exponent1",
        "Exponent2",
        "Coefficient",
        "Modulus",
        "PublicExponent",
    ];
    let mut out = String::new();
    for line in private_text.lines() {
        let trimmed = line.trim();
        if let Some((k, _)) = trimmed.split_once(':') {
            let k = k.trim();
            if DROP.iter().any(|d| d.eq_ignore_ascii_case(k)) {
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn load_or_create_kek(
    db_path: &Path,
    src: &KekSource,
    db_existed: bool,
) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    match src {
        KekSource::File(p) => read_kek_file(p),
        KekSource::Passphrase(pass) => {
            // Deterministic KEK from passphrase + DB path salt.
            let salt = db_path.display().to_string();
            derive_kek_from_passphrase(pass, salt.as_bytes())
        }
        KekSource::EphemeralGenerate => {
            let kek_path = db_path.with_extension("kek");
            if kek_path.exists() {
                return read_kek_file(&kek_path);
            }
            let kek = Zeroizing::new(random_dek()?);
            std::fs::write(&kek_path, b64encode(kek.as_slice()))
                .with_context(|| format!("writing {}", kek_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&kek_path, std::fs::Permissions::from_mode(0o600));
            }
            Ok(kek)
        }
        KekSource::Tpm { blob, server } => {
            load_or_create_tpm_kek(db_path, blob, server.as_deref(), db_existed)
        }
    }
}

fn load_or_create_tpm_kek(
    db_path: &Path,
    blob: &Path,
    server: Option<&str>,
    db_existed: bool,
) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    #[cfg(not(feature = "tpm"))]
    {
        let _ = (db_path, blob, server, db_existed);
        bail!("TPM-sealed KEK requires building with --features tpm (Linux only)");
    }
    #[cfg(feature = "tpm")]
    {
        let pool = tpm_pool_for_kek(server)?;
        if blob.exists() {
            let sealed = std::fs::read(blob)
                .with_context(|| format!("reading TPM-sealed KEK {}", blob.display()))?;
            let opened = Zeroizing::new(pool.unseal_bytes(&sealed).with_context(|| {
                format!(
                    "unsealing KEK {} on TPM {} (wrong chip or blob?)",
                    blob.display(),
                    pool.id
                )
            })?);
            if opened.len() != DEK_LEN {
                bail!("TPM-unsealed KEK must be {DEK_LEN} bytes");
            }
            let mut out = [0u8; DEK_LEN];
            out.copy_from_slice(&opened);
            return Ok(Zeroizing::new(out));
        }
        if db_existed {
            bail!(
                "TPM-sealed KEK blob {} is missing for existing database {}",
                blob.display(),
                db_path.display()
            );
        }
        if let Some(parent) = blob.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let kek = Zeroizing::new(random_dek()?);
        let sealed = pool
            .seal_bytes(kek.as_slice())
            .with_context(|| format!("sealing KEK to TPM {}", pool.id))?;
        std::fs::write(blob, sealed)
            .with_context(|| format!("writing TPM-sealed KEK {}", blob.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(blob, std::fs::Permissions::from_mode(0o600));
        }
        Ok(kek)
    }
}

#[cfg(feature = "tpm")]
fn tpm_pool_for_kek(server: Option<&str>) -> Result<std::sync::Arc<crate::crypto::hsm::TpmPool>> {
    let reg = crate::crypto::hsm::global_hsm()
        .context("TPM-sealed KEK requires [[hsm.tpm]] / --hsm-config")?;
    if let Some(id) = server.map(str::trim).filter(|s| !s.is_empty()) {
        return reg
            .tpm
            .get(id)
            .cloned()
            .with_context(|| format!("unknown TPM server id {id}"));
    }
    if reg.tpm.len() == 1 {
        return Ok(reg.tpm.values().next().expect("one TPM").clone());
    }
    bail!("TPM-sealed KEK needs --kek-tpm-server / kek_tpm_server when more than one [[hsm.tpm]] is configured");
}

fn read_kek_file(path: &Path) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    let raw = Zeroizing::new(
        std::fs::read(path).with_context(|| format!("reading KEK {}", path.display()))?,
    );
    let bytes = if raw.len() == DEK_LEN {
        raw
    } else {
        Zeroizing::new(b64decode(&String::from_utf8_lossy(&raw))?)
    };
    if bytes.len() != DEK_LEN {
        bail!("KEK must be {DEK_LEN} bytes");
    }
    let mut out = [0u8; DEK_LEN];
    out.copy_from_slice(&bytes);
    Ok(Zeroizing::new(out))
}

fn derive_kek_from_passphrase(pass: &str, salt: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    use aws_lc_rs::pbkdf2;
    use std::num::NonZeroU32;
    let iters = NonZeroU32::new(210_000).expect("PBKDF2 iteration count is non-zero");
    let mut out = [0u8; DEK_LEN];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        pass.as_bytes(),
        &mut out,
    );
    Ok(Zeroizing::new(out))
}

impl KeyStore for DbKeyStore {
    fn backend(&self) -> KeyBackend {
        KeyBackend::Database
    }

    fn key_dir(&self) -> Option<PathBuf> {
        None
    }

    fn list(&self, zone: &str) -> Result<Vec<DnssecKey>> {
        let mut zone = zone.to_ascii_lowercase();
        if !zone.ends_with('.') {
            zone.push('.');
        }
        let records = {
            let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
            let txn = db.begin_read()?;
            let keys = txn.open_table(T_KEYS)?;
            let mut ids = Vec::new();
            for entry in keys.iter()? {
                let (k, _) = entry?;
                let key = k.value();
                if let Some(z) = key.split('|').next() {
                    if z.eq_ignore_ascii_case(&zone) {
                        ids.push(key.to_owned());
                    }
                }
            }
            ids
        };
        let mut out = Vec::new();
        for enc in records {
            let parts: Vec<_> = enc.split('|').collect();
            if parts.len() != 3 {
                continue;
            }
            let alg: u8 = parts[1].parse()?;
            let tag: u16 = parts[2].parse()?;
            let id = KeyStoreId::new(parts[0], alg, tag);
            if let Some(rec) = self.load_record(&id)? {
                out.push(self.materialize(&rec)?);
            }
        }
        Ok(out)
    }

    fn get(&self, id: &KeyStoreId) -> Result<Option<DnssecKey>> {
        match self.load_record(id)? {
            Some(rec) => Ok(Some(self.materialize(&rec)?)),
            None => Ok(None),
        }
    }

    fn put_record(&self, record: &KeyRecord) -> Result<()> {
        // Deny zone-wide keytag clashes (any algorithm), same as peer/local gate.
        if let Some(existing) = self.find_id_by_key_tag(&record.id.zone, record.id.key_tag)? {
            if existing != record.id {
                bail!(
                    "local keytag collision {}: already held by {} (keytags must be unique per zone)",
                    record.id.key_tag,
                    existing.encode_key()
                );
            }
        }
        self.put_inner(record)
    }

    fn delete(&self, id: &KeyStoreId) -> Result<()> {
        let key = id.encode_key();
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_write()?;
        {
            let mut keys = txn.open_table(T_KEYS)?;
            let _ = keys.remove(key.as_str())?;
            let mut secrets = txn.open_table(T_SECRET)?;
            let _ = secrets.remove(key.as_str())?;
        }
        txn.commit()?;
        // Best-effort scratch cleanup.
        let base = self
            .scratch
            .join(id.zone.trim_end_matches('.'))
            .join(id.bind_base_name());
        let _ = crate::crypto::keyfile::purge_key_files(&base);
        Ok(())
    }

    fn set_timing(&self, id: &KeyStoreId, update: &KeyTimingUpdate) -> Result<DnssecKey> {
        let mut rec = self
            .load_record(id)?
            .with_context(|| format!("key {} not in store", id.encode_key()))?;
        // Apply via materialize → apply_timing_to_key → rewrite private_text fields.
        let mut key = self.materialize(&rec)?;
        apply_timing_to_key(&mut key, update)?;
        // Persist by rewriting private_text timing lines then put.
        rec.publish = key.publish;
        rec.activate = key.activate;
        rec.inactive = key.inactive;
        rec.delete = key.delete;
        rec.spare = key.spare;
        rec.material.private_text =
            rewrite_timing_in_private(&rec.material.private_text, update, &key)?;
        // Refresh from written files if file backend style Path changed — re-read private from key.
        // For DB we already updated private_text.
        let _ = key;
        self.put_inner(&rec)?;
        self.materialize(&rec)
    }

    fn export_records(&self, zone: &str) -> Result<Vec<KeyRecord>> {
        let mut zone = zone.to_ascii_lowercase();
        if !zone.ends_with('.') {
            zone.push('.');
        }
        let ids: Vec<String> = {
            let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
            let txn = db.begin_read()?;
            let keys = txn.open_table(T_KEYS)?;
            let mut ids = Vec::new();
            for entry in keys.iter()? {
                let (k, _) = entry?;
                let key = k.value();
                if key.split('|').next() == Some(zone.as_str()) {
                    ids.push(key.to_owned());
                }
            }
            ids
        };
        let mut out = Vec::new();
        for enc in ids {
            let parts: Vec<_> = enc.split('|').collect();
            if parts.len() != 3 {
                continue;
            }
            let alg: u8 = parts[1].parse()?;
            let tag: u16 = parts[2].parse()?;
            let id = KeyStoreId::new(parts[0], alg, tag);
            if let Some(rec) = self.load_record(&id)? {
                out.push(rec);
            }
        }
        Ok(out)
    }
}

fn rewrite_timing_in_private(
    private_text: &str,
    update: &KeyTimingUpdate,
    key: &DnssecKey,
) -> Result<String> {
    use crate::crypto::keyfile::format_bind_time;
    let mut map = crate::crypto::keyfile::parse_private_file(private_text)?;
    let set = |map: &mut std::collections::BTreeMap<String, String>,
               name: &str,
               v: Option<i64>|
     -> Result<()> {
        match v {
            Some(t) => {
                map.insert(name.to_owned(), format_bind_time(t)?);
            }
            None => {
                map.remove(name);
            }
        }
        Ok(())
    };
    if update.publish.is_some() {
        set(&mut map, "Publish", key.publish)?;
    }
    if update.activate.is_some() {
        set(&mut map, "Activate", key.activate)?;
    }
    if update.inactive.is_some() {
        set(&mut map, "Inactive", key.inactive)?;
    }
    if update.delete.is_some() {
        set(&mut map, "Delete", key.delete)?;
    }
    if update.clear_spare == Some(true) {
        map.remove("Spare");
    }
    // Reconstruct private file preserving Private-key-format first if present.
    let mut out = String::new();
    if let Some(v) = map.remove("Private-key-format") {
        out.push_str(&format!("Private-key-format: {v}\n"));
    } else {
        // Original may have used that key — scan raw.
        for line in private_text.lines() {
            if line.to_ascii_lowercase().starts_with("private-key-format:") {
                out.push_str(line);
                out.push('\n');
                break;
            }
        }
    }
    for (k, v) in map {
        if k.eq_ignore_ascii_case("Private-key-format") {
            continue;
        }
        out.push_str(&format!("{k}: {v}\n"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::{generate_key_format, KeyFormat};
    use crate::crypto::store::file::FileKeyStore;
    use crate::crypto::store::import::{import_keys_from_dir, ConflictPolicy};
    use tempfile::TempDir;

    #[test]
    fn db_import_list_roundtrip() {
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

        let db_path = dir.path().join("keys.redb");
        let kek_path = dir.path().join("kek");
        let kek = random_dek().unwrap();
        std::fs::write(&kek_path, b64encode(&kek)).unwrap();

        let store = DbKeyStore::open(
            &db_path,
            DbKeyStoreOpts {
                kek: KekSource::File(kek_path),
                create: true,
            },
        )
        .unwrap();
        let report =
            import_keys_from_dir(&store, &key_dir, "example.com.", ConflictPolicy::Error).unwrap();
        assert_eq!(report.imported, 1);
        let listed = store.list("example.com.").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].algorithm, Algorithm::Ed25519);

        let files = FileKeyStore::open(dir.path().join("out")).unwrap();
        let exported = store.export_records("example.com.").unwrap();
        for r in &exported {
            files.put_record(r).unwrap();
        }
        assert_eq!(files.list("example.com.").unwrap().len(), 1);
    }
}
