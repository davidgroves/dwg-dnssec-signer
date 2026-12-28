//! HSM backends: PKCS#11 (`cryptoki`), KMIP (`kmip-protocol`), and TPM 2.0 (`tss-esapi`).
//!
//! Enabled via Cargo features `hsm-pkcs11`, `hsm-kmip`, umbrella `hsm`, or `tpm`.
//! File-backed BIND keys remain the default; HSM/TPM keys are selected by an
//! `Engine:` field in the BIND `.private` file.

#[cfg(all(feature = "tpm", not(target_os = "linux")))]
compile_error!("Cargo feature `tpm` is Linux-only. TPM DNSSEC signing is unsupported on macOS.");

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip"))]
use anyhow::ensure;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
use zeroize::Zeroizing;

#[cfg(feature = "hsm-kmip")]
pub mod kmip;
#[cfg(feature = "hsm-pkcs11")]
pub mod pkcs11;
pub mod provision;
#[cfg(feature = "tpm")]
pub mod tpm;

#[cfg(all(test, feature = "hsm-pkcs11"))]
mod softhsm_tests;
#[cfg(all(test, feature = "tpm"))]
mod swtpm_tests;

#[cfg(feature = "hsm-kmip")]
pub use kmip::{KmipPool, KmipSigner};
#[cfg(feature = "hsm-pkcs11")]
pub use pkcs11::{Pkcs11Pool, Pkcs11Signer};
pub use provision::{
    successor_label, write_engine_key_pair, write_engine_key_pair_spare, EngineFields,
};
#[cfg(feature = "tpm")]
pub use tpm::{TpmPool, TpmSigner};

/// Process-wide HSM connection registry (set from inline config / offline CLI).
static GLOBAL: RwLock<Option<Arc<HsmRegistry>>> = RwLock::new(None);

pub fn set_global_hsm(reg: Option<Arc<HsmRegistry>>) {
    *GLOBAL.write().expect("hsm registry lock") = reg;
}

pub fn global_hsm() -> Option<Arc<HsmRegistry>> {
    GLOBAL.read().expect("hsm registry lock").clone()
}

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
fn retry_hsm_keytag(
    zone: &str,
    out_dir: &Path,
    mut mint: impl FnMut() -> Result<PathBuf>,
) -> Result<PathBuf> {
    for _ in 0..crate::crypto::keygen::KEYTAG_MINT_ATTEMPTS {
        match mint() {
            Ok(base) => return Ok(base),
            Err(e) if format!("{e:#}").contains("local keytag collision") => continue,
            Err(e) => return Err(e),
        }
    }
    bail!(
        "could not generate a unique HSM keytag for {zone} in {} after {} attempts",
        out_dir.display(),
        crate::crypto::keygen::KEYTAG_MINT_ATTEMPTS
    )
}

/// Named PKCS#11 modules and KMIP servers available to key loaders.
#[derive(Debug)]
pub struct HsmRegistry {
    /// When true (default), RemoveOld also destroys objects in the HSM.
    pub destroy_on_remove: bool,
    #[cfg(feature = "hsm-pkcs11")]
    pub pkcs11: HashMap<String, Arc<Pkcs11Pool>>,
    #[cfg(feature = "hsm-kmip")]
    pub kmip: HashMap<String, Arc<KmipPool>>,
    #[cfg(feature = "tpm")]
    pub tpm: HashMap<String, Arc<TpmPool>>,
}

impl Default for HsmRegistry {
    fn default() -> Self {
        Self {
            destroy_on_remove: true,
            #[cfg(feature = "hsm-pkcs11")]
            pkcs11: HashMap::new(),
            #[cfg(feature = "hsm-kmip")]
            kmip: HashMap::new(),
            #[cfg(feature = "tpm")]
            tpm: HashMap::new(),
        }
    }
}

impl HsmRegistry {
    pub fn from_config(cfg: &HsmConfigFile) -> Result<Self> {
        #[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
        let mut reg = Self {
            destroy_on_remove: cfg.destroy_on_remove,
            #[cfg(feature = "hsm-pkcs11")]
            pkcs11: HashMap::new(),
            #[cfg(feature = "hsm-kmip")]
            kmip: HashMap::new(),
            #[cfg(feature = "tpm")]
            tpm: HashMap::new(),
        };
        #[cfg(not(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm")))]
        let reg = Self {
            destroy_on_remove: cfg.destroy_on_remove,
        };
        #[cfg(feature = "hsm-pkcs11")]
        for s in &cfg.pkcs11 {
            let pool = Pkcs11Pool::open(s).with_context(|| format!("pkcs11 id={}", s.id))?;
            ensure_unique(&mut reg.pkcs11, &s.id, Arc::new(pool))?;
        }
        #[cfg(not(feature = "hsm-pkcs11"))]
        if !cfg.pkcs11.is_empty() {
            bail!("[[hsm.pkcs11]] present but crate built without feature hsm-pkcs11");
        }
        #[cfg(feature = "hsm-kmip")]
        for s in &cfg.kmip {
            let pool = KmipPool::open(s).with_context(|| format!("kmip id={}", s.id))?;
            ensure_unique(&mut reg.kmip, &s.id, Arc::new(pool))?;
        }
        #[cfg(not(feature = "hsm-kmip"))]
        if !cfg.kmip.is_empty() {
            bail!("[[hsm.kmip]] present but crate built without feature hsm-kmip");
        }
        #[cfg(feature = "tpm")]
        for s in &cfg.tpm {
            let pool = TpmPool::open(s).with_context(|| format!("tpm id={}", s.id))?;
            ensure_unique(&mut reg.tpm, &s.id, Arc::new(pool))?;
        }
        #[cfg(not(feature = "tpm"))]
        if !cfg.tpm.is_empty() {
            bail!("[[hsm.tpm]] present but crate built without feature tpm");
        }
        Ok(reg)
    }

    pub fn is_empty(&self) -> bool {
        #[cfg(feature = "hsm-pkcs11")]
        if !self.pkcs11.is_empty() {
            return false;
        }
        #[cfg(feature = "hsm-kmip")]
        if !self.kmip.is_empty() {
            return false;
        }
        #[cfg(feature = "tpm")]
        {
            self.tpm.is_empty()
        }
        #[cfg(not(feature = "tpm"))]
        {
            true
        }
    }
}

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
fn ensure_unique<T>(map: &mut HashMap<String, T>, id: &str, val: T) -> Result<()> {
    if map.insert(id.to_owned(), val).is_some() {
        bail!("duplicate HSM id {id}");
    }
    Ok(())
}

fn default_destroy_on_remove() -> bool {
    true
}

/// Standalone / inline HSM TOML (`[[hsm.pkcs11]]` / `[[hsm.kmip]]` / `[[hsm.tpm]]`).
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct HsmConfigFile {
    #[serde(default = "default_destroy_on_remove")]
    pub destroy_on_remove: bool,
    #[serde(default)]
    pub pkcs11: Vec<Pkcs11ServerConfig>,
    #[serde(default)]
    pub kmip: Vec<KmipServerConfig>,
    #[serde(default)]
    pub tpm: Vec<TpmServerConfig>,
}

impl Default for HsmConfigFile {
    fn default() -> Self {
        Self {
            destroy_on_remove: true,
            pkcs11: Vec::new(),
            kmip: Vec::new(),
            tpm: Vec::new(),
        }
    }
}

#[derive(Deserialize, Serialize, Clone)]
pub struct Pkcs11ServerConfig {
    pub id: String,
    pub module: PathBuf,
    #[serde(default)]
    pub slot: Option<u64>,
    #[serde(default)]
    pub token_label: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub pin_file: Option<PathBuf>,
}

impl fmt::Debug for Pkcs11ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11ServerConfig")
            .field("id", &self.id)
            .field("module", &self.module)
            .field("slot", &self.slot)
            .field("token_label", &self.token_label)
            .field("pin", &self.pin.as_ref().map(|_| "<redacted>"))
            .field("pin_file", &self.pin_file)
            .finish()
    }
}

#[derive(Deserialize, Serialize, Clone)]
pub struct KmipServerConfig {
    pub id: String,
    /// `host:port` (default port 5696).
    pub endpoint: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// PEM CA / server cert path for TLS verification.
    #[serde(default)]
    pub tls_ca: Option<PathBuf>,
    /// Client certificate PEM (mTLS; required by Cosmian KMIP socket).
    #[serde(default)]
    pub tls_client_cert: Option<PathBuf>,
    /// Client private key PEM (pairs with `tls_client_cert`).
    #[serde(default)]
    pub tls_client_key: Option<PathBuf>,
    /// Skip TLS server verify (lab only).
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Connect timeout seconds (default 10).
    #[serde(default = "default_kmip_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Read timeout seconds (default 30).
    #[serde(default = "default_kmip_io_timeout_secs")]
    pub read_timeout_secs: u64,
    /// Write timeout seconds (default 30).
    #[serde(default = "default_kmip_io_timeout_secs")]
    pub write_timeout_secs: u64,
    /// Connection pool size (default 8).
    #[serde(default = "default_kmip_pool_size")]
    pub pool_size: usize,
}

fn default_kmip_connect_timeout_secs() -> u64 {
    10
}
fn default_kmip_io_timeout_secs() -> u64 {
    30
}
fn default_kmip_pool_size() -> usize {
    8
}

impl fmt::Debug for KmipServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmipServerConfig")
            .field("id", &self.id)
            .field("endpoint", &self.endpoint)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("password_file", &self.password_file)
            .field("tls_ca", &self.tls_ca)
            .field("tls_client_cert", &self.tls_client_cert)
            .field("tls_client_key", &self.tls_client_key)
            .field("insecure", &self.insecure)
            .field("tls_server_name", &self.tls_server_name)
            .finish()
    }
}

/// Native TPM 2.0 backend (`[[hsm.tpm]]`). Linux only.
#[derive(Deserialize, Serialize, Clone)]
pub struct TpmServerConfig {
    pub id: String,
    /// Device path (default `/dev/tpmrm0`). Ignored when `tcti` is set.
    #[serde(default)]
    pub device: Option<String>,
    /// Full TCTI string, e.g. `swtpm:host=127.0.0.1,port=2321`.
    #[serde(default)]
    pub tcti: Option<String>,
    /// Optional object auth. Empty auth is allowed for unattended signing.
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub pin_file: Option<PathBuf>,
}

impl fmt::Debug for TpmServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmServerConfig")
            .field("id", &self.id)
            .field("device", &self.device)
            .field("tcti", &self.tcti)
            .field("pin", &self.pin.as_ref().map(|_| "<redacted>"))
            .field("pin_file", &self.pin_file)
            .finish()
    }
}

/// Wrapper used when HSM tables live under `[hsm]` in inline config.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct HsmSection {
    #[serde(default = "default_destroy_on_remove")]
    pub destroy_on_remove: bool,
    #[serde(default)]
    pub pkcs11: Vec<Pkcs11ServerConfig>,
    #[serde(default)]
    pub kmip: Vec<KmipServerConfig>,
    #[serde(default)]
    pub tpm: Vec<TpmServerConfig>,
}

impl Default for HsmSection {
    fn default() -> Self {
        Self {
            destroy_on_remove: true,
            pkcs11: Vec::new(),
            kmip: Vec::new(),
            tpm: Vec::new(),
        }
    }
}

impl From<HsmSection> for HsmConfigFile {
    fn from(s: HsmSection) -> Self {
        Self {
            destroy_on_remove: s.destroy_on_remove,
            pkcs11: s.pkcs11,
            kmip: s.kmip,
            tpm: s.tpm,
        }
    }
}

pub fn load_hsm_config_file(path: &Path) -> Result<HsmConfigFile> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading HSM config {}", path.display()))?;
    // Accept either top-level [[pkcs11]]/[[kmip]]/[[tpm]] or nested under [hsm].
    if let Ok(nested) = toml::from_str::<HsmFileRoot>(&text) {
        if nested.hsm.is_some()
            || nested.pkcs11.is_empty() && nested.kmip.is_empty() && nested.tpm.is_empty()
        {
            if let Some(h) = nested.hsm {
                return Ok(h.into());
            }
        }
        return Ok(HsmConfigFile {
            destroy_on_remove: nested
                .hsm
                .as_ref()
                .map(|h| h.destroy_on_remove)
                .unwrap_or(true),
            pkcs11: nested.pkcs11,
            kmip: nested.kmip,
            tpm: nested.tpm,
        });
    }
    toml::from_str(&text).with_context(|| format!("parsing HSM config {}", path.display()))
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
struct HsmFileRoot {
    #[serde(default)]
    hsm: Option<HsmSection>,
    #[serde(default)]
    pkcs11: Vec<Pkcs11ServerConfig>,
    #[serde(default)]
    kmip: Vec<KmipServerConfig>,
    #[serde(default)]
    tpm: Vec<TpmServerConfig>,
}

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
pub(crate) fn read_secret(
    inline: Option<&str>,
    file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>> {
    if let Some(p) = file {
        let s = Zeroizing::new(
            std::fs::read_to_string(p)
                .with_context(|| format!("reading secret file {}", p.display()))?,
        );
        return Ok(Some(Zeroizing::new(s.trim().to_owned())));
    }
    Ok(inline.map(|s| Zeroizing::new(s.to_owned())))
}

/// Convert X9.62 DER ECDSA signature to raw `r||s` (DNSSEC wire form).
#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip"))]
pub(crate) fn ecdsa_der_to_raw(der: &[u8], coord_len: usize) -> Result<Vec<u8>> {
    if der.len() == coord_len * 2 {
        return Ok(der.to_vec());
    }
    // SEQUENCE { INTEGER r, INTEGER s }
    ensure_tag(der, 0x30).context("ECDSA DER: expected SEQUENCE")?;
    let (seq, _) = read_len_value(der, 1)?;
    let mut off = 0;
    let r = take_integer(seq, &mut off)?;
    let s = take_integer(seq, &mut off)?;
    let mut out = vec![0u8; coord_len * 2];
    write_coord(&mut out[..coord_len], r)?;
    write_coord(&mut out[coord_len..], s)?;
    Ok(out)
}

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip"))]
fn ensure_tag(buf: &[u8], tag: u8) -> Result<()> {
    ensure!(!buf.is_empty() && buf[0] == tag, "unexpected DER tag");
    Ok(())
}

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip"))]
fn read_len_value(buf: &[u8], start: usize) -> Result<(&[u8], usize)> {
    ensure!(start < buf.len(), "truncated DER");
    let b0 = buf[start];
    let (len, hdr) = if b0 & 0x80 == 0 {
        (b0 as usize, 1)
    } else {
        let n = (b0 & 0x7f) as usize;
        ensure!(
            n > 0 && n <= 2 && start + 1 + n <= buf.len(),
            "bad DER length"
        );
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | buf[start + 1 + i] as usize;
        }
        (len, 1 + n)
    };
    let body_start = start + hdr;
    let body_end = body_start + len;
    ensure!(body_end <= buf.len(), "DER length overrun");
    Ok((&buf[body_start..body_end], body_end))
}

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip"))]
fn take_integer<'a>(buf: &'a [u8], off: &mut usize) -> Result<&'a [u8]> {
    ensure!(*off < buf.len() && buf[*off] == 0x02, "expected INTEGER");
    let (val, next) = read_len_value(buf, *off + 1)?;
    *off = next;
    // Strip at most one leading zero (DER sign bit).
    Ok(match val {
        [0, rest @ ..] if !rest.is_empty() && rest[0] & 0x80 != 0 => rest,
        [0, _, ..] => bail!("ECDSA DER integer has unexpected leading zeros"),
        v => v,
    })
}

#[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip"))]
fn write_coord(dst: &mut [u8], src: &[u8]) -> Result<()> {
    ensure!(src.len() <= dst.len(), "ECDSA coordinate too long");
    let pad = dst.len() - src.len();
    dst[..pad].fill(0);
    dst[pad..].copy_from_slice(src);
    Ok(())
}

/// Mint a successor in the same HSM backend as `old_base`, writing Engine BIND files.
pub fn generate_hsm_successor(
    zone: &str,
    alg: crate::crypto::algorithm::Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
    old_base: &Path,
) -> Result<PathBuf> {
    let old = EngineFields::read_from_base(old_base)?
        .context("old key is not HSM-backed (missing Engine:)")?;
    #[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
    let flags: u16 = {
        let adt = crate::crypto::keyfile::load_key_pair(old_base)
            .map(|k| k.flags & crate::rr::deleg::DNSKEY_FLAG_ADT != 0)
            .unwrap_or(false);
        crate::crypto::keygen::dnskey_flags(sep, adt)
    };
    match old.engine.as_str() {
        "pkcs11" => {
            #[cfg(feature = "hsm-pkcs11")]
            {
                let server = old
                    .server
                    .as_deref()
                    .context("HSM successor needs Server= on old PKCS#11 key")?;
                let reg = global_hsm().context("HSM registry not configured")?;
                let pool = reg
                    .pkcs11
                    .get(server)
                    .with_context(|| format!("unknown PKCS#11 server {server}"))?
                    .clone();
                retry_hsm_keytag(zone, out_dir, || {
                    let label = successor_label(zone, alg, sep);
                    let gen = pkcs11::generate_dnssec_keypair(&pool, alg, &label, bits)?;
                    let mut fields = EngineFields {
                        engine: "pkcs11".into(),
                        server: Some(server.to_owned()),
                        label: Some(gen.label),
                        id_hex: if gen.cka_id.is_empty() {
                            None
                        } else {
                            Some(hex::encode(&gen.cka_id))
                        },
                        private_id: None,
                        public_id: None,
                        module: None,
                        token_label: None,
                        slot: None,
                        path: None,
                    };
                    // Preserve module/token hints from the old key for operators.
                    fields.module = old.module.clone();
                    fields.token_label = old.token_label.clone();
                    fields.slot = old.slot;
                    write_engine_key_pair(out_dir, zone, alg, flags, &gen.public_key, &fields)
                })
            }
            #[cfg(not(feature = "hsm-pkcs11"))]
            {
                let _ = (zone, alg, sep, bits, out_dir);
                bail!("Engine: pkcs11 requires --features hsm-pkcs11");
            }
        }
        "kmip" => {
            #[cfg(feature = "hsm-kmip")]
            {
                let server = old
                    .server
                    .as_deref()
                    .context("HSM successor needs Server= on old KMIP key")?;
                let reg = global_hsm().context("HSM registry not configured")?;
                let pool = reg
                    .kmip
                    .get(server)
                    .with_context(|| format!("unknown KMIP server {server}"))?
                    .clone();
                retry_hsm_keytag(zone, out_dir, || {
                    let label = successor_label(zone, alg, sep);
                    let pub_name = format!("{label}_pub");
                    let pri_name = format!("{label}_pri");
                    let gen = pool.generate_dnssec_keypair(alg, &pub_name, &pri_name, bits)?;
                    let fields = EngineFields {
                        engine: "kmip".into(),
                        server: Some(server.to_owned()),
                        label: None,
                        id_hex: None,
                        private_id: Some(gen.private_id),
                        public_id: Some(gen.public_id),
                        module: None,
                        token_label: None,
                        slot: None,
                        path: None,
                    };
                    write_engine_key_pair(out_dir, zone, alg, flags, &gen.public_key, &fields)
                })
            }
            #[cfg(not(feature = "hsm-kmip"))]
            {
                let _ = (zone, alg, sep, bits, out_dir);
                bail!("Engine: kmip requires --features hsm-kmip");
            }
        }
        "tpm" => {
            #[cfg(feature = "tpm")]
            {
                let server = old
                    .server
                    .as_deref()
                    .context("TPM successor needs Server= on old TPM key")?;
                let reg = global_hsm().context("HSM registry not configured")?;
                let pool = reg
                    .tpm
                    .get(server)
                    .with_context(|| format!("unknown TPM server {server}"))?
                    .clone();
                retry_hsm_keytag(zone, out_dir, || {
                    mint_tpm_key(zone, alg, flags, bits, out_dir, server, &pool, false)
                })
            }
            #[cfg(not(feature = "tpm"))]
            {
                let _ = (zone, alg, sep, bits, out_dir);
                bail!("Engine: tpm requires --features tpm");
            }
        }
        other => bail!("unsupported Engine {other} for HSM successor"),
    }
}

/// Best-effort destroy of HSM objects referenced by an Engine private file.
pub fn destroy_engine_key(base: &Path) -> Result<()> {
    let Some(fields) = EngineFields::read_from_base(base)? else {
        return Ok(());
    };
    let reg = global_hsm();
    if let Some(reg) = &reg {
        if !reg.destroy_on_remove {
            return Ok(());
        }
    }
    match fields.engine.as_str() {
        "pkcs11" => {
            #[cfg(feature = "hsm-pkcs11")]
            {
                let server = fields
                    .server
                    .as_deref()
                    .context("destroy PKCS#11 key needs Server=")?;
                let reg = reg.context("HSM registry not configured")?;
                let pool = reg
                    .pkcs11
                    .get(server)
                    .with_context(|| format!("unknown PKCS#11 server {server}"))?;
                let label = fields
                    .label
                    .as_deref()
                    .context("destroy PKCS#11 key needs Label=")?;
                pkcs11::destroy_by_label(pool, label, fields.id_hex.as_deref())?;
            }
            #[cfg(not(feature = "hsm-pkcs11"))]
            {
                let _ = fields;
                bail!("Engine: pkcs11 requires --features hsm-pkcs11");
            }
        }
        "kmip" => {
            #[cfg(feature = "hsm-kmip")]
            {
                let server = fields
                    .server
                    .as_deref()
                    .context("destroy KMIP key needs Server=")?;
                let reg = reg.context("HSM registry not configured")?;
                let pool = reg
                    .kmip
                    .get(server)
                    .with_context(|| format!("unknown KMIP server {server}"))?;
                let private_id = fields
                    .private_id
                    .as_deref()
                    .context("destroy KMIP key needs PrivateId=")?;
                pool.destroy_ids(private_id, fields.public_id.as_deref())?;
            }
            #[cfg(not(feature = "hsm-kmip"))]
            {
                let _ = fields;
                bail!("Engine: kmip requires --features hsm-kmip");
            }
        }
        "tpm" => {
            // Wrapped blobs live in the `.tpm` sidecar; purge_key_files removes Path:.
            let _ = fields;
        }
        _ => {}
    }
    Ok(())
}

/// Generate an HSM key without an old key (keygen CLI): requires engine + server id.
pub fn generate_hsm_key(
    zone: &str,
    alg: crate::crypto::algorithm::Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
    engine: &str,
    server: &str,
) -> Result<PathBuf> {
    generate_hsm_key_spare(zone, alg, sep, bits, out_dir, engine, server, false)
}

/// Like [`generate_hsm_key`], optionally writing `Spare: yes` (for-later pool).
pub fn generate_hsm_key_spare(
    zone: &str,
    alg: crate::crypto::algorithm::Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
    engine: &str,
    server: &str,
    spare: bool,
) -> Result<PathBuf> {
    generate_hsm_key_spare_adt(zone, alg, sep, bits, out_dir, engine, server, spare, false)
}

/// Like [`generate_hsm_key_spare`], optionally setting the DNSKEY ADT flag.
pub fn generate_hsm_key_spare_adt(
    zone: &str,
    alg: crate::crypto::algorithm::Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
    engine: &str,
    server: &str,
    spare: bool,
    adt: bool,
) -> Result<PathBuf> {
    #[cfg(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm"))]
    let flags: u16 = crate::crypto::keygen::dnskey_flags(sep, adt);
    #[cfg(not(any(feature = "hsm-pkcs11", feature = "hsm-kmip", feature = "tpm")))]
    let _ = adt;
    let engine = engine.to_ascii_lowercase();
    match engine.as_str() {
        "pkcs11" => {
            #[cfg(feature = "hsm-pkcs11")]
            {
                let reg = global_hsm().context("HSM registry not configured")?;
                let pool = reg
                    .pkcs11
                    .get(server)
                    .with_context(|| format!("unknown PKCS#11 server {server}"))?
                    .clone();
                retry_hsm_keytag(zone, out_dir, || {
                    let label = successor_label(zone, alg, sep);
                    let gen = pkcs11::generate_dnssec_keypair(&pool, alg, &label, bits)?;
                    let fields = EngineFields {
                        engine: "pkcs11".into(),
                        server: Some(server.to_owned()),
                        label: Some(gen.label),
                        id_hex: if gen.cka_id.is_empty() {
                            None
                        } else {
                            Some(hex::encode(&gen.cka_id))
                        },
                        private_id: None,
                        public_id: None,
                        module: None,
                        token_label: None,
                        slot: None,
                        path: None,
                    };
                    write_engine_key_pair_spare(
                        out_dir,
                        zone,
                        alg,
                        flags,
                        &gen.public_key,
                        &fields,
                        spare,
                    )
                })
            }
            #[cfg(not(feature = "hsm-pkcs11"))]
            {
                let _ = (zone, alg, sep, bits, out_dir, server, spare);
                bail!("Engine: pkcs11 requires --features hsm-pkcs11");
            }
        }
        "kmip" => {
            #[cfg(feature = "hsm-kmip")]
            {
                let reg = global_hsm().context("HSM registry not configured")?;
                let pool = reg
                    .kmip
                    .get(server)
                    .with_context(|| format!("unknown KMIP server {server}"))?
                    .clone();
                retry_hsm_keytag(zone, out_dir, || {
                    let label = successor_label(zone, alg, sep);
                    let pub_name = format!("{label}_pub");
                    let pri_name = format!("{label}_pri");
                    let gen = pool.generate_dnssec_keypair(alg, &pub_name, &pri_name, bits)?;
                    let fields = EngineFields {
                        engine: "kmip".into(),
                        server: Some(server.to_owned()),
                        label: None,
                        id_hex: None,
                        private_id: Some(gen.private_id),
                        public_id: Some(gen.public_id),
                        module: None,
                        token_label: None,
                        slot: None,
                        path: None,
                    };
                    write_engine_key_pair_spare(
                        out_dir,
                        zone,
                        alg,
                        flags,
                        &gen.public_key,
                        &fields,
                        spare,
                    )
                })
            }
            #[cfg(not(feature = "hsm-kmip"))]
            {
                let _ = (zone, alg, sep, bits, out_dir, server, spare);
                bail!("Engine: kmip requires --features hsm-kmip");
            }
        }
        "tpm" => {
            #[cfg(feature = "tpm")]
            {
                let reg = global_hsm().context("HSM registry not configured")?;
                let pool = reg
                    .tpm
                    .get(server)
                    .with_context(|| format!("unknown TPM server {server}"))?
                    .clone();
                retry_hsm_keytag(zone, out_dir, || {
                    mint_tpm_key(zone, alg, flags, bits, out_dir, server, &pool, spare)
                })
            }
            #[cfg(not(feature = "tpm"))]
            {
                let _ = (zone, alg, sep, bits, out_dir, server, spare);
                bail!("Engine: tpm requires --features tpm");
            }
        }
        other => bail!("unsupported --engine {other} (pkcs11|kmip|tpm)"),
    }
}

#[cfg(feature = "tpm")]
fn mint_tpm_key(
    zone: &str,
    alg: crate::crypto::algorithm::Algorithm,
    flags: u16,
    bits: u32,
    out_dir: &Path,
    server: &str,
    pool: &TpmPool,
    spare: bool,
) -> Result<PathBuf> {
    let label = successor_label(zone, alg, flags & 0x0001 != 0);
    let gen = pool.generate_dnssec_keypair(alg, bits)?;
    let fields = EngineFields {
        engine: "tpm".into(),
        server: Some(server.to_owned()),
        label: Some(label),
        id_hex: None,
        private_id: None,
        public_id: None,
        module: None,
        token_label: None,
        slot: None,
        path: None,
    };
    // Path is filled after we know the BIND base name.
    let base =
        write_engine_key_pair_spare(out_dir, zone, alg, flags, &gen.public_key, &fields, spare)?;
    let sidecar_name = format!(
        "{}.tpm",
        base.file_name()
            .and_then(|s| s.to_str())
            .context("TPM key base file name")?
    );
    let sidecar = tpm::sidecar_path_for_base(&base);
    tpm::write_sidecar(&sidecar, &gen.sidecar_bytes)?;
    provision::set_private_path(&base, &sidecar_name)?;
    Ok(base)
}

#[cfg(all(test, any(feature = "hsm-pkcs11", feature = "hsm-kmip")))]
mod der_tests {
    use super::ecdsa_der_to_raw;

    #[test]
    fn ecdsa_der_roundtrip_padded() {
        // SEQUENCE { INTEGER 0x01, INTEGER 0x02 } → 32-byte coords
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let raw = ecdsa_der_to_raw(&der, 32).unwrap();
        assert_eq!(raw.len(), 64);
        assert_eq!(raw[31], 0x01);
        assert_eq!(raw[63], 0x02);
    }

    #[test]
    fn ecdsa_raw_passthrough() {
        let raw = vec![0xab; 64];
        assert_eq!(ecdsa_der_to_raw(&raw, 32).unwrap(), raw);
    }
}
