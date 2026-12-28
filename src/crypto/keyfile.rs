//! BIND `.key` / `.private` key pair loading.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::awslc;
use crate::crypto::ed448 as ed448_mod;
use crate::crypto::traits::Signer;
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
pub struct DnssecKey {
    pub algorithm: Algorithm,
    pub flags: u16,
    pub protocol: u8,
    pub key_tag: u16,
    pub name: String,
    pub public_key: Vec<u8>,
    /// TTL written in the `.key` file, if any (`name [ttl] IN DNSKEY ...`).
    pub ttl: Option<u32>,
    pub signer: Arc<dyn Signer>,
    pub publish: Option<i64>,
    pub activate: Option<i64>,
    pub inactive: Option<i64>,
    pub delete: Option<i64>,
    /// `Created:` from the `.private` file (unix seconds), when present.
    pub created: Option<i64>,
    /// `Spare: yes` — pre-generated for-later; never published until claimed.
    pub spare: bool,
    /// `.key` file this key was loaded from (as given / discovered).
    pub key_file: PathBuf,
    /// `.private` file this key was loaded from.
    pub private_file: PathBuf,
}

impl DnssecKey {
    pub fn validate_lifecycle(&self) -> Result<()> {
        // Publication and activation may coincide, as may retirement and
        // deletion. A key cannot start at or after the end of its lifetime.
        if let (Some(p), Some(a)) = (self.publish, self.activate) {
            ensure!(p <= a, "Publish must not follow Activate");
        }
        if let (Some(i), Some(d)) = (self.inactive, self.delete) {
            ensure!(i <= d, "Inactive must not follow Delete");
        }
        if let (Some(start), Some(end)) = (
            self.activate.or(self.publish),
            self.inactive.or(self.delete),
        ) {
            ensure!(start < end, "Publish/Activate must precede Inactive/Delete");
        }
        Ok(())
    }

    pub fn is_published(&self, now: i64) -> bool {
        if self.spare {
            return false;
        }
        if let Some(d) = self.delete {
            if now >= d {
                return false;
            }
        }
        match self.publish {
            Some(p) => now >= p,
            None => true,
        }
    }

    pub fn is_active(&self, now: i64) -> bool {
        if self.spare {
            return false;
        }
        if !self.is_published(now) {
            return false;
        }
        if let Some(ina) = self.inactive {
            if now >= ina {
                return false;
            }
        }
        match self.activate {
            Some(a) => now >= a,
            None => true,
        }
    }

    /// Key base path (without `.key` / `.private` suffix).
    pub fn base_path(&self) -> PathBuf {
        let s = self.private_file.to_string_lossy();
        if let Some(b) = s.strip_suffix(".private") {
            PathBuf::from(b)
        } else {
            self.key_file.with_extension("")
        }
    }

    pub fn dnskey_rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.public_key.len());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.push(self.protocol);
        out.push(self.algorithm.number());
        out.extend_from_slice(&self.public_key);
        out
    }

    pub fn to_presentation(&self) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.public_key);
        format!(
            "{} 3600 IN DNSKEY {} {} {} {}",
            self.name,
            self.flags,
            self.protocol,
            self.algorithm.number(),
            b64
        )
    }

    pub fn to_cdnskey_presentation(&self) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.public_key);
        format!(
            "{} 3600 IN CDNSKEY {} {} {} {}",
            self.name,
            self.flags,
            self.protocol,
            self.algorithm.number(),
            b64
        )
    }
}

/// Load a BIND key pair from base path (without .key / .private suffix).
pub fn load_key_pair(base: &Path) -> Result<DnssecKey> {
    load_for_zone(base, None)?.context("missing key pair")
}

fn load_for_zone(base: &Path, zone: Option<&str>) -> Result<Option<DnssecKey>> {
    let key_path = with_suffix(base, ".key");
    let priv_path = with_suffix(base, ".private");
    let key_txt = std::fs::read_to_string(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?;
    let (name, ttl, flags, protocol, alg_num, public_key) =
        parse_key_file(&key_txt).with_context(|| format!("parsing {}", key_path.display()))?;
    if let Some(zone) = zone {
        if !name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(zone.trim_end_matches('.'))
        {
            return Ok(None);
        }
    }
    ensure!(protocol == 3, "DNSKEY protocol must be 3");
    // 256 = ZSK, 257 = KSK/CSK (SEP), 384/385 = same with RFC 5011 REVOKE bit.
    // Bit 14 (ADT, 0x0002) may be set on any of those combinations.
    let base_flags = flags & !crate::rr::deleg::DNSKEY_FLAG_ADT;
    ensure!(
        matches!(base_flags, 256 | 257 | 384 | 385),
        "unsupported DNSKEY flags {flags}"
    );
    let priv_txt = std::fs::read_to_string(&priv_path)
        .with_context(|| format!("reading {}", priv_path.display()))?;
    let algorithm = Algorithm::from_number(alg_num)?;
    let fields = parse_private_file(&priv_txt)
        .with_context(|| format!("parsing {}", priv_path.display()))?;
    let private_alg = fields["Algorithm"]
        .split_whitespace()
        .next()
        .context("empty private Algorithm")?
        .parse::<u8>()
        .context("invalid private Algorithm")?;
    ensure!(
        private_alg == alg_num,
        "private Algorithm {private_alg} does not match DNSKEY algorithm {alg_num}"
    );
    let timing = |field: &str| {
        fields
            .get(field)
            .map(|s| {
                parse_bind_time(s)
                    .with_context(|| format!("invalid {field} time in {}", priv_path.display()))
            })
            .transpose()
    };
    let publish = timing("Publish")?;
    let activate = timing("Activate")?;
    let inactive = timing("Inactive")?;
    let delete = timing("Delete")?;
    let created = timing("Created")?;
    let spare = parse_spare_flag(fields.get("Spare").map(String::as_str));

    let key_tag = compute_key_tag(flags, protocol, alg_num, &public_key);
    let signer: Arc<dyn Signer> = match fields.get("Engine").map(|s| s.to_ascii_lowercase()) {
        Some(engine) if engine == "offline" => Arc::new(
            crate::crypto::offline_ksk::OfflineSigner::new(
                algorithm,
                flags,
                key_tag,
                public_key.clone(),
            )
            .with_context(|| format!("Engine: offline in {}", priv_path.display()))?,
        ),
        Some(engine) if engine == "pkcs8" => crate::crypto::pkcs8::load_signer_from_private_fields(
            &priv_path,
            &fields,
            algorithm,
            flags,
            &public_key,
        )
        .with_context(|| format!("PKCS#8 Engine in {}", priv_path.display()))?,
        Some(engine) if engine == "pkcs11" || engine == "kmip" || engine == "tpm" => {
            build_hsm_signer(
                &engine,
                &fields,
                algorithm,
                flags,
                &public_key,
                key_tag,
                &priv_path,
            )
            .with_context(|| format!("HSM Engine={engine} in {}", priv_path.display()))?
        }
        Some(other) => bail!("unsupported private key Engine {other:?}"),
        None => match algorithm {
            Algorithm::Rsasha256 => {
                Arc::new(awslc::RsaSha256Key::from_bind(&fields, flags, &public_key)?)
            }
            Algorithm::Ecdsap256sha256 => {
                Arc::new(awslc::EcdsaP256Key::from_bind(&fields, flags, &public_key)?)
            }
            Algorithm::Ecdsap384sha384 => {
                Arc::new(awslc::EcdsaP384Key::from_bind(&fields, flags, &public_key)?)
            }
            Algorithm::Ed25519 => {
                Arc::new(awslc::Ed25519Key::from_bind(&fields, flags, &public_key)?)
            }
            Algorithm::Ed448 => {
                Arc::new(ed448_mod::Ed448Key::from_bind(&fields, flags, &public_key)?)
            }
            Algorithm::Mldsa44 => {
                Arc::new(awslc::MlDsa44Key::from_bind(&fields, flags, &public_key)?)
            }
            Algorithm::Mtlmldsa44 => Arc::new(crate::crypto::mtl::MtlMlDsa44Key::from_bind(
                &fields,
                flags,
                &public_key,
            )?),
        },
    };

    let key = DnssecKey {
        algorithm,
        flags,
        protocol,
        key_tag,
        name,
        public_key,
        ttl,
        signer,
        publish,
        activate,
        inactive,
        delete,
        created,
        spare,
        key_file: key_path,
        private_file: priv_path,
    };
    key.validate_lifecycle()
        .with_context(|| format!("invalid key timing in {}", key.private_file.display()))?;
    Ok(Some(key))
}

pub fn load_keys_from_dir(dir: &Path, zone: &str) -> Result<Vec<DnssecKey>> {
    let mut keys = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("key") {
            continue;
        }
        // A broken key for this zone must not silently turn split signing
        // into single-key signing or remove an algorithm from a rollover.
        if let Some(k) = load_for_zone(&path.with_extension(""), Some(zone))
            .with_context(|| format!("loading {}", path.display()))?
        {
            keys.push(k);
        }
    }
    Ok(keys)
}

pub(crate) fn with_suffix(base: &Path, suffix: &str) -> PathBuf {
    with_suffix_pub(base, suffix)
}

/// Public alias of the BIND key base + suffix join (`.key` / `.private` / `.pem`).
pub fn with_suffix_pub(base: &Path, suffix: &str) -> PathBuf {
    let mut path = base.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

/// Remove local key material for `base` (`.key`, `.private`, `.pem`, and any
/// `Path:` PKCS#8 sidecar). Call after HSM destroy so Engine metadata is still readable.
pub fn purge_key_files(base: &Path) -> Result<()> {
    let priv_path = with_suffix(base, ".private");
    let mut extras = Vec::new();
    if priv_path.exists() {
        if let Ok(txt) = std::fs::read_to_string(&priv_path) {
            for line in txt.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("Path:") {
                    let field = rest.trim();
                    if field.is_empty() {
                        continue;
                    }
                    match crate::crypto::pkcs8::resolve_pkcs8_path(&priv_path, field) {
                        Ok(p) => extras.push(p),
                        Err(e) => eprintln!(
                            "warning: resolving Path: for {}: {e:#}",
                            priv_path.display()
                        ),
                    }
                }
            }
        }
    }
    let candidates = [
        with_suffix(base, ".key"),
        priv_path,
        with_suffix(base, ".pem"),
        with_suffix(base, ".tpm"),
    ];
    for path in candidates.into_iter().chain(extras) {
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

#[allow(clippy::type_complexity)] // private one-off tuple
fn parse_key_file(txt: &str) -> Result<(String, Option<u32>, u16, u8, u8, Vec<u8>)> {
    for line in txt.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = line
            .split(';')
            .next()
            .expect("split always yields at least one item")
            .split_whitespace()
            .collect();
        // name [ttl] [class] DNSKEY flags protocol alg pubkey...
        if parts.len() < 6 {
            continue;
        }
        let mut i = 0;
        let name = parts[i].to_string();
        i += 1;
        let mut ttl = None;
        if let Ok(t) = parts[i].parse::<u32>() {
            ttl = Some(t);
            i += 1;
        }
        if parts[i].eq_ignore_ascii_case("IN") {
            i += 1;
        }
        if !parts[i].eq_ignore_ascii_case("DNSKEY") {
            continue;
        }
        i += 1;
        ensure!(parts.len() >= i + 4, "incomplete DNSKEY record");
        let flags: u16 = parts[i].parse()?;
        let protocol: u8 = parts[i + 1].parse()?;
        let alg: u8 = parts[i + 2].parse()?;
        let b64 = parts[i + 3..].join("");
        use base64::Engine;
        let public_key = base64::engine::general_purpose::STANDARD.decode(b64)?;
        return Ok((name, ttl, flags, protocol, alg, public_key));
    }
    bail!("no DNSKEY record found in .key file");
}

pub fn parse_private_file(txt: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in txt.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .context("malformed private key field")?;
        let k = k.trim();
        let k = [
            "Publish",
            "Activate",
            "Inactive",
            "Delete",
            "Algorithm",
            "Engine",
            "Module",
            "Server",
            "Slot",
            "TokenLabel",
            "Pin",
            "PinFile",
            "Label",
            "Id",
            "PrivateId",
            "PublicId",
            "Endpoint",
            "Insecure",
            "Username",
            "Password",
            "PasswordFile",
            "TlsCa",
            "Path",
            "Pkcs8File",
            "Spare",
            "Created",
        ]
        .into_iter()
        .find(|name| name.eq_ignore_ascii_case(k))
        .unwrap_or(k);
        ensure!(
            map.insert(k.to_owned(), v.trim().to_owned()).is_none(),
            "duplicate private key field {k}"
        );
    }
    if !map.contains_key("Algorithm") {
        bail!("private key missing Algorithm");
    }
    Ok(map)
}

/// Parse `Spare:` private-file values (`yes` / `true` / `1`).
pub fn parse_spare_flag(raw: Option<&str>) -> bool {
    raw.map(|s| s.trim().to_ascii_lowercase())
        .is_some_and(|s| matches!(s.as_str(), "yes" | "true" | "1"))
}

/// Count spare keys by SEP role (ZSK = non-SEP, KSK/CSK = SEP).
pub fn count_spares(keys: &[DnssecKey]) -> (usize, usize) {
    let mut zsk = 0usize;
    let mut ksk = 0usize;
    for k in keys {
        if !k.spare {
            continue;
        }
        if k.signer.is_sep() {
            ksk += 1;
        } else {
            zsk += 1;
        }
    }
    (zsk, ksk)
}

/// Storage affinity for matching spares to an active peer key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageAffinity {
    Disk,
    Pkcs8,
    Hsm {
        engine: String,
        server: Option<String>,
    },
}

impl StorageAffinity {
    pub fn from_key(key: &DnssecKey) -> Result<Self> {
        let base = key.base_path();
        if let Some(eng) = crate::crypto::hsm::EngineFields::read_from_base(&base)? {
            return Ok(Self::Hsm {
                engine: eng.engine,
                server: eng.server,
            });
        }
        if crate::crypto::pkcs8::private_is_pkcs8(&base)? {
            return Ok(Self::Pkcs8);
        }
        Ok(Self::Disk)
    }

    pub fn matches_key(&self, key: &DnssecKey) -> Result<bool> {
        Ok(Self::from_key(key)? == *self)
    }
}

/// Pick the oldest matching spare (FIFO by `Created:`, then key tag, then path).
///
/// Match: spare + SEP role + algorithm + optional storage affinity.
pub fn find_oldest_spare<'a>(
    keys: &'a [DnssecKey],
    sep: bool,
    alg: Algorithm,
    affinity: Option<&StorageAffinity>,
) -> Result<Option<&'a DnssecKey>> {
    let mut candidates: Vec<&DnssecKey> = Vec::new();
    for k in keys {
        if !k.spare {
            continue;
        }
        if k.signer.is_sep() != sep || k.algorithm != alg {
            continue;
        }
        if let Some(aff) = affinity {
            if !aff.matches_key(k)? {
                continue;
            }
        }
        candidates.push(k);
    }
    candidates.sort_by(|a, b| {
        a.created
            .cmp(&b.created)
            .then_with(|| a.key_tag.cmp(&b.key_tag))
            .then_with(|| a.private_file.cmp(&b.private_file))
    });
    Ok(candidates.into_iter().next())
}

pub fn parse_bind_time(s: &str) -> Option<i64> {
    // A truncated calendar timestamp must not silently become a Unix time.
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() == 14 {
        let y: i32 = s[0..4].parse().ok()?;
        let mo: u8 = s[4..6].parse().ok()?;
        let d: u8 = s[6..8].parse().ok()?;
        let h: u8 = s[8..10].parse().ok()?;
        let mi: u8 = s[10..12].parse().ok()?;
        let se: u8 = s[12..14].parse().ok()?;
        let date = time::Date::from_calendar_date(y, time::Month::try_from(mo).ok()?, d).ok()?;
        let tod = time::Time::from_hms(h, mi, se).ok()?;
        let dt = date.with_time(tod);
        return Some(dt.assume_utc().unix_timestamp());
    }
    s.parse::<u32>().ok().map(i64::from)
}

/// Format a unix timestamp as BIND `YYYYMMDDHHMMSS` UTC.
pub fn format_bind_time(ts: i64) -> Result<String> {
    let dt = time::OffsetDateTime::from_unix_timestamp(ts).context("timestamp out of range")?;
    Ok(format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

fn build_hsm_signer(
    engine: &str,
    fields: &BTreeMap<String, String>,
    algorithm: Algorithm,
    flags: u16,
    public_key: &[u8],
    key_tag: u16,
    priv_path: &Path,
) -> Result<Arc<dyn Signer>> {
    let registry = crate::crypto::hsm::global_hsm();
    match engine {
        "pkcs11" => {
            #[cfg(feature = "hsm-pkcs11")]
            {
                use crate::crypto::hsm::{Pkcs11Pool, Pkcs11Signer};
                let pool = if let Some(server) = fields.get("Server") {
                    let reg = registry.context(
                        "Engine: pkcs11 with Server= requires [[hsm.pkcs11]] / --hsm-config",
                    )?;
                    reg.pkcs11
                        .get(server)
                        .cloned()
                        .with_context(|| format!("unknown PKCS#11 server id {server}"))?
                } else {
                    let module = fields
                        .get("Module")
                        .context("Engine: pkcs11 requires Module= or Server=")?;
                    let pin = if let Some(pf) = fields.get("PinFile") {
                        std::fs::read_to_string(pf)
                            .with_context(|| format!("reading PinFile {pf}"))?
                            .trim()
                            .to_owned()
                    } else {
                        fields
                            .get("Pin")
                            .context("Engine: pkcs11 requires Pin= or PinFile=")?
                            .clone()
                    };
                    let slot = fields
                        .get("Slot")
                        .map(|s| s.parse::<u64>().context("Slot"))
                        .transpose()?;
                    let token = fields.get("TokenLabel").map(|s| s.as_str());
                    Arc::new(Pkcs11Pool::open_inline(
                        Path::new(module),
                        slot,
                        token,
                        &pin,
                    )?)
                };
                let label = fields.get("Label").cloned();
                let cka_id = fields
                    .get("Id")
                    .map(|hex| hex::decode(hex.trim()).context("Id hex"))
                    .transpose()?;
                Ok(Arc::new(Pkcs11Signer::new(
                    pool,
                    label,
                    cka_id,
                    algorithm,
                    flags,
                    public_key.to_vec(),
                    key_tag,
                )?))
            }
            #[cfg(not(feature = "hsm-pkcs11"))]
            {
                let _ = (fields, algorithm, flags, public_key, key_tag, registry);
                bail!("Engine: pkcs11 requires building with --features hsm-pkcs11 (or hsm)");
            }
        }
        "kmip" => {
            #[cfg(feature = "hsm-kmip")]
            {
                use crate::crypto::hsm::{KmipPool, KmipServerConfig, KmipSigner};
                let private_id = fields
                    .get("PrivateId")
                    .context("Engine: kmip requires PrivateId=")?
                    .clone();
                let pool = if let Some(server) = fields.get("Server") {
                    let reg = registry.context(
                        "Engine: kmip with Server= requires [[hsm.kmip]] / --hsm-config",
                    )?;
                    reg.kmip
                        .get(server)
                        .cloned()
                        .with_context(|| format!("unknown KMIP server id {server}"))?
                } else {
                    let endpoint = fields
                        .get("Endpoint")
                        .context("Engine: kmip requires Endpoint= or Server=")?
                        .clone();
                    let insecure = fields
                        .get("Insecure")
                        .map(|s| matches!(s.to_ascii_lowercase().as_str(), "yes" | "true" | "1"))
                        .unwrap_or(false);
                    Arc::new(KmipPool::open(&KmipServerConfig {
                        id: "_inline".into(),
                        endpoint,
                        username: fields.get("Username").cloned(),
                        password: fields.get("Password").cloned(),
                        password_file: fields.get("PasswordFile").map(PathBuf::from),
                        tls_ca: fields.get("TlsCa").map(PathBuf::from),
                        tls_client_cert: fields.get("TlsClientCert").map(PathBuf::from),
                        tls_client_key: fields.get("TlsClientKey").map(PathBuf::from),
                        insecure,
                        tls_server_name: None,
                        connect_timeout_secs: 10,
                        read_timeout_secs: 30,
                        write_timeout_secs: 30,
                        pool_size: 8,
                    })?)
                };
                Ok(Arc::new(KmipSigner::new(
                    pool,
                    private_id,
                    algorithm,
                    flags,
                    public_key.to_vec(),
                    key_tag,
                )?))
            }
            #[cfg(not(feature = "hsm-kmip"))]
            {
                let _ = (fields, algorithm, flags, public_key, key_tag, registry);
                bail!("Engine: kmip requires building with --features hsm-kmip (or hsm)");
            }
        }
        "tpm" => {
            #[cfg(feature = "tpm")]
            {
                use crate::crypto::hsm::{tpm, TpmSigner};
                let server = fields
                    .get("Server")
                    .context("Engine: tpm requires Server=")?;
                let pool = if let Some(reg) = registry {
                    if let Some(p) = reg.tpm.get(server) {
                        p.clone()
                    } else {
                        bail!("unknown TPM server id {server}");
                    }
                } else {
                    bail!("Engine: tpm with Server= requires [[hsm.tpm]] / --hsm-config");
                };
                let path_field = fields
                    .get("Path")
                    .context("Engine: tpm requires Path= sidecar")?;
                let sidecar = tpm::resolve_sidecar_path(priv_path, path_field)?;
                Ok(Arc::new(TpmSigner::new(
                    pool,
                    sidecar,
                    algorithm,
                    flags,
                    public_key.to_vec(),
                    key_tag,
                )?))
            }
            #[cfg(not(feature = "tpm"))]
            {
                let _ = (
                    fields, algorithm, flags, public_key, key_tag, registry, priv_path,
                );
                bail!("Engine: tpm requires building with --features tpm (Linux only)");
            }
        }
        other => bail!("unsupported Engine {other}"),
    }
}

/// RFC 4034 Appendix B key tag.
pub fn compute_key_tag(flags: u16, protocol: u8, algorithm: u8, public_key: &[u8]) -> u16 {
    let mut rdata = Vec::with_capacity(4 + public_key.len());
    rdata.extend_from_slice(&flags.to_be_bytes());
    rdata.push(protocol);
    rdata.push(algorithm);
    rdata.extend_from_slice(public_key);
    let mut ac: u32 = 0;
    for (i, &b) in rdata.iter().enumerate() {
        ac += if i % 2 == 0 {
            u32::from(b) << 8
        } else {
            u32::from(b)
        };
    }
    ac += ac >> 16;
    (ac & 0xffff) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keygen::{generate_key, generate_key_format, KeyFormat};
    use std::fs;

    // 1024-bit RSA fixture (BIND field names); aws-lc must refuse it.
    const RSA1024_PUB: &str = "AwEAAb9sk14rHUnncc7S2hPAs6zZ7zan2K5k2Sl5iVHgjLFgvsQ0GTaMzAlYth+4Kh/BSc/IJeTOfSqo/t+KLQjv6oseIhoEboYpAZqI6vAkDO15RDyqIngRpPVH9OMPtcasQVmjv+9pwtObwS6kZnTY2mCuOUNwIuw/352MTjgWB1qR";
    const RSA1024_PRIV: &str = "Private-key-format: v1.3\n\
Algorithm: 8 (RSASHA256)\n\
Modulus: v2yTXisdSedxztLaE8CzrNnvNqfYrmTZKXmJUeCMsWC+xDQZNozMCVi2H7gqH8FJz8gl5M59Kqj+34otCO/qix4iGgRuhikBmojq8CQM7XlEPKoieBGk9Uf04w+1xqxBWaO/72nC05vBLqRmdNjaYK45Q3Ai7D/fnYxOOBYHWpE=\n\
PublicExponent: AQAB\n\
PrivateExponent: OANkZ/TDwEFqSvPl/kuwB89JsTuSKw21ge5fYUcMxEaj67O3AQBYIBAGUufH47zihVtywy4s8BO9aNn87ZWOkp6f+zqBdiw0clzMON6ROdUCzmzVTYPQPs6id56tA1kLTU/dCywxAVw/YjzNgWG+XRXSWsi2U6+++1480ilTz8U=\n\
Prime1: 80ssO/wIWAE0ow1Gm5q9eUMIn45Zddiw0n3LS9DXaMQIPgRgWOx/ZervWcQBGJ7W7YePmXOXPTZ1BpP1v2IqXw==\n\
Prime2: yWvoxT9eK2vuwH5JJ1d/MspU7O7xl9YcZi0zb7tPpR4owoThKTXxWuy7/5n5Dc8TvgFL4vORiQayC0/OaTOBDw==\n\
Exponent1: RQbU/Afbziw5ZPGFUOysSVVNgwd+NkNOl8n8/fu4wg6sT/wp4dDnrGDlm9BSh0u5qxbFFUKIbGOg/EbKeIw/fQ==\n\
Exponent2: XeebO+qRIrlNNB0sSdU3DhzafyPfKqS91L0aD+tJ9HcdFaMRvj7R6UwZUc8dF90FHT5JfOOFZFbkxvVMDCvg7Q==\n\
Coefficient: Vw0YnciS9EYGzkvfMI0e5b4UpCpEy+48VeJJbzpT7bW8WqWGiL8iQpg8TByHR0yrsT1eKOEZa90mH9wme+49RQ==\n";

    fn write_pair(dir: &Path, stem: &str, key: &str, private: &str) -> PathBuf {
        let base = dir.join(stem);
        fs::write(with_suffix(&base, ".key"), key).unwrap();
        fs::write(with_suffix(&base, ".private"), private).unwrap();
        base
    }

    fn err_text(r: Result<DnssecKey>) -> String {
        format!("{:#}", r.err().expect("expected error"))
    }

    /// Generate an Ed25519 pair and return (dir, base).
    fn ed25519_pair(format: KeyFormat) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let base = generate_key_format(
            "example.com.",
            Algorithm::Ed25519,
            false,
            0,
            dir.path(),
            format,
            false,
        )
        .unwrap();
        (dir, base)
    }

    #[test]
    fn bind_ed25519_roundtrip_loads() {
        let (_dir, base) = ed25519_pair(KeyFormat::Bind);
        let k = load_key_pair(&base).unwrap();
        assert_eq!(k.algorithm, Algorithm::Ed25519);
        assert_eq!(k.flags, 256);
        assert_eq!(k.name, "example.com.");
        assert_eq!(k.key_tag, compute_key_tag(256, 3, 15, &k.public_key));
        assert_eq!(k.signer.public_key_bytes(), k.public_key.as_slice());
        assert!(!k.spare);
        assert!(k.is_published(k.created.unwrap_or(0)));
    }

    #[test]
    fn spare_key_is_never_published_and_fifo_order() {
        use crate::crypto::keygen::generate_key_spare;
        use crate::crypto::settime::{set_key_timing, KeyTimingUpdate};
        let dir = tempfile::tempdir().unwrap();
        let a = generate_key_spare(
            "example.com.",
            Algorithm::Ed25519,
            false,
            0,
            dir.path(),
            true,
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        let b = generate_key_spare(
            "example.com.",
            Algorithm::Ed25519,
            false,
            0,
            dir.path(),
            true,
        )
        .unwrap();
        let keys = load_keys_from_dir(dir.path(), "example.com.").unwrap();
        assert_eq!(count_spares(&keys), (2, 0));
        let ka = load_key_pair(&a).unwrap();
        let kb = load_key_pair(&b).unwrap();
        assert!(ka.spare && kb.spare);
        assert!(!ka.is_published(1_700_000_000));
        assert!(!ka.is_active(1_700_000_000));
        let oldest = find_oldest_spare(&keys, false, Algorithm::Ed25519, None)
            .unwrap()
            .unwrap();
        assert_eq!(oldest.key_tag, ka.key_tag);
        assert!(ka.created.unwrap() <= kb.created.unwrap());
        // Claim clears Spare: when publish/activate are set.
        set_key_timing(
            &a,
            &KeyTimingUpdate::default()
                .set_publish(1_700_000_000)
                .set_activate(1_700_000_000)
                .clear_spare(),
        )
        .unwrap();
        let claimed = load_key_pair(&a).unwrap();
        assert!(!claimed.spare);
        assert!(claimed.is_published(1_700_000_000));
        let keys2 = load_keys_from_dir(dir.path(), "example.com.").unwrap();
        assert_eq!(count_spares(&keys2), (1, 0));
    }

    #[test]
    fn key_file_without_dnskey_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let base = write_pair(
            dir.path(),
            "Kbad.+015+00001",
            "; only a comment\n",
            "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\n",
        );
        let e = err_text(load_key_pair(&base));
        assert!(e.contains("no DNSKEY record"), "{e}");
    }

    #[test]
    fn key_file_bad_base64_or_fields_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let priv_ok = "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\n";
        let base = write_pair(
            dir.path(),
            "Kb64.+015+00001",
            "example.com. IN DNSKEY 256 3 15 !!!notbase64!!!\n",
            priv_ok,
        );
        assert!(load_key_pair(&base).is_err());
        let base = write_pair(
            dir.path(),
            "Kflags.+015+00002",
            "example.com. IN DNSKEY x 3 15 AAAA\n",
            priv_ok,
        );
        assert!(load_key_pair(&base).is_err());
        // Incomplete record is skipped, then "no DNSKEY record".
        let base = write_pair(
            dir.path(),
            "Kshort.+015+00003",
            "example.com. IN DNSKEY 256\n",
            priv_ok,
        );
        assert!(err_text(load_key_pair(&base)).contains("no DNSKEY record"));
    }

    #[test]
    fn missing_key_or_private_file_reports_path() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("Knone.+015+00001");
        let e = err_text(load_key_pair(&base));
        assert!(e.contains(".key"), "{e}");
        fs::write(
            with_suffix(&base, ".key"),
            "example.com. IN DNSKEY 256 3 15 AAAA\n",
        )
        .unwrap();
        let e = err_text(load_key_pair(&base));
        assert!(e.contains(".private"), "{e}");
    }

    #[test]
    fn protocol_and_flags_validated() {
        let dir = tempfile::tempdir().unwrap();
        let priv_ok = "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\n";
        let base = write_pair(
            dir.path(),
            "Kproto.+015+00001",
            "example.com. IN DNSKEY 256 2 15 AAAA\n",
            priv_ok,
        );
        assert!(err_text(load_key_pair(&base)).contains("protocol must be 3"));
        let base = write_pair(
            dir.path(),
            "Kflags.+015+00001",
            "example.com. IN DNSKEY 512 3 15 AAAA\n",
            priv_ok,
        );
        assert!(err_text(load_key_pair(&base)).contains("unsupported DNSKEY flags"));
    }

    #[test]
    fn unsupported_algorithm_number_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let base = write_pair(
            dir.path(),
            "Kalg.+007+00001",
            "example.com. IN DNSKEY 256 3 7 AAAA\n",
            "Private-key-format: v1.3\nAlgorithm: 7 (NSEC3RSASHA1)\n",
        );
        assert!(err_text(load_key_pair(&base)).contains("unsupported DNSSEC algorithm 7"));
    }

    #[test]
    fn private_algorithm_mismatch_rejected() {
        let (_dir, base) = ed25519_pair(KeyFormat::Bind);
        let priv_path = with_suffix(&base, ".private");
        let txt = fs::read_to_string(&priv_path)
            .unwrap()
            .replace("Algorithm: 15 (ED25519)", "Algorithm: 13 (ECDSAP256SHA256)");
        fs::write(&priv_path, txt).unwrap();
        assert!(err_text(load_key_pair(&base)).contains("does not match DNSKEY algorithm"));
    }

    #[test]
    fn malformed_private_files_rejected() {
        // Line without a colon.
        assert!(parse_private_file("Algorithm: 15\nnonsense\n").is_err());
        // Missing Algorithm.
        let e = parse_private_file("Private-key-format: v1.3\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("missing Algorithm"), "{e}");
        // Duplicate field (case-insensitive canonical names).
        let e = parse_private_file("Algorithm: 15\nalgorithm: 13\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("duplicate"), "{e}");
        // Comments / blank lines are fine.
        let m = parse_private_file("; c\n\nAlgorithm: 15 (ED25519)\nEngine: pkcs8\n").unwrap();
        assert_eq!(m["Engine"], "pkcs8");
    }

    #[test]
    fn invalid_timing_and_lifecycle_rejected() {
        let (_dir, base) = ed25519_pair(KeyFormat::Bind);
        let priv_path = with_suffix(&base, ".private");
        let orig = fs::read_to_string(&priv_path).unwrap();
        fs::write(&priv_path, format!("{orig}Delete: 2024-01-01\n")).unwrap();
        assert!(err_text(load_key_pair(&base)).contains("invalid Delete time"));
        // Inactive after Delete.
        fs::write(
            &priv_path,
            format!("{orig}Inactive: 20300101000000\nDelete: 20290101000000\n"),
        )
        .unwrap();
        let e = err_text(load_key_pair(&base));
        assert!(e.contains("Inactive must not follow Delete"), "{e}");
    }

    #[test]
    fn bind_time_parse_and_format() {
        assert_eq!(parse_bind_time("20000101000000"), Some(946_684_800));
        assert_eq!(parse_bind_time("946684800"), Some(946_684_800));
        // 13 digits: neither a Unix time that fits u32 nor a calendar stamp.
        assert_eq!(parse_bind_time("2000010100000"), None);
        assert_eq!(parse_bind_time("20001301000000"), None);
        assert_eq!(parse_bind_time("2000-01-01"), None);
        assert_eq!(parse_bind_time("-1"), None);
        assert_eq!(format_bind_time(946_684_800).unwrap(), "20000101000000");
    }

    #[test]
    fn engine_dispatch_errors() {
        let (_dir, base) = ed25519_pair(KeyFormat::Bind);
        let priv_path = with_suffix(&base, ".private");
        let orig = fs::read_to_string(&priv_path).unwrap();

        fs::write(&priv_path, format!("{orig}Engine: nonesuch\n")).unwrap();
        let e = err_text(load_key_pair(&base));
        assert!(e.contains("unsupported private key Engine"), "{e}");

        // pkcs8 without Path:
        fs::write(&priv_path, format!("{orig}Engine: pkcs8\n")).unwrap();
        let e = err_text(load_key_pair(&base));
        assert!(
            e.contains("PKCS#8 Engine") && e.contains("requires Path"),
            "{e}"
        );

        // pkcs8 pointing at a missing sidecar
        fs::write(
            &priv_path,
            format!("{orig}Engine: pkcs8\nPath: missing.pem\n"),
        )
        .unwrap();
        let e = err_text(load_key_pair(&base));
        assert!(e.contains("missing.pem"), "{e}");

        // HSM engines fail without registry / feature / required fields; never succeed.
        for engine in ["pkcs11", "kmip", "tpm"] {
            fs::write(&priv_path, format!("{orig}Engine: {engine}\n")).unwrap();
            let e = err_text(load_key_pair(&base));
            assert!(e.contains(&format!("HSM Engine={engine}")), "{e}");
        }
    }

    #[test]
    fn engine_name_is_case_insensitive() {
        let (_dir, base) = ed25519_pair(KeyFormat::Pkcs8);
        let priv_path = with_suffix(&base, ".private");
        let txt = fs::read_to_string(&priv_path)
            .unwrap()
            .replace("Engine: pkcs8", "Engine: PKCS8");
        fs::write(&priv_path, txt).unwrap();
        assert!(load_key_pair(&base).is_ok());
    }

    #[test]
    fn pkcs8_sidecar_loads_and_signs() {
        let (_dir, base) = ed25519_pair(KeyFormat::Pkcs8);
        assert!(crate::crypto::pkcs8::private_is_pkcs8(&base).unwrap());
        let k = load_key_pair(&base).unwrap();
        let sig = k.signer.sign(b"hello").unwrap();
        assert_eq!(sig.len(), 64);
        let info = crate::verify::DnskeyInfo {
            algorithm: 15,
            key_tag: k.key_tag,
            flags: k.flags,
            public_key: k.public_key.clone(),
            approved: true,
        };
        crate::verify::verify_sig(&info, b"hello", &sig).unwrap();
        assert!(crate::verify::verify_sig(&info, b"HELLO", &sig).is_err());
    }

    #[test]
    fn pkcs8_sidecar_must_match_dnskey() {
        let (_d1, a) = ed25519_pair(KeyFormat::Pkcs8);
        let (_d2, b) = ed25519_pair(KeyFormat::Pkcs8);
        // Swap in the other key's PEM.
        fs::copy(with_suffix(&b, ".pem"), with_suffix(&a, ".pem")).unwrap();
        let e = err_text(load_key_pair(&a));
        assert!(e.contains("PKCS#8"), "{e}");
    }

    #[test]
    fn rsa_below_2048_is_rejected() {
        // Keygen refuses small sizes outright.
        let dir = tempfile::tempdir().unwrap();
        for bits in [0, 512, 1024] {
            assert!(
                generate_key(
                    "example.com.",
                    Algorithm::Rsasha256,
                    false,
                    bits,
                    dir.path()
                )
                .is_err(),
                "bits={bits}"
            );
        }
        // Loading an existing 1024-bit BIND key fails in aws-lc.
        let base = write_pair(
            dir.path(),
            "Krsa.+008+00001",
            &format!("example.com. IN DNSKEY 256 3 8 {RSA1024_PUB}\n"),
            RSA1024_PRIV,
        );
        let e = err_text(load_key_pair(&base));
        assert!(e.contains("RSA"), "{e}");
    }

    #[test]
    fn load_keys_from_dir_filters_zone_and_surfaces_broken_keys() {
        let dir = tempfile::tempdir().unwrap();
        generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        generate_key("other.test.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        let keys = load_keys_from_dir(dir.path(), "example.com").unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|k| k.name == "example.com."));
        assert!(load_keys_from_dir(dir.path(), "absent.test.")
            .unwrap()
            .is_empty());

        // A broken key for the zone must fail the whole load.
        write_pair(
            dir.path(),
            "Kexample.com.+015+99999",
            "example.com. IN DNSKEY 256 3 15 AAAA\n",
            "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\nPrivateKey: AAAA\n",
        );
        assert!(load_keys_from_dir(dir.path(), "example.com.").is_err());
        // ...but not for a different zone.
        assert_eq!(
            load_keys_from_dir(dir.path(), "other.test.").unwrap().len(),
            1
        );
    }

    #[test]
    fn purge_removes_pkcs8_sidecar() {
        let (dir, base) = ed25519_pair(KeyFormat::Pkcs8);
        assert!(with_suffix(&base, ".pem").exists());
        purge_key_files(&base).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
