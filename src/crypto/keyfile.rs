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
    ensure!(
        matches!(flags, 256 | 257 | 384 | 385),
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

    let key_tag = compute_key_tag(flags, protocol, alg_num, &public_key);
    let signer: Arc<dyn Signer> = match fields.get("Engine").map(|s| s.to_ascii_lowercase()) {
        Some(engine) if engine == "pkcs8" => {
            crate::crypto::pkcs8::load_signer_from_private_fields(
                &priv_path,
                &fields,
                algorithm,
                flags,
                &public_key,
            )
            .with_context(|| format!("PKCS#8 Engine in {}", priv_path.display()))?
        }
        Some(engine) if engine == "pkcs11" || engine == "kmip" => {
            build_hsm_signer(&engine, &fields, algorithm, flags, &public_key, key_tag)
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
    ];
    for path in candidates.into_iter().chain(extras) {
        if path.exists() {
            std::fs::remove_file(&path)
                .with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

fn parse_key_file(txt: &str) -> Result<(String, Option<u32>, u16, u8, u8, Vec<u8>)> {
    for line in txt.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = line.split(';').next().unwrap().split_whitespace().collect();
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
