//! PKCS#11 (`cryptoki`) DNSSEC signer.

use super::{read_secret, Pkcs11ServerConfig};
use crate::crypto::algorithm::Algorithm;
use crate::crypto::traits::Signer;
use anyhow::{bail, ensure, Context, Result};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use time::OffsetDateTime;

/// Shared PKCS#11 module + authenticated session.
pub struct Pkcs11Pool {
    pub id: String,
    session: Mutex<Session>,
    /// Keep the module alive for the session lifetime.
    _ctx: Arc<Pkcs11>,
}

impl std::fmt::Debug for Pkcs11Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Pool").field("id", &self.id).finish()
    }
}

type ModuleCache = HashMap<(PathBuf, String), Arc<Pkcs11>>;

fn shared_module(module: &Path) -> Result<Arc<Pkcs11>> {
    // SoftHSM reads SOFTHSM2_CONF at C_Initialize; include it in the cache key
    // so lab/tests that swap token dirs do not reuse a stale context.
    static MODULES: OnceLock<Mutex<ModuleCache>> = OnceLock::new();
    let map = MODULES.get_or_init(|| Mutex::new(HashMap::new()));
    let path = std::fs::canonicalize(module).unwrap_or_else(|_| module.to_path_buf());
    let conf = std::env::var("SOFTHSM2_CONF").unwrap_or_default();
    let key = (path.clone(), conf);
    let mut guard = map.lock().expect("pkcs11 module map");
    if let Some(existing) = guard.get(&key) {
        return Ok(existing.clone());
    }
    // PKCS#11 allows one live C_Initialize per process. Finalize any prior
    // SoftHSM context before re-init with a new SOFTHSM2_CONF.
    if !guard.is_empty() {
        guard.clear();
        // Best-effort: cryptoki drops finalize on Drop of the last Arc.
    }
    let ctx =
        Pkcs11::new(&path).with_context(|| format!("loading PKCS#11 module {}", path.display()))?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) => {}
        Err(e) => {
            let msg = e.to_string();
            if !msg.contains("AlreadyInitialized") && !msg.to_ascii_lowercase().contains("already")
            {
                return Err(e).context("C_Initialize");
            }
        }
    }
    let arc = Arc::new(ctx);
    guard.insert(key, arc.clone());
    Ok(arc)
}

impl Pkcs11Pool {
    pub fn open(cfg: &Pkcs11ServerConfig) -> Result<Self> {
        let pin = read_secret(cfg.pin.as_deref(), cfg.pin_file.as_deref())?
            .context("pkcs11 pin or pin_file required")?;
        let ctx = shared_module(&cfg.module)?;

        let slots = ctx.get_slots_with_token().context("list PKCS#11 slots")?;
        ensure!(!slots.is_empty(), "no PKCS#11 slots with a token");
        let slot = if let Some(id) = cfg.slot {
            slots
                .into_iter()
                .find(|s| usize::from(*s) as u64 == id)
                .with_context(|| format!("PKCS#11 slot {id} not found"))?
        } else if let Some(label) = &cfg.token_label {
            let mut found = None;
            for s in slots {
                let info = ctx.get_token_info(s).ok();
                if info
                    .as_ref()
                    .map(|i| i.label().trim() == label.as_str())
                    .unwrap_or(false)
                {
                    found = Some(s);
                    break;
                }
            }
            found.with_context(|| format!("PKCS#11 token label {label:?} not found"))?
        } else {
            slots[0]
        };

        let session = ctx.open_rw_session(slot).context("open PKCS#11 session")?;
        match session.login(UserType::User, Some(&AuthPin::new(pin.as_str().into()))) {
            Ok(()) => {}
            Err(e) => {
                let msg = e.to_string();
                // Some tokens/sessions report already-logged-in after a prior pool open.
                if !msg.contains("UserAlreadyLoggedIn")
                    && !msg.to_ascii_lowercase().contains("already logged")
                {
                    return Err(e).context("PKCS#11 login");
                }
            }
        }

        Ok(Self {
            id: cfg.id.clone(),
            session: Mutex::new(session),
            _ctx: ctx,
        })
    }

    /// Open from inline private-file fields (no registry id).
    pub fn open_inline(
        module: &Path,
        slot: Option<u64>,
        token_label: Option<&str>,
        pin: &str,
    ) -> Result<Self> {
        Self::open(&Pkcs11ServerConfig {
            id: "_inline".into(),
            module: module.to_path_buf(),
            slot,
            token_label: token_label.map(|s| s.to_owned()),
            pin: Some(pin.to_owned()),
            pin_file: None,
        })
    }
}

pub struct Pkcs11Signer {
    pool: Arc<Pkcs11Pool>,
    label: Option<String>,
    cka_id: Option<Vec<u8>>,
    algorithm: Algorithm,
    key_tag: u16,
    flags: u16,
    public_key: Vec<u8>,
}

impl Pkcs11Signer {
    pub fn new(
        pool: Arc<Pkcs11Pool>,
        label: Option<String>,
        cka_id: Option<Vec<u8>>,
        algorithm: Algorithm,
        flags: u16,
        public_key: Vec<u8>,
        key_tag: u16,
    ) -> Result<Self> {
        ensure!(
            label.is_some() || cka_id.is_some(),
            "PKCS#11 key needs Label or Id"
        );
        match algorithm {
            Algorithm::Rsasha256
            | Algorithm::Ecdsap256sha256
            | Algorithm::Ecdsap384sha384
            | Algorithm::Ed25519 => {}
            other => bail!("PKCS#11 does not support algorithm {}", other.mnemonic()),
        }
        Ok(Self {
            pool,
            label,
            cka_id,
            algorithm,
            key_tag,
            flags,
            public_key,
        })
    }

    fn find_private(&self, session: &Session) -> Result<cryptoki::object::ObjectHandle> {
        let mut template = vec![
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Sign(true),
        ];
        if let Some(label) = &self.label {
            template.push(Attribute::Label(label.as_bytes().to_vec()));
        }
        if let Some(id) = &self.cka_id {
            template.push(Attribute::Id(id.clone()));
        }
        let objs = session.find_objects(&template).context("C_FindObjects")?;
        ensure!(!objs.is_empty(), "PKCS#11 private key not found");
        ensure!(
            objs.len() == 1,
            "PKCS#11 private key match is ambiguous ({} objects)",
            objs.len()
        );
        Ok(objs[0])
    }

    fn mechanism_and_data(&self, message: &[u8]) -> Result<(Mechanism<'_>, Vec<u8>)> {
        match self.algorithm {
            Algorithm::Rsasha256 => Ok((Mechanism::Sha256RsaPkcs, message.to_vec())),
            Algorithm::Ecdsap256sha256 => {
                let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, message);
                Ok((Mechanism::Ecdsa, digest.as_ref().to_vec()))
            }
            Algorithm::Ecdsap384sha384 => {
                let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, message);
                Ok((Mechanism::Ecdsa, digest.as_ref().to_vec()))
            }
            Algorithm::Ed25519 => Ok((
                Mechanism::Eddsa(cryptoki::mechanism::eddsa::EddsaParams::new(
                    cryptoki::mechanism::eddsa::EddsaSignatureScheme::Ed25519,
                )),
                message.to_vec(),
            )),
            other => bail!("unsupported PKCS#11 algorithm {}", other.mnemonic()),
        }
    }
}

impl Signer for Pkcs11Signer {
    fn algorithm(&self) -> u8 {
        self.algorithm.number()
    }
    fn key_tag(&self) -> u16 {
        self.key_tag
    }
    fn flags(&self) -> u16 {
        self.flags
    }
    fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let session = self.pool.session.lock().expect("pkcs11 session");
        let handle = self.find_private(&session)?;
        let (mech, data) = self.mechanism_and_data(message)?;
        let sig = session
            .sign(&mech, handle, &data)
            .context("PKCS#11 C_Sign")?;
        // SoftHSM CKM_ECDSA returns raw r||s; some modules return DER.
        match self.algorithm {
            Algorithm::Ecdsap256sha256 => super::ecdsa_der_to_raw(&sig, 32),
            Algorithm::Ecdsap384sha384 => super::ecdsa_der_to_raw(&sig, 48),
            _ => Ok(sig),
        }
    }
}

/// Result of generating a DNSSEC key pair inside a PKCS#11 token.
pub struct GeneratedPkcs11Key {
    pub public_key: Vec<u8>,
    pub label: String,
    pub cka_id: Vec<u8>,
}

/// Generate a DNSSEC key pair in the token (algs 8 / 13 / 14).
pub fn generate_dnssec_keypair(
    pool: &Pkcs11Pool,
    alg: Algorithm,
    label: &str,
    bits: u32,
) -> Result<GeneratedPkcs11Key> {
    match alg {
        Algorithm::Ecdsap256sha256 => generate_ec(pool, label, oid_secp256r1(), 65),
        Algorithm::Ecdsap384sha384 => generate_ec(pool, label, oid_secp384r1(), 97),
        Algorithm::Rsasha256 => generate_rsa(pool, label, bits.max(2048)),
        other => bail!(
            "PKCS#11 keygen does not support algorithm {}",
            other.mnemonic()
        ),
    }
}

/// SoftHSM / lab helper (ECDSA P-256).
pub fn generate_ecdsa_p256_for_tests(
    pool: &Pkcs11Pool,
    label: &str,
) -> Result<(Vec<u8>, /* cka_id */ Vec<u8>)> {
    let g = generate_dnssec_keypair(pool, Algorithm::Ecdsap256sha256, label, 0)?;
    Ok((g.public_key, g.cka_id))
}

/// Destroy public+private objects matching label (and optional CKA_ID hex).
pub fn destroy_by_label(pool: &Pkcs11Pool, label: &str, id_hex: Option<&str>) -> Result<()> {
    let session = pool.session.lock().expect("pkcs11 session");
    let cka_id = id_hex
        .map(|h| hex::decode(h.trim()).context("Id hex"))
        .transpose()?;
    for class in [ObjectClass::PRIVATE_KEY, ObjectClass::PUBLIC_KEY] {
        let mut template = vec![
            Attribute::Class(class),
            Attribute::Label(label.as_bytes().to_vec()),
        ];
        if let Some(id) = &cka_id {
            template.push(Attribute::Id(id.clone()));
        }
        let objs = session.find_objects(&template).unwrap_or_default();
        for h in objs {
            session.destroy_object(h).context("C_DestroyObject")?;
        }
    }
    Ok(())
}

fn fresh_cka_id() -> Vec<u8> {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    OffsetDateTime::now_utc()
        .unix_timestamp_nanos()
        .hash(&mut h);
    std::thread::current().id().hash(&mut h);
    let n = h.finish();
    n.to_be_bytes().to_vec()
}

fn generate_ec(
    pool: &Pkcs11Pool,
    label: &str,
    curve_oid: &[u8],
    uncompressed_len: usize,
) -> Result<GeneratedPkcs11Key> {
    let session = pool.session.lock().expect("pkcs11 session");
    let cka_id = fresh_cka_id();
    let pub_template = vec![
        Attribute::Token(true),
        Attribute::Private(false),
        Attribute::Verify(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(cka_id.clone()),
        Attribute::KeyType(KeyType::EC),
        Attribute::EcParams(curve_oid.to_vec()),
    ];
    let priv_template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(cka_id.clone()),
    ];
    let (pub_h, _priv_h) = session
        .generate_key_pair(&Mechanism::EccKeyPairGen, &pub_template, &priv_template)
        .context("generate EC key pair")?;
    let attrs = session
        .get_attributes(pub_h, &[AttributeType::EcPoint, AttributeType::Id])
        .context("read public key attributes")?;
    let mut ec_point = None;
    let mut id_out = None;
    for a in attrs {
        match a {
            Attribute::EcPoint(v) => ec_point = Some(v),
            Attribute::Id(v) => id_out = Some(v),
            _ => {}
        }
    }
    let point = ec_point.context("missing CKA_EC_POINT")?;
    let dns_pub = ec_point_to_dnssec(&point, uncompressed_len)?;
    Ok(GeneratedPkcs11Key {
        public_key: dns_pub,
        label: label.to_owned(),
        cka_id: id_out.unwrap_or(cka_id),
    })
}

fn generate_rsa(pool: &Pkcs11Pool, label: &str, bits: u32) -> Result<GeneratedPkcs11Key> {
    ensure!(bits >= 2048, "RSA below 2048 bits unsupported");
    let session = pool.session.lock().expect("pkcs11 session");
    let cka_id = fresh_cka_id();
    let pub_template = vec![
        Attribute::Token(true),
        Attribute::Private(false),
        Attribute::Verify(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(cka_id.clone()),
        Attribute::KeyType(KeyType::RSA),
        Attribute::ModulusBits((bits as u64).into()),
        Attribute::PublicExponent(vec![0x01, 0x00, 0x01]),
    ];
    let priv_template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
        Attribute::Label(label.as_bytes().to_vec()),
        Attribute::Id(cka_id.clone()),
    ];
    let (pub_h, _priv_h) = session
        .generate_key_pair(&Mechanism::RsaPkcsKeyPairGen, &pub_template, &priv_template)
        .context("generate RSA key pair")?;
    let attrs = session
        .get_attributes(
            pub_h,
            &[
                AttributeType::Modulus,
                AttributeType::PublicExponent,
                AttributeType::Id,
            ],
        )
        .context("read RSA public attributes")?;
    let mut modulus = None;
    let mut exponent = None;
    let mut id_out = None;
    for a in attrs {
        match a {
            Attribute::Modulus(v) => modulus = Some(v),
            Attribute::PublicExponent(v) => exponent = Some(v),
            Attribute::Id(v) => id_out = Some(v),
            _ => {}
        }
    }
    let n = modulus.context("missing CKA_MODULUS")?;
    let e = exponent.context("missing CKA_PUBLIC_EXPONENT")?;
    let dns_pub = rsa_dnssec_public(&e, &n)?;
    Ok(GeneratedPkcs11Key {
        public_key: dns_pub,
        label: label.to_owned(),
        cka_id: id_out.unwrap_or(cka_id),
    })
}

fn oid_secp256r1() -> &'static [u8] {
    // 1.2.840.10045.3.1.7
    &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
}

fn oid_secp384r1() -> &'static [u8] {
    // 1.3.132.0.34
    &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]
}

/// SoftHSM stores EC_POINT as OCTET STRING wrapping uncompressed point.
fn ec_point_to_dnssec(ec_point: &[u8], uncompressed_len: usize) -> Result<Vec<u8>> {
    let point = if ec_point.first() == Some(&0x04) && ec_point.len() > 1 && ec_point[1] & 0x80 == 0
    {
        let len = ec_point[1] as usize;
        ensure!(ec_point.len() >= 2 + len, "truncated EC_POINT");
        &ec_point[2..2 + len]
    } else {
        ec_point
    };
    ensure!(
        point.len() == uncompressed_len && point[0] == 0x04,
        "expected uncompressed EC point of {uncompressed_len} bytes"
    );
    Ok(point[1..].to_vec())
}

/// RFC 3110 RSA public key: exp_len | exponent | modulus.
fn rsa_dnssec_public(e: &[u8], n: &[u8]) -> Result<Vec<u8>> {
    let e = strip_leading_zeros(e);
    let n = strip_leading_zeros(n);
    ensure!(!e.is_empty() && !n.is_empty(), "empty RSA components");
    let mut out = Vec::with_capacity(3 + e.len() + n.len());
    if e.len() <= 255 {
        out.push(e.len() as u8);
    } else {
        ensure!(e.len() <= 0xffff, "RSA exponent too long");
        out.push(0);
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(e);
    out.extend_from_slice(n);
    Ok(out)
}

fn strip_leading_zeros(v: &[u8]) -> &[u8] {
    let i = v
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(v.len().saturating_sub(1));
    &v[i..]
}
