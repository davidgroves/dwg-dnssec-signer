//! Native TPM 2.0 DNSSEC signer (algorithms 8 and 13).
//!
//! Linux only. Private keys stay as TPM wrapped blobs on disk (`K*.tpm`).
//! The first signature loads the blob under an owner-hierarchy SRK; later
//! signatures reuse that transient handle and one HMAC auth session.

use super::{read_secret, TpmServerConfig};
use crate::crypto::algorithm::Algorithm;
use crate::crypto::awslc::rsa_dnskey_from_components;
use crate::crypto::traits::Signer;
use anyhow::{bail, ensure, Context as _, Result};
use base64::Engine;
use std::collections::HashMap;
use std::convert::TryFrom;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{KeyHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{
    HashingAlgorithm, PublicAlgorithm, RsaSchemeAlgorithm,
};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{
    Auth, Digest, EccScheme, HashScheme, HashcheckTicket, KeyedHashScheme, Private, Public,
    PublicBuilder, PublicKeyedHashParameters, RsaExponent, RsaScheme, SensitiveData, Signature,
    SignatureScheme, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;
use tss_esapi::utils::{
    create_restricted_decryption_rsa_public, create_unrestricted_signing_ecc_public,
    create_unrestricted_signing_rsa_public,
};
use tss_esapi::{Context, TctiNameConf};

const SIDECAR_MAGIC: &str = "dwg-tpm-v1";
const SEAL_MAGIC: &str = "dwg-tpm-seal-v1";

/// Shared TPM connection + owner SRK.
pub struct TpmPool {
    pub id: String,
    tcti: String,
    auth: Auth,
    inner: Mutex<TpmInner>,
}

struct LoadedKey {
    handle: KeyHandle,
    algorithm: Algorithm,
}

struct TpmInner {
    ctx: Context,
    srk: KeyHandle,
    keys: HashMap<PathBuf, LoadedKey>,
    session: Option<AuthSession>,
}

impl std::fmt::Debug for TpmPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmPool")
            .field("id", &self.id)
            .field("tcti", &self.tcti)
            .finish()
    }
}

/// DNSSEC signer backed by a TPM wrapped key sidecar.
pub struct TpmSigner {
    pool: Arc<TpmPool>,
    sidecar: PathBuf,
    algorithm: Algorithm,
    flags: u16,
    public_key: Vec<u8>,
    key_tag: u16,
}

/// Result of creating a DNSSEC key inside the TPM.
pub struct GeneratedTpmKey {
    pub public_key: Vec<u8>,
    pub sidecar_bytes: Vec<u8>,
}

impl TpmPool {
    pub fn open(cfg: &TpmServerConfig) -> Result<Self> {
        let tcti = tcti_string(cfg)?;
        let pin = read_secret(cfg.pin.as_deref(), cfg.pin_file.as_deref())?;
        let auth = match pin {
            Some(p) if !p.is_empty() => {
                Auth::try_from(p.into_bytes()).map_err(|e| anyhow::anyhow!("TPM auth: {e}"))?
            }
            _ => Auth::default(),
        };
        let mut ctx = open_context(&tcti)?;
        let srk = create_srk(&mut ctx).with_context(|| format!("TPM SRK on {}", cfg.id))?;
        Ok(Self {
            id: cfg.id.clone(),
            tcti,
            auth,
            inner: Mutex::new(TpmInner {
                ctx,
                srk,
                keys: HashMap::new(),
                session: None,
            }),
        })
    }

    pub fn generate_dnssec_keypair(&self, alg: Algorithm, bits: u32) -> Result<GeneratedTpmKey> {
        ensure_tpm_alg(alg)?;
        if alg == Algorithm::Rsasha256 {
            ensure!(
                bits == 0 || bits == 2048,
                "TPM Engine supports RSA-2048 only (got --bits {bits})"
            );
        }
        let template = signing_template(alg)?;
        let mut inner = self.inner.lock().expect("tpm lock");
        let srk = inner.srk;
        let auth = self.auth.clone();
        let created = inner
            .ctx
            .execute_with_nullauth_session(|ctx| {
                ctx.create(srk, template, Some(auth), None, None, None)
            })
            .map_err(|e| anyhow::anyhow!("TPM2_Create: {e}"))?;
        let public_key = dnssec_public_from_tpm(&created.out_public, alg)?;
        let sidecar_bytes = encode_sidecar(alg, &created.out_public, &created.out_private)?;
        Ok(GeneratedTpmKey {
            public_key,
            sidecar_bytes,
        })
    }

    /// Seal bytes under the owner SRK. The blob is unusable without this TPM.
    pub fn seal_bytes(&self, data: &[u8]) -> Result<Vec<u8>> {
        ensure!(!data.is_empty(), "TPM seal payload is empty");
        let template = sealed_object_template()?;
        let sensitive = SensitiveData::try_from(data.to_vec())
            .map_err(|e| anyhow::anyhow!("TPM seal payload: {e}"))?;
        let mut inner = self.inner.lock().expect("tpm lock");
        let session = ensure_session(&mut inner)?;
        let srk = inner.srk;
        let auth = self.auth.clone();
        let created = inner
            .ctx
            .execute_with_session(Some(session), |ctx| {
                ctx.create(srk, template, Some(auth), Some(sensitive), None, None)
            })
            .map_err(|e| anyhow::anyhow!("TPM2_Create sealed object: {e}"))?;
        encode_seal_sidecar(&created.out_public, &created.out_private)
    }

    /// Unseal a blob produced by [`Self::seal_bytes`].
    pub fn unseal_bytes(&self, blob: &[u8]) -> Result<Vec<u8>> {
        let (public, private) = decode_seal_sidecar(blob)?;
        let mut inner = self.inner.lock().expect("tpm lock");
        let session = ensure_session(&mut inner)?;
        let srk = inner.srk;
        let auth = self.auth.clone();
        let loaded = inner
            .ctx
            .execute_with_session(Some(session), |ctx| ctx.load(srk, private, public))
            .map_err(|e| anyhow::anyhow!("TPM2_Load sealed object: {e}"))?;
        inner
            .ctx
            .tr_set_auth(loaded.into(), auth)
            .map_err(|e| anyhow::anyhow!("TPM auth: {e}"))?;
        let unsealed = inner
            .ctx
            .execute_with_session(Some(session), |ctx| ctx.unseal(loaded.into()))
            .map_err(|e| anyhow::anyhow!("TPM2_Unseal: {e}"));
        let _ = inner.ctx.flush_context(loaded.into());
        Ok(unsealed?.value().to_vec())
    }

    fn sign_digest(&self, sidecar: &Path, alg: Algorithm, digest: &[u8]) -> Result<Vec<u8>> {
        let digest =
            Digest::try_from(digest.to_vec()).map_err(|e| anyhow::anyhow!("TPM digest: {e}"))?;
        let scheme = signature_scheme(alg)?;
        let ticket = null_hashcheck_ticket()?;
        let mut inner = self.inner.lock().expect("tpm lock");
        let session = ensure_session(&mut inner)?;
        let loaded = self.ensure_loaded(&mut inner, sidecar, alg, session)?;
        let sig = inner
            .ctx
            .execute_with_session(Some(session), |ctx| {
                ctx.sign(loaded, digest, scheme, ticket)
            })
            .map_err(|e| anyhow::anyhow!("TPM2_Sign: {e}"))?;
        signature_to_dnssec(sig, alg)
    }

    fn ensure_loaded(
        &self,
        inner: &mut TpmInner,
        sidecar: &Path,
        alg: Algorithm,
        session: AuthSession,
    ) -> Result<KeyHandle> {
        if let Some(cached) = inner.keys.get(sidecar) {
            ensure!(
                cached.algorithm == alg,
                "TPM sidecar algorithm {} does not match key algorithm {}",
                cached.algorithm.mnemonic(),
                alg.mnemonic()
            );
            return Ok(cached.handle);
        }
        let blob = std::fs::read(sidecar)
            .with_context(|| format!("reading TPM sidecar {}", sidecar.display()))?;
        let (stored_alg, public, private) = decode_sidecar(&blob)?;
        ensure!(
            stored_alg == alg,
            "TPM sidecar algorithm {} does not match key algorithm {}",
            stored_alg.mnemonic(),
            alg.mnemonic()
        );
        let srk = inner.srk;
        let auth = self.auth.clone();
        let loaded = inner
            .ctx
            .execute_with_session(Some(session), |ctx| ctx.load(srk, private, public))
            .map_err(|e| anyhow::anyhow!("TPM2_Load: {e}"))?;
        inner
            .ctx
            .tr_set_auth(loaded.into(), auth)
            .map_err(|e| anyhow::anyhow!("TPM auth: {e}"))?;
        inner.keys.insert(
            sidecar.to_path_buf(),
            LoadedKey {
                handle: loaded,
                algorithm: stored_alg,
            },
        );
        Ok(loaded)
    }
}

impl Drop for TpmPool {
    fn drop(&mut self) {
        let Ok(mut inner) = self.inner.lock() else {
            return;
        };
        let handles: Vec<KeyHandle> = inner.keys.drain().map(|(_, key)| key.handle).collect();
        for handle in handles {
            let _ = inner.ctx.flush_context(handle.into());
        }
        if let Some(session) = inner.session.take() {
            let _ = inner.ctx.flush_context(SessionHandle::from(session).into());
        }
        let srk = inner.srk;
        let _ = inner.ctx.flush_context(srk.into());
    }
}

fn ensure_session(inner: &mut TpmInner) -> Result<AuthSession> {
    if let Some(session) = inner.session {
        return Ok(session);
    }
    let session = inner
        .ctx
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|e| anyhow::anyhow!("TPM2_StartAuthSession: {e}"))?
        .ok_or_else(|| anyhow::anyhow!("TPM returned no auth session"))?;
    let (attrs, mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .build();
    inner
        .ctx
        .tr_sess_set_attributes(session, attrs, mask)
        .map_err(|e| anyhow::anyhow!("TPM session attributes: {e}"))?;
    inner.session = Some(session);
    Ok(session)
}

impl TpmSigner {
    pub fn new(
        pool: Arc<TpmPool>,
        sidecar: PathBuf,
        algorithm: Algorithm,
        flags: u16,
        public_key: Vec<u8>,
        key_tag: u16,
    ) -> Result<Self> {
        ensure_tpm_alg(algorithm)?;
        ensure!(
            sidecar.exists(),
            "TPM sidecar missing: {}",
            sidecar.display()
        );
        Ok(Self {
            pool,
            sidecar,
            algorithm,
            flags,
            public_key,
            key_tag,
        })
    }
}

impl Signer for TpmSigner {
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
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, message);
        self.pool
            .sign_digest(&self.sidecar, self.algorithm, digest.as_ref())
    }
}

pub fn write_sidecar(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, bytes).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    Ok(())
}

pub fn sidecar_path_for_base(base: &Path) -> PathBuf {
    crate::crypto::keyfile::with_suffix_pub(base, ".tpm")
}

fn tcti_string(cfg: &TpmServerConfig) -> Result<String> {
    if let Some(t) = cfg.tcti.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(t.to_owned());
    }
    let device = cfg
        .device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/dev/tpmrm0");
    if device.contains(':') {
        Ok(device.to_owned())
    } else {
        Ok(format!("device:{device}"))
    }
}

fn open_context(tcti: &str) -> Result<Context> {
    let conf =
        TctiNameConf::from_str(tcti).map_err(|e| anyhow::anyhow!("TPM TCTI {tcti:?}: {e}"))?;
    Context::new(conf).map_err(|e| anyhow::anyhow!("opening TPM ({tcti}): {e}"))
}

fn create_srk(ctx: &mut Context) -> Result<KeyHandle> {
    let public = create_restricted_decryption_rsa_public(
        SymmetricDefinitionObject::AES_128_CFB,
        RsaKeyBits::Rsa2048,
        RsaExponent::ZERO_EXPONENT,
    )
    .map_err(|e| anyhow::anyhow!("SRK template: {e}"))?;
    let created = ctx
        .execute_with_nullauth_session(|ctx| {
            ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
        })
        .map_err(|e| anyhow::anyhow!("TPM2_CreatePrimary: {e}"))?;
    Ok(created.key_handle)
}

fn sealed_object_template() -> Result<Public> {
    let object_attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_no_da(true)
        .with_user_with_auth(true)
        .build()
        .map_err(|e| anyhow::anyhow!("TPM sealed-object attributes: {e}"))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(object_attributes)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .map_err(|e| anyhow::anyhow!("TPM sealed-object template: {e}"))
}

fn encode_seal_sidecar(public: &Public, private: &Private) -> Result<Vec<u8>> {
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(
        public
            .marshall()
            .map_err(|e| anyhow::anyhow!("marshall TPM sealed public: {e}"))?,
    );
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(private.value());
    Ok(format!("{SEAL_MAGIC}\npublic: {pub_b64}\nprivate: {priv_b64}\n").into_bytes())
}

fn decode_seal_sidecar(bytes: &[u8]) -> Result<(Public, Private)> {
    let text = std::str::from_utf8(bytes).context("TPM sealed blob is not UTF-8")?;
    let mut lines = text.lines();
    let magic = lines.next().unwrap_or("").trim();
    ensure!(magic == SEAL_MAGIC, "TPM sealed blob magic mismatch");
    let mut public = None;
    let mut private = None;
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "public" => {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(v.trim())
                    .context("TPM sealed public")?;
                public = Some(
                    Public::unmarshall(&raw)
                        .map_err(|e| anyhow::anyhow!("unmarshall TPM sealed public: {e}"))?,
                );
            }
            "private" => {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(v.trim())
                    .context("TPM sealed private")?;
                private = Some(
                    Private::try_from(raw)
                        .map_err(|e| anyhow::anyhow!("TPM sealed private blob: {e}"))?,
                );
            }
            _ => {}
        }
    }
    Ok((
        public.context("TPM sealed blob missing public")?,
        private.context("TPM sealed blob missing private")?,
    ))
}

fn signing_template(alg: Algorithm) -> Result<Public> {
    match alg {
        Algorithm::Rsasha256 => {
            let scheme =
                RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                    .map_err(|e| anyhow::anyhow!("RSA scheme: {e}"))?;
            create_unrestricted_signing_rsa_public(
                scheme,
                RsaKeyBits::Rsa2048,
                RsaExponent::ZERO_EXPONENT,
            )
            .map_err(|e| anyhow::anyhow!("RSA signing template: {e}"))
        }
        Algorithm::Ecdsap256sha256 => create_unrestricted_signing_ecc_public(
            EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        )
        .map_err(|e| anyhow::anyhow!("ECDSA signing template: {e}")),
        other => bail!(
            "Engine: tpm supports DNSSEC algorithms 8 and 13 only (got {})",
            other.mnemonic()
        ),
    }
}

fn signature_scheme(alg: Algorithm) -> Result<SignatureScheme> {
    Ok(match alg {
        Algorithm::Rsasha256 => SignatureScheme::RsaSsa {
            hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
        },
        Algorithm::Ecdsap256sha256 => SignatureScheme::EcDsa {
            hash_scheme: HashScheme::new(HashingAlgorithm::Sha256),
        },
        other => bail!(
            "Engine: tpm supports DNSSEC algorithms 8 and 13 only (got {})",
            other.mnemonic()
        ),
    })
}

fn ensure_tpm_alg(alg: Algorithm) -> Result<()> {
    match alg {
        Algorithm::Rsasha256 | Algorithm::Ecdsap256sha256 => Ok(()),
        other => bail!(
            "Engine: tpm supports DNSSEC algorithms 8 and 13 only (got {})",
            other.mnemonic()
        ),
    }
}

fn dnssec_public_from_tpm(public: &Public, alg: Algorithm) -> Result<Vec<u8>> {
    match (alg, public) {
        (Algorithm::Rsasha256, Public::Rsa { unique, .. }) => {
            let n = unique.value();
            ensure!(!n.is_empty(), "TPM RSA public modulus is empty");
            Ok(rsa_dnskey_from_components(n, &[0x01, 0x00, 0x01]))
        }
        (Algorithm::Ecdsap256sha256, Public::Ecc { unique, .. }) => {
            let mut x = unique.x().value().to_vec();
            let mut y = unique.y().value().to_vec();
            pad_left(&mut x, 32)?;
            pad_left(&mut y, 32)?;
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(&x);
            out.extend_from_slice(&y);
            Ok(out)
        }
        (_, _) => bail!("TPM public key type does not match DNSSEC algorithm"),
    }
}

fn signature_to_dnssec(sig: Signature, alg: Algorithm) -> Result<Vec<u8>> {
    match (alg, sig) {
        (Algorithm::Rsasha256, Signature::RsaSsa(rsa)) => Ok(rsa.signature().value().to_vec()),
        (Algorithm::Ecdsap256sha256, Signature::EcDsa(ecc)) => {
            let mut r = ecc.signature_r().value().to_vec();
            let mut s = ecc.signature_s().value().to_vec();
            pad_left(&mut r, 32)?;
            pad_left(&mut s, 32)?;
            let mut out = Vec::with_capacity(64);
            out.extend_from_slice(&r);
            out.extend_from_slice(&s);
            Ok(out)
        }
        (_, other) => bail!("unexpected TPM signature {other:?}"),
    }
}

fn pad_left(buf: &mut Vec<u8>, len: usize) -> Result<()> {
    ensure!(buf.len() <= len, "TPM coordinate longer than {len} bytes");
    if buf.len() < len {
        let mut padded = vec![0u8; len - buf.len()];
        padded.extend_from_slice(buf);
        *buf = padded;
    }
    Ok(())
}

fn encode_sidecar(alg: Algorithm, public: &Public, private: &Private) -> Result<Vec<u8>> {
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(
        public
            .marshall()
            .map_err(|e| anyhow::anyhow!("marshall TPM public: {e}"))?,
    );
    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(private.value());
    Ok(format!(
        "{SIDECAR_MAGIC}\nalgorithm: {}\npublic: {pub_b64}\nprivate: {priv_b64}\n",
        alg.number()
    )
    .into_bytes())
}

fn decode_sidecar(bytes: &[u8]) -> Result<(Algorithm, Public, Private)> {
    let text = std::str::from_utf8(bytes).context("TPM sidecar is not UTF-8")?;
    let mut lines = text.lines();
    let magic = lines.next().unwrap_or("").trim();
    ensure!(magic == SIDECAR_MAGIC, "TPM sidecar magic mismatch");
    let mut alg = None;
    let mut public = None;
    let mut private = None;
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "algorithm" => {
                let n: u8 = v.trim().parse().context("TPM sidecar algorithm")?;
                alg = Some(Algorithm::from_number(n)?);
            }
            "public" => {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(v.trim())
                    .context("TPM sidecar public")?;
                public = Some(
                    Public::unmarshall(&raw)
                        .map_err(|e| anyhow::anyhow!("unmarshall TPM public: {e}"))?,
                );
            }
            "private" => {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(v.trim())
                    .context("TPM sidecar private")?;
                private = Some(
                    Private::try_from(raw)
                        .map_err(|e| anyhow::anyhow!("TPM sidecar private blob: {e}"))?,
                );
            }
            _ => {}
        }
    }
    Ok((
        alg.context("TPM sidecar missing algorithm")?,
        public.context("TPM sidecar missing public")?,
        private.context("TPM sidecar missing private")?,
    ))
}

fn null_hashcheck_ticket() -> Result<HashcheckTicket> {
    let raw = TPMT_TK_HASHCHECK {
        tag: TPM2_ST_HASHCHECK,
        hierarchy: TPM2_RH_NULL,
        digest: Default::default(),
    };
    HashcheckTicket::try_from(raw).map_err(|e| anyhow::anyhow!("TPM hash ticket: {e}"))
}

/// Resolve `Path:` relative to the `.private` file (same rules as PKCS#8).
pub fn resolve_sidecar_path(private_file: &Path, path_field: &str) -> Result<PathBuf> {
    crate::crypto::pkcs8::resolve_pkcs8_path(private_file, path_field)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_left_extends_short_coords() {
        let mut v = vec![0x01, 0x02];
        pad_left(&mut v, 4).unwrap();
        assert_eq!(v, vec![0, 0, 0x01, 0x02]);
    }

    #[test]
    fn sidecar_roundtrip_layout() {
        // Layout helpers only; marshalling needs a live TPM.
        let text = format!("{SIDECAR_MAGIC}\nalgorithm: 13\npublic: AQID\nprivate: BAUG\n");
        assert!(text.starts_with(SIDECAR_MAGIC));
        assert!(decode_sidecar(text.as_bytes()).is_err());
    }

    #[test]
    fn seal_sidecar_rejects_wrong_magic() {
        let text = format!("{SIDECAR_MAGIC}\npublic: AQID\nprivate: BAUG\n");
        let err = decode_seal_sidecar(text.as_bytes()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("magic"), "{msg}");
    }
}
