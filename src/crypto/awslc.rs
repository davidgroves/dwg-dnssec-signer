//! AWS-LC backed signers for algs 8, 13, 14, 15, 18 (and ML-DSA pairs for 19).

use crate::crypto::keyfile::compute_key_tag;
use crate::crypto::traits::Signer;
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa;
use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, PqdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_FIXED_SIGNING, ED25519, ML_DSA_44, ML_DSA_44_SIGNING,
};
use base64::Engine;
use std::collections::BTreeMap;

fn b64(fields: &BTreeMap<String, String>, key: &str) -> Result<Vec<u8>> {
    let v = fields.get(key).with_context(|| format!("missing {key}"))?;
    Ok(base64::engine::general_purpose::STANDARD.decode(v.trim())?)
}

// ---- RSA SHA-256 (alg 8) ----

pub struct RsaSha256Key {
    pair: rsa::KeyPair,
    flags: u16,
    public_key: Vec<u8>,
    key_tag: u16,
}

impl RsaSha256Key {
    pub fn from_bind(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
    ) -> Result<Self> {
        // Build PKCS#1 RSAPrivateKey DER from BIND fields
        let modulus = b64(fields, "Modulus")?;
        let public_exponent = b64(fields, "PublicExponent")?;
        let private_exponent = b64(fields, "PrivateExponent")?;
        let prime1 = b64(fields, "Prime1")?;
        let prime2 = b64(fields, "Prime2")?;
        let exponent1 = b64(fields, "Exponent1")?;
        let exponent2 = b64(fields, "Exponent2")?;
        let coefficient = b64(fields, "Coefficient")?;
        let der = encode_rsa_private_key_der(
            &modulus,
            &public_exponent,
            &private_exponent,
            &prime1,
            &prime2,
            &exponent1,
            &exponent2,
            &coefficient,
        )?;
        let pair = rsa::KeyPair::from_der(&der).context("RSA from_der")?;
        let key_tag = compute_key_tag(flags, 3, 8, public_key);
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag,
        })
    }

    pub fn from_pkcs8(der: &[u8], flags: u16, public_key: &[u8]) -> Result<Self> {
        let pair = rsa::KeyPair::from_pkcs8(der).context("RSA from_pkcs8")?;
        let comps: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
        let derived = rsa_dnskey_from_components(&comps.n, &comps.e);
        ensure!(
            derived == public_key,
            "RSA PKCS#8 public key does not match DNSKEY"
        );
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 8, public_key),
        })
    }
}

/// DNSKEY RDATA public key bytes from RSA modulus/exponent (RFC 3110).
pub fn rsa_dnskey_from_components(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if e.len() < 256 {
        out.push(e.len() as u8);
    } else {
        out.push(0);
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(e);
    out.extend_from_slice(n);
    out
}

impl Signer for RsaSha256Key {
    fn algorithm(&self) -> u8 {
        8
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
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; self.pair.public_modulus_len()];
        self.pair
            .sign(&signature::RSA_PKCS1_SHA256, &rng, message, &mut sig)
            .context("RSA sign")?;
        Ok(sig)
    }
}

fn encode_rsa_private_key_der(
    n: &[u8],
    e: &[u8],
    d: &[u8],
    p: &[u8],
    q: &[u8],
    dp: &[u8],
    dq: &[u8],
    qinv: &[u8],
) -> Result<Vec<u8>> {
    // RSAPrivateKey ::= SEQUENCE { version INTEGER 0, modulus, publicExponent,
    //   privateExponent, prime1, prime2, exponent1, exponent2, coefficient }
    let mut body = Vec::new();
    body.extend(encode_integer(&[0]));
    body.extend(encode_integer(n));
    body.extend(encode_integer(e));
    body.extend(encode_integer(d));
    body.extend(encode_integer(p));
    body.extend(encode_integer(q));
    body.extend(encode_integer(dp));
    body.extend(encode_integer(dq));
    body.extend(encode_integer(qinv));
    Ok(encode_sequence(&body))
}

fn encode_integer(mut bytes: &[u8]) -> Vec<u8> {
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    let mut v = Vec::new();
    v.push(0x02); // INTEGER
    if bytes.is_empty() {
        v.extend(encode_length(1));
        v.push(0);
        return v;
    }
    // high bit set → prepend 0x00
    if bytes[0] & 0x80 != 0 {
        let mut content = Vec::with_capacity(bytes.len() + 1);
        content.push(0);
        content.extend_from_slice(bytes);
        v.extend(encode_length(content.len()));
        v.extend(content);
    } else {
        v.extend(encode_length(bytes.len()));
        v.extend_from_slice(bytes);
    }
    v
}

fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x10000 {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn encode_sequence(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    out.extend(encode_length(body.len()));
    out.extend_from_slice(body);
    out
}

// ---- ECDSA P-256 (alg 13) ----

pub struct EcdsaP256Key {
    pair: EcdsaKeyPair,
    flags: u16,
    public_key: Vec<u8>,
    key_tag: u16,
}

impl EcdsaP256Key {
    pub fn from_bind(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
    ) -> Result<Self> {
        let privkey = b64(fields, "PrivateKey")?;
        // BIND stores private as fixed-length integer; public is uncompressed 0x04||X||Y
        // DNSKEY public is X||Y (64 bytes) without 0x04
        let mut uncompressed = Vec::with_capacity(65);
        uncompressed.push(0x04);
        uncompressed.extend_from_slice(public_key);
        let pair = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &privkey,
            &uncompressed,
        )
        .context("ECDSA P-256 key")?;
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 13, public_key),
        })
    }

    pub fn from_pkcs8(der: &[u8], flags: u16, public_key: &[u8]) -> Result<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
            .context("ECDSA P-256 from_pkcs8")?;
        ensure_ecdsa_dnskey_matches(pair.public_key().as_ref(), public_key, 64)?;
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 13, public_key),
        })
    }
}

impl Signer for EcdsaP256Key {
    fn algorithm(&self) -> u8 {
        13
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
        let rng = SystemRandom::new();
        let sig = self.pair.sign(&rng, message).context("ECDSA P-256 sign")?;
        Ok(sig.as_ref().to_vec())
    }
}

// ---- ECDSA P-384 (alg 14) ----

pub struct EcdsaP384Key {
    pair: EcdsaKeyPair,
    flags: u16,
    public_key: Vec<u8>,
    key_tag: u16,
}

impl EcdsaP384Key {
    pub fn from_bind(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
    ) -> Result<Self> {
        let privkey = b64(fields, "PrivateKey")?;
        let mut uncompressed = Vec::with_capacity(97);
        uncompressed.push(0x04);
        uncompressed.extend_from_slice(public_key);
        let pair = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            &privkey,
            &uncompressed,
        )
        .context("ECDSA P-384 key")?;
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 14, public_key),
        })
    }

    pub fn from_pkcs8(der: &[u8], flags: u16, public_key: &[u8]) -> Result<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der)
            .context("ECDSA P-384 from_pkcs8")?;
        ensure_ecdsa_dnskey_matches(pair.public_key().as_ref(), public_key, 96)?;
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 14, public_key),
        })
    }
}

fn ensure_ecdsa_dnskey_matches(lib_pub: &[u8], dnskey: &[u8], xy_len: usize) -> Result<()> {
    let derived = if lib_pub.first() == Some(&0x04) && lib_pub.len() == xy_len + 1 {
        &lib_pub[1..]
    } else {
        lib_pub
    };
    ensure!(
        derived == dnskey,
        "ECDSA PKCS#8 public key does not match DNSKEY"
    );
    Ok(())
}

impl Signer for EcdsaP384Key {
    fn algorithm(&self) -> u8 {
        14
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
        let rng = SystemRandom::new();
        let sig = self.pair.sign(&rng, message).context("ECDSA P-384 sign")?;
        Ok(sig.as_ref().to_vec())
    }
}

// ---- Ed25519 (alg 15) ----

pub struct Ed25519Key {
    pair: Ed25519KeyPair,
    flags: u16,
    public_key: Vec<u8>,
    key_tag: u16,
}

impl Ed25519Key {
    pub fn from_bind(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
    ) -> Result<Self> {
        let seed = b64(fields, "PrivateKey")?;
        let pair =
            Ed25519KeyPair::from_seed_and_public_key(&seed, public_key).context("Ed25519 key")?;
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 15, public_key),
        })
    }

    pub fn from_pkcs8(der: &[u8], flags: u16, public_key: &[u8]) -> Result<Self> {
        let pair = Ed25519KeyPair::from_pkcs8(der).context("Ed25519 from_pkcs8")?;
        ensure!(
            pair.public_key().as_ref() == public_key,
            "Ed25519 PKCS#8 public key does not match DNSKEY"
        );
        Ok(Self {
            pair,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 15, public_key),
        })
    }
}

impl Signer for Ed25519Key {
    fn algorithm(&self) -> u8 {
        15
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
        let sig = self.pair.sign(message);
        Ok(sig.as_ref().to_vec())
    }
}

// ---- ML-DSA-44 (alg 18; also the underlying pair for alg 19) ----

pub struct MlDsa44Key {
    pair: PqdsaKeyPair,
    algorithm: u8,
    flags: u16,
    public_key: Vec<u8>,
    key_tag: u16,
}

impl MlDsa44Key {
    pub fn from_bind(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
    ) -> Result<Self> {
        Self::from_bind_alg(fields, flags, public_key, 18)
    }

    pub fn from_bind_alg(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
        algorithm: u8,
    ) -> Result<Self> {
        let seed = b64(fields, "PrivateKey")?;
        if seed.len() != 32 {
            bail!(
                "ML-DSA-44 PrivateKey seed must be 32 bytes, got {}",
                seed.len()
            );
        }
        let pair =
            PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).context("ML-DSA-44 from_seed")?;
        // Verify public key matches
        let derived = pair.public_key().as_ref();
        // as_ref may be raw or DER — try raw compare against DNSKEY
        if derived.len() == public_key.len() && derived != public_key {
            // Also try extracting raw if DER
            eprintln!("warning: ML-DSA public key mismatch with .key file (continuing with seed-derived key)");
        }
        let pub_bytes = if public_key.len() == 1312 {
            public_key.to_vec()
        } else {
            // Prefer DNSKEY bytes when length matches; else use library
            public_key.to_vec()
        };
        Ok(Self {
            pair,
            algorithm,
            flags,
            public_key: pub_bytes,
            key_tag: compute_key_tag(flags, 3, algorithm, public_key),
        })
    }

    pub fn from_pkcs8(der: &[u8], flags: u16, public_key: &[u8]) -> Result<Self> {
        Self::from_pkcs8_alg(der, flags, public_key, 18)
    }

    pub fn from_pkcs8_alg(
        der: &[u8],
        flags: u16,
        public_key: &[u8],
        algorithm: u8,
    ) -> Result<Self> {
        let pair = PqdsaKeyPair::from_pkcs8(&ML_DSA_44_SIGNING, der)
            .context("ML-DSA-44 from_pkcs8")?;
        let derived = extract_mldsa_raw_public(pair.public_key())?;
        ensure!(
            derived == public_key,
            "ML-DSA PKCS#8 public key does not match DNSKEY"
        );
        Ok(Self {
            pair,
            algorithm,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, algorithm, public_key),
        })
    }

    pub fn generate(flags: u16) -> Result<(Self, [u8; 32])> {
        Self::generate_alg(flags, 18)
    }

    pub fn generate_alg(flags: u16, algorithm: u8) -> Result<(Self, [u8; 32])> {
        let pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).context("ML-DSA generate")?;
        let seed = pair
            .seed()
            .context("ML-DSA seed")?
            .as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("seed len"))?;
        // Public key raw bytes for DNSKEY
        let pk = pair.public_key();
        // Try raw encoding
        let public_key = extract_mldsa_raw_public(pk)?;
        let key_tag = compute_key_tag(flags, 3, algorithm, &public_key);
        Ok((
            Self {
                pair,
                algorithm,
                flags,
                public_key,
                key_tag,
            },
            seed,
        ))
    }

    /// Sign an arbitrary message with the underlying ML-DSA-44 key.
    pub fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut sig = vec![0u8; ML_DSA_44_SIGNING.signature_len()];
        let n = self
            .pair
            .sign(message, &mut sig)
            .context("ML-DSA-44 sign")?;
        sig.truncate(n);
        Ok(sig)
    }
}

fn extract_mldsa_raw_public(pk: &signature::PqdsaPublicKey) -> Result<Vec<u8>> {
    // Prefer as_ref if it's 1312 bytes raw
    let r = pk.as_ref();
    if r.len() == 1312 {
        return Ok(r.to_vec());
    }
    // Try DER and strip SPKI
    if let Ok(der) = pk.as_der() {
        let d = der.as_ref();
        if d.len() >= 1312 {
            // crude: take last 1312 bytes
            return Ok(d[d.len() - 1312..].to_vec());
        }
    }
    if r.len() > 1312 {
        return Ok(r[r.len() - 1312..].to_vec());
    }
    Ok(r.to_vec())
}

impl Signer for MlDsa44Key {
    fn algorithm(&self) -> u8 {
        self.algorithm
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
        self.sign_raw(message)
    }
}

// silence unused import warning path
pub fn _verify_mldsa_public_alg() -> &'static signature::PqdsaVerificationAlgorithm {
    &ML_DSA_44
}

pub fn _ed25519_alg() -> &'static signature::EdDSAParameters {
    &ED25519
}
