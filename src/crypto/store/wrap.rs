//! X25519 sealed-box wrap and passphrase wrap for DEK shares.

use super::aead_util::{aead_open, aead_seal, random_bytes, random_dek, DEK_LEN};
use anyhow::{bail, Context, Result};
use aws_lc_rs::agreement::{self, UnparsedPublicKey};
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::hkdf::{self, KeyType, Salt};
use aws_lc_rs::pbkdf2;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const PBKDF2_ITERS: u32 = 210_000;
const INFO_SEAL: &[u8] = b"dwg-dnssec-signer/keybundle/x25519-seal/v1";
const INFO_PASS: &[u8] = b"dwg-dnssec-signer/keybundle/passphrase/v1";

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct X25519Private {
    bytes: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct X25519Public {
    /// Raw 32-byte public key (base64).
    pub public_b64: String,
}

#[derive(Clone)]
pub struct X25519Keypair {
    pub private: X25519Private,
    pub public: X25519Public,
}

impl X25519Private {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    pub fn public(&self) -> Result<X25519Public> {
        let sk = agreement::PrivateKey::from_private_key(&agreement::X25519, &self.bytes)
            .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
        let pk = sk
            .compute_public_key()
            .map_err(|_| anyhow::anyhow!("X25519 public key derive failed"))?;
        Ok(X25519Public {
            public_b64: b64encode(pk.as_ref()),
        })
    }
}

impl X25519Public {
    pub fn raw(&self) -> Result<[u8; 32]> {
        let v = b64decode(&self.public_b64)?;
        if v.len() != 32 {
            bail!("X25519 public key must be 32 bytes");
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

pub fn generate_x25519_keypair() -> Result<X25519Keypair> {
    let mut bytes = [0u8; 32];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    let private = X25519Private::from_bytes(bytes);
    let public = private.public()?;
    Ok(X25519Keypair { private, public })
}

pub fn load_x25519_private(path: &Path) -> Result<X25519Private> {
    let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let bytes = if raw.len() == 32 {
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        b
    } else {
        // Accept base64 text file.
        let text = String::from_utf8_lossy(&raw);
        let v = b64decode(text.trim())?;
        if v.len() != 32 {
            bail!("{}: expected 32 raw bytes or base64", path.display());
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(&v);
        b
    };
    Ok(X25519Private::from_bytes(bytes))
}

/// Split DEK into two XOR shares (2-of-2).
pub fn split_dek_xor(dek: &[u8; DEK_LEN]) -> Result<([u8; DEK_LEN], [u8; DEK_LEN])> {
    let share_a: [u8; DEK_LEN] = random_dek()?;
    let mut share_b = [0u8; DEK_LEN];
    for i in 0..DEK_LEN {
        share_b[i] = dek[i] ^ share_a[i];
    }
    Ok((share_a, share_b))
}

pub fn combine_dek_xor(a: &[u8; DEK_LEN], b: &[u8; DEK_LEN]) -> [u8; DEK_LEN] {
    let mut out = [0u8; DEK_LEN];
    for i in 0..DEK_LEN {
        out[i] = a[i] ^ b[i];
    }
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WrapRecord {
    /// Ephemeral X25519 sealed box around a DEK share.
    X25519 {
        /// Recipient static public key (b64).
        recipient_public_b64: String,
        /// Ephemeral sender public key (b64).
        eph_public_b64: String,
        /// AEAD(nonce||ct) of the share (b64).
        sealed_b64: String,
    },
    /// Passphrase-wrapped DEK share.
    Passphrase {
        salt_b64: String,
        sealed_b64: String,
    },
}

/// Seal `plaintext` to an X25519 recipient (ephemeral ECDH + HKDF + AES-GCM).
pub fn seal_to_x25519(recipient: &X25519Public, plaintext: &[u8]) -> Result<WrapRecord> {
    let eph = generate_x25519_keypair()?;
    let recipient_raw = recipient.raw()?;
    let eph_sk = agreement::PrivateKey::from_private_key(&agreement::X25519, &eph.private.bytes)
        .map_err(|_| anyhow::anyhow!("ephemeral X25519 key"))?;
    let peer = UnparsedPublicKey::new(&agreement::X25519, recipient_raw);
    let wrap_key = Zeroizing::new(agreement::agree(
        &eph_sk,
        peer,
        anyhow::anyhow!("ECDH failed"),
        |shared| hkdf_expand(shared, INFO_SEAL),
    )?);
    let sealed = aead_seal(wrap_key.as_slice(), INFO_SEAL, plaintext)?;
    Ok(WrapRecord::X25519 {
        recipient_public_b64: recipient.public_b64.clone(),
        eph_public_b64: eph.public.public_b64,
        sealed_b64: b64encode(&sealed),
    })
}

pub fn open_x25519(recipient_sk: &X25519Private, wrap: &WrapRecord) -> Result<Zeroizing<Vec<u8>>> {
    let WrapRecord::X25519 {
        eph_public_b64,
        sealed_b64,
        ..
    } = wrap
    else {
        bail!("expected X25519 wrap record");
    };
    let eph_raw = {
        let v = b64decode(eph_public_b64)?;
        if v.len() != 32 {
            bail!("ephemeral public key length");
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(&v);
        b
    };
    let sk = agreement::PrivateKey::from_private_key(&agreement::X25519, &recipient_sk.bytes)
        .map_err(|_| anyhow::anyhow!("recipient X25519 key"))?;
    let peer = UnparsedPublicKey::new(&agreement::X25519, eph_raw);
    let wrap_key = Zeroizing::new(agreement::agree(
        &sk,
        peer,
        anyhow::anyhow!("ECDH failed"),
        |shared| hkdf_expand(shared, INFO_SEAL),
    )?);
    let sealed = b64decode(sealed_b64)?;
    aead_open(wrap_key.as_slice(), INFO_SEAL, &sealed)
}

pub fn seal_with_passphrase(passphrase: &str, plaintext: &[u8]) -> Result<WrapRecord> {
    let salt = random_bytes(16)?;
    let key = Zeroizing::new(derive_passphrase_key(passphrase, &salt)?);
    let sealed = aead_seal(key.as_slice(), INFO_PASS, plaintext)?;
    Ok(WrapRecord::Passphrase {
        salt_b64: b64encode(&salt),
        sealed_b64: b64encode(&sealed),
    })
}

pub fn open_passphrase(passphrase: &str, wrap: &WrapRecord) -> Result<Zeroizing<Vec<u8>>> {
    let WrapRecord::Passphrase {
        salt_b64,
        sealed_b64,
    } = wrap
    else {
        bail!("expected passphrase wrap record");
    };
    let salt = b64decode(salt_b64)?;
    let key = Zeroizing::new(derive_passphrase_key(passphrase, &salt)?);
    let sealed = b64decode(sealed_b64)?;
    aead_open(key.as_slice(), INFO_PASS, &sealed)
}

fn derive_passphrase_key(passphrase: &str, salt: &[u8]) -> Result<[u8; DEK_LEN]> {
    let iters = NonZeroU32::new(PBKDF2_ITERS).expect("PBKDF2 iteration count is non-zero");
    let mut out = [0u8; DEK_LEN];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase.as_bytes(),
        &mut out,
    );
    // Domain separate with HKDF extract/expand for INFO_PASS binding.
    let salt = Salt::new(
        hkdf::HKDF_SHA256,
        digest::digest(&SHA256, INFO_PASS).as_ref(),
    );
    let prk = salt.extract(&out);
    struct OkmLen;
    impl KeyType for OkmLen {
        fn len(&self) -> usize {
            DEK_LEN
        }
    }
    let info_slice = [INFO_PASS];
    let okm = prk
        .expand(&info_slice, OkmLen)
        .map_err(|_| anyhow::anyhow!("HKDF expand"))?;
    let mut final_key = [0u8; DEK_LEN];
    okm.fill(&mut final_key)
        .map_err(|_| anyhow::anyhow!("HKDF fill"))?;
    Ok(final_key)
}

fn hkdf_expand(ikm: &[u8], info: &[u8]) -> Result<[u8; DEK_LEN]> {
    let salt = Salt::new(hkdf::HKDF_SHA256, &[]);
    let prk = salt.extract(ikm);
    struct OkmLen;
    impl KeyType for OkmLen {
        fn len(&self) -> usize {
            DEK_LEN
        }
    }
    let info_slice = [info];
    let okm = prk
        .expand(&info_slice, OkmLen)
        .map_err(|_| anyhow::anyhow!("HKDF expand"))?;
    let mut out = [0u8; DEK_LEN];
    okm.fill(&mut out)
        .map_err(|_| anyhow::anyhow!("HKDF fill"))?;
    Ok(out)
}

pub fn b64encode(bytes: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
}

pub fn b64decode(s: &str) -> Result<Vec<u8>> {
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s.trim())
        .context("base64 decode")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x25519_roundtrip() {
        let kp = generate_x25519_keypair().unwrap();
        let msg = b"hello-share";
        let wrap = seal_to_x25519(&kp.public, msg).unwrap();
        let open = open_x25519(&kp.private, &wrap).unwrap();
        assert_eq!(&*open, msg);
    }

    #[test]
    fn passphrase_roundtrip() {
        let wrap = seal_with_passphrase("test-pass", b"secret").unwrap();
        let open = open_passphrase("test-pass", &wrap).unwrap();
        assert_eq!(&*open, b"secret");
        assert!(open_passphrase("wrong", &wrap).is_err());
    }

    #[test]
    fn xor_split_combine() {
        let dek = random_dek().unwrap();
        let (a, b) = split_dek_xor(&dek).unwrap();
        assert_eq!(combine_dek_xor(&a, &b), dek);
    }
}
