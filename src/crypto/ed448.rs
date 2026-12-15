//! Ed448 (alg 16) via ed448-goldilocks.

use crate::crypto::keyfile::compute_key_tag;
use crate::crypto::traits::Signer;
use anyhow::{ensure, Context, Result};
use base64::Engine;
use ed448_goldilocks::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed448_goldilocks::SigningKey;
use std::collections::BTreeMap;

pub struct Ed448Key {
    signing: SigningKey,
    flags: u16,
    public_key: Vec<u8>,
    key_tag: u16,
}

impl Ed448Key {
    pub fn from_bind(
        fields: &BTreeMap<String, String>,
        flags: u16,
        public_key: &[u8],
    ) -> Result<Self> {
        let seed = fields.get("PrivateKey").context("missing PrivateKey")?;
        let seed = base64::engine::general_purpose::STANDARD.decode(seed.trim())?;
        let signing =
            SigningKey::try_from(seed.as_slice()).map_err(|e| anyhow::anyhow!("Ed448 key: {e}"))?;
        Ok(Self {
            signing,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 16, public_key),
        })
    }

    pub fn from_pkcs8(der: &[u8], flags: u16, public_key: &[u8]) -> Result<Self> {
        let signing = SigningKey::from_pkcs8_der(der)
            .map_err(|e| anyhow::anyhow!("Ed448 from_pkcs8: {e}"))?;
        let derived = signing.verifying_key().to_bytes().to_vec();
        ensure!(
            derived == public_key,
            "Ed448 PKCS#8 public key does not match DNSKEY"
        );
        Ok(Self {
            signing,
            flags,
            public_key: public_key.to_vec(),
            key_tag: compute_key_tag(flags, 3, 16, public_key),
        })
    }

    /// PKCS#8 DER for the current signing key (seed form).
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>> {
        let doc = self
            .signing
            .to_pkcs8_der()
            .map_err(|e| anyhow::anyhow!("Ed448 to_pkcs8: {e}"))?;
        Ok(doc.as_bytes().to_vec())
    }

    pub fn generate(flags: u16) -> Result<(Self, Vec<u8>)> {
        let mut seed = [0u8; 57];
        getrandom_fill(&mut seed)?;
        let signing = SigningKey::try_from(seed.as_slice())
            .map_err(|e| anyhow::anyhow!("Ed448 generate: {e}"))?;
        let vk = signing.verifying_key();
        let public_key = vk.to_bytes().to_vec();
        let key_tag = compute_key_tag(flags, 3, 16, &public_key);
        let seed_vec = seed.to_vec();
        Ok((
            Self {
                signing,
                flags,
                public_key,
                key_tag,
            },
            seed_vec,
        ))
    }
}

fn getrandom_fill(buf: &mut [u8]) -> Result<()> {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| anyhow::anyhow!("random failed"))
}

impl Signer for Ed448Key {
    fn algorithm(&self) -> u8 {
        16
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
        let sig = self.signing.sign_raw(message);
        Ok(sig.to_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed448_goldilocks::{Signature, VerifyingKey};

    /// RFC 8032 §7.4 Ed448 empty-message vector (raw crypto, no DNSSEC framing).
    #[test]
    fn rfc8032_ed448_empty_message() {
        let seed = hex::decode(
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3\
             528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
        )
        .unwrap();
        let expect_pk = hex::decode(
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778\
             edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
        )
        .unwrap();
        let expect_sig = hex::decode(
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f\
             2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a\
             9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db\
             b61149f05a7363268c71d95808ff2e652600",
        )
        .unwrap();
        assert_eq!(expect_sig.len(), 114);

        let signing = SigningKey::try_from(seed.as_slice()).unwrap();
        let pk = signing.verifying_key().to_bytes().to_vec();
        assert_eq!(pk, expect_pk);

        let sig = signing.sign_raw(&[]).to_bytes().to_vec();
        assert_eq!(sig, expect_sig);

        let vk = VerifyingKey::from_bytes(pk.as_slice().try_into().unwrap()).unwrap();
        let signature = Signature::from_bytes(sig.as_slice().try_into().unwrap());
        vk.verify_raw(&signature, &[]).unwrap();
    }
}
