//! Ed448 (alg 16) via ed448-goldilocks.

use crate::crypto::keyfile::compute_key_tag;
use crate::crypto::traits::Signer;
use anyhow::{Context, Result};
use base64::Engine;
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
