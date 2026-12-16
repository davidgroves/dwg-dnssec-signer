//! Offline KSK stub signer (`Engine: offline`).

use crate::crypto::algorithm::Algorithm;
use crate::crypto::traits::Signer;
use anyhow::{bail, Result};

/// Public-only SEP key placeholder. `sign` always fails.
#[derive(Clone, Debug)]
pub struct OfflineSigner {
    algorithm: Algorithm,
    flags: u16,
    key_tag: u16,
    public_key: Vec<u8>,
}

impl OfflineSigner {
    pub fn new(
        algorithm: Algorithm,
        flags: u16,
        key_tag: u16,
        public_key: Vec<u8>,
    ) -> Result<Self> {
        if flags & 0x0001 == 0 {
            bail!("Engine: offline is only valid for SEP keys (KSK); ZSKs must sign on-host");
        }
        Ok(Self {
            algorithm,
            flags,
            key_tag,
            public_key,
        })
    }
}

impl Signer for OfflineSigner {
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

    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>> {
        bail!(
            "offline KSK (key tag {}) cannot sign on this host; import an SKR \
             (see `dwg-dnssec-signer ksk --help`)",
            self.key_tag
        )
    }

    fn is_offline(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_signer_rejects_zsk_flags() {
        assert!(OfflineSigner::new(Algorithm::Ed25519, 256, 1, vec![1; 32]).is_err());
    }

    #[test]
    fn offline_signer_sign_fails() {
        let s = OfflineSigner::new(Algorithm::Ed25519, 257, 42, vec![1; 32]).unwrap();
        assert!(s.is_offline());
        assert!(s.is_sep());
        assert!(s.sign(b"x").is_err());
    }
}
