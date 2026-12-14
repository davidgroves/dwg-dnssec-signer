use anyhow::{bail, Result};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Algorithm {
    Rsasha256 = 8,
    Ecdsap256sha256 = 13,
    Ecdsap384sha384 = 14,
    Ed25519 = 15,
    Ed448 = 16,
    Mldsa44 = 18,
    /// MTL-ML-DSA-44 (draft-kaizer-dnsop-ml-dsa-mtl-dnssec).
    Mtlmldsa44 = 19,
}

impl Algorithm {
    pub fn from_number(n: u8) -> Result<Self> {
        Ok(match n {
            8 => Self::Rsasha256,
            13 => Self::Ecdsap256sha256,
            14 => Self::Ecdsap384sha384,
            15 => Self::Ed25519,
            16 => Self::Ed448,
            18 => Self::Mldsa44,
            19 => Self::Mtlmldsa44,
            other => bail!("unsupported DNSSEC algorithm {other}"),
        })
    }

    pub fn number(self) -> u8 {
        self as u8
    }

    pub fn mnemonic(self) -> &'static str {
        match self {
            Self::Rsasha256 => "RSASHA256",
            Self::Ecdsap256sha256 => "ECDSAP256SHA256",
            Self::Ecdsap384sha384 => "ECDSAP384SHA384",
            Self::Ed25519 => "ED25519",
            Self::Ed448 => "ED448",
            Self::Mldsa44 => "MLDSA44",
            Self::Mtlmldsa44 => "MTLMLDSA44",
        }
    }

    pub fn from_mnemonic(s: &str) -> Result<Self> {
        Ok(match s.to_ascii_uppercase().as_str() {
            "RSASHA256" => Self::Rsasha256,
            "ECDSAP256SHA256" | "ECDSAP256" => Self::Ecdsap256sha256,
            "ECDSAP384SHA384" | "ECDSAP384" => Self::Ecdsap384sha384,
            "ED25519" => Self::Ed25519,
            "ED448" => Self::Ed448,
            "MLDSA44" | "ML-DSA-44" => Self::Mldsa44,
            "MTLMLDSA44" | "MTL-ML-DSA-44" | "ML-DSA-44-MTL-SHAKE-128" => Self::Mtlmldsa44,
            other => bail!("unknown algorithm mnemonic {other}"),
        })
    }

    /// CLI / config parse: DNS number (`13`) or mnemonic (`ecdsap256sha256`).
    pub fn parse_cli(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Ok(n) = s.parse::<u8>() {
            return Self::from_number(n);
        }
        Self::from_mnemonic(s)
    }

    /// Fixed signature length, or `0` when variable (RSA, MTL).
    pub fn signature_len(self) -> usize {
        match self {
            Self::Rsasha256 => 0, // depends on key size
            Self::Ecdsap256sha256 => 64,
            Self::Ecdsap384sha384 => 96,
            Self::Ed25519 => 64,
            Self::Ed448 => 114,
            Self::Mldsa44 => 2420,
            // Condensed + signed ladder length depends on tree shape.
            Self::Mtlmldsa44 => 0,
        }
    }

    /// Upper bound used for memory estimates (512-leaf node set).
    pub fn max_signature_len(self) -> usize {
        match self {
            Self::Mtlmldsa44 => {
                // MTL-Type(1) + condensed(76 + 9*16) + ladder(36 + 9*32 + 4 + 2420)
                1 + 76 + 9 * 16 + 36 + 9 * 32 + 4 + 2420
            }
            other => match other.signature_len() {
                0 => 0,
                n => n,
            },
        }
    }

    /// True when one underlying signature authenticates a batch of messages.
    pub fn is_batch_signed(self) -> bool {
        matches!(self, Self::Mtlmldsa44)
    }
}

impl FromStr for Algorithm {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_cli(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_accepts_number_and_name() {
        assert_eq!(
            Algorithm::parse_cli("13").unwrap(),
            Algorithm::Ecdsap256sha256
        );
        assert_eq!(
            Algorithm::parse_cli("ecdsap256sha256").unwrap(),
            Algorithm::Ecdsap256sha256
        );
        assert_eq!(Algorithm::parse_cli("18").unwrap(), Algorithm::Mldsa44);
        assert_eq!(Algorithm::parse_cli("19").unwrap(), Algorithm::Mtlmldsa44);
        assert_eq!(
            Algorithm::parse_cli("mtl-ml-dsa-44").unwrap(),
            Algorithm::Mtlmldsa44
        );
        assert!(Algorithm::Mtlmldsa44.is_batch_signed());
        assert!(!Algorithm::Mldsa44.is_batch_signed());
        assert!(Algorithm::parse_cli("7").is_err());
    }
}
