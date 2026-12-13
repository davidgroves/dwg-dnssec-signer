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

    pub fn signature_len(self) -> usize {
        match self {
            Self::Rsasha256 => 0, // depends on key size
            Self::Ecdsap256sha256 => 64,
            Self::Ecdsap384sha384 => 96,
            Self::Ed25519 => 64,
            Self::Ed448 => 114,
            Self::Mldsa44 => 2420,
        }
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
        assert!(Algorithm::parse_cli("7").is_err());
    }
}
