//! Per-zone DNSSEC serving mode (ingress strip policy + durable unsign).

use serde::{Deserialize, Serialize};

/// How the inline daemon treats DNSSEC for a zone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnssecMode {
    /// Strip inbound DNSSEC meta and sign/deny with local keys (default).
    #[default]
    StripResign,
    /// Strip inbound DNSSEC and serve unsigned (no local DNSKEY/RRSIG/NSEC*).
    Unsign,
}

impl DnssecMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StripResign => "strip_resign",
            Self::Unsign => "unsign",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "strip_resign" | "strip-resign" | "resign" => Self::StripResign,
            "unsign" | "unsigned" | "insecure" => Self::Unsign,
            _ => return None,
        })
    }

    /// True when the zone must not publish local DNSSEC material.
    pub fn is_unsign(self) -> bool {
        matches!(self, Self::Unsign)
    }

    /// True when local keys + denial + RRSIGs are required.
    pub fn signs(self) -> bool {
        matches!(self, Self::StripResign)
    }
}
