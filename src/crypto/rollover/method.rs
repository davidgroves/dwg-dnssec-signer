//! RFC 6781 rollover strategies.

use serde::{Deserialize, Serialize};

/// Supported rollover methods (RFC 6781 naming).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloverMethod {
    /// ZSK pre-publication (RFC 6781 §4.1.1) — default for ZSK.
    ZskPrePublication,
    /// ZSK double-signature (RFC 6781 §4.1.1 alternative).
    ZskDoubleSignature,
    /// KSK double-DS with CDS/CDNSKEY (RFC 6781 §4.1.2 + RFC 8078).
    KskDoubleDs,
    /// KSK double-KSK / overlapping DNSKEY signatures.
    KskDoubleKsk,
    /// KSK double-RRset (DNSKEY + DS overlap).
    KskDoubleRrset,
    /// Combined signing key: data + DNSKEY + DS waits under one roll.
    Csk,
    /// Introduce a complete new algorithm set before removing the old (RFC 6840).
    Algorithm,
    /// Emergency RFC 5011 revoke path (not a routine roll).
    EmergencyRevoke,
    /// Staged go-insecure: CDS/CDNSKEY delete sentinel, parent removes all DS,
    /// signatures drain, then DNSSEC material is removed (RFC 8078 §4 / RFC 6781 §4.4).
    GoInsecure,
}

impl RolloverMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZskPrePublication => "zsk_pre_publication",
            Self::ZskDoubleSignature => "zsk_double_signature",
            Self::KskDoubleDs => "ksk_double_ds",
            Self::KskDoubleKsk => "ksk_double_ksk",
            Self::KskDoubleRrset => "ksk_double_rrset",
            Self::Csk => "csk",
            Self::Algorithm => "algorithm",
            Self::EmergencyRevoke => "emergency_revoke",
            Self::GoInsecure => "go_insecure",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "zsk_pre_publication" | "zsk-pre-publication" | "zsk_prepublish" => {
                Self::ZskPrePublication
            }
            "zsk_double_signature" | "zsk-double-signature" | "zsk_double" => {
                Self::ZskDoubleSignature
            }
            "ksk_double_ds" | "ksk-double-ds" | "ksk_double-ds" => Self::KskDoubleDs,
            "ksk_double_ksk" | "ksk-double-ksk" => Self::KskDoubleKsk,
            "ksk_double_rrset" | "ksk-double-rrset" => Self::KskDoubleRrset,
            "csk" => Self::Csk,
            "algorithm" | "alg" => Self::Algorithm,
            "emergency_revoke" | "revoke" => Self::EmergencyRevoke,
            "go_insecure" | "go-insecure" | "unsign" => Self::GoInsecure,
            _ => return None,
        })
    }

    /// Whether this method requires an explicit parent-DS acknowledgement.
    pub fn requires_parent_ds_ack(self) -> bool {
        matches!(
            self,
            Self::KskDoubleDs
                | Self::KskDoubleKsk
                | Self::KskDoubleRrset
                | Self::Csk
                | Self::Algorithm
                | Self::EmergencyRevoke
                | Self::GoInsecure
        )
    }

    pub fn is_go_insecure(self) -> bool {
        matches!(self, Self::GoInsecure)
    }

    pub fn is_zsk(self) -> bool {
        matches!(self, Self::ZskPrePublication | Self::ZskDoubleSignature)
    }

    pub fn is_ksk_family(self) -> bool {
        matches!(
            self,
            Self::KskDoubleDs | Self::KskDoubleKsk | Self::KskDoubleRrset
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_insecure_parse_and_ack() {
        for s in ["go_insecure", "go-insecure", "unsign"] {
            assert_eq!(RolloverMethod::parse(s), Some(RolloverMethod::GoInsecure));
        }
        assert_eq!(RolloverMethod::GoInsecure.as_str(), "go_insecure");
        assert!(RolloverMethod::GoInsecure.requires_parent_ds_ack());
        assert!(RolloverMethod::GoInsecure.is_go_insecure());
        assert!(!RolloverMethod::Csk.is_go_insecure());
    }
}
