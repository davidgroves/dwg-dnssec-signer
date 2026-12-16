//! Ceremony policy echoed in KSR / enforced on the air gap.

use serde::{Deserialize, Serialize};

/// Default slot length between bundle inceptions (10 days).
pub const DEFAULT_SLOT_SECS: i64 = 10 * 86400;
/// Default RRSIG validity for each SKR bundle (21 days).
pub const DEFAULT_VALIDITY_SECS: i64 = 21 * 86400;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CeremonyPolicy {
    /// DNSKEY / CDS TTL the air gap will use when signing.
    pub dnskey_ttl: u32,
    /// Seconds between successive bundle inceptions.
    pub slot_secs: i64,
    /// Signature validity length for each bundle.
    pub validity_secs: i64,
    /// Allowed DNSKEY algorithms (empty = any supported).
    #[serde(default)]
    pub algorithms: Vec<u8>,
}

impl Default for CeremonyPolicy {
    fn default() -> Self {
        Self {
            dnskey_ttl: 3600,
            slot_secs: DEFAULT_SLOT_SECS,
            validity_secs: DEFAULT_VALIDITY_SECS,
            algorithms: Vec::new(),
        }
    }
}

impl CeremonyPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.dnskey_ttl > 0, "dnskey_ttl must be > 0");
        anyhow::ensure!(self.slot_secs > 0, "slot_secs must be > 0");
        anyhow::ensure!(self.validity_secs > 0, "validity_secs must be > 0");
        anyhow::ensure!(
            self.validity_secs >= self.slot_secs,
            "validity_secs ({}) must be >= slot_secs ({}) so bundles overlap",
            self.validity_secs,
            self.slot_secs
        );
        Ok(())
    }
}
