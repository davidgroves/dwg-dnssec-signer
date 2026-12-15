//! RFC 7583 key timing intervals.

use serde::{Deserialize, Serialize};

/// Operator-supplied timing inputs (seconds). Defaults match common small-zone
/// practice; large zones should raise `propagation_delay` and TTLs explicitly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimingPolicy {
    /// DNSKEY RRset TTL (child).
    pub ttl_dnskey: u32,
    /// Parent DS TTL (or configured estimate).
    pub ttl_ds: u32,
    /// Longest RRSIG validity that must drain before unpublishing a ZSK.
    pub signature_validity: u32,
    /// Publish path delay to all secondaries / anycast edges.
    pub propagation_delay: u32,
    /// Extra margin after publish before activation (RFC 7583 publish-safety).
    pub publish_safety: u32,
    /// Extra margin after last signature before delete (retire-safety).
    pub retire_safety: u32,
    /// Optional parent registration delay when CDS is not used.
    pub parent_registration_delay: u32,
}

impl Default for TimingPolicy {
    fn default() -> Self {
        Self {
            ttl_dnskey: 3600,
            ttl_ds: 86400,
            signature_validity: 14 * 86400,
            propagation_delay: 3600,
            publish_safety: 3600,
            retire_safety: 3600,
            parent_registration_delay: 0,
        }
    }
}

/// Derived wait intervals (seconds) from a [`TimingPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputedIntervals {
    /// Delay from Publish to Activate for pre-publication (DNSKEY propagation).
    pub ipublish: u32,
    /// Delay from stopping signatures to Delete (signature drain).
    pub iretire: u32,
    /// Delay related to parent DS propagation after new DS is published.
    pub ids: u32,
}

impl TimingPolicy {
    pub fn intervals(&self) -> ComputedIntervals {
        ComputedIntervals {
            // RFC 7583: Ipublication ≈ DprpC + TTLkey + publish-safety
            ipublish: self
                .propagation_delay
                .saturating_add(self.ttl_dnskey)
                .saturating_add(self.publish_safety),
            // Iretire ≈ Dsgn + DprpC + TTLkey + retire-safety
            // (Dsgn ≈ signature validity remaining; we use configured validity)
            iretire: self
                .signature_validity
                .saturating_add(self.propagation_delay)
                .saturating_add(self.ttl_dnskey)
                .saturating_add(self.retire_safety),
            // After parent publishes new DS: DprpP + TTLds (+ optional registration)
            ids: self
                .propagation_delay
                .saturating_add(self.ttl_ds)
                .saturating_add(self.parent_registration_delay)
                .saturating_add(self.publish_safety),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7583_style_intervals() {
        let p = TimingPolicy {
            ttl_dnskey: 3600,
            ttl_ds: 86400,
            signature_validity: 86400,
            propagation_delay: 3600,
            publish_safety: 3600,
            retire_safety: 3600,
            parent_registration_delay: 0,
        };
        let i = p.intervals();
        assert_eq!(i.ipublish, 3600 + 3600 + 3600);
        assert_eq!(i.iretire, 86400 + 3600 + 3600 + 3600);
        assert_eq!(i.ids, 3600 + 86400 + 3600);
    }
}
