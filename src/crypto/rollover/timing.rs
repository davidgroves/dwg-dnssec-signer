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
    /// Longest authoritative data RR TTL (excluding DNSKEY). Used for algorithm
    /// rolls so `ipublish` / drain waits cover cached data RRSIGs, not only the
    /// DNSKEY RRset. `0` means "same as `ttl_dnskey`" (also the serde default
    /// for roll state written before this field existed).
    #[serde(default)]
    pub ttl_data: u32,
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
            // 0 = mirror ttl_dnskey (see effective_ttl_data).
            ttl_data: 0,
        }
    }
}

/// Derived wait intervals (seconds) from a [`TimingPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputedIntervals {
    /// Delay from Publish to Activate for pre-publication (DNSKEY / data propagation).
    pub ipublish: u32,
    /// Delay from stopping signatures to Delete (signature drain).
    pub iretire: u32,
    /// Delay related to parent DS propagation after new DS is published.
    pub ids: u32,
    /// Fresh drain wait for algorithm-roll `wait_rrsig_drain` (data TTL path).
    pub idrain: u32,
}

impl TimingPolicy {
    /// Effective max data RR TTL (`ttl_data`, or `ttl_dnskey` when unset/`0`).
    pub fn effective_ttl_data(&self) -> u32 {
        if self.ttl_data == 0 {
            self.ttl_dnskey
        } else {
            self.ttl_data
        }
    }

    /// TTL used for publish propagation: max(DNSKEY TTL, data TTL).
    pub fn publish_ttl(&self) -> u32 {
        self.ttl_dnskey.max(self.effective_ttl_data())
    }

    pub fn intervals(&self) -> ComputedIntervals {
        let publish_ttl = self.publish_ttl();
        let data_ttl = self.effective_ttl_data();
        ComputedIntervals {
            // RFC 7583: Ipublication ≈ DprpC + TTLkey + publish-safety
            // Algorithm rolls use max(DNSKEY, data) so dual-signed data can land.
            ipublish: self
                .propagation_delay
                .saturating_add(publish_ttl)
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
            // Algorithm-roll drain before removing old DS advertisements:
            // DprpC + max data TTL + retire-safety.
            idrain: self
                .propagation_delay
                .saturating_add(data_ttl)
                .saturating_add(self.retire_safety),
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
            ttl_data: 3600,
        };
        let i = p.intervals();
        assert_eq!(i.ipublish, 3600 + 3600 + 3600);
        assert_eq!(i.iretire, 86400 + 3600 + 3600 + 3600);
        assert_eq!(i.ids, 3600 + 86400 + 3600);
        assert_eq!(i.idrain, 3600 + 3600 + 3600);
    }

    #[test]
    fn ipublish_uses_max_of_dnskey_and_data_ttl() {
        let p = TimingPolicy {
            ttl_dnskey: 300,
            ttl_data: 86400,
            ttl_ds: 86400,
            signature_validity: 86400,
            propagation_delay: 100,
            publish_safety: 50,
            retire_safety: 25,
            parent_registration_delay: 0,
        };
        let i = p.intervals();
        assert_eq!(i.ipublish, 100 + 86400 + 50);
        assert_eq!(i.idrain, 100 + 86400 + 25);
    }

    #[test]
    fn zero_ttl_data_mirrors_dnskey() {
        let p = TimingPolicy {
            ttl_dnskey: 7200,
            ttl_data: 0,
            ..TimingPolicy::default()
        };
        assert_eq!(p.effective_ttl_data(), 7200);
        assert_eq!(p.publish_ttl(), 7200);
    }
}
