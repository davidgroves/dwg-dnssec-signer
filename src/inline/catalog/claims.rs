//! First-advertised catalog membership claims (RFC 9432 §5.2).

use crate::inline::state::InlineZone;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One catalog's claim on a member apex.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogClaim {
    pub catalog: String,
    /// Monotonic first-seen order; lower is older.
    pub seq: u64,
}

/// Durable ledger of which catalogs have advertised each member, oldest first.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogClaimLedger {
    pub next_seq: u64,
    /// Member apex → claims ordered by `seq`.
    pub members: BTreeMap<String, Vec<CatalogClaim>>,
}

impl CatalogClaimLedger {
    /// Record that `catalog` currently advertises `member`. Keeps the original
    /// sequence if this catalog already claimed the member.
    pub fn note(&mut self, member: &str, catalog: &str) {
        let member = InlineZone::normalize_owner(member);
        let catalog = InlineZone::normalize_owner(catalog);
        let entry = self.members.entry(member).or_default();
        if entry.iter().any(|c| c.catalog == catalog) {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        entry.push(CatalogClaim { catalog, seq });
        entry.sort_by_key(|c| c.seq);
    }

    /// Drop `catalog`'s claim on `member` after a successful catalog parse
    /// that no longer lists it.
    pub fn drop_claim(&mut self, member: &str, catalog: &str) {
        let member = InlineZone::normalize_owner(member);
        let catalog = InlineZone::normalize_owner(catalog);
        if let Some(entry) = self.members.get_mut(&member) {
            entry.retain(|c| c.catalog != catalog);
            if entry.is_empty() {
                self.members.remove(&member);
            }
        }
    }

    /// Drop every claim from a catalog that is no longer configured.
    pub fn drop_catalog(&mut self, catalog: &str) {
        let catalog = InlineZone::normalize_owner(catalog);
        let members: Vec<String> = self.members.keys().cloned().collect();
        for member in members {
            self.drop_claim(&member, &catalog);
        }
    }

    /// Oldest remaining catalog claim for `member`, if any.
    pub fn oldest_catalog(&self, member: &str) -> Option<&str> {
        let member = InlineZone::normalize_owner(member);
        self.members
            .get(&member)
            .and_then(|claims| claims.first())
            .map(|c| c.catalog.as_str())
    }

    pub fn claims_for(&self, member: &str) -> &[CatalogClaim] {
        let member = InlineZone::normalize_owner(member);
        self.members.get(&member).map(Vec::as_slice).unwrap_or(&[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oldest_claim_wins_and_keeps_seq() {
        let mut led = CatalogClaimLedger::default();
        led.note("example.com.", "cat-b.example.");
        led.note("example.com.", "cat-a.example.");
        assert_eq!(led.oldest_catalog("example.com."), Some("cat-b.example."));
        led.note("example.com.", "cat-b.example.");
        assert_eq!(led.claims_for("example.com.")[0].seq, 0);
        led.drop_claim("example.com.", "cat-b.example.");
        assert_eq!(led.oldest_catalog("example.com."), Some("cat-a.example."));
    }
}
