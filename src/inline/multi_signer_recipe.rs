//! Phased multi-signer join / leave recipes (operator-driven, no auto timers).
//!
//! Join: import keys → ack DS → merge NS → CSYNC → ack parent NS.
//! Leave: remove NS → CSYNC → ack parent NS → (keys dropped separately).

use crate::inline::peer_ns::PeerNs;
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const RECIPE_SIDECAR: &str = ".dwg-ms-recipe.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipeKind {
    Join,
    Leave,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecipePhase {
    /// Intent recorded; waiting for peer DNSKEY import (join) or NS removal (leave).
    Started,
    /// Peer keys present / leave NS removed from ownership set.
    KeysReady,
    /// Operator acked parent DS evidence (join) or DS still held (leave pre-NS).
    DsAcked,
    /// Apex NS union updated for this provider.
    NsMerged,
    /// Signer-owned CSYNC published.
    CsyncPublished,
    /// Operator acked parent NS matches child.
    ParentNsAcked,
    Done,
}

impl RecipePhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::KeysReady => "keys_ready",
            Self::DsAcked => "ds_acked",
            Self::NsMerged => "ns_merged",
            Self::CsyncPublished => "csync_published",
            Self::ParentNsAcked => "parent_ns_acked",
            Self::Done => "done",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MultiSignerRecipe {
    pub kind: RecipeKind,
    pub provider: String,
    pub phase: RecipePhase,
    /// NS entries this recipe adds (join) or removes (leave).
    pub nameservers: Vec<PeerNs>,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Recommended next operator action.
    pub next_action: String,
}

impl MultiSignerRecipe {
    pub fn start_join(provider: &str, nameservers: Vec<PeerNs>, now: i64) -> Result<Self> {
        let provider = provider.trim().to_owned();
        ensure!(!provider.is_empty(), "provider required");
        ensure!(provider != "local", "cannot join provider label 'local'");
        ensure!(!nameservers.is_empty(), "join requires at least one NS");
        for ns in &nameservers {
            ensure!(
                ns.provider == provider,
                "NS {} provider {} does not match recipe provider {provider}",
                ns.name,
                ns.provider
            );
        }
        Ok(Self {
            kind: RecipeKind::Join,
            provider,
            phase: RecipePhase::Started,
            nameservers,
            created_at: now,
            updated_at: now,
            last_error: None,
            next_action: "Import peer DNSKEY/SEP (ctl peer-dnskey-add), then advance"
                .into(),
        })
    }

    pub fn start_leave(provider: &str, nameservers: Vec<PeerNs>, now: i64) -> Result<Self> {
        let provider = provider.trim().to_owned();
        ensure!(!provider.is_empty(), "provider required");
        ensure!(provider != "local", "cannot leave provider label 'local'");
        Ok(Self {
            kind: RecipeKind::Leave,
            provider,
            phase: RecipePhase::Started,
            nameservers,
            created_at: now,
            updated_at: now,
            last_error: None,
            next_action: "Advance to drop this provider's NS from the union, then CSYNC"
                .into(),
        })
    }

    pub fn refresh_next_action(&mut self) {
        self.next_action = match (self.kind, self.phase) {
            (RecipeKind::Join, RecipePhase::Started) => {
                "Import peer DNSKEY/SEP, then POST …/join/advance (or ctl ms-join-advance)".into()
            }
            (RecipeKind::Join, RecipePhase::KeysReady) => {
                "Confirm parent DS covers the new SEP, then advance with ack=ds".into()
            }
            (RecipeKind::Join, RecipePhase::DsAcked) => {
                "Advance to merge this provider's NS into the apex union".into()
            }
            (RecipeKind::Join, RecipePhase::NsMerged) => {
                "Advance to publish CSYNC (parent NS sync)".into()
            }
            (RecipeKind::Join, RecipePhase::CsyncPublished) => {
                "Confirm parent NS matches child, then advance with ack=parent_ns".into()
            }
            (RecipeKind::Join, RecipePhase::ParentNsAcked | RecipePhase::Done) => {
                "Join complete".into()
            }
            (RecipeKind::Leave, RecipePhase::Started) => {
                "Advance to remove this provider's NS from the apex union".into()
            }
            (RecipeKind::Leave, RecipePhase::NsMerged) => {
                "Advance to publish CSYNC for the trimmed NS set".into()
            }
            (RecipeKind::Leave, RecipePhase::CsyncPublished) => {
                "Confirm parent NS dropped the leaving provider, then advance with ack=parent_ns"
                    .into()
            }
            (RecipeKind::Leave, RecipePhase::ParentNsAcked) => {
                "Optionally remove peer DNSKEYs (ctl peer-dnskey-remove); advance to finish".into()
            }
            (RecipeKind::Leave, RecipePhase::Done) => "Leave complete".into(),
            _ => format!("phase={}", self.phase.as_str()),
        };
    }
}

pub fn load_recipe(key_dir: &Path) -> Result<Option<MultiSignerRecipe>> {
    let path = key_dir.join(RECIPE_SIDECAR);
    if !path.exists() {
        return Ok(None);
    }
    let txt = std::fs::read_to_string(&path)?;
    let mut r: MultiSignerRecipe = serde_json::from_str(&txt)?;
    r.refresh_next_action();
    Ok(Some(r))
}

pub fn save_recipe(key_dir: &Path, recipe: Option<&MultiSignerRecipe>) -> Result<()> {
    let path = key_dir.join(RECIPE_SIDECAR);
    match recipe {
        None => {
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
        }
        Some(r) => {
            let txt = serde_json::to_string_pretty(r)?;
            std::fs::write(&path, txt)?;
        }
    }
    Ok(())
}

/// Operator ack token for advance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipeAck {
    None,
    Keys,
    Ds,
    ParentNs,
}

impl RecipeAck {
    pub fn parse(s: Option<&str>) -> Result<Self> {
        match s.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::None),
            Some("keys") => Ok(Self::Keys),
            Some("ds") => Ok(Self::Ds),
            Some("parent_ns") | Some("parent-ns") | Some("ns") => Ok(Self::ParentNs),
            Some(other) => bail!("unknown ack {other:?} (want keys|ds|parent_ns)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::peer_ns::{PeerNs, PeerNsOrigin};

    fn sample_ns(provider: &str) -> PeerNs {
        PeerNs {
            name: "ns.example.".into(),
            provider: provider.into(),
            a: vec!["192.0.2.1".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        }
    }

    #[test]
    fn join_phases_and_acks() {
        let mut r = MultiSignerRecipe::start_join("peer-a", vec![sample_ns("peer-a")], 1).unwrap();
        assert_eq!(r.phase, RecipePhase::Started);
        r.phase = RecipePhase::KeysReady;
        r.refresh_next_action();
        assert!(r.next_action.contains("ack=ds"));
        assert!(RecipeAck::parse(Some("ds")).unwrap() == RecipeAck::Ds);
        assert!(RecipeAck::parse(Some("parent_ns")).unwrap() == RecipeAck::ParentNs);
        assert!(RecipeAck::parse(Some("nope")).is_err());
    }

    #[test]
    fn leave_rejects_local_provider() {
        assert!(MultiSignerRecipe::start_leave("local", vec![], 1).is_err());
    }

    #[test]
    fn join_rejects_mismatched_provider() {
        assert!(MultiSignerRecipe::start_join("a", vec![sample_ns("b")], 1).is_err());
    }
}
