//! Multi-signer apex NS merge with per-provider ownership.
//!
//! When `[zones.multi_signer] ns_merge = true`, the daemon owns the apex NS
//! RRset (and in-bailiwick A/AAAA glue) as the union of local + peer NS
//! entries. Leave drops one provider's NS by ownership label.

use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::sign_queue;
use crate::inline::state::{InlineZone, OwnerData};
use crate::name::wire::{from_wire_name, to_wire_name};
use crate::rr::types;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;

pub const PEER_NS_SIDECAR: &str = ".dwg-peer-ns.json";
pub const LOCAL_PROVIDER: &str = "local";

/// Where a peer/local NS entry came from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerNsOrigin {
    Toml,
    #[default]
    Api,
}

/// One nameserver in the multi-signer NS union, owned by a provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerNs {
    /// Absolute NS hostname (trailing dot).
    pub name: String,
    /// Ownership label (`local` or peer provider id). Leave drops by this.
    pub provider: String,
    /// In-bailiwick IPv4 glue (presentation).
    #[serde(default)]
    pub a: Vec<String>,
    /// In-bailiwick IPv6 glue (presentation).
    #[serde(default)]
    pub aaaa: Vec<String>,
    #[serde(default = "default_ns_ttl")]
    pub ttl: u32,
    #[serde(default)]
    pub origin: PeerNsOrigin,
}

fn default_ns_ttl() -> u32 {
    3600
}

impl PeerNs {
    pub fn normalize(mut self) -> Result<Self> {
        self.name = normalize_abs_name(&self.name)?;
        self.provider = self.provider.trim().to_owned();
        ensure!(!self.provider.is_empty(), "peer NS provider label required");
        for ip in &self.a {
            Ipv4Addr::from_str(ip.trim()).with_context(|| format!("bad A glue {ip}"))?;
        }
        for ip in &self.aaaa {
            Ipv6Addr::from_str(ip.trim()).with_context(|| format!("bad AAAA glue {ip}"))?;
        }
        if self.ttl == 0 {
            self.ttl = 3600;
        }
        Ok(self)
    }

    pub fn ns_rdata(&self) -> Result<Vec<u8>> {
        to_wire_name(&self.name)
    }

    pub fn a_rdatas(&self) -> Result<Vec<Vec<u8>>> {
        self.a
            .iter()
            .map(|s| {
                let ip = Ipv4Addr::from_str(s.trim())?;
                Ok(ip.octets().to_vec())
            })
            .collect()
    }

    pub fn aaaa_rdatas(&self) -> Result<Vec<Vec<u8>>> {
        self.aaaa
            .iter()
            .map(|s| {
                let ip = Ipv6Addr::from_str(s.trim())?;
                Ok(ip.octets().to_vec())
            })
            .collect()
    }
}

fn normalize_abs_name(name: &str) -> Result<String> {
    let mut n = name.trim().to_ascii_lowercase();
    ensure!(!n.is_empty(), "empty NS name");
    if !n.ends_with('.') {
        n.push('.');
    }
    Ok(n)
}

pub fn in_bailiwick(name: &str, apex: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let apex = apex.trim_end_matches('.').to_ascii_lowercase();
    name == apex || name.ends_with(&format!(".{apex}"))
}

/// Merge TOML + API peer NS; API wins on (provider, name) so operators can
/// override glue without editing TOML. Local entries from TOML are included.
pub fn merge_peer_ns(toml_ns: &[PeerNs], api_ns: &[PeerNs]) -> Vec<PeerNs> {
    let mut by_key: BTreeMap<(String, String), PeerNs> = BTreeMap::new();
    for ns in toml_ns {
        by_key.insert((ns.provider.clone(), ns.name.clone()), ns.clone());
    }
    for ns in api_ns {
        by_key.insert((ns.provider.clone(), ns.name.clone()), ns.clone());
    }
    by_key.into_values().collect()
}

/// Drop every NS owned by `provider` (leave path).
pub fn remove_provider(ns_set: &mut Vec<PeerNs>, provider: &str) -> usize {
    let before = ns_set.len();
    ns_set.retain(|n| n.provider != provider);
    before - ns_set.len()
}

#[derive(Serialize, Deserialize, Default)]
struct PeerNsSidecar {
    entries: Vec<PeerNs>,
}

pub fn load_peer_ns_sidecar(key_dir: &Path) -> Result<Vec<PeerNs>> {
    let path = key_dir.join(PEER_NS_SIDECAR);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let txt =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let file: PeerNsSidecar =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    let mut out = Vec::new();
    for e in file.entries {
        out.push(e.normalize()?);
    }
    Ok(out)
}

pub fn save_peer_ns_sidecar(key_dir: &Path, entries: &[PeerNs]) -> Result<()> {
    let path = key_dir.join(PEER_NS_SIDECAR);
    let api_only: Vec<PeerNs> = entries
        .iter()
        .filter(|e| e.origin == PeerNsOrigin::Api)
        .cloned()
        .collect();
    if api_only.is_empty() {
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
        return Ok(());
    }
    let file = PeerNsSidecar { entries: api_only };
    let txt = serde_json::to_string_pretty(&file)?;
    std::fs::write(&path, txt).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Desired apex NS names (sorted unique) from the ownership set.
pub fn desired_ns_names(entries: &[PeerNs]) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for e in entries {
        names.insert(e.name.clone());
    }
    names.into_iter().collect()
}

/// Replace apex NS (+ in-bailiwick glue) from the ownership set.
///
/// No-op (empty diff) when the published NS/glue already matches. Caller must
/// hold a write batch for redb stores and commit + publish afterwards.
pub fn sync_apex_ns(zone: &mut InlineZone, entries: &[PeerNs]) -> Result<SignedDiff> {
    let apex = zone.cfg.apex.clone();
    let apex_key = zone.apex_key()?;
    let serial = zone.soa_serial();

    if entries.is_empty() {
        bail!("ns_merge requires at least one NS entry (local or peer)");
    }

    // Validate names and glue up front.
    let mut normalized = Vec::with_capacity(entries.len());
    for e in entries {
        let e = e.clone().normalize()?;
        ensure!(
            !e.name.is_empty(),
            "empty NS name for provider {}",
            e.provider
        );
        normalized.push(e);
    }

    let desired_ns: BTreeSet<Vec<u8>> = normalized
        .iter()
        .map(|e| e.ns_rdata())
        .collect::<Result<_>>()?;
    let ns_ttl = normalized.iter().map(|e| e.ttl).min().unwrap_or(3600);

    // Group glue by owner (in-bailiwick only).
    struct GlueSlot {
        a: Vec<Vec<u8>>,
        aaaa: Vec<Vec<u8>>,
        ttl: u32,
    }
    let mut glue_by_owner: BTreeMap<String, GlueSlot> = BTreeMap::new();
    for e in &normalized {
        if !in_bailiwick(&e.name, &apex) {
            if !e.a.is_empty() || !e.aaaa.is_empty() {
                bail!(
                    "glue for out-of-bailiwick NS {} is not managed (provider {})",
                    e.name,
                    e.provider
                );
            }
            continue;
        }
        let a = e.a_rdatas()?;
        let aaaa = e.aaaa_rdatas()?;
        let slot = glue_by_owner
            .entry(e.name.clone())
            .or_insert_with(|| GlueSlot {
                a: Vec::new(),
                aaaa: Vec::new(),
                ttl: e.ttl,
            });
        for rd in a {
            if !slot.a.contains(&rd) {
                slot.a.push(rd);
            }
        }
        for rd in aaaa {
            if !slot.aaaa.contains(&rd) {
                slot.aaaa.push(rd);
            }
        }
        slot.ttl = slot.ttl.min(e.ttl);
    }

    let mut apex_entry = zone
        .store
        .get_data(&apex_key)?
        .unwrap_or_else(|| OwnerData {
            owner: apex.clone(),
            records: Vec::new(),
        });

    let before_ns: Vec<(u32, Vec<u8>)> = apex_entry
        .records
        .iter()
        .filter(|r| r.rtype == types::T_NS)
        .map(|r| (r.ttl, r.rdata.clone()))
        .collect();
    let before_ns_set: BTreeSet<Vec<u8>> = before_ns.iter().map(|(_, r)| r.clone()).collect();

    let ns_unchanged = before_ns_set == desired_ns;
    let mut glue_unchanged = true;
    for (owner, slot) in &glue_by_owner {
        let key = zone.owner_key(owner)?;
        let cur = zone.store.get_data(&key)?;
        let cur_a: BTreeSet<Vec<u8>> = cur
            .as_ref()
            .map(|d| {
                d.records
                    .iter()
                    .filter(|r| r.rtype == types::T_A)
                    .map(|r| r.rdata.clone())
                    .collect()
            })
            .unwrap_or_default();
        let cur_aaaa: BTreeSet<Vec<u8>> = cur
            .as_ref()
            .map(|d| {
                d.records
                    .iter()
                    .filter(|r| r.rtype == types::T_AAAA)
                    .map(|r| r.rdata.clone())
                    .collect()
            })
            .unwrap_or_default();
        let want_a: BTreeSet<_> = slot.a.iter().cloned().collect();
        let want_aaaa: BTreeSet<_> = slot.aaaa.iter().cloned().collect();
        if cur_a != want_a || cur_aaaa != want_aaaa {
            glue_unchanged = false;
            break;
        }
    }
    // Also detect glue owners that should be emptied (NS left the set).
    let desired_owners: BTreeSet<&str> = glue_by_owner.keys().map(|s| s.as_str()).collect();
    // Scan current apex NS targets that were in-bailiwick but are gone.
    for (_, rdata) in &before_ns {
        if let Ok((name, _)) = from_wire_name(rdata) {
            let name = InlineZone::normalize_owner(&name);
            if in_bailiwick(&name, &apex) && !desired_owners.contains(name.as_str()) {
                let key = zone.owner_key(&name)?;
                if let Some(d) = zone.store.get_data(&key)? {
                    if d.records
                        .iter()
                        .any(|r| r.rtype == types::T_A || r.rtype == types::T_AAAA)
                    {
                        glue_unchanged = false;
                        break;
                    }
                }
            }
        }
    }

    if ns_unchanged && glue_unchanged {
        return Ok(SignedDiff {
            from_serial: serial,
            to_serial: serial,
            changes: Vec::new(),
        });
    }

    let mut diff = SignedDiff {
        from_serial: serial,
        to_serial: serial,
        changes: Vec::new(),
    };
    let mut touched: BTreeSet<String> = BTreeSet::new();
    touched.insert(apex.clone());

    // --- apex NS ---
    apex_entry.records.retain(|r| r.rtype != types::T_NS);
    for (_, rdata) in &before_ns {
        if !desired_ns.contains(rdata) {
            diff.push_delete(apex.clone(), types::T_NS, ns_ttl, rdata.clone());
        }
    }
    for rdata in &desired_ns {
        if !before_ns_set.contains(rdata) {
            diff.push_add(apex.clone(), types::T_NS, ns_ttl, rdata.clone());
        }
        apex_entry.upsert_rr(types::T_NS, ns_ttl, rdata.clone());
    }
    zone.store.insert_data(apex_key.clone(), apex_entry)?;

    // --- glue owners ---
    for (owner, slot) in &glue_by_owner {
        touched.insert(owner.clone());
        let key = zone.owner_key(owner)?;
        let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
            owner: owner.clone(),
            records: Vec::new(),
        });
        let before_a: Vec<_> = entry
            .records
            .iter()
            .filter(|r| r.rtype == types::T_A)
            .cloned()
            .collect();
        let before_aaaa: Vec<_> = entry
            .records
            .iter()
            .filter(|r| r.rtype == types::T_AAAA)
            .cloned()
            .collect();
        entry
            .records
            .retain(|r| r.rtype != types::T_A && r.rtype != types::T_AAAA);
        for r in &before_a {
            if !slot.a.contains(&r.rdata) {
                diff.push_delete(owner.clone(), types::T_A, r.ttl, r.rdata.clone());
            }
        }
        for r in &before_aaaa {
            if !slot.aaaa.contains(&r.rdata) {
                diff.push_delete(owner.clone(), types::T_AAAA, r.ttl, r.rdata.clone());
            }
        }
        for rd in &slot.a {
            if !before_a.iter().any(|r| &r.rdata == rd) {
                diff.push_add(owner.clone(), types::T_A, slot.ttl, rd.clone());
            }
            entry.upsert_rr(types::T_A, slot.ttl, rd.clone());
        }
        for rd in &slot.aaaa {
            if !before_aaaa.iter().any(|r| &r.rdata == rd) {
                diff.push_add(owner.clone(), types::T_AAAA, slot.ttl, rd.clone());
            }
            entry.upsert_rr(types::T_AAAA, slot.ttl, rd.clone());
        }
        if entry.records.is_empty() {
            zone.store.remove_data(&key)?;
        } else {
            zone.store.insert_data(key, entry)?;
        }
    }

    // Clear glue for in-bailiwick NS that left the set.
    for (_, rdata) in &before_ns {
        let Ok((name, _)) = from_wire_name(rdata) else {
            continue;
        };
        let name = InlineZone::normalize_owner(&name);
        if !in_bailiwick(&name, &apex) || desired_owners.contains(name.as_str()) {
            continue;
        }
        touched.insert(name.clone());
        let key = zone.owner_key(&name)?;
        let Some(mut entry) = zone.store.get_data(&key)? else {
            continue;
        };
        let removed: Vec<_> = entry
            .records
            .iter()
            .filter(|r| r.rtype == types::T_A || r.rtype == types::T_AAAA)
            .cloned()
            .collect();
        if removed.is_empty() {
            continue;
        }
        entry
            .records
            .retain(|r| r.rtype != types::T_A && r.rtype != types::T_AAAA);
        for r in removed {
            diff.push_delete(name.clone(), r.rtype, r.ttl, r.rdata);
        }
        if entry.records.is_empty() {
            zone.store.remove_data(&key)?;
        } else {
            zone.store.insert_data(key, entry)?;
        }
    }

    // Denial + resign touched owners.
    for owner in &touched {
        let key = zone.owner_key(owner)?;
        let present = zone.store.contains_data(&key)?;
        match zone.cfg.denial {
            crate::inline::state::DenialMode::Nsec => {
                if present {
                    nsec_incr::nsec_ensure(zone, &mut diff, owner)?;
                } else {
                    nsec_incr::nsec_remove(zone, &mut diff, owner)?;
                }
                nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
            }
            crate::inline::state::DenialMode::Nsec3
            | crate::inline::state::DenialMode::Nsec3OptOut => {
                if present {
                    nsec3_incr::nsec3_ensure(zone, &mut diff, owner)?;
                } else {
                    nsec3_incr::nsec3_remove_owner(zone, &mut diff, owner)?;
                }
                nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
            }
        }
    }
    sign_queue::flush_signatures(zone, &mut diff)?;
    Ok(diff)
}

/// True when an UPDATE / upstream delta targets daemon-owned apex NS or
/// in-bailiwick glue for a managed NS name (`ns_merge`).
pub fn update_targets_owned(zone: &InlineZone, owner: &str, rtype: u16) -> bool {
    if !zone.ns_merge {
        return false;
    }
    let owner = InlineZone::normalize_owner(owner);
    let apex = InlineZone::normalize_owner(&zone.cfg.apex);
    if owner == apex {
        // Apex NS RRset, or delete-name / delete-rrset ANY that would wipe it.
        return rtype == types::T_NS || rtype == types::T_ANY;
    }
    let managed_glue = zone
        .peer_ns
        .iter()
        .any(|n| InlineZone::normalize_owner(&n.name) == owner && in_bailiwick(&n.name, &apex));
    if !managed_glue {
        return false;
    }
    matches!(rtype, types::T_A | types::T_AAAA | types::T_ANY)
}

/// Drop apex NS (and orphan in-bailiwick glue for upstream NS not in the
/// ownership set) after AXFR/bootstrap load. Caller must run
/// [`sync_apex_ns`] / [`crate::inline::keys::sync_apex_dnssec`] afterwards.
pub fn strip_upstream_apex_ns(zone: &mut InlineZone) -> Result<()> {
    if !zone.ns_merge {
        return Ok(());
    }
    let apex = zone.cfg.apex.clone();
    let apex_key = zone.apex_key()?;
    let Some(mut entry) = zone.store.get_data(&apex_key)? else {
        return Ok(());
    };
    let desired: BTreeSet<String> = desired_ns_names(&zone.peer_ns).into_iter().collect();
    let mut upstream_ns: Vec<String> = Vec::new();
    for r in entry.records.iter().filter(|r| r.rtype == types::T_NS) {
        if let Ok((name, _)) = from_wire_name(&r.rdata) {
            upstream_ns.push(InlineZone::normalize_owner(&name));
        }
    }
    let before = entry.records.len();
    entry.records.retain(|r| r.rtype != types::T_NS);
    if entry.records.len() != before {
        zone.store.insert_data(apex_key, entry)?;
    }
    for name in upstream_ns {
        if !in_bailiwick(&name, &apex) || desired.contains(&name) {
            continue;
        }
        let key = zone.owner_key(&name)?;
        let Some(mut glue) = zone.store.get_data(&key)? else {
            continue;
        };
        let had = glue
            .records
            .iter()
            .any(|r| r.rtype == types::T_A || r.rtype == types::T_AAAA);
        if !had {
            continue;
        }
        glue.records
            .retain(|r| r.rtype != types::T_A && r.rtype != types::T_AAAA);
        if glue.records.is_empty() {
            zone.store.remove_data(&key)?;
        } else {
            zone.store.insert_data(key, glue)?;
        }
    }
    Ok(())
}

/// If `ns_merge` is on and no `provider=local` entries exist, adopt the current
/// apex NS (+ in-bailiwick glue) as local. Returns true when entries were added.
pub fn ensure_local_seeded(zone: &mut InlineZone) -> Result<bool> {
    if zone.peer_ns.iter().any(|n| n.provider == LOCAL_PROVIDER) {
        return Ok(false);
    }
    let seeded = seed_local_from_apex(zone)?;
    if seeded.is_empty() {
        return Ok(false);
    }
    zone.peer_ns.extend(seeded);
    Ok(true)
}

/// Seed local NS entries from the current apex NS RRset (bootstrap helper).
pub fn seed_local_from_apex(zone: &InlineZone) -> Result<Vec<PeerNs>> {
    let apex_key = zone.apex_key()?;
    let Some(entry) = zone.store.get_data(&apex_key)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for r in entry.records.iter().filter(|r| r.rtype == types::T_NS) {
        let (name, _) = from_wire_name(&r.rdata)?;
        let name = InlineZone::normalize_owner(&name);
        let mut a = Vec::new();
        let mut aaaa = Vec::new();
        if in_bailiwick(&name, &zone.cfg.apex) {
            if let Ok(key) = zone.owner_key(&name) {
                if let Some(glue) = zone.store.get_data(&key)? {
                    for g in &glue.records {
                        match g.rtype {
                            types::T_A if g.rdata.len() == 4 => {
                                let ip =
                                    Ipv4Addr::new(g.rdata[0], g.rdata[1], g.rdata[2], g.rdata[3]);
                                a.push(ip.to_string());
                            }
                            types::T_AAAA if g.rdata.len() == 16 => {
                                let mut o = [0u8; 16];
                                o.copy_from_slice(&g.rdata);
                                aaaa.push(Ipv6Addr::from(o).to_string());
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        out.push(
            PeerNs {
                name,
                provider: LOCAL_PROVIDER.into(),
                a,
                aaaa,
                ttl: r.ttl,
                origin: PeerNsOrigin::Api,
            }
            .normalize()?,
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_api_overrides_toml_same_key() {
        let toml = PeerNs {
            name: "ns1.example.".into(),
            provider: "other".into(),
            a: vec!["192.0.2.1".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Toml,
        };
        let api = PeerNs {
            name: "ns1.example.".into(),
            provider: "other".into(),
            a: vec!["192.0.2.99".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        };
        let merged = merge_peer_ns(std::slice::from_ref(&toml), std::slice::from_ref(&api));
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].a, vec!["192.0.2.99".to_string()]);
        assert_eq!(merged[0].origin, PeerNsOrigin::Api);
    }

    #[test]
    fn remove_provider_drops_owned_ns() {
        let mut set = vec![
            PeerNs {
                name: "ns0.example.".into(),
                provider: "local".into(),
                a: vec![],
                aaaa: vec![],
                ttl: 3600,
                origin: PeerNsOrigin::Toml,
            },
            PeerNs {
                name: "ns1.example.".into(),
                provider: "other".into(),
                a: vec![],
                aaaa: vec![],
                ttl: 3600,
                origin: PeerNsOrigin::Api,
            },
        ];
        assert_eq!(remove_provider(&mut set, "other"), 1);
        assert_eq!(set.len(), 1);
        assert_eq!(set[0].provider, "local");
    }

    #[test]
    fn bailiwick_check() {
        assert!(in_bailiwick("ns0.example.com.", "example.com."));
        assert!(!in_bailiwick("ns.other.", "example.com."));
    }

    #[test]
    fn update_targets_owned_apex_ns_and_glue() {
        use crate::crypto::algorithm::Algorithm;
        use crate::crypto::keyfile::load_keys_from_dir;
        use crate::crypto::keygen;
        use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let keys_dir = dir.path().join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        keygen::generate_key(
            "example.com.",
            Algorithm::Ecdsap256sha256,
            true,
            0,
            &keys_dir,
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let keys = load_keys_from_dir(&keys_dir, "example.com.").unwrap();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 60) as u32,
            expiration: (now + 3600) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys, now).unwrap();
        assert!(!update_targets_owned(&zone, "example.com.", types::T_NS));
        zone.ns_merge = true;
        zone.peer_ns = vec![PeerNs {
            name: "ns0.example.com.".into(),
            provider: LOCAL_PROVIDER.into(),
            a: vec!["192.0.2.1".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        }];
        assert!(update_targets_owned(&zone, "example.com.", types::T_NS));
        assert!(update_targets_owned(&zone, "example.com.", types::T_ANY));
        assert!(update_targets_owned(&zone, "ns0.example.com.", types::T_A));
        assert!(!update_targets_owned(&zone, "www.example.com.", types::T_A));
        assert!(!update_targets_owned(&zone, "example.com.", types::T_TXT));
    }
}
