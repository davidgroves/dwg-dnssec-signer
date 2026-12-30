//! Inline hooks for signer-owned `_backend-version` TXT (draft-ubbink).

use crate::backend_version::{desired_txt, is_backend_version_owner, owner_name};
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{DenialMode, InlineZone, OwnerData};
use crate::name::SortKey;
use crate::rr::types;
use anyhow::{Context, Result};

/// Strip/replace `_backend-version` TXT and resign. No-op when `enabled` is false
/// unless retiring a previously injected RR (`was_enabled`).
pub fn sync_backend_version(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    enabled: bool,
    serial: u32,
) -> Result<bool> {
    sync_backend_version_replacing(zone, diff, false, enabled, serial, "sync")
}

/// Soft-reload variant: `was_enabled` clears the RR when turning the feature off.
pub fn sync_backend_version_replacing(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    was_enabled: bool,
    enabled: bool,
    serial: u32,
    reason: &str,
) -> Result<bool> {
    if !was_enabled && !enabled {
        return Ok(false);
    }
    let owner = owner_name(&zone.cfg.apex);
    let key = zone.owner_key(&owner)?;
    let soa_ttl = apex_soa_ttl(zone)?.unwrap_or(3600);

    if !enabled {
        return remove_owner(zone, diff, &key, &owner, reason, serial);
    }

    let (ttl, rdata) = desired_txt(serial, soa_ttl)?;
    let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
        owner: owner.clone(),
        records: Vec::new(),
    });
    let had_any = !entry.records.is_empty();
    let mut removed = Vec::new();
    entry.records.retain(|r| {
        if r.rtype == types::T_TXT && r.rdata == rdata {
            return true;
        }
        if r.rtype == types::T_TXT {
            removed.push(r.clone());
            return false;
        }
        true
    });
    let already = entry
        .records
        .iter()
        .any(|r| r.rtype == types::T_TXT && r.rdata == rdata);
    let mut added = false;
    if !already {
        entry.upsert_rr(types::T_TXT, ttl, rdata.clone());
        added = true;
    }
    if removed.is_empty() && !added {
        return Ok(false);
    }

    let has_any = !entry.records.is_empty();
    zone.store.insert_data(key.clone(), entry)?;

    for r in &removed {
        diff.push_delete(owner.clone(), types::T_TXT, r.ttl, r.rdata.clone());
    }
    if added {
        diff.push_add(owner.clone(), types::T_TXT, ttl, rdata);
    }

    if had_any != has_any {
        match zone.cfg.denial {
            DenialMode::Nsec => nsec_incr::nsec_ensure(zone, diff, &owner)?,
            DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
                nsec3_incr::nsec3_ensure(zone, diff, &owner)?
            }
        }
    }
    resign_txt(zone, diff, &key)?;
    note_rewrite(zone.cfg.apex.as_str(), serial, reason);
    Ok(true)
}

/// Inject into a freshly built owner map (AXFR / bootstrap) before denial rebuild.
pub fn inject_into_zone(zone: &mut InlineZone, serial: u32) -> Result<()> {
    let owner = owner_name(&zone.cfg.apex);
    let key = zone.owner_key(&owner)?;
    let soa_ttl = apex_soa_ttl(zone)?.unwrap_or(3600);
    let (ttl, rdata) = desired_txt(serial, soa_ttl)?;
    let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
        owner: owner.clone(),
        records: Vec::new(),
    });
    entry.records.retain(|r| r.rtype != types::T_TXT);
    entry.upsert_rr(types::T_TXT, ttl, rdata);
    zone.store.insert_data(key, entry)?;
    Ok(())
}

fn remove_owner(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    key: &SortKey,
    owner: &str,
    reason: &str,
    serial: u32,
) -> Result<bool> {
    let Some(entry) = zone.store.get_data(key)? else {
        return Ok(false);
    };
    if entry.records.is_empty() {
        return Ok(false);
    }
    for r in &entry.records {
        if r.rtype == types::T_TXT {
            diff.push_delete(owner.to_string(), types::T_TXT, r.ttl, r.rdata.clone());
        }
    }
    if let Some(old_sigs) = zone.store.remove_rrsigs(key, types::T_TXT)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    zone.store.remove_data(key)?;
    match zone.cfg.denial {
        DenialMode::Nsec => nsec_incr::nsec_ensure(zone, diff, owner)?,
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => nsec3_incr::nsec3_ensure(zone, diff, owner)?,
    }
    note_rewrite(zone.cfg.apex.as_str(), serial, reason);
    Ok(true)
}

fn resign_txt(zone: &mut InlineZone, diff: &mut SignedDiff, key: &SortKey) -> Result<()> {
    let data = zone
        .store
        .get_data(key)?
        .context("_backend-version missing during resign")?;
    let owner = data.owner.clone();
    if let Some(old_sigs) = zone.store.remove_rrsigs(key, types::T_TXT)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, key, types::T_TXT);
    let rdatas: Vec<Vec<u8>> = data
        .records
        .iter()
        .filter(|r| r.rtype == types::T_TXT)
        .map(|r| r.rdata.clone())
        .collect();
    if rdatas.is_empty() {
        return Ok(());
    }
    let ttl = data
        .records
        .iter()
        .filter(|r| r.rtype == types::T_TXT)
        .map(|r| r.ttl)
        .min()
        .unwrap_or(3600);
    sign_queue::queue_rrset(
        zone,
        diff,
        QueuedRrset {
            key: key.clone(),
            owner,
            rtype: types::T_TXT,
            ttl,
            rdatas,
        },
    )?;
    Ok(())
}

fn apex_soa_ttl(zone: &InlineZone) -> Result<Option<u32>> {
    let apex_key = zone.apex_key()?;
    let Some(data) = zone.store.get_data(&apex_key)? else {
        return Ok(None);
    };
    Ok(data
        .records
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .map(|r| r.ttl))
}

fn note_rewrite(apex: &str, serial: u32, reason: &str) {
    crate::inline::observe::emit_lifecycle(
        "zone.backend_version",
        &[
            ("zone", serde_json::json!(apex)),
            ("serial", serde_json::json!(serial)),
            ("reason", serde_json::json!(reason)),
        ],
    );
}

/// True when an UPDATE targets the daemon-owned `_backend-version` TXT.
pub fn update_targets_owned(apex: &str, owner: &str, rtype: u16, enabled: bool) -> bool {
    if !enabled || rtype != types::T_TXT {
        return false;
    }
    is_backend_version_owner(owner, apex)
}

/// Emit lifecycle after AXFR/bootstrap inject.
pub fn note_inject(apex: &str, serial: u32) {
    note_rewrite(apex, serial, "inject");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::state::InlineConfig;
    use std::fs;
    use tempfile::TempDir;

    fn zone_with_example() -> (TempDir, InlineZone) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let zonefile = dir.path().join("example.com.zone");
        fs::write(
            &zonefile,
            "example.com. 3600 IN SOA ns.example.com. a.example.com. 1 7200 3600 1209600 3600\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n",
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 14 * 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        bootstrap_from_zonefile(&mut zone, &zonefile, now, 3600).unwrap();
        (dir, zone)
    }

    #[test]
    fn sync_injects_signed_txt() {
        let (_dir, mut zone) = zone_with_example();
        let mut diff = SignedDiff::default();
        assert!(sync_backend_version(&mut zone, &mut diff, true, 99).unwrap());
        sign_queue::flush_signatures(&mut zone, &mut diff).unwrap();
        let owner = owner_name("example.com.");
        let key = zone.owner_key(&owner).unwrap();
        let data = zone.store.get_data(&key).unwrap().unwrap();
        let text =
            crate::backend_version::decode_serial_txt(&data.rrset(types::T_TXT)[0].rdata).unwrap();
        assert_eq!(text, "99");
        let sigs = zone.store.get_rrsigs(&key, types::T_TXT).unwrap();
        assert!(sigs.map(|s| !s.is_empty()).unwrap_or(false));
    }
}
