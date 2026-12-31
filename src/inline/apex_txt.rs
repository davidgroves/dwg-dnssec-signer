//! Inline hooks for signer-owned apex TXT annotations.

use crate::apex_txt::{any_rule_owns, render_owned_txt, ApexTxtRule};
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{DenialMode, InlineZone, OwnerData};
use crate::name::SortKey;
use crate::rr::types;
use anyhow::{Context, Result};

/// Strip matching apex TXT, inject rendered rules, update denial, resign TXT.
///
/// Records adds/deletes and RRSIG churn on `diff`. No-op when `rules` is empty
/// and nothing owned needs stripping (use [`sync_apex_txt_replacing`] when
/// retiring previous rules).
pub fn sync_apex_txt(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    rules: &[ApexTxtRule],
    serial: u32,
) -> Result<()> {
    let _ = sync_apex_txt_replacing(zone, diff, &[], rules, serial, "sync")?;
    Ok(())
}

/// Like [`sync_apex_txt`], but also strips TXT owned by `old_rules` (soft reload
/// when match patterns change or rules are cleared).
///
/// Returns `true` when unsigned apex TXT RDATA changed.
pub fn sync_apex_txt_replacing(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    old_rules: &[ApexTxtRule],
    new_rules: &[ApexTxtRule],
    serial: u32,
    reason: &str,
) -> Result<bool> {
    if old_rules.is_empty() && new_rules.is_empty() {
        return Ok(false);
    }
    let apex_key = zone.apex_key()?;
    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .unwrap_or_else(|| OwnerData {
            owner: zone.cfg.apex.clone(),
            records: Vec::new(),
        });
    let apex_name = entry.owner.clone();
    let soa_ttl = soa_ttl(&entry).unwrap_or(3600);
    let had_txt = entry.has_type(types::T_TXT);
    let desired = render_owned_txt(new_rules, serial, soa_ttl)?;
    let desired_rdata: Vec<&[u8]> = desired.iter().map(|(_, r)| r.as_slice()).collect();

    let mut removed = Vec::new();
    entry.records.retain(|r| {
        if r.rtype != types::T_TXT {
            return true;
        }
        let owned = any_rule_owns(old_rules, &r.rdata) || any_rule_owns(new_rules, &r.rdata);
        if !owned {
            return true;
        }
        if desired_rdata.contains(&r.rdata.as_slice()) {
            return true;
        }
        removed.push(r.clone());
        false
    });

    let mut added = Vec::new();
    for (ttl, rdata) in desired {
        if entry
            .records
            .iter()
            .any(|r| r.rtype == types::T_TXT && r.rdata == rdata)
        {
            continue;
        }
        entry.upsert_rr(types::T_TXT, ttl, rdata.clone());
        added.push((ttl, rdata));
    }

    if removed.is_empty() && added.is_empty() {
        return Ok(false);
    }

    let has_txt = entry.has_type(types::T_TXT);
    zone.store.insert_data(apex_key.clone(), entry)?;

    for r in &removed {
        diff.push_delete(apex_name.clone(), types::T_TXT, r.ttl, r.rdata.clone());
    }
    for (ttl, rdata) in &added {
        diff.push_add(apex_name.clone(), types::T_TXT, *ttl, rdata.clone());
    }

    if had_txt != has_txt {
        match zone.cfg.denial {
            DenialMode::Nsec => nsec_incr::nsec_ensure(zone, diff, &apex_name)?,
            DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
                nsec3_incr::nsec3_ensure(zone, diff, &apex_name)?
            }
        }
    }

    resign_apex_txt(zone, diff, &apex_key)?;
    note_rewrite(zone.cfg.apex.as_str(), serial, reason);
    Ok(true)
}

/// Emit lifecycle + metrics after an apex TXT inject (AXFR / bootstrap path).
pub fn note_inject(apex: &str, serial: u32) {
    note_rewrite(apex, serial, "inject");
}

fn note_rewrite(apex: &str, serial: u32, reason: &str) {
    crate::inline::observe::emit_lifecycle(
        "zone.apex_txt",
        &[
            ("zone", serde_json::json!(apex)),
            ("serial", serde_json::json!(serial)),
            ("reason", serde_json::json!(reason)),
        ],
    );
    if let Some(m) = crate::inline::observe::metrics() {
        m.record_apex_txt_rewrite(apex);
        m.set_unsigned_soa_serial(apex, serial);
    }
}

/// Inject owned apex TXT into an [`OwnerData`] before a full rebuild (AXFR/bootstrap).
///
/// Caller must rebuild denial / resign afterward so TXT is signed.
pub fn inject_into_owner_data(
    entry: &mut OwnerData,
    rules: &[ApexTxtRule],
    serial: u32,
) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    entry
        .records
        .retain(|r| !(r.rtype == types::T_TXT && any_rule_owns(rules, &r.rdata)));
    let soa_ttl = soa_ttl(entry).unwrap_or(3600);
    for (ttl, rdata) in render_owned_txt(rules, serial, soa_ttl)? {
        entry.upsert_rr(types::T_TXT, ttl, rdata);
    }
    Ok(())
}

fn resign_apex_txt(zone: &mut InlineZone, diff: &mut SignedDiff, apex_key: &SortKey) -> Result<()> {
    let data = zone
        .store
        .get_data(apex_key)?
        .context("apex missing during apex TXT resign")?;
    let owner = data.owner.clone();
    if let Some(old_sigs) = zone.store.remove_rrsigs(apex_key, types::T_TXT)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, apex_key, types::T_TXT);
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
            key: apex_key.clone(),
            owner,
            rtype: types::T_TXT,
            ttl,
            rdatas,
        },
    )?;
    Ok(())
}

fn soa_ttl(data: &OwnerData) -> Option<u32> {
    data.records
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .map(|r| r.ttl)
}

/// True when an UPDATE RR targets a daemon-owned apex TXT.
pub fn update_targets_owned(
    apex: &str,
    owner: &str,
    rtype: u16,
    rdata: &[u8],
    rules: &[ApexTxtRule],
) -> bool {
    if rules.is_empty() || rtype != types::T_TXT {
        return false;
    }
    let owner = InlineZone::normalize_owner(owner);
    let apex = InlineZone::normalize_owner(apex);
    if owner != apex {
        return false;
    }
    if rdata.is_empty() {
        // CLASS ANY delete of apex TXT RRset — treat as targeting owned set.
        return true;
    }
    any_rule_owns(rules, rdata)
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
        let rules =
            vec![
                ApexTxtRule::new("^#Unsigned_Serial:", "#Unsigned_Serial: {serial}", None).unwrap(),
            ];
        let mut diff = SignedDiff {
            from_serial: 1,
            to_serial: 1,
            changes: Vec::new(),
        };
        sync_apex_txt(&mut zone, &mut diff, &rules, 7).unwrap();
        sign_queue::flush_signatures(&mut zone, &mut diff).unwrap();

        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        let texts: Vec<_> = apex
            .rrset(types::T_TXT)
            .iter()
            .map(|r| crate::apex_txt::decode_txt(&r.rdata).unwrap())
            .collect();
        assert!(texts.iter().any(|t| t == "#Unsigned_Serial: 7"));
        let sigs = zone
            .store
            .get_rrsigs(&zone.apex_key().unwrap(), types::T_TXT)
            .unwrap();
        assert!(sigs.map(|s| !s.is_empty()).unwrap_or(false));

        // Second sync with same serial is a no-op for RDATA.
        let mut diff2 = SignedDiff::default();
        sync_apex_txt(&mut zone, &mut diff2, &rules, 7).unwrap();
        assert!(diff2.is_empty());

        // New serial replaces the owned RR.
        let mut diff3 = SignedDiff::default();
        sync_apex_txt(&mut zone, &mut diff3, &rules, 9).unwrap();
        sign_queue::flush_signatures(&mut zone, &mut diff3).unwrap();
        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        let texts: Vec<_> = apex
            .rrset(types::T_TXT)
            .iter()
            .map(|r| crate::apex_txt::decode_txt(&r.rdata).unwrap())
            .collect();
        assert!(texts.iter().any(|t| t == "#Unsigned_Serial: 9"));
        assert!(!texts.iter().any(|t| t == "#Unsigned_Serial: 7"));
    }

    #[test]
    fn replacing_clears_old_owned_when_rules_removed() {
        let (_dir, mut zone) = zone_with_example();
        let rules =
            vec![
                ApexTxtRule::new("^#Unsigned_Serial:", "#Unsigned_Serial: {serial}", None).unwrap(),
            ];
        let mut diff = SignedDiff::default();
        sync_apex_txt(&mut zone, &mut diff, &rules, 3).unwrap();
        sign_queue::flush_signatures(&mut zone, &mut diff).unwrap();

        let mut diff2 = SignedDiff::default();
        let changed =
            sync_apex_txt_replacing(&mut zone, &mut diff2, &rules, &[], 3, "test").unwrap();
        assert!(changed);
        sign_queue::flush_signatures(&mut zone, &mut diff2).unwrap();
        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        assert!(apex.rrset(types::T_TXT).is_empty());
    }

    #[test]
    fn resign_owner_does_not_rewrite_serial() {
        use crate::inline::diff::SignedDiff as SD;
        use crate::inline::nsec_incr::resign_owner_data;
        let (_dir, mut zone) = zone_with_example();
        let rules =
            vec![
                ApexTxtRule::new("^#Unsigned_Serial:", "#Unsigned_Serial: {serial}", None).unwrap(),
            ];
        let mut diff = SD::default();
        sync_apex_txt(&mut zone, &mut diff, &rules, 11).unwrap();
        sign_queue::flush_signatures(&mut zone, &mut diff).unwrap();

        // Local resign of apex (as a resign tick would) must keep TXT RDATA.
        let mut d2 = SD::default();
        resign_owner_data(&mut zone, &mut d2, "example.com.").unwrap();
        sign_queue::flush_signatures(&mut zone, &mut d2).unwrap();
        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        let texts: Vec<_> = apex
            .rrset(types::T_TXT)
            .iter()
            .map(|r| crate::apex_txt::decode_txt(&r.rdata).unwrap())
            .collect();
        assert_eq!(texts, vec!["#Unsigned_Serial: 11".to_string()]);
    }
}
