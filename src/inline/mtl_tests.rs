//! Algorithm 19 (MTL-ML-DSA-44) inline queue behaviour.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use crate::inline::apply::{apply_rr_delta, UnsignedDelta};
use crate::inline::bootstrap::bootstrap_from_zonefile;
use crate::inline::resign::{resign_shard, ResignPolicy};
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::verify_chain::{assert_matches_rebuild, verify_denial_chain};
use crate::rr::types::{self, T_A};
use std::collections::BTreeSet;
use std::fs;
use tempfile::TempDir;

fn write_zone(path: &std::path::Path) {
    let zone = "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
mail.example.com. 3600 IN A 192.0.2.3
";
    fs::write(path, zone).unwrap();
}

fn make_zone(denial: DenialMode) -> (TempDir, InlineZone) {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    generate_key("example.com.", Algorithm::Mtlmldsa44, true, 0, &keys).unwrap();
    let keys_loaded = crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let nsec3 = if denial.is_nsec3() {
        Some(crate::denial::nsec3::Nsec3Params {
            hash_alg: 1,
            flags: if denial.opt_out() { 1 } else { 0 },
            iterations: 0,
            salt: Vec::new(),
            apex: "example.com.".into(),
        })
    } else {
        None
    };
    let cfg = InlineConfig {
        apex: "example.com.".into(),
        denial,
        nsec3,
        nsec_ttl: 3600,
        inception: (now - 3600) as u32,
        expiration: (now + 86400) as u32,
        sign_alg: Default::default(),
        jitter: 0,
        dnskey_ttl: 3600,
        cds_ttl: 0,
        cds_digests: Vec::new(),
    };
    let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
    let zpath = dir.path().join("zone");
    write_zone(&zpath);
    bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
    (dir, zone)
}

fn rrsig_signature(rdata: &[u8]) -> &[u8] {
    let mut i = 18usize;
    loop {
        let len = rdata[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        i += len;
    }
    &rdata[i..]
}

fn mtl_sid(rdata: &[u8]) -> [u8; 32] {
    let sig = rrsig_signature(rdata);
    let parsed = crate::crypto::mtl::parse_signature(sig).expect("draft-07 MTL signature");
    assert!(
        parsed.is_full(),
        "zone RRSIG must carry a signed ladder, not condensed-only"
    );
    parsed.condensed.sid
}

fn all_rrsig_sids(zone: &InlineZone) -> BTreeSet<[u8; 32]> {
    let mut sids = BTreeSet::new();
    for ((_k, _t), sigs) in zone.store.iter_rrsigs().unwrap() {
        for s in sigs {
            sids.insert(mtl_sid(&s.rdata));
        }
    }
    sids
}

#[test]
fn mtl_nsec_bootstrap_verifies_and_shares_sids() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    verify_denial_chain(&zone).unwrap();
    assert_matches_rebuild(&mut zone).unwrap();
    // Small zone fits in one flush per rebuild → one SID for the CSK.
    assert_eq!(all_rrsig_sids(&zone).len(), 1);
}

#[test]
fn mtl_batch_limit_splits_ladders() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    generate_key("example.com.", Algorithm::Mtlmldsa44, true, 0, &keys).unwrap();
    let keys_loaded = crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let cfg = InlineConfig {
        apex: "example.com.".into(),
        denial: DenialMode::Nsec,
        nsec3: None,
        nsec_ttl: 3600,
        inception: (now - 3600) as u32,
        expiration: (now + 86400) as u32,
        sign_alg: Default::default(),
        jitter: 0,
        dnskey_ttl: 3600,
        cds_ttl: 0,
        cds_digests: Vec::new(),
    };
    let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
    zone.mtl_batch = 2;
    let zpath = dir.path().join("zone");
    write_zone(&zpath);
    bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
    verify_denial_chain(&zone).unwrap();
    assert!(
        all_rrsig_sids(&zone).len() > 1,
        "mtl_batch=2 must emit more than one SID on this zone"
    );
}

#[test]
fn mtl_nsec3_bootstrap_verifies() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec3OptOut);
    verify_denial_chain(&zone).unwrap();
    assert_matches_rebuild(&mut zone).unwrap();
    assert!(!all_rrsig_sids(&zone).is_empty());
}

#[test]
fn mtl_update_two_names_one_ladder() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    let before = all_rrsig_sids(&zone);
    let d = apply_rr_delta(
        &mut zone,
        &[
            UnsignedDelta::add("a.example.com.", T_A, 300, vec![198, 51, 100, 1]),
            UnsignedDelta::add("b.example.com.", T_A, 300, vec![198, 51, 100, 2]),
        ],
    )
    .unwrap();
    // No RRSIG both added and deleted for the same owner/type in this UPDATE.
    let mut added = BTreeSet::new();
    let mut deleted = BTreeSet::new();
    for ch in &d.changes {
        if ch.rtype != types::T_RRSIG {
            continue;
        }
        let key = (ch.owner.clone(), ch.rdata.clone());
        if ch.add {
            added.insert(key);
        } else {
            deleted.insert(key);
        }
    }
    assert!(added.is_disjoint(&deleted));
    verify_denial_chain(&zone).unwrap();
    assert_matches_rebuild(&mut zone).unwrap();
    let after = all_rrsig_sids(&zone);
    assert!(after.len() >= before.len());
}

#[test]
fn mtl_unqueue_removed_rrset() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    zone.begin_write().unwrap();
    let mut diff = crate::inline::diff::SignedDiff {
        from_serial: zone.soa_serial(),
        to_serial: zone.soa_serial(),
        changes: Vec::new(),
    };
    let key = zone.owner_key("ghost.example.com.").unwrap();
    sign_queue::queue_rrset(
        &mut zone,
        &mut diff,
        QueuedRrset {
            key: key.clone(),
            owner: "ghost.example.com.".into(),
            rtype: T_A,
            ttl: 300,
            rdatas: vec![vec![1, 2, 3, 4]],
        },
    )
    .unwrap();
    // Limit is 512 for alg 19, so entry is still queued.
    assert_eq!(zone.sign_queue.len(), 1);
    sign_queue::unqueue(&mut zone, &key, T_A);
    assert!(zone.sign_queue.is_empty());
    sign_queue::flush_signatures(&mut zone, &mut diff).unwrap();
    assert!(zone.store.get_rrsigs(&key, T_A).unwrap().is_none());
    zone.abort_write();
}

#[test]
fn mtl_commit_write_rejects_nonempty_queue() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    zone.begin_write().unwrap();
    let mut diff = crate::inline::diff::SignedDiff {
        from_serial: 0,
        to_serial: 0,
        changes: Vec::new(),
    };
    let key = zone.owner_key("www.example.com.").unwrap();
    sign_queue::queue_rrset(
        &mut zone,
        &mut diff,
        QueuedRrset {
            key,
            owner: "www.example.com.".into(),
            rtype: T_A,
            ttl: 300,
            rdatas: vec![vec![192, 0, 2, 2]],
        },
    )
    .unwrap();
    assert!(zone.commit_write().is_err());
    zone.abort_write();
    assert!(zone.sign_queue.is_empty());
}

#[test]
fn mtl_refresh_tick_shares_sid() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    // Force every signature into the refresh window.
    zone.cfg.expiration = (now + 60) as u32;
    zone.cfg.inception = (now - 3600) as u32;
    let policy = ResignPolicy {
        enabled: true,
        interval_secs: 1,
        window_secs: 86400 * 365,
        inception_offset_secs: -3600,
        expiration_offset_secs: 86400,
        examine_budget: 10_000,
        resign_limit: 10_000,
    };
    let mut cursor = None;
    let (diff, stats) = resign_shard(
        &mut zone,
        &policy,
        &mut cursor,
        now,
        true,
        crate::serial::SerialPolicy::Increment,
    )
    .unwrap();
    assert!(diff.is_some());
    assert!(stats.resigned > 1);
    // All RRSIGs produced in this tick share one SID (one flush).
    let mut sids = BTreeSet::new();
    for ch in &diff.unwrap().changes {
        if ch.rtype == types::T_RRSIG && ch.add {
            sids.insert(mtl_sid(&ch.rdata));
        }
    }
    assert_eq!(sids.len(), 1, "refresh tick should use one MTL ladder");
}
