//! MemoryStore vs RedbStore parity after identical deltas.

#![cfg(test)]

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use crate::inline::apply::{apply_rr_delta, UnsignedDelta};
use crate::inline::bootstrap::bootstrap_from_zonefile;
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::verify_chain::{denial_snapshot, verify_denial_chain};
use crate::rr::types::T_A;
use std::fs;
use tempfile::TempDir;

fn zonefile(path: &std::path::Path) {
    fs::write(
        path,
        "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
",
    )
    .unwrap();
}

fn cfg(now: i64) -> InlineConfig {
    InlineConfig {
        apex: "example.com.".into(),
        denial: DenialMode::Nsec,
        nsec3: None,
        nsec_ttl: 3600,
        inception: (now - 3600) as u32,
        expiration: (now + 86400) as u32,
    }
}

#[test]
fn memory_and_redb_same_chain_after_updates() {
    let dir = TempDir::new().unwrap();
    let keys_dir = dir.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys_dir).unwrap();
    let keys = crate::crypto::keyfile::load_keys_from_dir(&keys_dir, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let zpath = dir.path().join("zone");
    zonefile(&zpath);

    let mut mem = InlineZone::new(cfg(now), keys.clone(), now).unwrap();
    bootstrap_from_zonefile(&mut mem, &zpath, now, 3600).unwrap();

    let db_path = dir.path().join("zone.redb");
    let mut disk = InlineZone::open_redb(cfg(now), keys, now, &db_path).unwrap();
    bootstrap_from_zonefile(&mut disk, &zpath, now, 3600).unwrap();

    for i in 0..3 {
        let owner = format!("u{i}.example.com.");
        let delta = UnsignedDelta::add(owner, T_A, 300, vec![10, 0, 0, i as u8]);
        apply_rr_delta(&mut mem, &[delta.clone()]).unwrap();
        apply_rr_delta(&mut disk, &[delta]).unwrap();
    }

    verify_denial_chain(&mem).unwrap();
    verify_denial_chain(&disk).unwrap();
    assert_eq!(
        denial_snapshot(&mem).unwrap(),
        denial_snapshot(&disk).unwrap()
    );
    assert_eq!(mem.soa_serial(), disk.soa_serial());
    assert_eq!(
        mem.store.data_len().unwrap(),
        disk.store.data_len().unwrap()
    );

    // Predecessor / first / last must match without requiring a full key dump.
    let sample = mem.store.nsec_first_key().unwrap().expect("nsec chain");
    assert_eq!(
        mem.store.nsec_predecessor(&sample).unwrap(),
        disk.store.nsec_predecessor(&sample).unwrap()
    );
    assert_eq!(
        mem.store.nsec_last_key().unwrap(),
        disk.store.nsec_last_key().unwrap()
    );
    let mut rrsig_n = 0usize;
    disk.store
        .for_each_rrsig_from(None, &mut |_, _| {
            rrsig_n += 1;
            Ok(rrsig_n < 3)
        })
        .unwrap();
    assert!(rrsig_n >= 1);

    // Journal round-trip on redb
    let mut j = crate::inline::DiffJournal::new(8);
    j.push(crate::inline::diff::SignedDiff {
        from_serial: 1,
        to_serial: 2,
        changes: Vec::new(),
    });
    disk.store.save_journal(&j).unwrap();
    let loaded = disk.store.load_journal(8).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded.latest_serial(), Some(2));
    assert!(!disk.store.backend_is_empty().unwrap());

    disk.store.save_publish_gates(true, true).unwrap();
    assert_eq!(disk.store.load_publish_gates().unwrap(), (true, true));
    disk.store.save_publish_gates(false, true).unwrap();
    assert_eq!(disk.store.load_publish_gates().unwrap(), (false, true));

    // Cursor vs collect parity
    let mut via_cursor = Vec::new();
    disk.store
        .for_each_data(&mut |k, v| {
            via_cursor.push((k.clone(), v.owner.clone()));
            Ok(true)
        })
        .unwrap();
    let via_iter: Vec<_> = disk
        .store
        .iter_data()
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.owner))
        .collect();
    assert_eq!(via_cursor, via_iter);

    // SharedRedb working tables match ZoneStore (stream AXFR path).
    let shared = disk.store.as_redb().unwrap().share();
    let mut via_shared = Vec::new();
    shared
        .for_each_working_data(&mut |k, v| {
            via_shared.push((k.clone(), v.owner.clone()));
            Ok(true)
        })
        .unwrap();
    assert_eq!(via_shared, via_cursor);

    // Durable published generation
    disk.store
        .as_redb_mut()
        .unwrap()
        .copy_working_to_published()
        .unwrap();
    assert_eq!(
        disk.store
            .as_redb()
            .unwrap()
            .published_soa_serial()
            .unwrap(),
        Some(disk.soa_serial())
    );
    let mut published_owners = 0usize;
    disk.store
        .as_redb()
        .unwrap()
        .for_each_published_data(&mut |_, _| {
            published_owners += 1;
            Ok(true)
        })
        .unwrap();
    assert_eq!(published_owners, disk.store.data_len().unwrap());
    let _ = db_path;
}

#[test]
fn descendant_prefix_scan() {
    let dir = TempDir::new().unwrap();
    let keys_dir = dir.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys_dir).unwrap();
    let keys = crate::crypto::keyfile::load_keys_from_dir(&keys_dir, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let zpath = dir.path().join("zone");
    zonefile(&zpath);
    let mut zone = InlineZone::new(cfg(now), keys, now).unwrap();
    bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
    apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::add(
            "a.b.example.com.",
            T_A,
            300,
            vec![1, 2, 3, 4],
        )],
    )
    .unwrap();
    let b_key = zone.owner_key("b.example.com.").unwrap();
    // b.example.com. may be ENT-only (no data) — has_descendants under www's parent
    let www_parent = zone.owner_key("example.com.").unwrap();
    assert!(zone.store.has_descendants(&www_parent).unwrap());
    let _ = b_key;
}
