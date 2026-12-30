//! Prove redb hot paths stay range-based (not whole-table) under large zones.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use crate::inline::apply::{apply_rr_delta, UnsignedDelta};
use crate::inline::bootstrap::bootstrap_from_zonefile;
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::store::{MemoryStore, RedbStore, ZoneStore};
use crate::name::SortKey;
use crate::rr::types::T_A;
use std::fs;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn cfg(now: i64) -> InlineConfig {
    InlineConfig {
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
    }
}

fn boot_pair(n_extra: usize) -> (InlineZone, InlineZone, TempDir) {
    let dir = TempDir::new().unwrap();
    let keys_dir = dir.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys_dir).unwrap();
    let keys = crate::crypto::keyfile::load_keys_from_dir(&keys_dir, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let zpath = dir.path().join("zone");
    let mut body = String::from(
        "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
special.example.com. 3600 IN A 192.0.2.50
child.special.example.com. 3600 IN A 192.0.2.51
leaf.example.com. 3600 IN A 192.0.2.99
",
    );
    for i in 0..n_extra {
        body.push_str(&format!(
            "a{i}.example.com. 3600 IN A 198.51.100.{}\n",
            i % 250 + 1
        ));
    }
    fs::write(&zpath, body).unwrap();

    let mut mem = InlineZone::new(cfg(now), keys.clone(), now).unwrap();
    bootstrap_from_zonefile(&mut mem, &zpath, now, 3600).unwrap();

    let db_path = dir.path().join("zone.redb");
    let store = RedbStore::open(&db_path).unwrap();
    let mut disk = InlineZone::new(cfg(now), keys, now).unwrap();
    disk.store = Box::new(store);
    bootstrap_from_zonefile(&mut disk, &zpath, now, 3600).unwrap();
    (mem, disk, dir)
}

#[test]
fn redb_descendant_prefix_matches_memory_and_stays_cheap() {
    const N: usize = 8_000;
    let (mem, disk, _dir) = boot_pair(N);

    let special = disk.owner_key("special.example.com.").unwrap();
    let leaf = disk.owner_key("leaf.example.com.").unwrap();
    let apex = disk.apex_key().unwrap();

    assert_eq!(
        mem.store.has_descendants(&special).unwrap(),
        disk.store.has_descendants(&special).unwrap()
    );
    assert!(disk.store.has_descendants(&special).unwrap());
    assert!(!disk.store.has_descendants(&leaf).unwrap());

    let mut visits = 0usize;
    disk.store
        .for_each_descendant(&special, &mut |_k, _v| {
            visits += 1;
            Ok(true)
        })
        .unwrap();
    assert_eq!(visits, 1, "only child.special should be visited");

    // Leaf with no kids: prefix range should stop immediately (not walk all a*.).
    let t0 = Instant::now();
    assert!(!disk.store.has_descendants(&leaf).unwrap());
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(200),
        "has_descendants on empty leaf took {elapsed:?} with {N} siblings — likely full scan"
    );

    // Sanity: apex has many descendants; visit count early-stops if we ask has only.
    assert!(disk.store.has_descendants(&apex).unwrap());
    assert_eq!(
        mem.store.data_len().unwrap(),
        disk.store.data_len().unwrap()
    );
    assert!(!disk.store.data_is_empty().unwrap());
    assert!(!disk.store.nsecs_is_empty().unwrap());
}

#[test]
fn redb_rrsig_keys_for_owner_range_parity() {
    const N: usize = 2_000;
    let (mem, disk, _dir) = boot_pair(N);

    let owner = disk.owner_key("special.example.com.").unwrap();
    let t0 = Instant::now();
    let disk_keys = disk.store.rrsig_keys_for_owner(&owner).unwrap();
    let elapsed = t0.elapsed();
    let mem_keys = mem.store.rrsig_keys_for_owner(&owner).unwrap();
    assert_eq!(mem_keys, disk_keys);
    assert!(!disk_keys.is_empty());
    assert!(
        disk_keys.iter().all(|(k, _)| k == &owner),
        "keys must be for the requested owner only"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "rrsig_keys_for_owner took {elapsed:?} with {N} owners — likely full RRSIG scan"
    );
}

#[test]
fn redb_descendant_with_staging_overlay() {
    let (mut _mem, mut disk, _dir) = boot_pair(100);
    let special = disk.owner_key("special.example.com.").unwrap();
    // Mid-batch insert under special — must appear without full merge.
    disk.store.begin_write().unwrap();
    let new_key = disk.owner_key("new.special.example.com.").unwrap();
    let mut data = crate::inline::state::OwnerData {
        owner: "new.special.example.com.".into(),
        records: Vec::new(),
    };
    data.upsert_rr(T_A, 300, vec![203, 0, 113, 1]);
    disk.store.insert_data(new_key.clone(), data).unwrap();
    let mut names = Vec::new();
    disk.store
        .for_each_descendant(&special, &mut |k, v| {
            names.push((k.clone(), v.owner.clone()));
            Ok(true)
        })
        .unwrap();
    disk.store.abort_write();
    assert!(
        names.iter().any(|(_, o)| o.starts_with("new.special.")),
        "staging insert missing from descendant walk: {names:?}"
    );
    assert!(
        names.iter().any(|(_, o)| o.starts_with("child.special.")),
        "committed child missing: {names:?}"
    );
}

#[test]
fn memory_rrsig_owner_range_matches_filter() {
    let mut store = MemoryStore::new();
    let k1 = SortKey(b"aaa\0".to_vec());
    let k2 = SortKey(b"bbb\0".to_vec());
    store
        .insert_rrsigs(
            k1.clone(),
            T_A,
            vec![crate::inline::state::StoredRrsig {
                owner: "a.".into(),
                type_covered: T_A,
                ttl: 300,
                rdata: vec![1],
            }],
        )
        .unwrap();
    store
        .insert_rrsigs(
            k2.clone(),
            T_A,
            vec![crate::inline::state::StoredRrsig {
                owner: "b.".into(),
                type_covered: T_A,
                ttl: 300,
                rdata: vec![2],
            }],
        )
        .unwrap();
    let keys = store.rrsig_keys_for_owner(&k1).unwrap();
    assert_eq!(keys, vec![(k1, T_A)]);
}

#[test]
fn apply_delta_keeps_redb_descendant_parity() {
    let (mut mem, mut disk, _dir) = boot_pair(50);
    apply_rr_delta(
        &mut mem,
        &[UnsignedDelta::add(
            "x.special.example.com.",
            T_A,
            300,
            vec![1, 2, 3, 4],
        )],
    )
    .unwrap();
    apply_rr_delta(
        &mut disk,
        &[UnsignedDelta::add(
            "x.special.example.com.",
            T_A,
            300,
            vec![1, 2, 3, 4],
        )],
    )
    .unwrap();
    let special = disk.owner_key("special.example.com.").unwrap();
    let mut mem_n = 0usize;
    let mut disk_n = 0usize;
    mem.store
        .for_each_descendant(&special, &mut |_, _| {
            mem_n += 1;
            Ok(true)
        })
        .unwrap();
    disk.store
        .for_each_descendant(&special, &mut |_, _| {
            disk_n += 1;
            Ok(true)
        })
        .unwrap();
    assert_eq!(mem_n, disk_n);
    assert_eq!(mem_n, 2); // child + x
}
