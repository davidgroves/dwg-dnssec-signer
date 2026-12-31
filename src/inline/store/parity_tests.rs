//! MemoryStore vs RedbStore parity after identical deltas.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use crate::inline::apply::{apply_rr_delta, UnsignedDelta};
use crate::inline::bootstrap::bootstrap_from_zonefile;
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::state::{NsecNode, OwnerData, StoredRrsig};
use crate::inline::store::{MemoryStore, RedbStore, ZoneStore};
use crate::inline::verify_chain::{denial_snapshot, verify_denial_chain};
use crate::name::{encode_sort_key, SortKey};
use crate::rr::types::{T_A, T_NSEC, T_RRSIG, T_TXT};
use crate::rr::TypeBitmap;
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

fn zonefile_generate(path: &std::path::Path) {
    fs::write(
        path,
        "\
$ORIGIN example.com.
$TTL 3600
@ IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
@ IN NS ns.example.com.
ns IN A 192.0.2.1
www IN A 192.0.2.2
mail IN A 192.0.2.3
leaf.special IN A 192.0.2.50
$GENERATE 1-300 host$ IN A 192.0.2.1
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
        sign_alg: Default::default(),
        jitter: 0,
        dnskey_ttl: 3600,
        cds_ttl: 0,
        cds_digests: Vec::new(),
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
        apply_rr_delta(&mut mem, std::slice::from_ref(&delta)).unwrap();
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

// ---- raw store parity (no signing): range semantics on adjacent keys ----

const APEX: &str = "example.com.";

fn sk(name: &str) -> SortKey {
    encode_sort_key(name, APEX).unwrap()
}

fn owner_data(name: &str) -> OwnerData {
    let mut d = OwnerData {
        owner: name.into(),
        records: Vec::new(),
    };
    d.upsert_rr(T_A, 300, vec![192, 0, 2, 1]);
    d
}

fn sig(owner: &str, covered: u16, tag: u8) -> StoredRrsig {
    StoredRrsig {
        owner: owner.into(),
        type_covered: covered,
        ttl: 300,
        rdata: vec![tag; 4],
    }
}

/// Owners chosen so prefix/range bugs show up: `a` is an ancestor of `a.a` /
/// `b.a` but only a *textual* prefix of `ab`; `a.a.a` nests deeper.
const OWNERS: &[&str] = &[
    "example.com.",
    "a.example.com.",
    "a.a.example.com.",
    "a.a.a.example.com.",
    "b.a.example.com.",
    "ab.example.com.",
    "b.example.com.",
    "c.b.example.com.",
];

fn populated_pair() -> (MemoryStore, RedbStore, TempDir) {
    let dir = TempDir::new().unwrap();
    let mut mem = MemoryStore::new();
    let mut disk = RedbStore::open(dir.path().join("raw.redb")).unwrap();
    let bm = TypeBitmap::from_types(&[T_A, T_RRSIG, T_NSEC]);
    let stores: [&mut dyn ZoneStore; 2] = [&mut mem, &mut disk];
    for st in stores {
        st.begin_write().unwrap();
        for (i, name) in OWNERS.iter().enumerate() {
            let k = sk(name);
            st.insert_data(k.clone(), owner_data(name)).unwrap();
            let next = OWNERS[(i + 1) % OWNERS.len()];
            st.insert_nsec(
                k.clone(),
                NsecNode {
                    next: next.into(),
                    bitmap: bm.clone(),
                    ttl: 3600,
                },
            )
            .unwrap();
            // Two RRSIG rows for some owners; one for others.
            st.insert_rrsigs(k.clone(), T_A, vec![sig(name, T_A, i as u8)])
                .unwrap();
            if i % 2 == 0 {
                st.insert_rrsigs(k, T_NSEC, vec![sig(name, T_NSEC, i as u8)])
                    .unwrap();
            }
        }
        st.commit_write().unwrap();
    }
    (mem, disk, dir)
}

fn descendants(st: &dyn ZoneStore, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    st.for_each_descendant(&sk(name), &mut |_, v| {
        out.push(v.owner.clone());
        Ok(true)
    })
    .unwrap();
    out
}

#[test]
fn raw_descendants_match_and_exclude_textual_prefix_siblings() {
    let (mem, disk, _dir) = populated_pair();
    for name in OWNERS {
        let m = descendants(&mem, name);
        let d = descendants(&disk, name);
        assert_eq!(m, d, "descendants of {name}");
        assert_eq!(
            mem.has_descendants(&sk(name)).unwrap(),
            disk.has_descendants(&sk(name)).unwrap(),
            "has_descendants {name}"
        );
        assert_eq!(!m.is_empty(), disk.has_descendants(&sk(name)).unwrap());
    }
    // `ab.example.com.` is not under `a.example.com.`.
    let under_a = descendants(&disk, "a.example.com.");
    assert!(
        !under_a.contains(&"ab.example.com.".to_string()),
        "{under_a:?}"
    );
    assert_eq!(
        under_a,
        vec!["a.a.example.com.", "a.a.a.example.com.", "b.a.example.com."]
    );
    // Leaves have no descendants; apex has all others.
    assert!(!disk.has_descendants(&sk("ab.example.com.")).unwrap());
    assert_eq!(descendants(&disk, APEX).len(), OWNERS.len() - 1);
    // Early stop is honoured.
    let mut seen = 0;
    disk.for_each_descendant(&sk(APEX), &mut |_, _| {
        seen += 1;
        Ok(seen < 2)
    })
    .unwrap();
    assert_eq!(seen, 2);
}

#[test]
fn raw_rrsig_owner_range_and_cursor_parity() {
    let (mem, disk, _dir) = populated_pair();
    for name in OWNERS {
        let k = sk(name);
        let m = mem.rrsig_keys_for_owner(&k).unwrap();
        let d = disk.rrsig_keys_for_owner(&k).unwrap();
        assert_eq!(m, d, "{name}");
        assert!(d.iter().all(|(kk, _)| kk == &k));
        assert!(d.windows(2).all(|w| w[0].1 < w[1].1), "type order");
    }
    // `a` has A + NSEC rows; sibling `ab` shares a textual prefix but not rows.
    assert_eq!(
        disk.rrsig_keys_for_owner(&sk("ab.example.com."))
            .unwrap()
            .len(),
        1
    );
    assert!(disk
        .rrsig_keys_for_owner(&sk("nope.example.com."))
        .unwrap()
        .is_empty());

    // Resumable cursor walk equals a full walk, in the same order.
    let mut all_mem = Vec::new();
    mem.for_each_rrsig(&mut |k, v| {
        all_mem.push((k.clone(), v.len()));
        Ok(true)
    })
    .unwrap();
    let mut all_disk = Vec::new();
    disk.for_each_rrsig(&mut |k, v| {
        all_disk.push((k.clone(), v.len()));
        Ok(true)
    })
    .unwrap();
    assert_eq!(all_mem, all_disk);

    let mut cursor: Option<(SortKey, u16)> = None;
    let mut paged = Vec::new();
    loop {
        let mut page = Vec::new();
        disk.for_each_rrsig_from(cursor.as_ref(), &mut |k, v| {
            page.push((k.clone(), v.len()));
            Ok(page.len() < 3)
        })
        .unwrap();
        if page.is_empty() {
            break;
        }
        cursor = Some(page.last().unwrap().0.clone());
        paged.extend(page);
    }
    assert_eq!(paged, all_mem);
}

#[test]
fn raw_pred_next_and_wraparound_parity() {
    let (mem, disk, _dir) = populated_pair();
    assert_eq!(
        mem.nsec_first_key().unwrap(),
        disk.nsec_first_key().unwrap()
    );
    assert_eq!(mem.nsec_last_key().unwrap(), disk.nsec_last_key().unwrap());
    assert_eq!(mem.nsec_first_key().unwrap(), Some(sk(APEX)));

    for name in OWNERS {
        let k = sk(name);
        assert_eq!(
            mem.nsec_predecessor(&k).unwrap(),
            disk.nsec_predecessor(&k).unwrap(),
            "pred {name}"
        );
        assert_eq!(
            mem.next_data_key(Some(&k)).unwrap(),
            disk.next_data_key(Some(&k)).unwrap(),
            "next data {name}"
        );
        assert_eq!(
            mem.next_nsec_key(Some(&k)).unwrap(),
            disk.next_nsec_key(Some(&k)).unwrap(),
            "next nsec {name}"
        );
    }
    // First key has no predecessor (callers wrap to last).
    assert_eq!(disk.nsec_predecessor(&sk(APEX)).unwrap(), None);
    // Predecessor of a key not in the chain is the nearest lower key.
    for probe in ["aa.example.com.", "zz.example.com.", "a.b.example.com."] {
        let k = sk(probe);
        assert_eq!(
            mem.nsec_predecessor(&k).unwrap(),
            disk.nsec_predecessor(&k).unwrap(),
            "pred of absent {probe}"
        );
        assert!(disk.nsec_predecessor(&k).unwrap().is_some());
    }
    // `a.a.a` is the immediate canonical predecessor of `b.a`.
    assert_eq!(
        disk.nsec_predecessor(&sk("b.a.example.com.")).unwrap(),
        Some(sk("a.a.a.example.com."))
    );
    assert_eq!(disk.next_data_key(None).unwrap(), Some(sk(APEX)));
    assert_eq!(
        disk.next_data_key(Some(&sk("c.b.example.com."))).unwrap(),
        None
    );
}

#[test]
fn raw_mutation_parity_remove_retain_and_redb_abort() {
    let (mut mem, mut disk, _dir) = populated_pair();
    let victim = sk("a.a.example.com.");
    let stores: [&mut dyn ZoneStore; 2] = [&mut mem, &mut disk];
    for st in stores {
        st.begin_write().unwrap();
        assert!(st.remove_data(&victim).unwrap().is_some());
        assert!(st.remove_nsec(&victim).unwrap().is_some());
        assert!(st.remove_rrsigs(&victim, T_A).unwrap().is_some());
        assert!(st.remove_rrsigs(&victim, T_A).unwrap().is_none());
        // Drop all NSEC RRSIGs.
        st.retain_rrsigs(&mut |(_, t)| *t != T_NSEC).unwrap();
        st.commit_write().unwrap();
    }
    assert_eq!(mem.data_len().unwrap(), disk.data_len().unwrap());
    assert_eq!(mem.nsecs_len().unwrap(), disk.nsecs_len().unwrap());
    assert_eq!(
        mem.iter_rrsigs().unwrap().len(),
        disk.iter_rrsigs().unwrap().len()
    );
    assert!(disk
        .iter_rrsigs()
        .unwrap()
        .iter()
        .all(|((_, t), _)| *t != T_NSEC));
    assert_eq!(
        descendants(&mem, "a.example.com."),
        descendants(&disk, "a.example.com.")
    );
    assert_eq!(
        mem.nsec_predecessor(&sk("a.a.a.example.com.")).unwrap(),
        disk.nsec_predecessor(&sk("a.a.a.example.com.")).unwrap()
    );

    // redb staged writes are visible to range reads, and vanish on abort.
    let n = disk.data_len().unwrap();
    disk.begin_write().unwrap();
    let new_key = sk("z.a.example.com.");
    let mut d = owner_data("z.a.example.com.");
    d.upsert_rr(T_TXT, 60, vec![1, b'x']);
    disk.insert_data(new_key.clone(), d).unwrap();
    disk.insert_rrsigs(new_key.clone(), T_A, vec![sig("z.a.example.com.", T_A, 9)])
        .unwrap();
    assert!(descendants(&disk, "a.example.com.").contains(&"z.a.example.com.".to_string()));
    assert_eq!(disk.rrsig_keys_for_owner(&new_key).unwrap().len(), 1);
    disk.abort_write();
    assert_eq!(disk.data_len().unwrap(), n);
    assert!(!descendants(&disk, "a.example.com.").contains(&"z.a.example.com.".to_string()));
    assert!(disk.rrsig_keys_for_owner(&new_key).unwrap().is_empty());
}

#[test]
fn durable_publish_diff_apply_matches_full_copy() {
    use crate::inline::diff::RrChange;

    let (_mem, mut disk, _dir) = populated_pair();
    disk.set_soa_serial(1).unwrap();
    disk.commit_write().unwrap();
    disk.copy_working_to_published().unwrap();
    assert_eq!(disk.published_soa_serial().unwrap(), Some(1));

    // Mutate working: add an owner + NSEC + RRSIG; delete another owner.
    let added = "new.example.com.";
    let removed = "ab.example.com.";
    let add_key = sk(added);
    let rem_key = sk(removed);

    disk.begin_write().unwrap();
    disk.insert_data(add_key.clone(), owner_data(added))
        .unwrap();
    disk.insert_nsec(
        add_key.clone(),
        NsecNode {
            next: "example.com.".into(),
            bitmap: TypeBitmap::from_types(&[T_A, T_RRSIG, T_NSEC]),
            ttl: 3600,
        },
    )
    .unwrap();
    disk.insert_rrsigs(add_key.clone(), T_A, vec![sig(added, T_A, 42)])
        .unwrap();
    let old = disk.remove_data(&rem_key).unwrap().expect("removed owner");
    let old_nsec = disk.remove_nsec(&rem_key).unwrap();
    let old_a_sig = disk.remove_rrsigs(&rem_key, T_A).unwrap();
    let old_nsec_sig = disk.remove_rrsigs(&rem_key, T_NSEC).unwrap();
    disk.set_soa_serial(2).unwrap();
    disk.commit_write().unwrap();

    let mut changes = Vec::new();
    changes.push(RrChange {
        owner: added.into(),
        rtype: T_A,
        ttl: 300,
        rdata: vec![192, 0, 2, 1],
        add: true,
    });
    changes.push(RrChange {
        owner: added.into(),
        rtype: T_NSEC,
        ttl: 3600,
        rdata: vec![0], // touch only — apply syncs from working row
        add: true,
    });
    // RRSIG type_covered = T_A in first two bytes.
    let mut rrsig_rdata = T_A.to_be_bytes().to_vec();
    rrsig_rdata.extend_from_slice(&[42; 2]);
    changes.push(RrChange {
        owner: added.into(),
        rtype: T_RRSIG,
        ttl: 300,
        rdata: rrsig_rdata,
        add: true,
    });
    for r in &old.records {
        changes.push(RrChange {
            owner: removed.into(),
            rtype: r.rtype,
            ttl: r.ttl,
            rdata: r.rdata.clone(),
            add: false,
        });
    }
    if old_nsec.is_some() {
        changes.push(RrChange {
            owner: removed.into(),
            rtype: T_NSEC,
            ttl: 3600,
            rdata: vec![0],
            add: false,
        });
    }
    if old_a_sig.is_some() {
        let mut rdata = T_A.to_be_bytes().to_vec();
        rdata.extend_from_slice(&[0; 2]);
        changes.push(RrChange {
            owner: removed.into(),
            rtype: T_RRSIG,
            ttl: 300,
            rdata,
            add: false,
        });
    }
    if old_nsec_sig.is_some() {
        let mut rdata = T_NSEC.to_be_bytes().to_vec();
        rdata.extend_from_slice(&[0; 2]);
        changes.push(RrChange {
            owner: removed.into(),
            rtype: T_RRSIG,
            ttl: 300,
            rdata,
            add: false,
        });
    }
    // SOA bump at apex (data touch).
    changes.push(RrChange {
        owner: APEX.into(),
        rtype: crate::rr::types::T_SOA,
        ttl: 3600,
        rdata: vec![0],
        add: true,
    });

    disk.apply_changes_to_published(APEX, &changes, false)
        .unwrap();
    assert_eq!(disk.published_soa_serial().unwrap(), Some(2));

    // Diff-apply published view must match working.
    let mut working_owners = Vec::new();
    disk.for_each_data(&mut |_, v| {
        working_owners.push(v.owner.clone());
        Ok(true)
    })
    .unwrap();
    working_owners.sort();
    let mut published_owners = Vec::new();
    disk.for_each_published_data(&mut |_, v| {
        published_owners.push(v.owner.clone());
        Ok(true)
    })
    .unwrap();
    published_owners.sort();
    assert_eq!(
        published_owners, working_owners,
        "published owners after diff-apply"
    );
    assert!(published_owners.iter().any(|o| o == added));
    assert!(!published_owners.iter().any(|o| o == removed));

    // Empty changes (restart recovery) falls back to full copy.
    disk.apply_changes_to_published(APEX, &[], false).unwrap();
    let mut after_full = Vec::new();
    disk.for_each_published_data(&mut |_, v| {
        after_full.push(v.owner.clone());
        Ok(true)
    })
    .unwrap();
    after_full.sort();
    assert_eq!(after_full, working_owners);
}

#[test]
fn streamed_bootstrap_generate_matches_memory_and_redb() {
    let dir = TempDir::new().unwrap();
    let keys_dir = dir.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys_dir).unwrap();
    let keys = crate::crypto::keyfile::load_keys_from_dir(&keys_dir, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let zpath = dir.path().join("zone-generate");
    zonefile_generate(&zpath);

    let mut mem = InlineZone::new(cfg(now), keys.clone(), now).unwrap();
    bootstrap_from_zonefile(&mut mem, &zpath, now, 3600).unwrap();

    let db_path = dir.path().join("zone-generate.redb");
    let mut disk = InlineZone::open_redb(cfg(now), keys, now, &db_path).unwrap();
    bootstrap_from_zonefile(&mut disk, &zpath, now, 3600).unwrap();

    verify_denial_chain(&mem).unwrap();
    verify_denial_chain(&disk).unwrap();
    assert_eq!(
        denial_snapshot(&mem).unwrap(),
        denial_snapshot(&disk).unwrap()
    );
    assert_eq!(
        mem.store.data_len().unwrap(),
        disk.store.data_len().unwrap()
    );
    assert!(
        mem.store.data_len().unwrap() > STREAM_COPY_BATCH_MIN,
        "fixture should exceed the redb bootstrap batch bound"
    );

    let mut mem_owners: Vec<_> = mem
        .store
        .iter_data()
        .unwrap()
        .into_iter()
        .map(|(_, d)| d.owner)
        .collect();
    let mut disk_owners: Vec<_> = disk
        .store
        .iter_data()
        .unwrap()
        .into_iter()
        .map(|(_, d)| d.owner)
        .collect();
    mem_owners.sort();
    disk_owners.sort();
    assert_eq!(mem_owners, disk_owners);
    assert!(mem_owners.iter().any(|o| o == "host1.example.com."));
    assert!(mem_owners.iter().any(|o| o == "host300.example.com."));
    assert!(mem_owners.iter().any(|o| o == "leaf.special.example.com."));
}

const STREAM_COPY_BATCH_MIN: usize = crate::inline::store::STREAM_COPY_BATCH;
