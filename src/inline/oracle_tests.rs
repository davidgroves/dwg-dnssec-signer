//! Incremental apply must leave denial chains identical to a full rebuild.

#![cfg(test)]

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use crate::inline::apply::{apply_rr_delta, UnsignedDelta};
use crate::inline::bootstrap::bootstrap_from_zonefile;
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::verify_chain::{assert_matches_rebuild, verify_denial_chain};
use crate::rr::types::T_A;
use std::fs;
use tempfile::TempDir;

fn write_zone(path: &std::path::Path) {
    let zone = "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
mail.example.com. 3600 IN A 192.0.2.3
deleg.example.com. 3600 IN NS ns.other.example.
secure.example.com. 3600 IN NS ns.secure.example.
secure.example.com. 3600 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899
";
    fs::write(path, zone).unwrap();
}

fn make_zone(denial: DenialMode) -> (TempDir, InlineZone) {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
    let keys_loaded =
        crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let nsec3 = if denial == DenialMode::Nsec3 {
        Some(crate::denial::nsec3::Nsec3Params {
            hash_alg: 1,
            flags: 1,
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
    };
    let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
    let zpath = dir.path().join("zone");
    write_zone(&zpath);
    bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
    (dir, zone)
}

#[test]
fn nsec_bootstrap_and_oracle_after_adds_and_delete() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    verify_denial_chain(&zone).unwrap();

    let d = apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::add(
            "new.example.com.",
            T_A,
            300,
            vec![198, 51, 100, 1],
        )],
    )
    .unwrap();
    assert!(!d.changes.is_empty());
    verify_denial_chain(&zone).unwrap();
    assert_matches_rebuild(&mut zone).unwrap();

    let d = apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::delete_rr(
            "mail.example.com.",
            T_A,
            vec![192, 0, 2, 3],
        )],
    )
    .unwrap();
    assert!(!d.changes.is_empty());
    // Owner may still exist if empty — apply removes empty owners.
    verify_denial_chain(&zone).unwrap();
    assert_matches_rebuild(&mut zone).unwrap();
}

#[test]
fn nsec3_bootstrap_and_oracle_after_add() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec3);
    verify_denial_chain(&zone).unwrap();

    apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::add(
            "api.example.com.",
            T_A,
            300,
            vec![198, 51, 100, 9],
        )],
    )
    .unwrap();
    verify_denial_chain(&zone).unwrap();
    assert_matches_rebuild(&mut zone).unwrap();
}
