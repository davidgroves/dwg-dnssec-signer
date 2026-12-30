//! Incremental apply must leave denial chains identical to a full rebuild.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use crate::inline::apply::{apply_rr_delta, UnsignedDelta};
use crate::inline::bootstrap::bootstrap_from_zonefile;
use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
use crate::inline::verify_chain::{assert_matches_rebuild, verify_denial_chain};
use crate::rr::types::{T_A, T_CNAME, T_DELEG, T_DNAME, T_DS, T_NS};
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
    // Headline default for NSEC3 tests: opt-out.
    let denial = if denial == DenialMode::Nsec3 {
        DenialMode::Nsec3OptOut
    } else {
        denial
    };
    make_zone_flags(denial, if denial.opt_out() { 1 } else { 0 })
}

fn make_zone_flags(denial: DenialMode, nsec3_flags: u8) -> (TempDir, InlineZone) {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
    let keys_loaded = crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let nsec3 = if denial.is_nsec3() {
        Some(crate::denial::nsec3::Nsec3Params {
            hash_alg: 1,
            flags: nsec3_flags,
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

fn ns_rdata(target: &str) -> Vec<u8> {
    crate::name::to_wire_name(target).unwrap()
}

fn ds_rdata() -> Vec<u8> {
    let mut rd = vec![0x30, 0x39, 13, 2];
    rd.extend_from_slice(&[0xAB; 32]);
    rd
}

fn apply_checked(zone: &mut InlineZone, deltas: &[UnsignedDelta]) {
    apply_rr_delta(zone, deltas).unwrap();
    verify_denial_chain(zone).unwrap();
    assert_matches_rebuild(zone).unwrap();
}

/// All denial variants: NSEC, NSEC3 opt-out, NSEC3 full.
fn all_modes() -> [(DenialMode, u8); 3] {
    [
        (DenialMode::Nsec, 0),
        (DenialMode::Nsec3OptOut, 1),
        (DenialMode::Nsec3, 0),
    ]
}

#[test]
fn oracle_empty_non_terminal_add_and_remove() {
    for (mode, flags) in all_modes() {
        let (_dir, mut zone) = make_zone_flags(mode, flags);
        // Creates ENTs deep.sub.example.com. and sub.example.com.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::add(
                "leaf.deep.sub.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 7],
            )],
        );
        // A sibling under the same ENT keeps it after the first leaf goes.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::add(
                "other.deep.sub.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 8],
            )],
        );
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_rr(
                "leaf.deep.sub.example.com.",
                T_A,
                vec![198, 51, 100, 7],
            )],
        );
        // Removing the last leaf must drop the whole ENT chain.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_rr(
                "other.deep.sub.example.com.",
                T_A,
                vec![198, 51, 100, 8],
            )],
        );
    }
}

#[test]
fn oracle_delegation_add_remove_with_and_without_ds() {
    for (mode, flags) in all_modes() {
        let (_dir, mut zone) = make_zone_flags(mode, flags);
        // Insecure delegation (no DS): excluded from the chain under opt-out.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::add(
                "insecure.example.com.",
                T_NS,
                3600,
                ns_rdata("ns.insecure.example."),
            )],
        );
        // Glue below the cut must not enter the chain.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::add(
                "ns.insecure.example.com.",
                T_A,
                3600,
                vec![203, 0, 113, 5],
            )],
        );
        // Gain a DS: delegation becomes secure and joins the opt-out chain.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::add(
                "insecure.example.com.",
                T_DS,
                3600,
                ds_rdata(),
            )],
        );
        // Drop the DS again.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_rr(
                "insecure.example.com.",
                T_DS,
                ds_rdata(),
            )],
        );
        // Existing secure delegation loses its DS, then the delegation goes away.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_rrset("secure.example.com.", T_DS)],
        );
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_rrset("deleg.example.com.", T_NS)],
        );
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_name("insecure.example.com.")],
        );
    }
}

#[test]
fn oracle_opt_out_omits_ent_leading_only_to_insecure_delegation() {
    for (mode, flags) in all_modes() {
        let (_dir, mut zone) = make_zone_flags(mode, flags);
        // `region.example.com.` is an ENT whose only descendant is an insecure
        // delegation: omitted under opt-out, present otherwise.
        apply_checked(
            &mut zone,
            &[UnsignedDelta::add(
                "child.region.example.com.",
                T_NS,
                3600,
                ns_rdata("ns.child.example."),
            )],
        );
        // A secure delegation under the same ENT must bring the ENT back.
        apply_checked(
            &mut zone,
            &[
                UnsignedDelta::add(
                    "sec.region.example.com.",
                    T_NS,
                    3600,
                    ns_rdata("ns.sec.example."),
                ),
                UnsignedDelta::add("sec.region.example.com.", T_DS, 3600, ds_rdata()),
            ],
        );
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_name("sec.region.example.com.")],
        );
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_name("child.region.example.com.")],
        );
    }
}

#[test]
fn oracle_deleg_only_cut_stays_in_opt_out_chain() {
    for (mode, flags) in all_modes() {
        let (_dir, mut zone) = make_zone_flags(mode, flags);
        apply_checked(
            &mut zone,
            &[UnsignedDelta::add(
                "delegonly.example.com.",
                T_DELEG,
                3600,
                crate::rr::deleg::parse_presentation("server-ipv4=192.0.2.53", "example.com.")
                    .unwrap(),
            )],
        );
        apply_checked(
            &mut zone,
            &[UnsignedDelta::delete_name("delegonly.example.com.")],
        );
    }
}

#[test]
fn oracle_single_batch_mixed_changes() {
    for (mode, flags) in all_modes() {
        let (_dir, mut zone) = make_zone_flags(mode, flags);
        apply_checked(
            &mut zone,
            &[
                UnsignedDelta::add("z1.example.com.", T_A, 300, vec![1, 1, 1, 1]),
                UnsignedDelta::add("a.b.c.example.com.", T_A, 300, vec![1, 1, 1, 2]),
                UnsignedDelta::add("dele.example.com.", T_NS, 300, ns_rdata("ns.dele.example.")),
                UnsignedDelta::delete_rr("mail.example.com.", T_A, vec![192, 0, 2, 3]),
            ],
        );
    }
}

/// Same-batch add whose NSEC predecessor is deleted earlier in the delta list.
#[test]
fn oracle_nsec_batch_add_after_deleted_predecessor() {
    for (mode, flags) in all_modes() {
        let (_dir, mut zone) = make_zone_flags(mode, flags);
        apply_checked(
            &mut zone,
            &[
                UnsignedDelta::add("z1.example.com.", T_A, 300, vec![1, 1, 1, 1]),
                UnsignedDelta::delete_rr("www.example.com.", T_A, vec![192, 0, 2, 2]),
            ],
        );
    }
}

/// Two adjacent owners deleted in one batch, later owner listed first.
#[test]
fn oracle_nsec_batch_delete_two_adjacent_later_first() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    // Canonical order: … mail < ns < … — delete ns first in the delta list.
    apply_checked(
        &mut zone,
        &[
            UnsignedDelta::delete_rr("ns.example.com.", T_A, vec![192, 0, 2, 1]),
            UnsignedDelta::delete_rr("mail.example.com.", T_A, vec![192, 0, 2, 3]),
        ],
    );
}

#[test]
fn apply_refuses_cname_with_other_data() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    let err = apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::add(
            "www.example.com.",
            T_CNAME,
            300,
            crate::name::to_wire_name("mail.example.com.").unwrap(),
        )],
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("CNAME"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn apply_refuses_data_below_dname() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::add(
            "dn.example.com.",
            T_DNAME,
            300,
            crate::name::to_wire_name("target.example.net.").unwrap(),
        )],
    )
    .unwrap();
    let err = apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::add(
            "below.dn.example.com.",
            T_A,
            300,
            vec![192, 0, 2, 70],
        )],
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("occluded"),
        "unexpected error: {err:#}"
    );
}

#[test]
fn bootstrap_accepts_svcb_https_naptr_presentation() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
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
    let zpath = dir.path().join("zone");
    fs::write(
        &zpath,
        "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
svc.example.com. 3600 IN SVCB 1 svc.example.com. alpn=h2
www.example.com. 3600 IN HTTPS 1 .
naptr.example.com. 3600 IN NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.com!\" .
",
    )
    .unwrap();
    bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
    verify_denial_chain(&zone).unwrap();
}

#[test]
fn apply_refuses_mixed_rrset_ttl() {
    let (_dir, mut zone) = make_zone(DenialMode::Nsec);
    let err = apply_rr_delta(
        &mut zone,
        &[UnsignedDelta::add(
            "www.example.com.",
            T_A,
            60,
            vec![192, 0, 2, 99],
        )],
    )
    .unwrap_err();
    assert!(err.to_string().contains("TTL"), "unexpected error: {err:#}");
}
