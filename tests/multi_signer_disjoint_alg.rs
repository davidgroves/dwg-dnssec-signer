//! Disjoint-algorithm Model 2 peers require multi-alg-rules.
//!
//! Provider A signs with alg 13; peer public ZSK is alg 8. Under RFC 4035
//! complete coverage this is rejected; under draft multi-alg-rules both
//! UNIVERSAL algorithms may appear in the shared DNSKEY union while each
//! side only emits its own RRSIGs.

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::keygen::generate_key;
use dwg_dnssec_signer::crypto::multi_alg::SignAlgOpts;
use dwg_dnssec_signer::crypto::peer_dnskey::{
    validate_peers_against_local, PeerDnskey, PeerDnskeyOrigin,
};
use dwg_dnssec_signer::crypto::{load_key_pair, Algorithm};
use dwg_dnssec_signer::inline::keys::{sync_apex_dnssec, ApexDnssecPolicy};
use dwg_dnssec_signer::inline::state::{DenialMode, InlineConfig, InlineZone};
use dwg_dnssec_signer::rr::types;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const ZONE: &str = "example.com.";
const NOW: u32 = 1_700_000_000;

fn strip_timing(base: &Path) {
    let private = load_key_pair(base).unwrap().private_file;
    let text = fs::read_to_string(&private).unwrap();
    let (material, _) = text.split_once("Created:").unwrap();
    fs::write(private, format!("{material}\n")).unwrap();
}

#[test]
fn validate_rejects_disjoint_under_all_allows_under_multi_alg_rules() {
    let dir = tempdir().unwrap();
    let local_base = generate_key(ZONE, Algorithm::Ecdsap256sha256, true, 0, dir.path()).unwrap();
    strip_timing(&local_base);
    let peer_base = generate_key(ZONE, Algorithm::Rsasha256, false, 2048, dir.path()).unwrap();
    strip_timing(&peer_base);
    let local = load_key_pair(&local_base).unwrap();
    let peer_key = PathBuf::from(format!("{}.key", peer_base.display()));
    let peer =
        PeerDnskey::from_key_file(&peer_key, Some("b".into()), PeerDnskeyOrigin::Api).unwrap();
    assert_eq!(peer.algorithm, 8);
    assert_eq!(local.algorithm.number(), 13);

    let now = i64::from(NOW);
    assert!(validate_peers_against_local(
        std::slice::from_ref(&local),
        std::slice::from_ref(&peer),
        now,
        &SignAlgOpts::all(),
    )
    .is_err());
    validate_peers_against_local(
        std::slice::from_ref(&local),
        std::slice::from_ref(&peer),
        now,
        &SignAlgOpts::multi_alg_rules(),
    )
    .unwrap();
}

#[test]
fn inline_apex_publishes_disjoint_peer_zsk_under_multi_alg_rules() {
    let dir = tempdir().unwrap();
    let keys_dir = dir.path().join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    let local_base = generate_key(ZONE, Algorithm::Ecdsap256sha256, true, 0, &keys_dir).unwrap();
    strip_timing(&local_base);
    let peer_dir = dir.path().join("peer");
    fs::create_dir_all(&peer_dir).unwrap();
    let peer_base = generate_key(ZONE, Algorithm::Rsasha256, false, 2048, &peer_dir).unwrap();
    strip_timing(&peer_base);
    let peer_key = PathBuf::from(format!("{}.key", peer_base.display()));
    let peer =
        PeerDnskey::from_key_file(&peer_key, Some("b".into()), PeerDnskeyOrigin::Api).unwrap();

    let now = i64::from(NOW);
    let keys = dwg_dnssec_signer::crypto::load_keys_from_dir(&keys_dir, ZONE).unwrap();
    let cfg = InlineConfig {
        apex: ZONE.into(),
        denial: DenialMode::Nsec,
        nsec3: None,
        nsec_ttl: 3600,
        inception: (now - 60) as u32,
        expiration: (now + 3600) as u32,
        sign_alg: SignAlgOpts::multi_alg_rules(),
        jitter: 0,
        dnskey_ttl: 3600,
        cds_ttl: 0,
        cds_digests: Vec::new(),
    };
    let mut zone = InlineZone::new(cfg, keys, now).unwrap();
    let apex_key = zone.apex_key().unwrap();
    let mut entry = dwg_dnssec_signer::inline::state::OwnerData {
        owner: ZONE.into(),
        records: vec![
            dwg_dnssec_signer::rr::RecordRef {
                rtype: types::T_SOA,
                ttl: 3600,
                rdata: vec![0; 22],
            },
            dwg_dnssec_signer::rr::RecordRef {
                rtype: types::T_NS,
                ttl: 3600,
                rdata: b"\x02ns\x07example\x03com\x00".to_vec(),
            },
        ],
    };
    entry.records[0].rdata = {
        let mut rd = Vec::new();
        rd.extend_from_slice(b"\x02ns\x07example\x03com\x00");
        rd.extend_from_slice(b"\x05admin\x07example\x03com\x00");
        rd.extend_from_slice(&1u32.to_be_bytes());
        rd.extend_from_slice(&7200u32.to_be_bytes());
        rd.extend_from_slice(&3600u32.to_be_bytes());
        rd.extend_from_slice(&1_209_600u32.to_be_bytes());
        rd.extend_from_slice(&3600u32.to_be_bytes());
        rd
    };
    zone.store.insert_data(apex_key.clone(), entry).unwrap();
    zone.peer_dnskeys = vec![peer];

    zone.begin_write().unwrap();
    sync_apex_dnssec(&mut zone, now, &ApexDnssecPolicy::default()).unwrap();
    zone.commit_write().unwrap();

    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    let algs: Vec<u8> = apex
        .records
        .iter()
        .filter(|r| r.rtype == types::T_DNSKEY)
        .filter_map(|r| r.rdata.get(3).copied())
        .collect();
    assert!(algs.contains(&13), "local alg 13 missing: {algs:?}");
    assert!(algs.contains(&8), "peer alg 8 missing: {algs:?}");
}

#[test]
fn offline_extra_dnskey_disjoint_needs_multi_alg_policy() {
    let root = tempdir().unwrap();
    let dir = root.path();
    fs::create_dir(dir.join("keys")).unwrap();
    fs::create_dir(dir.join("peer")).unwrap();
    fs::write(
        dir.join("zone"),
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n",
    )
    .unwrap();
    let local = generate_key(ZONE, Algorithm::Ecdsap256sha256, true, 0, &dir.join("keys")).unwrap();
    strip_timing(&local);
    let peer = generate_key(ZONE, Algorithm::Rsasha256, false, 2048, &dir.join("peer")).unwrap();
    strip_timing(&peer);
    let peer_key = format!("{}.key", peer.display());

    let mut fail = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    fail.current_dir(dir)
        .args([
            "sign",
            "--zone",
            ZONE,
            "--input",
            "zone",
            "--output",
            "signed",
            "--key-dir",
            "keys",
            "--extra-dnskey",
            &peer_key,
            "--denial",
            "nsec",
            "--memory-limit",
            "64M",
            "--threads",
            "1",
            "--quiet",
            "--now",
            &NOW.to_string(),
        ])
        .assert()
        .failure();

    let mut ok = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    ok.current_dir(dir)
        .args([
            "sign",
            "--zone",
            ZONE,
            "--input",
            "zone",
            "--output",
            "signed",
            "--key-dir",
            "keys",
            "--extra-dnskey",
            &peer_key,
            "--multi-alg-policy",
            "multi-alg-rules",
            "--denial",
            "nsec",
            "--memory-limit",
            "64M",
            "--threads",
            "1",
            "--quiet",
            "--now",
            &NOW.to_string(),
            "--verify-after",
        ])
        .assert()
        .success();
    let text = fs::read_to_string(dir.join("signed")).unwrap();
    let dnskey_algs: Vec<u8> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            (f.get(3) == Some(&"DNSKEY")).then(|| f.get(6)?.parse().ok())?
        })
        .collect();
    assert!(dnskey_algs.contains(&13));
    assert!(dnskey_algs.contains(&8));
    // Local only signs with UNIVERSAL it owns (13); peer 8 has no local private key.
    let soa_algs: Vec<u8> = text
        .lines()
        .filter_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            (f.get(3) == Some(&"RRSIG") && f.get(4) == Some(&"SOA")).then(|| f[5].parse().ok())?
        })
        .collect();
    assert_eq!(soa_algs, vec![13]);
}
