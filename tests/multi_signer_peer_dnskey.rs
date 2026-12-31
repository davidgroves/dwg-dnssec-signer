//! Phase 1 multi-signer: peer ZSK in apex DNSKEY (offline + inline sync).

use dwg_dnssec_signer::crypto::algorithm::Algorithm;
use dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir;
use dwg_dnssec_signer::crypto::keygen;
use dwg_dnssec_signer::crypto::peer_dnskey::{
    validate_peers_against_local, PeerDnskey, PeerDnskeyOrigin,
};
use dwg_dnssec_signer::inline::csync::CsyncDesire;
use dwg_dnssec_signer::inline::keys::{reload_keys, sync_apex_dnssec, ApexDnssecPolicy};
use dwg_dnssec_signer::inline::state::{DenialMode, InlineConfig, InlineZone};
use dwg_dnssec_signer::rr::types;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dwg-dnssec-signer"))
}

#[test]
fn offline_extra_dnskey_merges_peer_zsk() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    let peers = dir.path().join("peers");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::create_dir_all(&peers).unwrap();

    let ksk =
        keygen::generate_key("example.com.", Algorithm::Ecdsap256sha256, true, 0, &keys).unwrap();
    let zsk =
        keygen::generate_key("example.com.", Algorithm::Ecdsap256sha256, false, 0, &keys).unwrap();
    let peer_base =
        keygen::generate_key("example.com.", Algorithm::Ecdsap256sha256, false, 0, &peers).unwrap();
    let peer_key = PathBuf::from(format!("{}.key", peer_base.display()));
    let peer =
        PeerDnskey::from_key_file(&peer_key, Some("other".into()), PeerDnskeyOrigin::Api).unwrap();

    let zone = dir.path().join("example.com.zone");
    std::fs::write(
        &zone,
        "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
",
    )
    .unwrap();
    let out = dir.path().join("signed");
    let status = Command::new(bin())
        .args(["sign", "--zone", "example.com.", "--input"])
        .arg(&zone)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--denial")
        .arg("nsec")
        .arg("--memory-limit")
        .arg("256M")
        .arg("--extra-dnskey")
        .arg(&peer_key)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp"))
        .arg("--start-clean")
        .status()
        .unwrap();
    assert!(status.success(), "sign failed");
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(
        text.contains(&format!("DNSKEY {} 3 {}", peer.flags, peer.algorithm)),
        "signed zone missing peer DNSKEY presentation; got:\n{text}"
    );
    // Local keys present too
    let _ = (ksk, zsk);
    assert!(text.contains("DNSKEY 257 3 13") || text.contains("DNSKEY 256 3 13"));
}

#[test]
fn inline_sync_apex_includes_peer_zsk() {
    let dir = tempdir().unwrap();
    let keys_dir = dir.path().join("keys");
    let peers = dir.path().join("peers");
    std::fs::create_dir_all(&keys_dir).unwrap();
    std::fs::create_dir_all(&peers).unwrap();
    keygen::generate_key(
        "example.com.",
        Algorithm::Ecdsap256sha256,
        true,
        0,
        &keys_dir,
    )
    .unwrap();
    keygen::generate_key(
        "example.com.",
        Algorithm::Ecdsap256sha256,
        false,
        0,
        &keys_dir,
    )
    .unwrap();
    let peer_base =
        keygen::generate_key("example.com.", Algorithm::Ecdsap256sha256, false, 0, &peers).unwrap();
    let peer_key = PathBuf::from(format!("{}.key", peer_base.display()));
    let peer = PeerDnskey::from_key_file(&peer_key, None, PeerDnskeyOrigin::Api).unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let keys = load_keys_from_dir(&keys_dir, "example.com.").unwrap();
    validate_peers_against_local(&keys, std::slice::from_ref(&peer), now, &Default::default())
        .unwrap();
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
    // Minimal apex
    let apex_key = zone.apex_key().unwrap();
    let mut entry = dwg_dnssec_signer::inline::state::OwnerData {
        owner: "example.com.".into(),
        records: vec![
            dwg_dnssec_signer::rr::RecordRef {
                rtype: types::T_SOA,
                ttl: 3600,
                rdata: vec![0; 22], // placeholder — sync only cares about DNSKEY merge
            },
            dwg_dnssec_signer::rr::RecordRef {
                rtype: types::T_NS,
                ttl: 3600,
                rdata: b"\x02ns\x07example\x03com\x00".to_vec(),
            },
        ],
    };
    // Valid-enough SOA wire: MNAME RNAME serial refresh retry expire minimum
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
    zone.peer_dnskeys = vec![peer.clone()];

    zone.begin_write().unwrap();
    let diff = sync_apex_dnssec(&mut zone, now, &ApexDnssecPolicy::default()).unwrap();
    zone.commit_write().unwrap();
    assert!(!diff.is_empty(), "expected DNSKEY changes");

    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    let dnskeys: Vec<_> = apex
        .records
        .iter()
        .filter(|r| r.rtype == types::T_DNSKEY)
        .collect();
    assert!(
        dnskeys.iter().any(|r| r.rdata == peer.dnskey_rdata()),
        "apex missing peer DNSKEY rdata"
    );
    assert!(
        dnskeys.len() >= 3,
        "expected local KSK+ZSK + peer, got {}",
        dnskeys.len()
    );
}

#[test]
fn inline_peer_sep_emits_cds_not_dnskey() {
    let dir = tempdir().unwrap();
    let keys_dir = dir.path().join("keys");
    let peers = dir.path().join("peers");
    std::fs::create_dir_all(&keys_dir).unwrap();
    std::fs::create_dir_all(&peers).unwrap();
    keygen::generate_key(
        "example.com.",
        Algorithm::Ecdsap256sha256,
        true,
        0,
        &keys_dir,
    )
    .unwrap();
    keygen::generate_key(
        "example.com.",
        Algorithm::Ecdsap256sha256,
        false,
        0,
        &keys_dir,
    )
    .unwrap();
    let peer_base =
        keygen::generate_key("example.com.", Algorithm::Ecdsap256sha256, true, 0, &peers).unwrap();
    let peer_key = PathBuf::from(format!("{}.key", peer_base.display()));
    let peer =
        PeerDnskey::from_key_file(&peer_key, Some("other".into()), PeerDnskeyOrigin::Api).unwrap();
    assert!(peer.is_sep());

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let keys = load_keys_from_dir(&keys_dir, "example.com.").unwrap();
    validate_peers_against_local(&keys, std::slice::from_ref(&peer), now, &Default::default())
        .unwrap();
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
    let apex_key = zone.apex_key().unwrap();
    let entry = dwg_dnssec_signer::inline::state::OwnerData {
        owner: "example.com.".into(),
        records: vec![
            dwg_dnssec_signer::rr::RecordRef {
                rtype: types::T_SOA,
                ttl: 3600,
                rdata: {
                    let mut rd = Vec::new();
                    rd.extend_from_slice(b"\x02ns\x07example\x03com\x00");
                    rd.extend_from_slice(b"\x05admin\x07example\x03com\x00");
                    rd.extend_from_slice(&1u32.to_be_bytes());
                    rd.extend_from_slice(&7200u32.to_be_bytes());
                    rd.extend_from_slice(&3600u32.to_be_bytes());
                    rd.extend_from_slice(&1_209_600u32.to_be_bytes());
                    rd.extend_from_slice(&3600u32.to_be_bytes());
                    rd
                },
            },
            dwg_dnssec_signer::rr::RecordRef {
                rtype: types::T_NS,
                ttl: 3600,
                rdata: b"\x02ns\x07example\x03com\x00".to_vec(),
            },
        ],
    };
    zone.store.insert_data(apex_key.clone(), entry).unwrap();
    zone.peer_dnskeys = vec![peer.clone()];

    zone.begin_write().unwrap();
    sync_apex_dnssec(&mut zone, now, &ApexDnssecPolicy::default()).unwrap();
    zone.commit_write().unwrap();

    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    assert!(
        !apex
            .records
            .iter()
            .any(|r| r.rtype == types::T_DNSKEY && r.rdata == peer.dnskey_rdata()),
        "SEP peer must not appear in DNSKEY"
    );
    assert!(
        apex.records.iter().any(|r| r.rtype == types::T_CDS),
        "expected CDS for peer SEP"
    );
    assert!(
        apex.records.iter().any(|r| r.rtype == types::T_CDNSKEY),
        "expected CDNSKEY for peer SEP"
    );

    let mut withdrawn = peer.clone();
    withdrawn.publish_cds = false;
    zone.peer_dnskeys = vec![withdrawn];
    zone.begin_write().unwrap();
    sync_apex_dnssec(&mut zone, now, &ApexDnssecPolicy::default()).unwrap();
    zone.commit_write().unwrap();
    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    let peer_tag = peer.key_tag.to_be_bytes();
    assert!(
        !apex
            .records
            .iter()
            .any(|r| { r.rtype == types::T_CDS && r.rdata.len() >= 2 && r.rdata[..2] == peer_tag }),
        "withdrawn peer SEP must leave the CDS union"
    );
}

#[test]
fn inline_ns_merge_adds_peer_and_leave_drops() {
    use dwg_dnssec_signer::inline::peer_ns::{
        remove_provider, sync_apex_ns, PeerNs, PeerNsOrigin, LOCAL_PROVIDER,
    };
    use dwg_dnssec_signer::name::wire::to_wire_name;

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
    keygen::generate_key(
        "example.com.",
        Algorithm::Ecdsap256sha256,
        false,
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
    let apex_key = zone.apex_key().unwrap();
    let ns_local = to_wire_name("ns0.example.com.").unwrap();
    zone.store
        .insert_data(
            apex_key.clone(),
            dwg_dnssec_signer::inline::state::OwnerData {
                owner: "example.com.".into(),
                records: vec![
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_SOA,
                        ttl: 3600,
                        rdata: {
                            let mut rd = Vec::new();
                            rd.extend_from_slice(&ns_local);
                            rd.extend_from_slice(b"\x05admin\x07example\x03com\x00");
                            rd.extend_from_slice(&1u32.to_be_bytes());
                            rd.extend_from_slice(&7200u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd.extend_from_slice(&1_209_600u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd
                        },
                    },
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_NS,
                        ttl: 3600,
                        rdata: ns_local.clone(),
                    },
                ],
            },
        )
        .unwrap();
    let glue_key = zone.owner_key("ns0.example.com.").unwrap();
    zone.store
        .insert_data(
            glue_key,
            dwg_dnssec_signer::inline::state::OwnerData {
                owner: "ns0.example.com.".into(),
                records: vec![dwg_dnssec_signer::rr::RecordRef {
                    rtype: types::T_A,
                    ttl: 3600,
                    rdata: vec![192, 0, 2, 1],
                }],
            },
        )
        .unwrap();

    zone.ns_merge = true;
    zone.peer_ns = vec![
        PeerNs {
            name: "ns0.example.com.".into(),
            provider: LOCAL_PROVIDER.into(),
            a: vec!["192.0.2.1".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        },
        PeerNs {
            name: "ns1.example.com.".into(),
            provider: "other".into(),
            a: vec!["192.0.2.2".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        },
    ];

    let ns_set = zone.peer_ns.clone();
    zone.begin_write().unwrap();
    let diff = sync_apex_ns(&mut zone, &ns_set).unwrap();
    zone.commit_write().unwrap();
    assert!(!diff.is_empty(), "expected NS/glue changes");

    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    let ns_rdata: Vec<_> = apex
        .records
        .iter()
        .filter(|r| r.rtype == types::T_NS)
        .map(|r| r.rdata.clone())
        .collect();
    assert_eq!(ns_rdata.len(), 2);
    assert!(ns_rdata.contains(&to_wire_name("ns0.example.com.").unwrap()));
    assert!(ns_rdata.contains(&to_wire_name("ns1.example.com.").unwrap()));
    let peer_glue = zone
        .store
        .get_data(&zone.owner_key("ns1.example.com.").unwrap())
        .unwrap()
        .unwrap();
    assert!(peer_glue
        .records
        .iter()
        .any(|r| r.rtype == types::T_A && r.rdata == vec![192, 0, 2, 2]));

    remove_provider(&mut zone.peer_ns, "other");
    let ns_set = zone.peer_ns.clone();
    zone.begin_write().unwrap();
    let leave = sync_apex_ns(&mut zone, &ns_set).unwrap();
    zone.commit_write().unwrap();
    assert!(!leave.is_empty());
    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    let ns_rdata: Vec<_> = apex
        .records
        .iter()
        .filter(|r| r.rtype == types::T_NS)
        .map(|r| r.rdata.clone())
        .collect();
    assert_eq!(ns_rdata, vec![to_wire_name("ns0.example.com.").unwrap()]);
    assert!(zone
        .store
        .get_data(&zone.owner_key("ns1.example.com.").unwrap())
        .unwrap()
        .is_none());
}

#[test]
fn inline_csync_publish_and_clear() {
    use dwg_dnssec_signer::inline::csync::CsyncDesire;
    use dwg_dnssec_signer::inline::keys::clear_apex_csync;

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
    keygen::generate_key(
        "example.com.",
        Algorithm::Ecdsap256sha256,
        false,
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
    let apex_key = zone.apex_key().unwrap();
    zone.store
        .insert_data(
            apex_key.clone(),
            dwg_dnssec_signer::inline::state::OwnerData {
                owner: "example.com.".into(),
                records: vec![
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_SOA,
                        ttl: 3600,
                        rdata: {
                            let mut rd = Vec::new();
                            rd.extend_from_slice(b"\x02ns\x07example\x03com\x00");
                            rd.extend_from_slice(b"\x05admin\x07example\x03com\x00");
                            rd.extend_from_slice(&42u32.to_be_bytes());
                            rd.extend_from_slice(&7200u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd.extend_from_slice(&1_209_600u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd
                        },
                    },
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_NS,
                        ttl: 3600,
                        rdata: b"\x02ns\x07example\x03com\x00".to_vec(),
                    },
                ],
            },
        )
        .unwrap();
    zone.set_soa_serial(42).unwrap();
    zone.csync = Some(CsyncDesire::default());

    zone.begin_write().unwrap();
    sync_apex_dnssec(&mut zone, now, &ApexDnssecPolicy::default()).unwrap();
    zone.commit_write().unwrap();

    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    let csync: Vec<_> = apex
        .records
        .iter()
        .filter(|r| r.rtype == types::T_CSYNC)
        .collect();
    assert_eq!(csync.len(), 1);
    assert_eq!(&csync[0].rdata[0..4], &42u32.to_be_bytes());

    zone.csync = None;
    zone.begin_write().unwrap();
    let diff = clear_apex_csync(&mut zone).unwrap();
    zone.commit_write().unwrap();
    assert!(!diff.is_empty());
    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    assert!(!apex.records.iter().any(|r| r.rtype == types::T_CSYNC));
}

#[test]
fn reload_keys_keeps_csync_serial_aligned_with_soa() {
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
    keygen::generate_key(
        "example.com.",
        Algorithm::Ecdsap256sha256,
        false,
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
    let apex_key = zone.apex_key().unwrap();
    zone.store
        .insert_data(
            apex_key.clone(),
            dwg_dnssec_signer::inline::state::OwnerData {
                owner: "example.com.".into(),
                records: vec![
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_SOA,
                        ttl: 3600,
                        rdata: {
                            let mut rd = Vec::new();
                            rd.extend_from_slice(b"\x02ns\x07example\x03com\x00");
                            rd.extend_from_slice(b"\x05admin\x07example\x03com\x00");
                            rd.extend_from_slice(&7u32.to_be_bytes());
                            rd.extend_from_slice(&7200u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd.extend_from_slice(&1_209_600u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd
                        },
                    },
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_NS,
                        ttl: 3600,
                        rdata: b"\x02ns\x07example\x03com\x00".to_vec(),
                    },
                ],
            },
        )
        .unwrap();
    zone.set_soa_serial(7).unwrap();
    zone.csync = Some(CsyncDesire::default());

    let (_, diff) = reload_keys(
        &mut zone,
        &keys_dir,
        now,
        &ApexDnssecPolicy::default(),
        dwg_dnssec_signer::serial::SerialPolicy::Increment,
    )
    .unwrap();
    assert!(diff.is_some(), "first reload should publish DNSKEY/CSYNC");
    let soa = zone.soa_serial();
    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    let csync = apex
        .records
        .iter()
        .find(|r| r.rtype == types::T_CSYNC)
        .expect("CSYNC published");
    assert_eq!(&csync.rdata[0..4], &soa.to_be_bytes());

    let (_, again) = reload_keys(
        &mut zone,
        &keys_dir,
        now,
        &ApexDnssecPolicy::default(),
        dwg_dnssec_signer::serial::SerialPolicy::Increment,
    )
    .unwrap();
    assert!(
        again.is_none(),
        "steady reload must not bump SOA for CSYNC lag"
    );
    assert_eq!(zone.soa_serial(), soa);
}

#[test]
fn sync_apex_dnssec_rewrites_dnskey_ttl() {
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
    let apex_key = zone.apex_key().unwrap();
    zone.store
        .insert_data(
            apex_key.clone(),
            dwg_dnssec_signer::inline::state::OwnerData {
                owner: "example.com.".into(),
                records: vec![
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_SOA,
                        ttl: 3600,
                        rdata: {
                            let mut rd = Vec::new();
                            rd.extend_from_slice(b"\x02ns\x07example\x03com\x00");
                            rd.extend_from_slice(b"\x05admin\x07example\x03com\x00");
                            rd.extend_from_slice(&1u32.to_be_bytes());
                            rd.extend_from_slice(&7200u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd.extend_from_slice(&1_209_600u32.to_be_bytes());
                            rd.extend_from_slice(&3600u32.to_be_bytes());
                            rd
                        },
                    },
                    dwg_dnssec_signer::rr::RecordRef {
                        rtype: types::T_NS,
                        ttl: 3600,
                        rdata: b"\x02ns\x07example\x03com\x00".to_vec(),
                    },
                ],
            },
        )
        .unwrap();

    zone.begin_write().unwrap();
    sync_apex_dnssec(&mut zone, now, &ApexDnssecPolicy::default()).unwrap();
    zone.commit_write().unwrap();
    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    assert!(
        apex.records
            .iter()
            .any(|r| r.rtype == types::T_DNSKEY && r.ttl == 3600),
        "default DNSKEY TTL"
    );

    let short = ApexDnssecPolicy {
        dnskey_ttl: 2,
        ..ApexDnssecPolicy::default()
    };
    zone.begin_write().unwrap();
    let diff = sync_apex_dnssec(&mut zone, now, &short).unwrap();
    zone.commit_write().unwrap();
    assert!(
        !diff.is_empty(),
        "DNSKEY TTL change must produce a published diff"
    );
    let apex = zone.store.get_data(&apex_key).unwrap().unwrap();
    assert!(
        apex.records
            .iter()
            .filter(|r| r.rtype == types::T_DNSKEY)
            .all(|r| r.ttl == 2),
        "DNSKEY TTL must follow the new policy"
    );
}
