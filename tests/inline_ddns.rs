//! RFC 2136 UPDATE in and DDNS out.
//!
//! DDNS is operationally UNRECOMMENDED versus AXFR/IXFR; these tests still
//! gate the path for Track B.

use dwg_dnssec_signer::inline::client::soa_serial_from_rdata;
use dwg_dnssec_signer::inline::dnsmsg::{
    parse_message, ParsedRr, CLASS_IN, OPCODE_UPDATE, QTYPE_SOA, RCODE_NOERROR, RCODE_NXRRSET,
    RCODE_REFUSED, RCODE_YXRRSET,
};
use dwg_dnssec_signer::rr::types::{T_A, T_NSEC, T_RRSIG, T_SOA};
use dwg_dnssec_signer::test_support::inline_common::*;
use std::fs;

fn axfr_has_a(
    addr: &str,
    zone: &str,
    owner: &str,
    ip: [u8; 4],
    tsig: Option<&dwg_dnssec_signer::inline::tsig::TsigKey>,
) -> bool {
    axfr_pull(addr, zone, tsig)
        .iter()
        .any(|r| r.owner == owner && r.rtype == T_A && r.rdata == ip)
}

#[test]
fn ddns_out_records_signed_update() {
    let peer = MockUpdatePeer::start();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .ddns_peer(&peer.addr)
        .start();
    update_add_a(
        &d.addr,
        "example.com.",
        "out.example.com.",
        [198, 51, 100, 40],
        None,
    );
    assert_zone_valid(&d.addr, "example.com.", None);

    wait_until(5, || !peer.updates().is_empty());
    let rec = peer.updates();
    assert_eq!(rec.len(), 1, "expected one DDNS UPDATE, got {}", rec.len());
    let u = &rec[0];
    assert_eq!(u.opcode, OPCODE_UPDATE);
    assert_eq!(u.zone, "example.com.");
    assert_eq!(u.prereq_count, 0);

    let added_a = u.updates.iter().any(|rr| {
        rr.owner == "out.example.com."
            && rr.rtype == T_A
            && rr.class == CLASS_IN
            && rr.rdata == [198, 51, 100, 40]
    });
    assert!(added_a, "DDNS UPDATE missing A add: {:?}", u.updates);

    let soa = u
        .updates
        .iter()
        .rev()
        .find(|rr| rr.rtype == T_SOA && rr.class == CLASS_IN)
        .expect("DDNS UPDATE missing SOA replace");
    assert_eq!(soa_serial_from_rdata(&soa.rdata).unwrap(), 2);

    assert!(
        u.updates.iter().any(|rr| rr.rtype == T_RRSIG),
        "DDNS UPDATE missing RRSIG churn"
    );
    assert!(
        u.updates.iter().any(|rr| rr.rtype == T_NSEC),
        "DDNS UPDATE missing NSEC churn"
    );
}

#[test]
fn ddns_out_tsig_signed_push() {
    let key = test_tsig_key();
    let peer = MockUpdatePeer::start_with_tsig(key.clone());
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .with_egress_tsig()
        .ddns_peer(&peer.addr)
        .start();
    // with_egress_tsig also installs a listen TSIG key, which makes listen
    // TSIG required on the CLI serve path.
    update_add_a(
        &d.addr,
        "example.com.",
        "tsig-out.example.com.",
        [198, 51, 100, 41],
        Some(&key),
    );
    wait_until(5, || !peer.updates().is_empty());
    let rec = &peer.updates()[0];
    assert!(
        rec.updates
            .iter()
            .any(|rr| rr.owner == "tsig-out.example.com." && rr.rtype == T_A),
        "TSIG DDNS UPDATE missing A add"
    );
}

#[test]
fn ddns_out_unreachable_peer_does_not_break_update() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .ddns_peer("127.0.0.1:1")
        .start();
    update_add_a(
        &d.addr,
        "example.com.",
        "ok.example.com.",
        [198, 51, 100, 8],
        None,
    );
    let (_, s) = query_soa(&d.addr, "example.com.", None);
    assert_eq!(s, 2);
    assert_zone_valid(&d.addr, "example.com.", None);
}

#[test]
fn ddns_in_prereq_yxrrset_and_value() {
    let d = DaemonBuilder::new().zone("example.com.").start();
    update_add_a(
        &d.addr,
        "example.com.",
        "pre.example.com.",
        [198, 51, 100, 50],
        None,
    );

    let yxrrset = update_with_prereq_rcode(
        &d.addr,
        "example.com.",
        &[ParsedRr {
            owner: "pre.example.com.".into(),
            rtype: T_A,
            class: CLASS_NONE,
            ttl: 0,
            rdata: Vec::new(),
        }],
        &[update_add_rr(
            "pre.example.com.",
            T_A,
            300,
            vec![198, 51, 100, 51],
        )],
        None,
    );
    assert_eq!(yxrrset, RCODE_YXRRSET);

    let value_miss = update_with_prereq_rcode(
        &d.addr,
        "example.com.",
        &[ParsedRr {
            owner: "pre.example.com.".into(),
            rtype: T_A,
            class: CLASS_IN,
            ttl: 300,
            rdata: vec![198, 51, 100, 99],
        }],
        &[update_add_rr(
            "other.example.com.",
            T_A,
            300,
            vec![198, 51, 100, 52],
        )],
        None,
    );
    assert_eq!(value_miss, RCODE_NXRRSET);

    let value_ok = update_with_prereq_rcode(
        &d.addr,
        "example.com.",
        &[ParsedRr {
            owner: "pre.example.com.".into(),
            rtype: T_A,
            class: CLASS_IN,
            ttl: 300,
            rdata: vec![198, 51, 100, 50],
        }],
        &[update_add_rr(
            "okpre.example.com.",
            T_A,
            300,
            vec![198, 51, 100, 53],
        )],
        None,
    );
    assert_eq!(value_ok, RCODE_NOERROR);
    assert!(axfr_has_a(
        &d.addr,
        "example.com.",
        "okpre.example.com.",
        [198, 51, 100, 53],
        None
    ));
}

#[test]
fn ddns_in_class_none_and_delete_name() {
    let d = DaemonBuilder::new().zone("example.com.").start();
    update_add_a(
        &d.addr,
        "example.com.",
        "multi.example.com.",
        [198, 51, 100, 60],
        None,
    );
    // Second A at the same owner.
    let r = update_add_a_rcode(
        &d.addr,
        "example.com.",
        "multi.example.com.",
        [198, 51, 100, 61],
        None,
    );
    assert_eq!(r, RCODE_NOERROR);

    update_delete_rr(
        &d.addr,
        "example.com.",
        "multi.example.com.",
        T_A,
        vec![198, 51, 100, 60],
        None,
    );
    assert!(!axfr_has_a(
        &d.addr,
        "example.com.",
        "multi.example.com.",
        [198, 51, 100, 60],
        None
    ));
    assert!(axfr_has_a(
        &d.addr,
        "example.com.",
        "multi.example.com.",
        [198, 51, 100, 61],
        None
    ));

    update_delete_name(&d.addr, "example.com.", "multi.example.com.", None);
    let rrs = axfr_pull(&d.addr, "example.com.", None);
    assert!(
        !rrs.iter().any(|rr| rr.owner == "multi.example.com."),
        "delete-name left records at multi.example.com."
    );
    assert_zone_valid(&d.addr, "example.com.", None);
}

#[test]
fn ddns_in_acl_refuses_update() {
    let dir = tempfile::TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let zone = dir.path().join("example.com.zone");
    write_zone_file(&zone, "example.com.", 1);
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
log_level = "error"
log_format = "text"
metrics_listen = ""
[[zones]]
name = "example.com."
key_dir = "{}"
bootstrap = "{}"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
allow_update = ["192.0.2.1"]
"#,
            keys.display(),
            zone.display()
        ),
    )
    .unwrap();
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    let rcode = update_add_a_rcode(
        &d.addr,
        "example.com.",
        "deny.example.com.",
        [198, 51, 100, 70],
        None,
    );
    assert_eq!(rcode, RCODE_REFUSED);
}

#[test]
fn ddns_in_tsig_required_update() {
    let key = test_tsig_key();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .tsig_required()
        .start();

    let unsigned = update_add_a_rcode(
        &d.addr,
        "example.com.",
        "nope.example.com.",
        [198, 51, 100, 71],
        None,
    );
    assert_eq!(unsigned, RCODE_REFUSED);

    update_add_a(
        &d.addr,
        "example.com.",
        "signed.example.com.",
        [198, 51, 100, 72],
        Some(&key),
    );
    assert!(axfr_has_a(
        &d.addr,
        "example.com.",
        "signed.example.com.",
        [198, 51, 100, 72],
        Some(&key)
    ));
    assert_zone_valid(&d.addr, "example.com.", Some(&key));
}

#[test]
fn ddns_in_sig0_acl() {
    let dir = tempfile::TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let sig0_dir = dir.path().join("sig0");
    fs::create_dir_all(&sig0_dir).unwrap();
    let priv_path = dwg_dnssec_signer::crypto::keygen::generate_key(
        "update.example.",
        dwg_dnssec_signer::crypto::algorithm::Algorithm::Ed25519,
        false,
        0,
        &sig0_dir,
    )
    .unwrap();
    let key = dwg_dnssec_signer::inline::sig0::load_sig0_key(&priv_path, Some("update.example."))
        .unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone_file(&zone, "example.com.", 1);
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
log_level = "error"
log_format = "text"
metrics_listen = ""
[[sig0.keys]]
name = "update.example."
key_file = "{}"
[[zones]]
name = "example.com."
key_dir = "{}"
bootstrap = "{}"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
allow_update = ["127.0.0.1", "::1"]
allow_update_sig0 = ["update.example."]
"#,
            priv_path.display(),
            keys.display(),
            zone.display()
        ),
    )
    .unwrap();
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    let unsigned = update_add_a_rcode(
        &d.addr,
        "example.com.",
        "nope.example.com.",
        [198, 51, 100, 73],
        None,
    );
    assert_eq!(unsigned, RCODE_REFUSED);

    let msg = {
        use dwg_dnssec_signer::inline::dnsmsg::{encode_name, OPCODE_UPDATE, QTYPE_SOA};
        let mut update = Vec::new();
        update.extend_from_slice(&3u16.to_be_bytes());
        let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
        update.extend_from_slice(&flags.to_be_bytes());
        update.extend_from_slice(&1u16.to_be_bytes());
        update.extend_from_slice(&0u16.to_be_bytes());
        update.extend_from_slice(&1u16.to_be_bytes());
        update.extend_from_slice(&0u16.to_be_bytes());
        update.extend(encode_name("example.com.").unwrap());
        update.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        update.extend_from_slice(&CLASS_IN.to_be_bytes());
        update.extend(dwg_dnssec_signer::name::wire::to_wire_name("sig0.example.com.").unwrap());
        update.extend_from_slice(&T_A.to_be_bytes());
        update.extend_from_slice(&CLASS_IN.to_be_bytes());
        update.extend_from_slice(&300u32.to_be_bytes());
        update.extend_from_slice(&4u16.to_be_bytes());
        update.extend_from_slice(&[198, 51, 100, 74]);
        dwg_dnssec_signer::inline::sig0::sign_request(update, &key).unwrap()
    };
    let resp = tcp_exchange(&d.addr, &msg);
    let p = parse_message(&resp).unwrap();
    assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
    assert!(axfr_has_a(
        &d.addr,
        "example.com.",
        "sig0.example.com.",
        [198, 51, 100, 74],
        None
    ));
}

#[test]
fn mock_update_peer_parses_opcode() {
    let peer = MockUpdatePeer::start();
    // Directly speak UPDATE to the mock to lock opcode/count parsing.
    let mut msg = Vec::new();
    msg.extend_from_slice(&9u16.to_be_bytes());
    let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend(dwg_dnssec_signer::inline::dnsmsg::encode_name("example.com.").unwrap());
    msg.extend_from_slice(&QTYPE_SOA.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    msg.extend(dwg_dnssec_signer::name::wire::to_wire_name("x.example.com.").unwrap());
    msg.extend_from_slice(&T_A.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    msg.extend_from_slice(&300u32.to_be_bytes());
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&[192, 0, 2, 9]);
    let resp = tcp_exchange(&peer.addr, &msg);
    let p = parse_message(&resp).unwrap();
    assert_eq!(p.opcode, OPCODE_UPDATE);
    assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
    wait_until(2, || !peer.updates().is_empty());
    assert_eq!(peer.updates()[0].updates[0].owner, "x.example.com.");
}
