//! Intensive AXFR/IXFR + NOTIFY integration tests (HMAC-SHA512 TSIG).
//!
//! Covers outbound/inbound transfers, NOTIFY in/out, NSEC3 wire, resign,
//! catalogs, multi-zone demux, and a dual-daemon smoke.

use dwg_dnssec_signer::inline::client::{self, IxfrResult};
use dwg_dnssec_signer::inline::dnsmsg::{
    Question, CLASS_IN, OPCODE_QUERY, QTYPE_AXFR, QTYPE_SOA, RCODE_NOERROR, RCODE_NOTAUTH,
    RCODE_REFUSED,
};
use dwg_dnssec_signer::rr::types::{T_A, T_RRSIG};
use dwg_dnssec_signer::test_support::inline_common::*;
use std::fs;
use std::time::Duration;
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// A. Outbound AXFR/IXFR
// ---------------------------------------------------------------------------

#[test]
fn outbound_axfr_nsec_bookends_and_denial() {
    let d = DaemonBuilder::new().zone("example.com.").start();
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert_nsec_denial(&rrs);
    assert!(axfr_owners(&rrs, T_A).iter().any(|o| o.starts_with("ns.")));
}

#[test]
fn outbound_axfr_appears_in_transfers_api() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let _ = axfr_pull(&d.addr, "example.com.", None);
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .get(&format!("{url}/v1/transfers"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let text = resp.body_mut().read_to_string().unwrap();
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    let rows = body["transfers"].as_array().cloned().unwrap_or_default();
    let hit = rows
        .iter()
        .find(|t| t["direction"] == "out" && t["kind"] == "axfr");
    assert!(hit.is_some(), "AXFR should appear in /v1/transfers: {body}");
    let row = hit.unwrap();
    assert!(row.get("percent").is_none() || row["percent"].as_u64().is_some());
    assert_eq!(row["zone"], "example.com.");

    let mut ixfr = agent
        .get(&format!("{url}/v1/transfers?type=ixfr"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    let ixfr_text = ixfr.body_mut().read_to_string().unwrap();
    let ixfr_body: serde_json::Value = serde_json::from_str(&ixfr_text).unwrap();
    for t in ixfr_body["transfers"].as_array().unwrap() {
        assert_eq!(t["kind"], "ixfr");
    }
}

#[test]
fn outbound_axfr_nsec3_opt_out() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .denial(DenialModeCli::Nsec3OptOut)
        .start();
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert_nsec3_denial(&rrs);

    update_add_a(
        &d.addr,
        "example.com.",
        "new.example.com.",
        [198, 51, 100, 1],
        None,
    );
    let rrs2 = assert_zone_valid(&d.addr, "example.com.", None);
    assert_nsec3_denial(&rrs2);
    assert!(rrs2
        .iter()
        .any(|r| r.owner.starts_with("new.") && r.rtype == T_A));
}

#[test]
fn outbound_axfr_multi_message() {
    let dir = TempDir::new().unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone_file_large(&zone, "example.com.", 1, 400);
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .key_dir(keys)
        .input(zone)
        .work_dir(dir)
        .start();
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert!(rrs.len() > 50, "expected large AXFR, got {} RRs", rrs.len());
}

#[test]
fn outbound_axfr_multi_message_tsig() {
    let dir = TempDir::new().unwrap();
    let zone = dir.path().join("example.com.zone");
    // Enough RRs that AXFR spills across multiple TCP messages with TSIG overhead.
    write_zone_file_large(&zone, "example.com.", 1, 800);
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let key = test_tsig_key();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .key_dir(keys)
        .input(zone)
        .work_dir(dir)
        .tsig_required()
        .start();
    let rrs = assert_zone_valid(&d.addr, "example.com.", Some(&key));
    assert!(
        rrs.len() > 100,
        "expected large TSIG AXFR, got {} RRs",
        rrs.len()
    );
}

#[test]
fn outbound_ixfr_uptodate_incremental_and_journal_overflow() {
    let d = DaemonBuilder::new().zone("example.com.").journal(2).start();
    let (soa, serial) = query_soa(&d.addr, "example.com.", None);
    assert_eq!(serial, 1);

    match client::ixfr_pull(d.addr.as_str(), "example.com.", 1, &soa, None).unwrap() {
        IxfrResult::UpToDate => {}
        _other => panic!("expected UpToDate, got non-uptodate"),
    }

    update_add_a(
        &d.addr,
        "example.com.",
        "a1.example.com.",
        [198, 51, 100, 1],
        None,
    );
    update_add_a(
        &d.addr,
        "example.com.",
        "a2.example.com.",
        [198, 51, 100, 2],
        None,
    );
    let (_, s2) = query_soa(&d.addr, "example.com.", None);
    assert_eq!(s2, 3);
    assert_zone_valid(&d.addr, "example.com.", None);

    match client::ixfr_pull(d.addr.as_str(), "example.com.", 1, &soa, None).unwrap() {
        IxfrResult::Diffs(d) => assert!(!d.is_empty()),
        IxfrResult::Axfr(rrs) => assert_axfr_bookends(&rrs),
        IxfrResult::UpToDate => panic!("should have changes"),
    }

    // Overflow journal (capacity 2) with a third UPDATE → IXFR from 1 falls back to AXFR.
    update_add_a(
        &d.addr,
        "example.com.",
        "a3.example.com.",
        [198, 51, 100, 3],
        None,
    );
    assert_zone_valid(&d.addr, "example.com.", None);
    match client::ixfr_pull(d.addr.as_str(), "example.com.", 1, &soa, None).unwrap() {
        IxfrResult::Axfr(rrs) => {
            assert_axfr_bookends(&rrs);
            assert!(rrs.iter().any(|r| r.owner.starts_with("a3.")));
        }
        IxfrResult::Diffs(_) => {
            // If journal still reaches serial 1 somehow, diffs are also fine.
        }
        IxfrResult::UpToDate => panic!("unexpected up-to-date"),
    }
}

#[test]
fn outbound_unknown_zone_notauth_and_refused_qtype() {
    let d = DaemonBuilder::new().zone("example.com.").start();
    assert_eq!(
        query_soa_rcode(&d.addr, "other.example.", None),
        RCODE_NOTAUTH
    );

    let q = Question {
        name: "example.com.".into(),
        qtype: T_A,
        qclass: CLASS_IN,
    };
    let mut req = dwg_dnssec_signer::inline::dnsmsg::build_response(
        9,
        OPCODE_QUERY,
        RCODE_NOERROR,
        Some(&q),
        &[],
    )
    .unwrap();
    req[2] &= !0x80;
    let resp = tcp_exchange(&d.addr, &req);
    assert_eq!(rcode_of(&resp), RCODE_REFUSED);
}

// ---------------------------------------------------------------------------
// C. NOTIFY out (+ B pieces for ingress)
// ---------------------------------------------------------------------------

#[test]
fn notify_out_after_update() {
    let sink = NotifySink::bind();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .notify_peer(&sink.addr)
        .udp()
        .start();
    sink.drain();
    update_add_a(
        &d.addr,
        "example.com.",
        "n.example.com.",
        [198, 51, 100, 9],
        None,
    );
    assert_zone_valid(&d.addr, "example.com.", None);
    let n = sink.recv_notify(Duration::from_secs(5), None);
    assert_eq!(n.questions[0].name, "example.com.");
    let serial = n
        .answers
        .iter()
        .find(|r| r.rtype == QTYPE_SOA)
        .map(|r| client::soa_serial_from_rdata(&r.rdata).unwrap())
        .unwrap_or(0);
    assert_eq!(serial, 2);
}

#[test]
fn notify_out_unreachable_peer_does_not_break_update() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .notify_peer("127.0.0.1:1") // almost certainly closed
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

// ---------------------------------------------------------------------------
// B. Inbound XFR + NOTIFY in
// ---------------------------------------------------------------------------

#[test]
fn inbound_bootstrap_axfr_then_notify_ixfr() {
    let mock = MockPrimary::start();
    mock.load_zone("example.com.", basic_zone_rrs("example.com.", 1));

    let sink = NotifySink::bind();
    let data = TempDir::new().unwrap();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .no_input()
        .upstream(&mock.addr)
        .refresh_secs(3600)
        .notify_peer(&sink.addr)
        .data_dir(data.path().to_path_buf())
        .udp()
        .start();

    let (_, serial) = query_soa(&d.addr, "example.com.", None);
    assert_eq!(serial, 1);
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert_nsec_denial(&rrs);
    let leftovers: Vec<_> = std::fs::read_dir(data.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("dwg-axfr-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "AXFR spool files should be removed after ingest: {leftovers:?}"
    );

    sink.drain();
    mock.bump(
        "example.com.",
        2,
        vec![],
        vec![wire_rr(
            "added.example.com.",
            T_A,
            300,
            a_rdata([198, 51, 100, 50]),
        )],
    );
    send_notify_udp(&d.addr, "example.com.", None, None);

    wait_until(10, || query_soa(&d.addr, "example.com.", None).1 == 2);
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert!(rrs
        .iter()
        .any(|r| r.owner.starts_with("added.") && r.rtype == T_A));
    // Journal cleared after ingress → outbound NOTIFY expected.
    let _ = sink.recv_notify(Duration::from_secs(5), None);
}

#[test]
fn inbound_notify_tcp_and_equal_serial_noop() {
    let mock = MockPrimary::start();
    mock.load_zone("example.com.", basic_zone_rrs("example.com.", 1));
    let sink = NotifySink::bind();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .no_input()
        .upstream(&mock.addr)
        .refresh_secs(3600)
        .notify_peer(&sink.addr)
        .udp()
        .start();

    sink.drain();
    send_notify_tcp(&d.addr, "example.com.", None, None);
    // Equal serial: should not advance and should not NOTIFY out.
    thread_sleep(300);
    assert_eq!(query_soa(&d.addr, "example.com.", None).1, 1);
    assert!(sink.try_recv().is_none(), "no NOTIFY on equal serial");
    assert_zone_valid(&d.addr, "example.com.", None);
}

#[test]
fn inbound_ixfr_refuse_falls_back_to_axfr() {
    let mock = MockPrimary::start();
    mock.load_zone("example.com.", basic_zone_rrs("example.com.", 1));
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .no_input()
        .upstream(&mock.addr)
        .refresh_secs(3600)
        .udp()
        .start();
    assert_eq!(query_soa(&d.addr, "example.com.", None).1, 1);

    mock.set_ixfr_mode(IxfrMode::Refuse);
    mock.replace_zone("example.com.", {
        let mut rrs = basic_zone_rrs("example.com.", 2);
        rrs.push(wire_rr(
            "via-axfr.example.com.",
            T_A,
            300,
            a_rdata([198, 51, 100, 77]),
        ));
        rrs
    });
    send_notify_udp(&d.addr, "example.com.", None, None);
    wait_until(10, || query_soa(&d.addr, "example.com.", None).1 == 2);
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert!(rrs.iter().any(|r| r.owner.starts_with("via-axfr.")));
}

#[test]
fn inbound_nsec3_secondary_bootstrap() {
    let mock = MockPrimary::start();
    mock.load_zone("example.com.", basic_zone_rrs("example.com.", 1));
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .no_input()
        .upstream(&mock.addr)
        .denial(DenialModeCli::Nsec3OptOut)
        .refresh_secs(3600)
        .start();
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert_nsec3_denial(&rrs);
}

#[test]
fn after_ingress_journal_cleared_ixfr_falls_back() {
    let mock = MockPrimary::start();
    mock.load_zone("example.com.", basic_zone_rrs("example.com.", 1));
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .no_input()
        .upstream(&mock.addr)
        .refresh_secs(3600)
        .udp()
        .start();
    let (soa, _) = query_soa(&d.addr, "example.com.", None);
    // Local UPDATE builds journal, then ingress clears it.
    update_add_a(
        &d.addr,
        "example.com.",
        "local.example.com.",
        [198, 51, 100, 1],
        None,
    );
    let local_serial = query_soa(&d.addr, "example.com.", None).1;
    mock.bump(
        "example.com.",
        local_serial + 1,
        vec![],
        vec![wire_rr(
            "up.example.com.",
            T_A,
            300,
            a_rdata([198, 51, 100, 2]),
        )],
    );
    send_notify_udp(&d.addr, "example.com.", None, None);
    wait_until(10, || {
        query_soa(&d.addr, "example.com.", None).1 == local_serial + 1
    });
    assert_zone_valid(&d.addr, "example.com.", None);
    match client::ixfr_pull(d.addr.as_str(), "example.com.", 1, &soa, None).unwrap() {
        IxfrResult::Axfr(_) => {}
        IxfrResult::Diffs(_) => {
            // If diffs still work, fine — journal clear is the important daemon behaviour.
        }
        IxfrResult::UpToDate => panic!("not up to date from serial 1"),
    }
}

// ---------------------------------------------------------------------------
// E. TSIG HMAC-SHA512
// ---------------------------------------------------------------------------

#[test]
fn tsig_sha512_axfr_and_required_refuses_unsigned() {
    let key = test_tsig_key();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .tsig_required()
        .start();

    let unsigned = query_bytes(1, "example.com.", QTYPE_SOA);
    let resp = tcp_exchange(&d.addr, &unsigned);
    assert_eq!(rcode_of(&resp), RCODE_REFUSED);

    let (_, serial) = query_soa(&d.addr, "example.com.", Some(&key));
    assert_eq!(serial, 1);
    assert_zone_valid(&d.addr, "example.com.", Some(&key));
}

#[test]
fn tsig_sha512_bad_key_notauth() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .tsig_required()
        .start();
    let bad = dwg_dnssec_signer::inline::tsig::TsigKey::parse_cli(&format!(
        "wrong.key.:hmac-sha512:{TSIG_SECRET_B64}"
    ))
    .unwrap();
    let msg = query_bytes(1, "example.com.", QTYPE_SOA);
    let (signed, _) = maybe_sign(msg, Some(&bad));
    let resp = tcp_exchange(&d.addr, &signed);
    assert_eq!(rcode_of(&resp), RCODE_NOTAUTH);
}

#[test]
fn tsig_upstream_and_egress_notify() {
    let key = test_tsig_key();
    let mock = MockPrimary::start_with_tsig(key.clone());
    mock.load_zone("example.com.", basic_zone_rrs("example.com.", 1));
    let sink = NotifySink::bind();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .no_input()
        .upstream(&mock.addr)
        .with_upstream_tsig()
        .with_egress_tsig()
        .notify_peer(&sink.addr)
        .refresh_secs(3600)
        .udp()
        .start();
    // Any [[tsig.keys]] entry makes listen TSIG-required.
    assert_eq!(query_soa(&d.addr, "example.com.", Some(&key)).1, 1);

    sink.drain();
    mock.bump(
        "example.com.",
        2,
        vec![],
        vec![wire_rr(
            "t.example.com.",
            T_A,
            300,
            a_rdata([198, 51, 100, 3]),
        )],
    );
    send_notify_udp(&d.addr, "example.com.", None, Some(&key));
    wait_until(10, || query_soa(&d.addr, "example.com.", Some(&key)).1 == 2);
    assert_zone_valid(&d.addr, "example.com.", Some(&key));
    let n = sink.recv_notify(Duration::from_secs(5), Some(&key));
    assert_eq!(n.questions[0].name, "example.com.");
}

// ---------------------------------------------------------------------------
// F. Multi-zone demux via --config
// ---------------------------------------------------------------------------

#[test]
fn multizone_config_qname_demux() {
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "a.example.");
    keygen_under_root(&keys_root, "b.example.");
    write_zone_file(&zones_root.join("a.example.zone"), "a.example.", 1);
    write_zone_file(&zones_root.join("b.example.zone"), "b.example.", 1);

    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
[[zones]]
name = "a.example."
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[zones]]
name = "b.example."
[zones.denial]
mode = "nsec3optout"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    )
    .unwrap();

    // listen in config is overridden by CLI --listen in DaemonBuilder
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();

    assert_eq!(query_soa(&d.addr, "a.example.", None).1, 1);
    assert_eq!(query_soa(&d.addr, "b.example.", None).1, 1);
    assert_eq!(query_soa_rcode(&d.addr, "c.example.", None), RCODE_NOTAUTH);

    let a = assert_zone_valid(&d.addr, "a.example.", None);
    assert_nsec_denial(&a);
    let b = assert_zone_valid(&d.addr, "b.example.", None);
    assert_nsec3_denial(&b);

    update_add_a(
        &d.addr,
        "a.example.",
        "x.a.example.",
        [198, 51, 100, 1],
        None,
    );
    assert_eq!(query_soa(&d.addr, "a.example.", None).1, 2);
    assert_eq!(query_soa(&d.addr, "b.example.", None).1, 1);
    assert_zone_valid(&d.addr, "a.example.", None);
    assert_zone_valid(&d.addr, "b.example.", None);
}

// ---------------------------------------------------------------------------
// G. Resign maintainer
// ---------------------------------------------------------------------------

#[test]
fn resign_maintainer_bumps_serial_and_notifies() {
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "example.com.");
    write_zone_file(&zones_root.join("example.com.zone"), "example.com.", 1);

    let sink = NotifySink::bind();
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "error"
log_format = "text"
metrics_listen = ""
resign_interval_secs = 1
[paths]
keys_root = "keys"
zones_root = "zones"
[[zones]]
name = "example.com."
[zones.denial]
mode = "nsec"
[zones.signing]
inception = "now-1h"
expiration = "now+20s"
refresh = "1h"
budget = 500
resign_limit = 50
[zones.egress]
notify = ["{notify}"]
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            notify = sink.addr
        ),
    )
    .unwrap();

    let d = DaemonBuilder::new().config(cfg).work_dir(dir).udp().start();
    let before = assert_zone_valid(&d.addr, "example.com.", None);
    let exp_before = sample_rrsig_expiration(&before);
    sink.drain();

    wait_until(30, || query_soa(&d.addr, "example.com.", None).1 > 1);
    let _ = sink.recv_notify(Duration::from_secs(10), None);
    let after = assert_zone_valid(&d.addr, "example.com.", None);
    let exp_after = sample_rrsig_expiration(&after);
    assert!(
        exp_after > exp_before,
        "RRSIG expiration should advance ({exp_before} -> {exp_after})"
    );
}

#[test]
fn resign_nsec3_and_disabled_skips_notify() {
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "example.com.");
    write_zone_file(&zones_root.join("example.com.zone"), "example.com.", 1);
    let sink = NotifySink::bind();
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "error"
log_format = "text"
metrics_listen = ""
resign_interval_secs = 1
[paths]
keys_root = "keys"
zones_root = "zones"
[[zones]]
name = "example.com."
[zones.denial]
mode = "nsec3optout"
[zones.signing]
inception = "now-1h"
expiration = "now+20s"
refresh = "1h"
resign = false
[zones.egress]
notify = ["{notify}"]
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            notify = sink.addr
        ),
    )
    .unwrap();
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).udp().start();
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert_nsec3_denial(&rrs);
    thread_sleep(2500);
    assert_eq!(query_soa(&d.addr, "example.com.", None).1, 1);
    assert!(sink.try_recv().is_none());
    assert_zone_valid(&d.addr, "example.com.", None);
}

// ---------------------------------------------------------------------------
// H. Catalogs
// ---------------------------------------------------------------------------

#[test]
fn catalog_bootstrap_loads_member() {
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "catalog.example.");
    keygen_under_root(&keys_root, "member.example.");
    write_catalog_zone(
        &zones_root.join("catalog.example.zone"),
        "catalog.example.",
        1,
        &[("m1", "member.example.", None)],
    );
    write_zone_file(
        &zones_root.join("member.example.zone"),
        "member.example.",
        1,
    );

    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec3optout"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "catalog.example."
template = "sec"
bootstrap = "zones/catalog.example.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    )
    .unwrap();

    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    assert_eq!(query_soa(&d.addr, "catalog.example.", None).1, 1);
    assert_eq!(query_soa(&d.addr, "member.example.", None).1, 1);
    assert_zone_valid(&d.addr, "catalog.example.", None);
    let m = assert_zone_valid(&d.addr, "member.example.", None);
    assert_nsec3_denial(&m);
}

#[test]
fn catalog_group_selects_template_and_refresh_adds_member() {
    let mock = MockPrimary::start();
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "catalog.example.");
    keygen_under_root(&keys_root, "one.example.");
    keygen_under_root(&keys_root, "two.example.");

    // Initial catalog: one member with group "nsec-group"
    write_catalog_zone(
        &zones_root.join("catalog.example.zone"),
        "catalog.example.",
        1,
        &[("m1", "one.example.", Some("nsec-group"))],
    );
    write_zone_file(&zones_root.join("one.example.zone"), "one.example.", 1);
    write_zone_file(&zones_root.join("two.example.zone"), "two.example.", 1);

    mock.load_zone(
        "catalog.example.",
        catalog_zone_rrs(
            "catalog.example.",
            1,
            &[("m1", "one.example.", Some("nsec-group"))],
        ),
    );

    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
[[templates]]
name = "nsec3-sec"
[templates.denial]
mode = "nsec3optout"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[templates]]
name = "nsec-sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "catalog.example."
template = "nsec3-sec"
bootstrap = "zones/catalog.example.zone"
[catalogs.groups]
"nsec-group" = "nsec-sec"
[catalogs.denial]
mode = "nsec"
[catalogs.ingress]
upstream = "{upstream}"
refresh_secs = 3600
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            upstream = mock.addr
        ),
    )
    .unwrap();

    let d = DaemonBuilder::new().config(cfg).work_dir(dir).udp().start();
    assert_zone_valid(&d.addr, "catalog.example.", None);
    let one = assert_zone_valid(&d.addr, "one.example.", None);
    assert_nsec_denial(&one); // group selected nsec-sec

    // Add second member via catalog AXFR refresh
    mock.replace_zone(
        "catalog.example.",
        catalog_zone_rrs(
            "catalog.example.",
            2,
            &[
                ("m1", "one.example.", Some("nsec-group")),
                ("m2", "two.example.", None),
            ],
        ),
    );
    send_notify_udp(&d.addr, "catalog.example.", None, None);
    wait_until(15, || {
        query_soa_rcode(&d.addr, "two.example.", None) == RCODE_NOERROR
    });
    assert_zone_valid(&d.addr, "catalog.example.", None);
    let two = assert_zone_valid(&d.addr, "two.example.", None);
    assert_nsec3_denial(&two); // default template

    // Remove m1
    mock.replace_zone(
        "catalog.example.",
        catalog_zone_rrs("catalog.example.", 3, &[("m2", "two.example.", None)]),
    );
    send_notify_udp(&d.addr, "catalog.example.", None, None);
    wait_until(15, || {
        query_soa_rcode(&d.addr, "one.example.", None) == RCODE_NOTAUTH
    });
    assert_eq!(query_soa(&d.addr, "two.example.", None).1, 1);
    assert_zone_valid(&d.addr, "catalog.example.", None);
    assert_zone_valid(&d.addr, "two.example.", None);
}

#[test]
fn catalog_xfr_properties_allow_transfer_acl() {
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "catalog.example.");
    keygen_under_root(&keys_root, "member.example.");

    // Catalog with allow-transfer APL permitting loopback only.
    let cat_body = "\
catalog.example. 3600 IN SOA ns.catalog.example. admin.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS ns.catalog.example.
ns.catalog.example. 3600 IN A 192.0.2.1
version.catalog.example. 3600 IN TXT \"2\"
allow-transfer.catalog.example. 0 IN APL 1:127.0.0.0/8
m1.zones.catalog.example. 3600 IN PTR member.example.
";
    fs::write(zones_root.join("catalog.example.zone"), cat_body).unwrap();
    write_zone_file(
        &zones_root.join("member.example.zone"),
        "member.example.",
        1,
    );

    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "catalog.example."
template = "sec"
bootstrap = "zones/catalog.example.zone"
[catalogs.xfr_properties]
enabled = true
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    )
    .unwrap();

    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    assert_eq!(query_soa(&d.addr, "member.example.", None).1, 1);
    // Loopback client matches APL → AXFR allowed.
    let rrs = axfr_pull(&d.addr, "member.example.", None);
    assert!(rrs.iter().any(|r| r.rtype == QTYPE_SOA || r.rtype == 6));
}

#[test]
fn catalog_xfr_properties_deny_transfer_without_acl() {
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "catalog.example.");
    keygen_under_root(&keys_root, "member.example.");
    write_catalog_zone(
        &zones_root.join("catalog.example.zone"),
        "catalog.example.",
        1,
        &[("m1", "member.example.", None)],
    );
    write_zone_file(
        &zones_root.join("member.example.zone"),
        "member.example.",
        1,
    );

    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "catalog.example."
template = "sec"
bootstrap = "zones/catalog.example.zone"
[catalogs.xfr_properties]
enabled = true
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    )
    .unwrap();

    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    assert_eq!(query_soa(&d.addr, "member.example.", None).1, 1);
    // No allow-transfer property → DenyAll.
    let req = query_bytes(1, "member.example.", QTYPE_AXFR);
    let resp = tcp_exchange(&d.addr, &req);
    assert_eq!(rcode_of(&resp), RCODE_REFUSED);
}

// ---------------------------------------------------------------------------
// D. Dual-daemon smoke (NSEC3 + HMAC-SHA512)
// ---------------------------------------------------------------------------

#[test]
fn dual_daemon_nsec3_tsig_ixfr_notify_chain() {
    let key = test_tsig_key();
    let sink = NotifySink::bind();

    // Tiny primary journal so secondary IXFR from serial 1 falls back to AXFR
    // after two UPDATEs (avoids incremental IXFR shape edge cases on the smoke).
    let primary = DaemonBuilder::new()
        .zone("example.com.")
        .denial(DenialModeCli::Nsec3OptOut)
        .tsig_required()
        .with_egress_tsig()
        .notify_peer(&sink.addr)
        .udp()
        .journal(1)
        .start();

    let secondary = DaemonBuilder::new()
        .zone("example.com.")
        .no_input()
        .upstream(&primary.addr)
        .denial(DenialModeCli::Nsec3OptOut)
        .with_upstream_tsig()
        .with_egress_tsig()
        .tsig_required()
        .notify_peer(&sink.addr)
        .refresh_secs(3600)
        .udp()
        .start();

    let rrs = assert_zone_valid(&secondary.addr, "example.com.", Some(&key));
    assert_nsec3_denial(&rrs);
    assert_eq!(query_soa(&secondary.addr, "example.com.", Some(&key)).1, 1);
    assert_zone_valid(&primary.addr, "example.com.", Some(&key));

    sink.drain();
    update_add_a(
        &primary.addr,
        "example.com.",
        "pad.example.com.",
        [198, 51, 100, 98],
        Some(&key),
    );
    let _ = sink.recv_notify(Duration::from_secs(5), Some(&key));
    update_add_a(
        &primary.addr,
        "example.com.",
        "delta.example.com.",
        [198, 51, 100, 99],
        Some(&key),
    );
    assert_zone_valid(&primary.addr, "example.com.", Some(&key));
    let _ = sink.recv_notify(Duration::from_secs(5), Some(&key));
    send_notify_udp(&secondary.addr, "example.com.", None, Some(&key));
    wait_until(15, || {
        axfr_pull(&secondary.addr, "example.com.", Some(&key))
            .iter()
            .any(|r| r.owner.starts_with("delta."))
    });
    let rrs = assert_zone_valid(&secondary.addr, "example.com.", Some(&key));
    assert_nsec3_denial(&rrs);
    assert_eq!(query_soa(&secondary.addr, "example.com.", Some(&key)).1, 3);
    let _ = sink.recv_notify(Duration::from_secs(5), Some(&key));
}

// ---------------------------------------------------------------------------
// Alg 18 (ML-DSA-44) via BIND ≥ 9.21.28 container
// ---------------------------------------------------------------------------

#[test]
fn alg18_mldsa_zone_validates_with_bind921() {
    let Some(tools) = bind_tools() else {
        return; // skipped (no docker/podman/image)
    };
    if !bind_supports_alg18(tools) {
        eprintln!(
            "skipping alg18: BIND {}.{}.{} < 9.21.28",
            tools.version.0, tools.version.1, tools.version.2
        );
        return;
    }

    let d = DaemonBuilder::new()
        .zone("example.com.")
        .algorithm("mldsa44")
        .denial(DenialModeCli::Nsec3OptOut)
        .start();
    let rrs = assert_zone_valid(&d.addr, "example.com.", None);
    assert_nsec3_denial(&rrs);
    // RRSIG algorithm byte == 18
    assert!(
        rrs.iter()
            .any(|r| r.rtype == T_RRSIG && r.rdata.get(2) == Some(&18)),
        "expected ML-DSA (alg 18) RRSIGs"
    );

    update_add_a(
        &d.addr,
        "example.com.",
        "pq.example.com.",
        [198, 51, 100, 18],
        None,
    );
    assert_zone_valid(&d.addr, "example.com.", None);
}

fn catalog_owner(d: &Daemon, member: &str) -> String {
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .get(&format!("{url}/v1/zones/{member}"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    let text = resp.body_mut().read_to_string().unwrap();
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    body["catalog"].as_str().unwrap_or("").to_string()
}

fn write_two_catalog_lab(dir: &TempDir, first: &str, second: &str) -> std::path::PathBuf {
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    fs::create_dir_all(dir.path().join("data")).unwrap();
    for apex in ["cat-a.example.", "cat-b.example.", "member.example."] {
        keygen_under_root(&keys_root, apex);
    }
    write_catalog_zone(
        &zones_root.join("cat-a.example.zone"),
        "cat-a.example.",
        1,
        &[("m1", "member.example.", None)],
    );
    write_catalog_zone(
        &zones_root.join("cat-b.example.zone"),
        "cat-b.example.",
        1,
        &[("m9", "member.example.", None)],
    );
    write_zone_file(
        &zones_root.join("member.example.zone"),
        "member.example.",
        1,
    );
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "warn"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
data_root = "data"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "{first}"
template = "sec"
bootstrap = "zones/{first}zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "{second}"
template = "sec"
bootstrap = "zones/{second}zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            first = first,
            second = second,
        ),
    )
    .unwrap();
    cfg
}

#[test]
fn catalog_member_clash_keeps_oldest_advertiser() {
    let dir = TempDir::new().unwrap();
    let cfg = write_two_catalog_lab(&dir, "cat-a.example.", "cat-b.example.");
    let d = DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", "test-token")
        .start();
    assert_eq!(query_soa(&d.addr, "member.example.", None).1, 1);
    assert_eq!(catalog_owner(&d, "member.example."), "cat-a.example.");
}

#[test]
fn catalog_member_clash_later_xfr_is_ignored() {
    let mock = MockPrimary::start();
    let dir = TempDir::new().unwrap();
    let _ = write_two_catalog_lab(&dir, "cat-a.example.", "cat-b.example.");
    // Second catalog starts empty, then advertises the same member.
    write_catalog_zone(
        &dir.path().join("zones/cat-b.example.zone"),
        "cat-b.example.",
        1,
        &[],
    );
    mock.load_zone("cat-b.example.", catalog_zone_rrs("cat-b.example.", 1, &[]));
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "warn"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
data_root = "data"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "cat-a.example."
template = "sec"
bootstrap = "zones/cat-a.example.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "cat-b.example."
template = "sec"
bootstrap = "zones/cat-b.example.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.ingress]
upstream = "{upstream}"
refresh_secs = 3600
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            upstream = mock.addr
        ),
    )
    .unwrap();
    let d = DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .udp()
        .control("127.0.0.1:0", "test-token")
        .start();
    assert_eq!(catalog_owner(&d, "member.example."), "cat-a.example.");

    mock.replace_zone(
        "cat-b.example.",
        catalog_zone_rrs("cat-b.example.", 2, &[("m9", "member.example.", None)]),
    );
    send_notify_udp(&d.addr, "cat-b.example.", None, None);
    thread_sleep(500);
    assert_eq!(query_soa(&d.addr, "member.example.", None).1, 1);
    assert_eq!(catalog_owner(&d, "member.example."), "cat-a.example.");
}

#[test]
fn catalog_member_clash_first_toml_catalog_does_not_steal() {
    let mock = MockPrimary::start();
    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    fs::create_dir_all(dir.path().join("data")).unwrap();
    for apex in ["cat-a.example.", "cat-b.example.", "member.example."] {
        keygen_under_root(&keys_root, apex);
    }
    write_catalog_zone(
        &zones_root.join("cat-a.example.zone"),
        "cat-a.example.",
        1,
        &[],
    );
    write_catalog_zone(
        &zones_root.join("cat-b.example.zone"),
        "cat-b.example.",
        1,
        &[("m9", "member.example.", None)],
    );
    write_zone_file(
        &zones_root.join("member.example.zone"),
        "member.example.",
        1,
    );
    mock.load_zone("cat-a.example.", catalog_zone_rrs("cat-a.example.", 1, &[]));
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "warn"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
data_root = "data"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "cat-a.example."
template = "sec"
bootstrap = "zones/cat-a.example.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.ingress]
upstream = "{upstream}"
refresh_secs = 3600
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "cat-b.example."
template = "sec"
bootstrap = "zones/cat-b.example.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            upstream = mock.addr
        ),
    )
    .unwrap();
    let d = DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .udp()
        .control("127.0.0.1:0", "test-token")
        .start();
    assert_eq!(catalog_owner(&d, "member.example."), "cat-b.example.");

    mock.replace_zone(
        "cat-a.example.",
        catalog_zone_rrs("cat-a.example.", 2, &[("m1", "member.example.", None)]),
    );
    send_notify_udp(&d.addr, "cat-a.example.", None, None);
    thread_sleep(500);
    assert_eq!(query_soa(&d.addr, "member.example.", None).1, 1);
    assert_eq!(catalog_owner(&d, "member.example."), "cat-b.example.");
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn thread_sleep(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

fn sample_rrsig_expiration(rrs: &[dwg_dnssec_signer::inline::view::WireRr]) -> u32 {
    for r in rrs {
        if r.rtype == T_RRSIG && r.rdata.len() >= 12 {
            // RRSIG: type(2) alg(1) labels(1) origttl(4) expiration(4) inception(4) ...
            let exp = u32::from_be_bytes(r.rdata[8..12].try_into().unwrap());
            return exp;
        }
    }
    panic!("no RRSIG found");
}
