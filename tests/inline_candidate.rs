//! Inline roll-candidate E2E: propose → review AXFR / GET / discard;
//! mutate invalidates; re-propose → commit advances phase + served serial.
//!
//! Requires `signing.publish_mode = "periodic"` (control refuses otherwise).

use dwg_dnssec_signer::inline::client::soa_serial_from_rdata;
use dwg_dnssec_signer::rr::types::T_SOA;
use dwg_dnssec_signer::test_support::inline_common::{
    axfr_pull, collect_tcp_answers, ixfr_query_raw, update_add_a, wait_review_addr, wait_until,
    DaemonBuilder, DenialModeCli,
};
use dwg_dnssec_signer::test_support::rollover_common::*;
use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TOKEN: &str = "candidate-e2e-token";

fn control_post(url: &str, path: &str, body: &str) -> (u16, serde_json::Value) {
    let mut resp = agent()
        .post(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .header("Content-Type", "application/json")
        .send(body)
        .unwrap();
    (resp.status().as_u16(), read_json(&mut resp))
}

fn control_get(url: &str, path: &str) -> (u16, serde_json::Value) {
    let mut resp = agent()
        .get(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .call()
        .unwrap();
    (resp.status().as_u16(), read_json(&mut resp))
}

fn control_delete(url: &str, path: &str) -> (u16, serde_json::Value) {
    let mut resp = agent()
        .delete(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .call()
        .unwrap();
    (resp.status().as_u16(), read_json(&mut resp))
}

fn served_serial(addr: &str) -> u32 {
    let rrs = axfr_pull(addr, ZONE, None);
    let soa = rrs.iter().find(|r| r.rtype == T_SOA).expect("SOA");
    soa_serial_from_rdata(&soa.rdata).unwrap()
}

fn write_periodic_config(
    dir: &TempDir,
    zone: &str,
    key_dir: &Path,
    review_listen: &str,
) -> PathBuf {
    let zone = zone.trim_end_matches('.');
    let key_rel = if key_dir.starts_with(dir.path()) {
        key_dir
            .strip_prefix(dir.path())
            .unwrap()
            .to_string_lossy()
            .into_owned()
    } else {
        key_dir.to_string_lossy().into_owned()
    };
    let input = dir.path().join("example.com.zone");
    fs::write(
        &input,
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n\
         www.example.com. 300 IN A 192.0.2.80\n",
    )
    .unwrap();
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
review_listen = "{review_listen}"
[paths]
keys_root = "keys"
[[zones]]
name = "{zone}."
key_dir = "{key_rel}"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "periodic"
publish_interval = "1h"
serial_policy = "increment"
resign_enabled = false
[zones.dnskey_evidence]
require_dnskey_evidence = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#
        ),
    )
    .unwrap();
    cfg
}

fn wait_tcp_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_millis(50)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timeout waiting for TCP listener on {addr}");
}

fn axfr_serial(addr: &str) -> u32 {
    let rrs = axfr_pull(addr, ZONE, None);
    assert!(
        !rrs.is_empty(),
        "AXFR from {addr} returned no records for {ZONE}"
    );
    let soa = rrs.iter().find(|r| r.rtype == T_SOA).expect("SOA");
    soa_serial_from_rdata(&soa.rdata).unwrap()
}

fn propose_until_ok(url: &str, deadline_secs: u64) -> serde_json::Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(deadline_secs);
    let mut last = serde_json::json!({});
    while std::time::Instant::now() < deadline {
        let (code, body) = control_post(
            url,
            "/v1/zones/example.com./rollover/propose",
            r#"{"resign_percent":100}"#,
        );
        if code == 200 {
            return body;
        }
        last = body;
        thread::sleep(Duration::from_millis(200));
    }
    panic!("propose never succeeded within {deadline_secs}s: {last}");
}

#[test]
fn propose_discard_mutate_refuse_repropose_commit() {
    let fx = fixture_split_keys();
    let work = TempDir::new().unwrap();
    let keys = work.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    for entry in fs::read_dir(&fx.keys).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), keys.join(entry.file_name())).unwrap();
    }

    let cfg = write_periodic_config(&work, "example.com", &keys, "127.0.0.1:0");
    let mut d = DaemonBuilder::new()
        .zone(ZONE)
        .denial(DenialModeCli::Nsec)
        .config(cfg)
        .work_dir(work)
        .control("127.0.0.1:0", TOKEN)
        .start();
    let review_addr = wait_review_addr(&mut d);
    wait_tcp_ready(&review_addr);
    let url = d.control_url.as_ref().unwrap().clone();

    let start_body = serde_json::json!({
        "method": "zsk_pre_publication",
        "timing_ttl_dnskey": FAST_TTL_DNSKEY,
        "timing_propagation_delay": FAST_PROPAGATION,
        "timing_publish_safety": FAST_PUBLISH_SAFETY,
        "timing_signature_validity": FAST_SIGNATURE_VALIDITY,
        "timing_retire_safety": FAST_RETIRE_SAFETY,
        "timing_ttl_ds": 1,
    });
    let (code, start) = control_post(
        &url,
        "/v1/zones/example.com./rollover",
        &start_body.to_string(),
    );
    assert_eq!(code, 200, "start roll: {start}");
    assert_eq!(start["phase"], "prepublish");

    // Wait until the next advance is eligible, then park a candidate.
    thread::sleep(Duration::from_secs((ipublish_secs() as u64) + 1));
    let proposed = propose_until_ok(&url, 15);
    let cand_id = proposed["id"].as_str().unwrap().to_owned();
    let proposed_serial = proposed["serial"].as_u64().unwrap() as u32;
    assert!(proposed_serial > 1);

    let (code, got) = control_get(&url, "/v1/zones/example.com./rollover/candidate");
    assert_eq!(code, 200, "GET candidate: {got}");
    assert_eq!(got["id"], cand_id);
    assert_eq!(got["from_phase"], "prepublish");
    assert_eq!(got["next_phase"], "activate_new");

    // review_listen serves the parked candidate without touching the live zone.
    let served_before_review = served_serial(&d.addr);
    let review_serial = axfr_serial(&review_addr);
    assert_eq!(
        review_serial, proposed_serial,
        "review AXFR serial should match propose/GET candidate serial"
    );
    assert_eq!(
        got["serial"].as_u64().unwrap() as u32,
        proposed_serial,
        "GET candidate serial should match propose"
    );
    assert!(
        review_serial > served_before_review,
        "candidate serial {review_serial} should be ahead of served {served_before_review}"
    );
    assert_eq!(
        served_serial(&d.addr),
        served_before_review,
        "review AXFR must not change served serial"
    );

    let before_discard = served_serial(&d.addr);
    let (code, disc) = control_delete(&url, "/v1/zones/example.com./rollover/candidate");
    assert_eq!(code, 200, "discard: {disc}");
    assert_eq!(disc["discarded"], true);
    let (code, missing) = control_get(&url, "/v1/zones/example.com./rollover/candidate");
    assert_eq!(code, 404, "candidate gone after discard: {missing}");
    assert_eq!(
        served_serial(&d.addr),
        before_discard,
        "discard must not change served serial"
    );

    // Park again, mutate working zone → candidate invalidated → commit refuses.
    propose_until_ok(&url, 15);
    let (code, _) = control_get(&url, "/v1/zones/example.com./rollover/candidate");
    assert_eq!(code, 200);
    update_add_a(
        &d.addr,
        ZONE,
        "invalidate.example.com.",
        [198, 51, 100, 3],
        None,
    );
    wait_until(5, || {
        control_get(&url, "/v1/zones/example.com./rollover/candidate").0 == 404
    });
    let (code, refuse) = control_post(&url, "/v1/zones/example.com./rollover/candidate", "");
    assert_ne!(code, 200, "commit must refuse after UPDATE: {refuse}");
    assert!(
        refuse["error"] == "candidate_not_found"
            || refuse["detail"]
                .as_str()
                .is_some_and(|d| d.contains("candidate_not_found") || d.contains("candidate_stale")),
        "unexpected refuse body: {refuse}"
    );

    // Fresh propose → commit advances phase and served serial.
    let status_before = control_get(&url, "/v1/zones/example.com./rollover").1;
    let phase_before = status_before["roll"]["phase"].as_str().unwrap().to_owned();
    assert_eq!(phase_before, "prepublish");
    let serial_before = served_serial(&d.addr);

    let proposed = propose_until_ok(&url, 15);
    let cand_serial = proposed["serial"].as_u64().unwrap() as u32;
    assert!(
        cand_serial > serial_before,
        "candidate serial {cand_serial} should be ahead of served {serial_before}"
    );
    let (code, committed) = control_post(&url, "/v1/zones/example.com./rollover/candidate", "");
    assert_eq!(code, 200, "commit: {committed}");
    assert_eq!(committed["phase"], "activate_new");

    let (code, _) = control_get(&url, "/v1/zones/example.com./rollover/candidate");
    assert_eq!(code, 404, "candidate cleared after commit");

    wait_until(10, || served_serial(&d.addr) >= cand_serial);
    let serial_after = served_serial(&d.addr);
    assert!(
        serial_after > serial_before,
        "served serial should advance on commit ({serial_before} → {serial_after}; candidate={cand_serial})"
    );

    let status_after = control_get(&url, "/v1/zones/example.com./rollover").1;
    assert_eq!(status_after["roll"]["phase"], "activate_new");
}

/// T12: after candidate commit, IXFR from a pre-commit serial must AXFR-fallback
/// or return a journal chain whose last diff tip matches the published SOA.
#[test]
fn candidate_commit_is_ixfr_safe() {
    let fx = fixture_split_keys();
    let work = TempDir::new().unwrap();
    let keys = work.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    for entry in fs::read_dir(&fx.keys).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), keys.join(entry.file_name())).unwrap();
    }

    let cfg = write_periodic_config(&work, "example.com", &keys, "127.0.0.1:0");
    let mut d = DaemonBuilder::new()
        .zone(ZONE)
        .denial(DenialModeCli::Nsec)
        .config(cfg)
        .work_dir(work)
        .control("127.0.0.1:0", TOKEN)
        .start();
    let _review_addr = wait_review_addr(&mut d);
    let url = d.control_url.as_ref().unwrap().clone();

    // Seed the outbound journal with a published increment so IXFR from 1 is meaningful.
    update_add_a(&d.addr, ZONE, "seed.example.com.", [198, 51, 100, 9], None);
    let (code, body) = control_post(&url, "/v1/zones/example.com./publish", "");
    assert_eq!(code, 200, "seed publish: {body}");
    wait_until(8, || served_serial(&d.addr) >= 2);
    let (soa_rdata, serial_before_roll) = {
        let rrs = axfr_pull(&d.addr, ZONE, None);
        let soa = rrs.iter().find(|r| r.rtype == T_SOA).unwrap();
        (
            soa.rdata.clone(),
            soa_serial_from_rdata(&soa.rdata).unwrap(),
        )
    };

    let start_body = serde_json::json!({
        "method": "zsk_pre_publication",
        "timing_ttl_dnskey": FAST_TTL_DNSKEY,
        "timing_propagation_delay": FAST_PROPAGATION,
        "timing_publish_safety": FAST_PUBLISH_SAFETY,
        "timing_signature_validity": FAST_SIGNATURE_VALIDITY,
        "timing_retire_safety": FAST_RETIRE_SAFETY,
        "timing_ttl_ds": 1,
    });
    let (code, start) = control_post(
        &url,
        "/v1/zones/example.com./rollover",
        &start_body.to_string(),
    );
    assert_eq!(code, 200, "start roll: {start}");

    thread::sleep(Duration::from_secs((ipublish_secs() as u64) + 1));
    let proposed = propose_until_ok(&url, 15);
    let cand_serial = proposed["serial"].as_u64().unwrap() as u32;
    let (code, committed) = control_post(&url, "/v1/zones/example.com./rollover/candidate", "");
    assert_eq!(code, 200, "commit: {committed}");
    wait_until(10, || served_serial(&d.addr) >= cand_serial);
    let tip = served_serial(&d.addr);

    // IXFR from the serial that was current before the seeded publish (journal from_serial).
    let req = ixfr_query_raw(ZONE, 1, &soa_rdata);
    let (rcode, rrs) = collect_tcp_answers(&d.addr, &req);
    let soa_serials: Vec<u32> = rrs
        .iter()
        .filter(|r| r.rtype == T_SOA)
        .map(|r| soa_serial_from_rdata(&r.rdata).unwrap())
        .collect();
    assert_eq!(rcode, 0, "IXFR rcode={rcode}");
    assert!(!rrs.is_empty());
    assert!(
        rrs[0].rtype == T_SOA && rrs.last().unwrap().rtype == T_SOA,
        "IXFR/AXFR must be SOA-bookended"
    );
    let outer = soa_serials[0];
    let closing = *soa_serials.last().unwrap();
    let axfr_shape = soa_serials.len() == 2;
    if axfr_shape {
        assert_eq!(
            outer, tip,
            "AXFR fallback SOA {outer} != published tip {tip}"
        );
        assert_eq!(closing, tip);
    } else {
        assert!(
            soa_serials.len() >= 3,
            "IXFR chain SOA serials {soa_serials:?} (pre-commit serial {serial_before_roll})"
        );
        assert_eq!(
            outer, tip,
            "IXFR outer SOA {outer} must match published tip {tip} (pre-commit serial {serial_before_roll})"
        );
        assert_eq!(
            closing, tip,
            "IXFR closing SOA {closing} must match tip {tip}"
        );
        let last_diff_tip = soa_serials[soa_serials.len() - 2];
        assert_eq!(
            last_diff_tip, tip,
            "IXFR last diff tip {last_diff_tip} must match published SOA {tip}; chain={soa_serials:?}"
        );
    }
}
