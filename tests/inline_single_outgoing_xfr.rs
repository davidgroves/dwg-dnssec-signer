//! Per-zone single outgoing AXFR/IXFR cap, busy replies, and operator cancel.

use dwg_dnssec_signer::inline::dnsmsg::{
    parse_message, QTYPE_AXFR, QTYPE_SOA, RCODE_NOERROR, RCODE_SERVFAIL,
};
use dwg_dnssec_signer::rr::types::T_SOA;
use dwg_dnssec_signer::test_support::inline_common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TOKEN: &str = "single-outgoing-xfr-token";

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(8)))
        .build()
        .into()
}

fn control_get(url: &str, path: &str) -> (u16, serde_json::Value) {
    let mut resp = agent()
        .get(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .call()
        .unwrap();
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(serde_json::json!({ "raw": text }));
    (status, body)
}

fn control_post(url: &str, path: &str, body: &str) -> (u16, String) {
    let mut resp = agent()
        .post(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .header("Content-Type", "application/json")
        .send(body)
        .unwrap();
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    (status, text)
}

fn write_toml(dir: &Path, body: &str) -> PathBuf {
    let cfg = dir.join("inline.toml");
    fs::write(&cfg, body).unwrap();
    cfg
}

fn start_cfg(dir: TempDir, cfg: PathBuf) -> Daemon {
    DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", TOKEN)
        .start()
}

fn large_zone_daemon(single: bool, memory_limit: Option<&str>, two_zones: bool) -> Daemon {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen_under_root(&keys, "a.example.");
    if two_zones {
        keygen_under_root(&keys, "b.example.");
    }
    write_zone_file_large(&dir.path().join("a.example.zone"), "a.example.", 1, 4_000);
    if two_zones {
        write_zone_file_large(&dir.path().join("b.example.zone"), "b.example.", 1, 4_000);
    }
    fs::create_dir_all(dir.path().join("data")).unwrap();
    let mem = memory_limit
        .map(|m| format!("memory_limit = \"{m}\"\n"))
        .unwrap_or_default();
    let second = if two_zones {
        r#"
[[zones]]
name = "b.example."
key_dir = "keys/b.example"
bootstrap = "b.example.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#
    } else {
        ""
    };
    let cfg = write_toml(
        dir.path(),
        &format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
single_outgoing_xfr = {single}
{mem}[paths]
keys_root = "keys"
data_root = "data"
zones_root = "."
[[zones]]
name = "a.example."
key_dir = "keys/a.example"
bootstrap = "a.example.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
{second}
"#
        ),
    );
    start_cfg(dir, cfg)
}

fn stall_axfr(addr: &str, zone: &str) -> AxfrSession {
    let session = axfr_open_and_read_first(addr, zone);
    assert!(
        session.first.last().map(|r| r.rtype) != Some(T_SOA),
        "first AXFR message already closed; zone is too small to hold the slot"
    );
    session
}

fn wait_live_out(url: &str, zone: &str) -> String {
    let start = Instant::now();
    loop {
        let (code, body) = control_get(
            url,
            &format!("/v1/transfers?live=true&direction=out&zone={zone}"),
        );
        assert_eq!(code, 200, "{body}");
        if let Some(id) = body["transfers"]
            .as_array()
            .and_then(|rows| rows.iter().find(|t| t["live"] == true))
            .and_then(|t| t["id"].as_str())
        {
            return id.to_string();
        }
        if start.elapsed() > Duration::from_secs(5) {
            panic!("no live outbound transfer for {zone}: {body}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn knob_off_allows_two_axfr_of_same_zone() {
    let d = large_zone_daemon(false, None, false);
    let first = stall_axfr(&d.addr, "a.example.");
    let req = query_bytes(3, "a.example.", QTYPE_AXFR);
    let (rcode, rrs) = collect_tcp_answers(&d.addr, &req);
    let _keep = first;
    assert_eq!(
        rcode, RCODE_NOERROR,
        "default mode must allow a second AXFR"
    );
    assert!(!rrs.is_empty());
}

#[test]
fn second_axfr_is_servfail_while_first_is_live() {
    let d = large_zone_daemon(true, None, true);
    let first = stall_axfr(&d.addr, "a.example.");
    let req = query_bytes(3, "a.example.", QTYPE_AXFR);
    let (rcode, _) = collect_tcp_answers(&d.addr, &req);
    assert_eq!(
        rcode, RCODE_SERVFAIL,
        "second AXFR of the same zone must be busy"
    );

    let req_b = query_bytes(4, "b.example.", QTYPE_AXFR);
    let (rcode_b, rrs_b) = collect_tcp_answers(&d.addr, &req_b);
    assert_eq!(
        rcode_b, RCODE_NOERROR,
        "a different zone must still transfer"
    );
    assert!(!rrs_b.is_empty());

    let soa = query_soa_rcode(&d.addr, "a.example.", None);
    assert_eq!(soa, RCODE_NOERROR, "SOA must answer while AXFR is live");

    let (soa_rdata, serial) = query_soa(&d.addr, "a.example.", None);
    let ixfr_same = ixfr_query_raw("a.example.", serial, &soa_rdata);
    let (ixfr_rc, ixfr_rrs) = collect_tcp_answers(&d.addr, &ixfr_same);
    assert_eq!(
        ixfr_rc, RCODE_NOERROR,
        "up-to-date IXFR must not take the slot"
    );
    assert_eq!(ixfr_rrs.len(), 1);
    assert_eq!(ixfr_rrs[0].rtype, T_SOA);

    let ixfr_old = ixfr_query_raw("a.example.", 0, &soa_rdata);
    let (ixfr_busy, _) = collect_tcp_answers(&d.addr, &ixfr_old);
    assert_eq!(
        ixfr_busy, RCODE_SERVFAIL,
        "IXFR that needs data must honour the per-zone slot"
    );
    let _keep = first;
}

#[test]
fn cancel_unblocks_stalled_axfr_and_releases_slot() {
    let d = large_zone_daemon(true, None, false);
    let mut first = stall_axfr(&d.addr, "a.example.");
    let url = d.control_url.as_ref().unwrap();
    let id = wait_live_out(url, "a.example.");
    let (code, body) = control_post(url, &format!("/v1/transfers/{id}/cancel"), "");
    assert_eq!(code, 200, "cancel: {body}");

    first
        .stream
        .set_read_timeout(Some(Duration::from_millis(400)))
        .ok();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut closed = false;
    while Instant::now() < deadline {
        let mut buf = [0u8; 4096];
        match std::io::Read::read(&mut first.stream, &mut buf) {
            Ok(0) | Err(_) => {
                closed = true;
                break;
            }
            Ok(_) => {}
        }
    }
    assert!(closed, "cancelled AXFR socket should close");

    let start_idle = Instant::now();
    loop {
        let (code, body) =
            control_get(url, "/v1/transfers?live=true&direction=out&zone=a.example.");
        assert_eq!(code, 200, "{body}");
        let live = body["transfers"].as_array().map(|a| a.len()).unwrap_or(0);
        if live == 0 {
            break;
        }
        if start_idle.elapsed() > Duration::from_secs(5) {
            panic!("cancelled transfer still live: {body}");
        }
        thread::sleep(Duration::from_millis(50));
    }

    let start = Instant::now();
    loop {
        let req = query_bytes(5, "a.example.", QTYPE_AXFR);
        let (rcode, _) = collect_tcp_answers(&d.addr, &req);
        if rcode == RCODE_NOERROR {
            break;
        }
        if start.elapsed() > Duration::from_secs(5) {
            panic!("slot was not released after cancel; last rcode={rcode}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn reload_skips_single_outgoing_xfr() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen_under_root(&keys, "a.example.");
    write_zone_file_large(&dir.path().join("a.example.zone"), "a.example.", 1, 4_000);
    let cfg_path = write_toml(
        dir.path(),
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
single_outgoing_xfr = false
[paths]
keys_root = "keys"
zones_root = "."
[[zones]]
name = "a.example."
key_dir = "keys/a.example"
bootstrap = "a.example.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    let d = start_cfg(dir, cfg_path.clone());
    fs::write(
        &cfg_path,
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
single_outgoing_xfr = true
[paths]
keys_root = "keys"
zones_root = "."
[[zones]]
name = "a.example."
key_dir = "keys/a.example"
bootstrap = "a.example.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    )
    .unwrap();
    let url = d.control_url.as_ref().unwrap();
    let (code, body) = control_post(url, "/v1/reload", "");
    assert_eq!(code, 200, "reload: {body}");
    let report: serde_json::Value = serde_json::from_str(&body).unwrap();
    let skipped = report["skipped"].as_array().cloned().unwrap_or_default();
    assert!(
        skipped
            .iter()
            .any(|s| s["setting"] == "single_outgoing_xfr"),
        "reload must skip single_outgoing_xfr: {body}"
    );

    let first = stall_axfr(&d.addr, "a.example.");
    let req = query_bytes(3, "a.example.", QTYPE_AXFR);
    let (rcode, _) = collect_tcp_answers(&d.addr, &req);
    let _keep = first;
    assert_eq!(
        rcode, RCODE_NOERROR,
        "reload must not enable the per-zone cap without restart"
    );
}

#[test]
fn memory_limit_allows_concurrent_axfr_across_zones() {
    let d = large_zone_daemon(false, Some("256M"), true);
    let first = stall_axfr(&d.addr, "a.example.");
    let req_b = query_bytes(4, "b.example.", QTYPE_AXFR);
    let (rcode_b, rrs_b) = collect_tcp_answers(&d.addr, &req_b);
    let _keep = first;
    assert_eq!(
        rcode_b, RCODE_NOERROR,
        "memory_limit must not serialize outbound AXFR across zones"
    );
    assert!(!rrs_b.is_empty());
}

#[test]
fn busy_tcp_axfr_rcode_is_servfail() {
    let d = large_zone_daemon(true, None, false);
    let first = stall_axfr(&d.addr, "a.example.");
    let req = query_bytes(9, "a.example.", QTYPE_AXFR);
    let raw = {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let mut s = TcpStream::connect(&d.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let len = (req.len() as u16).to_be_bytes();
        s.write_all(&len).unwrap();
        s.write_all(&req).unwrap();
        let mut lenb = [0u8; 2];
        s.read_exact(&mut lenb).unwrap();
        let n = u16::from_be_bytes(lenb) as usize;
        let mut body = vec![0u8; n];
        s.read_exact(&mut body).unwrap();
        body
    };
    let parsed = parse_message(&raw).unwrap();
    let _keep = first;
    assert_eq!((parsed.flags & 0x0f) as u8, RCODE_SERVFAIL);
    let _ = QTYPE_SOA;
}
