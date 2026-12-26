//! Integration: `[zones.review] mode = "hold"` on periodic publish, driven via
//! the control API (`GET /v1/reviews`, approve / reject).

use dwg_dnssec_signer::test_support::inline_common::*;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

const TOKEN: &str = "review-hold-token";

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

fn read_json(resp: &mut ureq::http::Response<ureq::Body>) -> serde_json::Value {
    let text = resp.body_mut().read_to_string().unwrap();
    serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({"raw": text}))
}

fn post(url: &str, path: &str) -> (u16, serde_json::Value) {
    let mut r = agent()
        .post(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .header("Content-Type", "application/json")
        .send("")
        .unwrap();
    (r.status().as_u16(), read_json(&mut r))
}

fn reviews(url: &str) -> Vec<serde_json::Value> {
    let mut r = agent()
        .get(&format!("{url}/v1/reviews"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    read_json(&mut r)["reviews"].as_array().unwrap().clone()
}

/// Periodic publish with a long interval so only explicit publishes run.
fn write_config(dir: &TempDir, mode: &str) -> PathBuf {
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
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "periodic"
publish_interval = "1h"
[zones.review]
mode = "{mode}"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#
        ),
    )
    .unwrap();
    cfg
}

fn axfr_has_owner(addr: &str, owner: &str) -> bool {
    axfr_pull(addr, "example.com.", None)
        .iter()
        .any(|rr| rr.owner == owner)
}

#[test]
fn hold_review_reject_then_approve() {
    let dir = TempDir::new().unwrap();
    let cfg = write_config(&dir, "hold");
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", TOKEN)
        .start();
    let url = d.control_url.clone().unwrap();
    let addr = &d.addr;

    let (_, base_serial) = query_soa(addr, "example.com.", None);
    assert!(reviews(&url).is_empty());

    // --- reject: held candidate is discarded, published view unchanged ---
    update_add_a(
        addr,
        "example.com.",
        "rej.example.com.",
        [198, 51, 100, 1],
        None,
    );
    let (code, body) = post(&url, "/v1/zones/example.com./publish");
    assert_eq!(code, 200, "{body}");
    let held = reviews(&url);
    assert_eq!(held.len(), 1, "publish should park for review: {held:?}");
    assert_eq!(held[0]["zone"], "example.com.");
    let id = held[0]["id"].as_str().unwrap().to_string();
    assert!(!held[0]["path"].as_str().unwrap().is_empty());
    // Secondaries still see the old serial and not the held change.
    assert_eq!(query_soa(addr, "example.com.", None).1, base_serial);
    assert!(!axfr_has_owner(addr, "rej.example.com."));

    let (code, body) = post(&url, &format!("/v1/reviews/{id}/reject"));
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["decision"], "rejected");
    assert!(reviews(&url).is_empty());
    assert_eq!(query_soa(addr, "example.com.", None).1, base_serial);
    assert!(!axfr_has_owner(addr, "rej.example.com."));
    // Decision is single-shot.
    assert_eq!(post(&url, &format!("/v1/reviews/{id}/reject")).0, 404);
    assert_eq!(post(&url, &format!("/v1/reviews/{id}/approve")).0, 404);

    // --- approve: publish re-runs with review bypassed ---
    update_add_a(
        addr,
        "example.com.",
        "ok.example.com.",
        [198, 51, 100, 2],
        None,
    );
    let (code, _) = post(&url, "/v1/zones/example.com./publish");
    assert_eq!(code, 200);
    let held = reviews(&url);
    assert_eq!(held.len(), 1, "{held:?}");
    let id = held[0]["id"].as_str().unwrap().to_string();
    assert!(!axfr_has_owner(addr, "ok.example.com."));

    let (code, body) = post(&url, &format!("/v1/reviews/{id}/approve"));
    assert_eq!(code, 200, "{body}");
    assert_eq!(body["decision"], "approved");
    assert_eq!(body["published"], true, "{body}");
    assert!(reviews(&url).is_empty());
    assert!(query_soa(addr, "example.com.", None).1 > base_serial);
    assert!(axfr_has_owner(addr, "ok.example.com."));
    assert_zone_valid(addr, "example.com.", None);
}

/// Control: with review off the same publish goes straight through.
#[test]
fn no_review_publishes_immediately() {
    let dir = TempDir::new().unwrap();
    let cfg = write_config(&dir, "off");
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", TOKEN)
        .start();
    let url = d.control_url.clone().unwrap();
    update_add_a(
        &d.addr,
        "example.com.",
        "now.example.com.",
        [198, 51, 100, 3],
        None,
    );
    let (code, body) = post(&url, "/v1/zones/example.com./publish");
    assert_eq!(code, 200, "{body}");
    assert!(reviews(&url).is_empty());
    assert!(axfr_has_owner(&d.addr, "now.example.com."));
}
