//! Integration tests for the control REST API and `ctl` subcommand.

mod inline_common;

use inline_common::DaemonBuilder;
use std::process::Command;
use std::time::Duration;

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

#[test]
fn control_status_and_auth() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let agent = agent();

    let mut health_resp = agent.get(&format!("{url}/health")).call().unwrap();
    let health = read_json(&mut health_resp);
    assert_eq!(health["ok"], true);

    let bad = agent
        .get(&format!("{url}/v1/status"))
        .header("Authorization", "Bearer wrong")
        .call()
        .unwrap();
    assert_eq!(bad.status().as_u16(), 401);

    let mut ok = agent
        .get(&format!("{url}/v1/status"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    let body = read_json(&mut ok);
    assert!(body["zones"].as_u64().unwrap() >= 1);
}

#[test]
fn control_log_level_and_zones() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let auth = format!("Bearer {token}");
    let agent = agent();

    let mut zones = agent
        .get(&format!("{url}/v1/zones"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let body = read_json(&mut zones);
    assert!(!body["zones"].as_array().unwrap().is_empty());

    let mut put = agent
        .put(&format!("{url}/v1/log-level"))
        .header("Authorization", &auth)
        .header("Content-Type", "application/json")
        .send(r#"{"level":"debug"}"#)
        .unwrap();
    assert_eq!(put.status().as_u16(), 200);
    let lvl = read_json(&mut put);
    assert_eq!(lvl["level"], "debug");

    let mut get = agent
        .get(&format!("{url}/v1/log-level"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let lvl = read_json(&mut get);
    assert_eq!(lvl["level"], "debug");
}

#[test]
fn control_key_rollover_and_ctl() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let agent = agent();

    let mut ev = agent
        .post(&format!("{url}/v1/zones/example.com./events/key-rollover"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send("{}")
        .unwrap();
    assert_eq!(ev.status().as_u16(), 200);
    let body = read_json(&mut ev);
    assert_eq!(body["ok"], true);
    assert_eq!(body["event"], "key-rollover");
    assert!(body["detail"]["reload"]["ok"].as_bool().unwrap_or(false));
    assert!(body["detail"]["status"]["keys"].is_array());

    let mut reload = agent
        .post(&format!("{url}/v1/zones/example.com./keys/reload"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send("{}")
        .unwrap();
    assert_eq!(reload.status().as_u16(), 200);
    let reload_body = read_json(&mut reload);
    assert_eq!(reload_body["ok"], true);
    assert!(reload_body["key_count"].as_u64().unwrap() >= 1);

    let bin = assert_cmd::cargo::cargo_bin("dwg-dnssec-signer-inline");
    let out = Command::new(&bin)
        .args(["ctl", "--url", url, "--token", token, "status"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ctl status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("zones"), "unexpected ctl output: {stdout}");

    let out = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "keys-reload",
            "example.com.",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ctl keys-reload failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    std::thread::sleep(Duration::from_millis(10));
}

#[test]
fn control_openapi_docs_public() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let agent = agent();

    let mut spec = agent.get(&format!("{url}/openapi.json")).call().unwrap();
    assert_eq!(spec.status().as_u16(), 200);
    let body = read_json(&mut spec);
    assert!(body["openapi"].as_str().unwrap().starts_with('3'));
    assert!(body["paths"]["/v1/status"].is_object());
    assert!(body["components"]["securitySchemes"]["bearer_auth"].is_object());

    let docs = agent.get(&format!("{url}/docs/")).call().unwrap();
    assert!(
        docs.status().is_success() || docs.status().as_u16() == 303 || docs.status().as_u16() == 307,
        "docs status {}",
        docs.status()
    );

    let redoc = agent.get(&format!("{url}/redoc")).call().unwrap();
    assert!(
        redoc.status().is_success(),
        "redoc status {}",
        redoc.status()
    );
}

#[test]
fn control_refresh_without_upstream_conflicts() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let agent = agent();

    let mut r = agent
        .post(&format!("{url}/v1/zones/example.com./refresh"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send(r#"{"force":true}"#)
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    let body = read_json(&mut r);
    assert_eq!(body["error"], "no_upstream");
}
