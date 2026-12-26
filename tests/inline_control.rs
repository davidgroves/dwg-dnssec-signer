//! Integration tests for the control REST API and `ctl` subcommand.

use dwg_dnssec_signer::inline::dnsmsg::{
    parse_ede, parse_message, Question, CLASS_IN, EDE_PROHIBITED, EDE_ZONE_BLOCKED_TEXT,
    OPCODE_QUERY, QTYPE_AXFR, RCODE_NOERROR, RCODE_REFUSED, TYPE_OPT,
};
use dwg_dnssec_signer::test_support::inline_common::{
    axfr_pull, query_soa, rcode_of, tcp_exchange, DaemonBuilder,
};
use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;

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

    let text_out = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "--output-format",
            "text",
            "status",
        ])
        .output()
        .unwrap();
    assert!(
        text_out.status.success(),
        "ctl --output-format text status failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        text_stdout.contains("zones"),
        "unexpected ctl text output: {text_stdout}"
    );
    assert!(
        !text_stdout.trim_start().starts_with('{'),
        "text format should not dump JSON: {text_stdout}"
    );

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
    assert!(body["paths"]["/v1/config"].is_object());
    assert!(body["paths"]["/v1/config/effective"].is_object());
    assert!(body["paths"]["/v1/config/summary"].is_object());
    assert!(body["components"]["securitySchemes"]["bearer_auth"].is_object());

    let docs = agent.get(&format!("{url}/docs/")).call().unwrap();
    assert!(
        docs.status().is_success()
            || docs.status().as_u16() == 303
            || docs.status().as_u16() == 307,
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

fn axfr_query_with_edns(zone: &str) -> Vec<u8> {
    let q = Question {
        name: zone.into(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    };
    let mut msg = dwg_dnssec_signer::inline::dnsmsg::build_response(
        7,
        OPCODE_QUERY,
        RCODE_NOERROR,
        Some(&q),
        &[],
    )
    .unwrap();
    msg[2] &= !0x80;
    // Empty OPT so the server may attach EDE.
    msg.push(0);
    msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&1232u16.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    let ar = u16::from_be_bytes([msg[10], msg[11]]) + 1;
    msg[10] = (ar >> 8) as u8;
    msg[11] = (ar & 0xff) as u8;
    msg
}

#[test]
fn control_block_refuses_xfr_with_ede_freeze_still_transfers() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let auth = format!("Bearer {token}");
    let agent = agent();

    assert!(!axfr_pull(&d.addr, "example.com.", None).is_empty());

    let mut freeze = agent
        .post(&format!("{url}/v1/zones/example.com./freeze"))
        .header("Authorization", &auth)
        .send("")
        .unwrap();
    assert_eq!(freeze.status().as_u16(), 200);
    assert_eq!(read_json(&mut freeze)["frozen"], true);
    // Freeze still allows XFR of the frozen serial.
    assert!(!axfr_pull(&d.addr, "example.com.", None).is_empty());

    let mut block = agent
        .post(&format!("{url}/v1/zones/example.com./block"))
        .header("Authorization", &auth)
        .send("")
        .unwrap();
    assert_eq!(block.status().as_u16(), 200);
    let body = read_json(&mut block);
    assert_eq!(body["blocked"], true);
    assert_eq!(body["frozen"], true);

    let mut zone = agent
        .get(&format!("{url}/v1/zones/example.com."))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let detail = read_json(&mut zone);
    assert_eq!(detail["blocked"], true);
    assert_eq!(detail["frozen"], true);

    let (_soa, serial) = query_soa(&d.addr, "example.com.", None);
    assert!(serial >= 1);

    let resp = tcp_exchange(&d.addr, &axfr_query_with_edns("example.com."));
    assert_eq!(rcode_of(&resp), RCODE_REFUSED);
    let parsed = parse_message(&resp).unwrap();
    let (code, text) = parse_ede(&parsed).expect("EDE on blocked AXFR");
    assert_eq!(code, EDE_PROHIBITED);
    assert_eq!(text, EDE_ZONE_BLOCKED_TEXT);

    let bin = assert_cmd::cargo::cargo_bin("dwg-dnssec-signer-inline");
    let out = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "unblock",
            "example.com.",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ctl unblock failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Still frozen after unblock — XFR should work again.
    assert!(!axfr_pull(&d.addr, "example.com.", None).is_empty());
}

/// Backup → mutate live state → restore → confirm we are back to (1).
#[test]
fn control_backup_mutate_restore_roundtrip() {
    let work = TempDir::new().unwrap();
    let data = work.path().join("data");
    fs::create_dir_all(&data).unwrap();

    let d = DaemonBuilder::new()
        .zone("example.com.")
        .data_dir(data)
        .work_dir(work)
        .control("127.0.0.1:0", "backup-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let auth = format!("Bearer {token}");
    let agent = agent();

    // (1) Establish live state: block + freeze + strategy override.
    assert_eq!(
        agent
            .post(&format!("{url}/v1/zones/example.com./block"))
            .header("Authorization", &auth)
            .send("")
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        agent
            .post(&format!("{url}/v1/zones/example.com./freeze"))
            .header("Authorization", &auth)
            .send("")
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let mut strat = agent
        .put(&format!("{url}/v1/zones/example.com./rollover/strategy"))
        .header("Authorization", &auth)
        .header("Content-Type", "application/json")
        .send(r#"{"preset":"lab_fast","reason":"backup-baseline","auto_advance":true}"#)
        .unwrap();
    assert_eq!(strat.status().as_u16(), 200, "{}", read_json(&mut strat));
    let baseline_strategy = read_json(&mut strat);
    assert_eq!(baseline_strategy["overridden"], true);

    let mut live1 = agent
        .get(&format!("{url}/v1/zones/example.com./live-config"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(live1.status().as_u16(), 200);
    let live1 = read_json(&mut live1);
    assert_eq!(live1["blocked"], true);
    assert_eq!(live1["frozen"], true);
    assert!(live1["strategy_override"].is_object());

    let mut default_dump = agent
        .get(&format!("{url}/v1/backup?include_toml=false"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(default_dump.status().as_u16(), 200);
    let default_dump: serde_json::Value =
        serde_json::from_str(&default_dump.body_mut().read_to_string().unwrap()).unwrap();
    assert_eq!(default_dump["redact_secrets"], true);
    if let Some(files) = default_dump["keys"]["example.com."].as_object() {
        assert!(
            files.keys().all(|k| {
                let lower = k.to_ascii_lowercase();
                !lower.ends_with(".private") && !lower.ends_with(".pem")
            }),
            "default backup must omit private key material: {files:?}"
        );
    }

    let mut dump_resp = agent
        .get(&format!(
            "{url}/v1/backup?include_toml=false&redact_secrets=false"
        ))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(dump_resp.status().as_u16(), 200, "{}", {
        let t = dump_resp.body_mut().read_to_string().unwrap_or_default();
        t
    });
    let dump_text = dump_resp.body_mut().read_to_string().unwrap();
    let dump: serde_json::Value = serde_json::from_str(&dump_text).unwrap();
    assert_eq!(dump["version"], 1);
    assert!(dump["keys"]["example.com."].is_object());
    assert!(!dump["keys"]["example.com."].as_object().unwrap().is_empty());

    // (2) Mutate away from the dump.
    assert_eq!(
        agent
            .post(&format!("{url}/v1/zones/example.com./unblock"))
            .header("Authorization", &auth)
            .send("")
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        agent
            .post(&format!("{url}/v1/zones/example.com./unfreeze"))
            .header("Authorization", &auth)
            .send("")
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let mut clear = agent
        .delete(&format!("{url}/v1/zones/example.com./rollover/strategy"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(clear.status().as_u16(), 200, "{}", read_json(&mut clear));

    let mut live2 = agent
        .get(&format!("{url}/v1/zones/example.com./live-config"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let live2 = read_json(&mut live2);
    assert_eq!(live2["blocked"], false);
    assert_eq!(live2["frozen"], false);
    assert!(live2["strategy_override"].is_null());

    // (3) Restore dump from (1).
    let mut restore = agent
        .post(&format!("{url}/v1/restore?force=false"))
        .header("Authorization", &auth)
        .header("Content-Type", "application/json")
        .send(&dump_text)
        .unwrap();
    assert_eq!(
        restore.status().as_u16(),
        200,
        "{}",
        read_json(&mut restore)
    );
    let report = read_json(&mut restore);
    assert!(report["keys_written"].as_u64().unwrap() >= 1);

    // (4) Confirm we match state at (1).
    let mut live3 = agent
        .get(&format!("{url}/v1/zones/example.com./live-config"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let live3 = read_json(&mut live3);
    assert_eq!(live3["blocked"], true);
    assert_eq!(live3["frozen"], true);
    assert_eq!(
        live3["strategy_override"]["reason"],
        live1["strategy_override"]["reason"]
    );

    let mut zone = agent
        .get(&format!("{url}/v1/zones/example.com."))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let detail = read_json(&mut zone);
    assert_eq!(detail["blocked"], true);
    assert_eq!(detail["frozen"], true);

    // ctl backup/restore path as well (file round-trip).
    let dump_path = d.dir.path().join("ctl-roundtrip.dump");
    let bin = assert_cmd::cargo::cargo_bin("dwg-dnssec-signer-inline");
    let out = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "backup",
            "-o",
            dump_path.to_str().unwrap(),
            "--no-toml",
            "--include-secrets",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ctl backup: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(dump_path.exists());

    // Mutate again, then ctl restore.
    assert_eq!(
        agent
            .post(&format!("{url}/v1/zones/example.com./unblock"))
            .header("Authorization", &auth)
            .send("")
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let out = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "restore",
            dump_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ctl restore: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let mut live4 = agent
        .get(&format!("{url}/v1/zones/example.com./live-config"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let live4 = read_json(&mut live4);
    assert_eq!(live4["blocked"], true);
    assert_eq!(live4["frozen"], true);
}

fn post_json(
    agent: &ureq::Agent,
    url: &str,
    auth: (&str, &str),
    body: &str,
) -> ureq::http::Response<ureq::Body> {
    agent
        .post(url)
        .header(auth.0, auth.1)
        .header("Content-Type", "application/json")
        .send(body)
        .unwrap()
}

/// Minted API keys: privilege subset enforcement, read-only vs operator routes,
/// no key-from-key minting, and revocation.
#[test]
fn control_api_key_privileges_and_revocation() {
    let work = TempDir::new().unwrap();
    let data = work.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .data_dir(data)
        .work_dir(work)
        .control("127.0.0.1:0", "key-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let bearer = format!("Bearer {}", d.control_token.as_ref().unwrap());
    let agent = agent();
    let keys_url = format!("{url}/v1/api-keys");

    // Unauthenticated mint/list are rejected.
    let r = agent.get(&keys_url).call().unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Empty name is rejected.
    let mut r = post_json(
        &agent,
        &keys_url,
        ("Authorization", &bearer),
        r#"{"name":" "}"#,
    );
    assert_eq!(r.status().as_u16(), 400, "{}", read_json(&mut r));

    // Mint a read-only key.
    let mut r = post_json(
        &agent,
        &keys_url,
        ("Authorization", &bearer),
        r#"{"name":"ro","privileges":["read"]}"#,
    );
    assert_eq!(r.status().as_u16(), 200, "{}", read_json(&mut r));
    let minted = read_json(&mut r);
    let secret = minted["secret"].as_str().unwrap().to_string();
    let id = minted["key"]["id"].as_str().unwrap().to_string();
    assert!(secret.starts_with("dwg_"));
    assert_eq!(minted["key"]["privileges"], serde_json::json!(["read"]));
    // Only a prefix of the secret is ever stored/listed.
    assert!(secret.starts_with(minted["key"]["key_prefix"].as_str().unwrap()));
    assert_ne!(minted["key"]["key_prefix"].as_str().unwrap(), secret);

    // Read-only key: GET works via X-API-Key and as Bearer; operator routes are 403.
    let r = agent
        .get(&format!("{url}/v1/status"))
        .header("X-API-Key", &secret)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let r = agent
        .get(&format!("{url}/v1/reviews"))
        .header("Authorization", format!("Bearer {secret}"))
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let r = post_json(
        &agent,
        &format!("{url}/v1/shutdown"),
        ("X-API-Key", &secret),
        "{}",
    );
    assert_eq!(r.status().as_u16(), 403);
    let r = post_json(
        &agent,
        &format!("{url}/v1/reviews/nope/approve"),
        ("X-API-Key", &secret),
        "",
    );
    assert_eq!(r.status().as_u16(), 403);

    // Minted keys cannot mint further keys.
    let r = post_json(
        &agent,
        &keys_url,
        ("X-API-Key", &secret),
        r#"{"name":"child","privileges":["read"]}"#,
    );
    assert_eq!(r.status().as_u16(), 403);

    // An unknown key is 401, not a fall-through to anything.
    let r = agent
        .get(&format!("{url}/v1/status"))
        .header("X-API-Key", "dwg_deadbeef")
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Break-glass can list keys; the minted one is present and never leaks its secret.
    let mut r = agent
        .get(&format!("{keys_url}?all=true"))
        .header("Authorization", &bearer)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let listed = read_json(&mut r);
    let rows = listed["keys"].as_array().unwrap();
    assert!(rows.iter().any(|k| k["id"] == id.as_str()));
    assert!(!listed.to_string().contains(&secret));

    // A read-only key cannot list all keys (admin only).
    let r = agent
        .get(&format!("{keys_url}?all=true"))
        .header("X-API-Key", &secret)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // Revoke → immediately unauthorized; revoking unknown id is 404.
    let r = agent
        .delete(&format!("{keys_url}/{id}"))
        .header("Authorization", &bearer)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 204);
    let r = agent
        .get(&format!("{url}/v1/status"))
        .header("X-API-Key", &secret)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let r = agent
        .delete(&format!("{keys_url}/ffffffffffffffffffffffffffffffff"))
        .header("Authorization", &bearer)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);

    // The break-glass token itself keeps working.
    let r = agent
        .get(&format!("{url}/v1/status"))
        .header("Authorization", &bearer)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
}

/// `/v1/reviews` smoke without a review gate configured: auth enforced, list
/// empty, decisions on unknown ids are 404.
#[test]
fn control_reviews_empty_and_unknown_id() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "review-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let bearer = format!("Bearer {}", d.control_token.as_ref().unwrap());
    let agent = agent();

    let r = agent.get(&format!("{url}/v1/reviews")).call().unwrap();
    assert_eq!(r.status().as_u16(), 401);

    let mut r = agent
        .get(&format!("{url}/v1/reviews"))
        .header("Authorization", &bearer)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(read_json(&mut r)["reviews"], serde_json::json!([]));

    for verb in ["approve", "reject"] {
        let r = post_json(
            &agent,
            &format!("{url}/v1/reviews/no-such-review/{verb}"),
            ("Authorization", &bearer),
            "",
        );
        assert_eq!(r.status().as_u16(), 404, "{verb}");
        let r = post_json(
            &agent,
            &format!("{url}/v1/reviews/no-such-review/{verb}"),
            ("Authorization", "Bearer wrong"),
            "",
        );
        assert_eq!(r.status().as_u16(), 401, "{verb} unauth");
    }
}

/// `POST /v1/shutdown`: auth, malformed body, then a drain that stops accepting
/// TCP and lets the process exit cleanly.
///
/// Uses `wait:true` so the response must flush before process exit.
#[test]
fn control_shutdown_drains_and_exits() {
    let mut d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "shutdown-token")
        .start();
    let url = d.control_url.clone().unwrap();
    let bearer = format!("Bearer {}", d.control_token.as_ref().unwrap());
    let agent = agent();

    let r = post_json(
        &agent,
        &format!("{url}/v1/shutdown"),
        ("Authorization", "Bearer wrong"),
        "{}",
    );
    assert_eq!(r.status().as_u16(), 401);
    let r = post_json(
        &agent,
        &format!("{url}/v1/shutdown"),
        ("Authorization", &bearer),
        "not json",
    );
    assert_eq!(r.status().as_u16(), 400);
    // Still serving after a rejected request.
    assert!(d.child.try_wait().unwrap().is_none());
    assert!(query_soa(&d.addr, "example.com.", None).1 >= 1);

    let mut r = post_json(
        &agent,
        &format!("{url}/v1/shutdown"),
        ("Authorization", &bearer),
        r#"{"wait":true,"timeout_secs":15}"#,
    );
    assert_eq!(
        r.status().as_u16(),
        200,
        "wait:true must return before process exit"
    );
    let body = read_json(&mut r);
    assert_eq!(body["shutting_down"], true, "{body}");
    assert_eq!(
        body["complete"], true,
        "wait:true should report complete: {body}"
    );

    // Process exits on its own (no kill from the harness).
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = d.child.try_wait().unwrap() {
            break st;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon did not exit after shutdown"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "unclean exit: {status}");
    assert!(
        std::net::TcpStream::connect_timeout(&d.addr.parse().unwrap(), Duration::from_millis(200))
            .is_err(),
        "listener still accepting after shutdown"
    );
}

#[test]
fn control_config_dump_cli_only_unavailable() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let auth = format!("Bearer {token}");
    let agent = agent();

    let loaded = agent
        .get(&format!("{url}/v1/config"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(loaded.status().as_u16(), 503);

    let effective = agent
        .get(&format!("{url}/v1/config/effective"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(effective.status().as_u16(), 503);

    let mut summary = agent
        .get(&format!("{url}/v1/config/summary"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(summary.status().as_u16(), 200);
    let body = read_json(&mut summary);
    assert!(body["zone_count"].as_u64().unwrap() >= 1);
}

#[test]
fn control_config_dump_with_toml() {
    use dwg_dnssec_signer::test_support::inline_common::keygen_under_root;

    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    keygen_under_root(&keys_root, "example.com.");
    dwg_dnssec_signer::test_support::inline_common::write_zone_file(
        &zones_root.join("example.com.zone"),
        "example.com.",
        1,
    );
    let secret = dir.path().join("secrets/xfer.b64");
    dwg_dnssec_signer::test_support::inline_common::write_tsig_secret(&secret);

    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "info"
log_format = "text"
metrics_listen = ""
control_token = "file-token-should-not-leak"
[paths]
keys_root = "keys"
zones_root = "zones"
[[tsig.keys]]
name = "xfer."
algorithm = "hmac-sha256"
secret_base64 = "dGVzdHNlY3JldHRlc3RzZWNyZXQ="
[[zones]]
name = "example.com."
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    )
    .unwrap();

    let d = DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", "test-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let auth = format!("Bearer {token}");
    let agent = agent();

    let mut loaded = agent
        .get(&format!("{url}/v1/config"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(loaded.status().as_u16(), 200);
    let loaded_toml = loaded.body_mut().read_to_string().unwrap();
    assert!(
        !loaded_toml.contains("file-token-should-not-leak"),
        "{loaded_toml}"
    );
    assert!(
        !loaded_toml.contains("dGVzdHNlY3JldHRlc3RzZWNyZXQ="),
        "{loaded_toml}"
    );
    assert!(
        loaded_toml.contains("control_token = \"<redacted>\""),
        "{loaded_toml}"
    );
    assert!(
        loaded_toml.contains("secret_base64 = \"<redacted>\""),
        "{loaded_toml}"
    );

    let mut effective = agent
        .get(&format!("{url}/v1/config/effective"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(effective.status().as_u16(), 200);
    let toml = effective.body_mut().read_to_string().unwrap();
    assert!(toml.contains("listen ="), "{toml}");
    assert!(toml.contains("<redacted>"), "{toml}");
    assert!(!toml.contains("file-token-should-not-leak"), "{toml}");
    assert!(!toml.contains("dGVzdHNlY3JldHRlc3RzZWNyZXQ="), "{toml}");
    // CLI --listen override crystallised into effective TOML (ephemeral bind).
    assert!(toml.contains("listen = \"127.0.0.1:0\""), "{toml}");
    assert!(
        !d.addr.ends_with(":0"),
        "daemon should report the bound DNS address, got {}",
        d.addr
    );
}

fn zone_apexes(body: &serde_json::Value) -> Vec<String> {
    body["zones"]
        .as_array()
        .unwrap()
        .iter()
        .map(|z| z["apex"].as_str().unwrap().to_string())
        .collect()
}

/// Two catalogs, two scoped API keys: list/get/roll isolation, 404 vs 403,
/// break-glass still sees every zone. No-groups configs stay daemon-wide
/// (covered by the other tests in this file).
#[test]
fn control_tenant_catalog_isolation() {
    use dwg_dnssec_signer::test_support::inline_common::{
        keygen_under_root, write_catalog_zone, write_zone_file,
    };

    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    for z in [
        "alpha.catalog.",
        "alpha.example.",
        "beta.catalog.",
        "beta.example.",
    ] {
        keygen_under_root(&keys_root, z);
    }
    write_catalog_zone(
        &zones_root.join("alpha.catalog.zone"),
        "alpha.catalog.",
        1,
        &[("m1", "alpha.example.", None)],
    );
    write_catalog_zone(
        &zones_root.join("beta.catalog.zone"),
        "beta.catalog.",
        1,
        &[("m1", "beta.example.", None)],
    );
    write_zone_file(&zones_root.join("alpha.example.zone"), "alpha.example.", 1);
    write_zone_file(&zones_root.join("beta.example.zone"), "beta.example.", 1);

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
[daemon.proxy_auth]
enabled = true
[daemon.authz]
admin_groups = ["platform-admin"]
operator_groups = ["platform-ops"]
read_groups = ["platform-read"]
[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "alpha.catalog."
template = "sec"
bootstrap = "zones/alpha.catalog.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "beta.catalog."
template = "sec"
bootstrap = "zones/beta.catalog.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[authz.groups]]
name = "alpha"
idp_groups = ["alpha-staff"]
catalogs = ["alpha.catalog."]
[[authz.groups.grants]]
idp_group = "alpha-view"
privileges = ["view"]
[[authz.groups.grants]]
idp_group = "alpha-ops"
privileges = ["view", "operate", "keyroll"]
[[authz.groups]]
name = "beta"
idp_groups = ["beta-ops"]
catalogs = ["beta.catalog."]
[[authz.groups.grants]]
idp_group = "beta-ops"
privileges = ["view", "operate", "keyroll"]
"#,
    )
    .unwrap();

    let d = DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", "tenant-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let bearer = format!("Bearer {}", d.control_token.as_ref().unwrap());
    let agent = agent();

    let mut all = agent
        .get(&format!("{url}/v1/zones"))
        .header("Authorization", &bearer)
        .call()
        .unwrap();
    assert_eq!(all.status().as_u16(), 200);
    let all_apex = zone_apexes(&read_json(&mut all));
    for z in [
        "alpha.catalog.",
        "alpha.example.",
        "beta.catalog.",
        "beta.example.",
    ] {
        assert!(
            all_apex.iter().any(|a| a == z),
            "missing {z} in {all_apex:?}"
        );
    }

    let mut minted_alpha = post_json(
        &agent,
        &format!("{url}/v1/api-keys"),
        ("Authorization", &bearer),
        r#"{"name":"alpha","groups":[{"name":"alpha","privileges":["view","operate","keyroll"]}]}"#,
    );
    assert_eq!(
        minted_alpha.status().as_u16(),
        200,
        "{}",
        read_json(&mut minted_alpha)
    );
    let alpha_secret = read_json(&mut minted_alpha)["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let mut minted_view = post_json(
        &agent,
        &format!("{url}/v1/api-keys"),
        ("Authorization", &bearer),
        r#"{"name":"alpha-view","groups":[{"name":"alpha","privileges":["view"]}]}"#,
    );
    assert_eq!(
        minted_view.status().as_u16(),
        200,
        "{}",
        read_json(&mut minted_view)
    );
    let view_secret = read_json(&mut minted_view)["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let mut minted_beta = post_json(
        &agent,
        &format!("{url}/v1/api-keys"),
        ("Authorization", &bearer),
        r#"{"name":"beta","groups":[{"name":"beta","privileges":["view","operate","keyroll"]}]}"#,
    );
    assert_eq!(
        minted_beta.status().as_u16(),
        200,
        "{}",
        read_json(&mut minted_beta)
    );
    let beta_secret = read_json(&mut minted_beta)["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let mut listed = agent
        .get(&format!("{url}/v1/zones"))
        .header("X-API-Key", &alpha_secret)
        .call()
        .unwrap();
    assert_eq!(listed.status().as_u16(), 200);
    let alpha_apex = zone_apexes(&read_json(&mut listed));
    assert!(alpha_apex.iter().any(|a| a == "alpha.example."));
    assert!(alpha_apex.iter().any(|a| a == "alpha.catalog."));
    assert!(!alpha_apex.iter().any(|a| a.starts_with("beta.")));

    let own = agent
        .get(&format!("{url}/v1/zones/alpha.example."))
        .header("X-API-Key", &alpha_secret)
        .call()
        .unwrap();
    assert_eq!(own.status().as_u16(), 200);
    let foreign = agent
        .get(&format!("{url}/v1/zones/beta.example."))
        .header("X-API-Key", &alpha_secret)
        .call()
        .unwrap();
    assert_eq!(foreign.status().as_u16(), 404);

    let refresh_own = post_json(
        &agent,
        &format!("{url}/v1/zones/alpha.example./refresh"),
        ("X-API-Key", &alpha_secret),
        r#"{"force":true}"#,
    );
    assert_ne!(refresh_own.status().as_u16(), 403);
    assert_ne!(refresh_own.status().as_u16(), 404);
    let refresh_foreign = post_json(
        &agent,
        &format!("{url}/v1/zones/beta.example./refresh"),
        ("X-API-Key", &alpha_secret),
        r#"{"force":true}"#,
    );
    assert_eq!(refresh_foreign.status().as_u16(), 404);

    let view_refresh = post_json(
        &agent,
        &format!("{url}/v1/zones/alpha.example./refresh"),
        ("X-API-Key", &view_secret),
        r#"{"force":true}"#,
    );
    assert_eq!(view_refresh.status().as_u16(), 403);
    let view_roll = post_json(
        &agent,
        &format!("{url}/v1/zones/alpha.example./rollover"),
        ("X-API-Key", &view_secret),
        r#"{"method":"zsk_pre_publication"}"#,
    );
    assert_eq!(view_roll.status().as_u16(), 403);
    let foreign_roll = post_json(
        &agent,
        &format!("{url}/v1/zones/beta.example./rollover"),
        ("X-API-Key", &alpha_secret),
        r#"{"method":"zsk_pre_publication"}"#,
    );
    assert_eq!(foreign_roll.status().as_u16(), 404);
    let own_roll = post_json(
        &agent,
        &format!("{url}/v1/zones/alpha.example./rollover"),
        ("X-API-Key", &alpha_secret),
        r#"{"method":"zsk_pre_publication"}"#,
    );
    assert_ne!(own_roll.status().as_u16(), 403);
    assert_ne!(own_roll.status().as_u16(), 404);

    let shutdown = post_json(
        &agent,
        &format!("{url}/v1/shutdown"),
        ("X-API-Key", &alpha_secret),
        "{}",
    );
    assert_eq!(shutdown.status().as_u16(), 403);

    let mut beta_list = agent
        .get(&format!("{url}/v1/zones"))
        .header("X-API-Key", &beta_secret)
        .call()
        .unwrap();
    let beta_apex = zone_apexes(&read_json(&mut beta_list));
    assert!(beta_apex.iter().any(|a| a == "beta.example."));
    assert!(!beta_apex.iter().any(|a| a.starts_with("alpha.")));

    let mut me = agent
        .get(&format!("{url}/v1/authz/me"))
        .header("X-API-Key", &alpha_secret)
        .call()
        .unwrap();
    assert_eq!(me.status().as_u16(), 200);
    let me_body = read_json(&mut me);
    assert_eq!(me_body["tenant_mode"], true);
    assert_eq!(me_body["groups"][0]["group"], "alpha");

    let groups_denied = agent
        .get(&format!("{url}/v1/authz/groups"))
        .header("X-API-Key", &alpha_secret)
        .call()
        .unwrap();
    assert_eq!(groups_denied.status().as_u16(), 403);

    // IdP tenant login: unmatched users get no implicit read; alpha-ops is scoped.
    let unmatched = agent
        .get(&format!("{url}/v1/zones"))
        .header("X-Auth-Request-Email", "nobody@example.test")
        .header("X-Auth-Request-Groups", "other")
        .call()
        .unwrap();
    assert_eq!(unmatched.status().as_u16(), 403);
    let mut idp = agent
        .get(&format!("{url}/v1/zones"))
        .header("X-Auth-Request-Email", "ops@alpha.test")
        .header("X-Auth-Request-Groups", "alpha-ops")
        .call()
        .unwrap();
    assert_eq!(idp.status().as_u16(), 200);
    let idp_apex = zone_apexes(&read_json(&mut idp));
    assert!(idp_apex.iter().any(|a| a == "alpha.example."));
    assert!(!idp_apex.iter().any(|a| a.starts_with("beta.")));
    let idp_foreign = agent
        .get(&format!("{url}/v1/zones/beta.example."))
        .header("X-Auth-Request-Email", "ops@alpha.test")
        .header("X-Auth-Request-Groups", "alpha-ops")
        .call()
        .unwrap();
    assert_eq!(idp_foreign.status().as_u16(), 404);

    let still = agent
        .get(&format!("{url}/v1/zones/beta.example."))
        .header("Authorization", &bearer)
        .call()
        .unwrap();
    assert_eq!(still.status().as_u16(), 200);

    let bin = assert_cmd::cargo::cargo_bin("dwg-dnssec-signer-inline");
    let ctl = Command::new(&bin)
        .args(["ctl", "--url", url, "--api-key", &alpha_secret, "zones"])
        .output()
        .unwrap();
    assert!(
        ctl.status.success(),
        "ctl --api-key zones: {} {}",
        String::from_utf8_lossy(&ctl.stdout),
        String::from_utf8_lossy(&ctl.stderr)
    );
    let ctl_json: serde_json::Value = serde_json::from_slice(&ctl.stdout).unwrap();
    let ctl_apex = zone_apexes(&ctl_json);
    assert!(ctl_apex.iter().any(|a| a == "alpha.example."));
    assert!(!ctl_apex.iter().any(|a| a.starts_with("beta.")));
}

#[test]
fn control_transfers_list_filter_and_auth() {
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .control("127.0.0.1:0", "test-token")
        .metrics()
        .start();
    let url = d.control_url.as_ref().unwrap();
    let token = d.control_token.as_ref().unwrap();
    let auth = format!("Bearer {token}");
    let agent = agent();

    let unauth = agent.get(&format!("{url}/v1/transfers")).call().unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let _ = axfr_pull(&d.addr, "example.com.", None);

    let mut listed = agent
        .get(&format!("{url}/v1/transfers"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(listed.status().as_u16(), 200);
    let body = read_json(&mut listed);
    let rows = body["transfers"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|t| t["direction"] == "out" && t["kind"] == "axfr"),
        "outbound AXFR should appear after a pull: {body}"
    );
    for t in rows {
        if t["direction"] == "in" {
            assert!(t.get("percent").is_none() || t["percent"].is_null());
        }
        assert!(t["started_unix_ms"].as_u64().unwrap_or(0) > 0, "{t}");
        if t["live"] == true {
            assert!(t.get("ended_unix_ms").is_none() || t["ended_unix_ms"].is_null());
        } else {
            assert!(
                t["ended_unix_ms"].as_u64().unwrap_or(0) >= t["started_unix_ms"].as_u64().unwrap()
            );
        }
    }

    let mut axfrs = agent
        .get(&format!("{url}/v1/transfers?type=axfr"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let axfr_body = read_json(&mut axfrs);
    for t in axfr_body["transfers"].as_array().unwrap() {
        assert_eq!(t["kind"], "axfr");
    }

    let mut ixfrs = agent
        .get(&format!("{url}/v1/transfers?type=ixfr"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let ixfr_body = read_json(&mut ixfrs);
    for t in ixfr_body["transfers"].as_array().unwrap() {
        assert_eq!(t["kind"], "ixfr");
        assert_ne!(t["ixfr_fallback"], true);
    }

    let id = rows.iter().find(|t| t["direction"] == "out").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut detail = agent
        .get(&format!("{url}/v1/transfers/{id}"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(detail.status().as_u16(), 200);
    let dbody = read_json(&mut detail);
    assert_eq!(dbody["id"], id);
    assert!(dbody["samples"].is_array());

    let mut zone = agent
        .get(&format!("{url}/v1/zones/example.com./transfers?type=axfr"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    assert_eq!(zone.status().as_u16(), 200);
    let zbody = read_json(&mut zone);
    assert!(zbody["transfers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["kind"] == "axfr"));

    let mut snap = agent
        .get(&format!("{url}/v1/metrics/snapshot"))
        .header("Authorization", &auth)
        .call()
        .unwrap();
    let snap_body = read_json(&mut snap);
    assert!(
        snap_body["xfr_out_total"].as_u64().unwrap_or(0) >= 1,
        "snapshot xfr_out_total should count the AXFR: {snap_body}"
    );

    let bin = assert_cmd::cargo::cargo_bin("dwg-dnssec-signer-inline");
    let ctl = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "transfers",
            "--type",
            "axfr",
        ])
        .output()
        .unwrap();
    assert!(
        ctl.status.success(),
        "ctl transfers: {} {}",
        String::from_utf8_lossy(&ctl.stdout),
        String::from_utf8_lossy(&ctl.stderr)
    );

    let live = Command::new(&bin)
        .args(["ctl", "--url", url, "--token", token, "transfers", "--live"])
        .output()
        .unwrap();
    assert!(
        live.status.success(),
        "ctl transfers --live: {} {}",
        String::from_utf8_lossy(&live.stdout),
        String::from_utf8_lossy(&live.stderr)
    );
    let live_body: serde_json::Value = serde_json::from_slice(&live.stdout).unwrap();
    for t in live_body["transfers"].as_array().unwrap() {
        assert_eq!(t["live"], true, "{t}");
    }

    let in_flight = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "transfers",
            "--in-flight",
        ])
        .output()
        .unwrap();
    assert!(
        in_flight.status.success(),
        "ctl transfers --in-flight: {} {}",
        String::from_utf8_lossy(&in_flight.stdout),
        String::from_utf8_lossy(&in_flight.stderr)
    );
    let in_flight_body: serde_json::Value = serde_json::from_slice(&in_flight.stdout).unwrap();
    for t in in_flight_body["transfers"].as_array().unwrap() {
        assert_eq!(t["live"], true, "{t}");
    }

    let recent = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "transfers",
            "--recent",
        ])
        .output()
        .unwrap();
    assert!(
        recent.status.success(),
        "ctl transfers --recent: {} {}",
        String::from_utf8_lossy(&recent.stdout),
        String::from_utf8_lossy(&recent.stderr)
    );
    let recent_body: serde_json::Value = serde_json::from_slice(&recent.stdout).unwrap();
    let recent_rows = recent_body["transfers"].as_array().unwrap();
    assert!(
        recent_rows
            .iter()
            .any(|t| t["direction"] == "out" && t["kind"] == "axfr"),
        "completed AXFR should appear under --recent: {recent_body}"
    );
    for t in recent_rows {
        assert_eq!(t["live"], false, "{t}");
    }

    let text_transfers = Command::new(&bin)
        .args([
            "ctl",
            "--url",
            url,
            "--token",
            token,
            "--output-format",
            "text",
            "transfers",
            "--recent",
        ])
        .output()
        .unwrap();
    assert!(
        text_transfers.status.success(),
        "ctl transfers --output-format text: {} {}",
        String::from_utf8_lossy(&text_transfers.stdout),
        String::from_utf8_lossy(&text_transfers.stderr)
    );
    let text_transfers_stdout = String::from_utf8_lossy(&text_transfers.stdout);
    assert!(
        text_transfers_stdout.contains("transfers"),
        "unexpected transfers text: {text_transfers_stdout}"
    );
    assert!(
        text_transfers_stdout.contains("example.com."),
        "completed AXFR should appear in text output: {text_transfers_stdout}"
    );
    assert!(
        !text_transfers_stdout.trim_start().starts_with('{'),
        "text format should not dump JSON: {text_transfers_stdout}"
    );
}

#[test]
fn control_transfers_tenant_scope() {
    use dwg_dnssec_signer::test_support::inline_common::{
        keygen_under_root, write_catalog_zone, write_zone_file,
    };

    let dir = TempDir::new().unwrap();
    let keys_root = dir.path().join("keys");
    let zones_root = dir.path().join("zones");
    fs::create_dir_all(&zones_root).unwrap();
    for z in [
        "alpha.catalog.",
        "alpha.example.",
        "beta.catalog.",
        "beta.example.",
    ] {
        keygen_under_root(&keys_root, z);
    }
    write_catalog_zone(
        &zones_root.join("alpha.catalog.zone"),
        "alpha.catalog.",
        1,
        &[("m1", "alpha.example.", None)],
    );
    write_catalog_zone(
        &zones_root.join("beta.catalog.zone"),
        "beta.catalog.",
        1,
        &[("m1", "beta.example.", None)],
    );
    write_zone_file(&zones_root.join("alpha.example.zone"), "alpha.example.", 1);
    write_zone_file(&zones_root.join("beta.example.zone"), "beta.example.", 1);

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
[daemon.proxy_auth]
enabled = true
[daemon.authz]
admin_groups = ["platform-admin"]
operator_groups = ["platform-ops"]
read_groups = ["platform-read"]
[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "alpha.catalog."
template = "sec"
bootstrap = "zones/alpha.catalog.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "beta.catalog."
template = "sec"
bootstrap = "zones/beta.catalog.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[authz.groups]]
name = "alpha"
idp_groups = ["alpha-staff"]
catalogs = ["alpha.catalog."]
[[authz.groups.grants]]
idp_group = "alpha-view"
privileges = ["view"]
[[authz.groups]]
name = "beta"
idp_groups = ["beta-ops"]
catalogs = ["beta.catalog."]
[[authz.groups.grants]]
idp_group = "beta-ops"
privileges = ["view", "operate"]
"#,
    )
    .unwrap();

    let d = DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", "tenant-token")
        .start();
    let url = d.control_url.as_ref().unwrap();
    let bearer = format!("Bearer {}", d.control_token.as_ref().unwrap());
    let agent = agent();

    let mut minted_view = post_json(
        &agent,
        &format!("{url}/v1/api-keys"),
        ("Authorization", &bearer),
        r#"{"name":"alpha-view","groups":[{"name":"alpha","privileges":["view"]}]}"#,
    );
    assert_eq!(
        minted_view.status().as_u16(),
        200,
        "{}",
        read_json(&mut minted_view)
    );
    let secret = read_json(&mut minted_view)["secret"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = axfr_pull(&d.addr, "alpha.example.", None);
    let _ = axfr_pull(&d.addr, "beta.example.", None);

    let mut listed = agent
        .get(&format!("{url}/v1/transfers"))
        .header("X-API-Key", &secret)
        .call()
        .unwrap();
    assert_eq!(listed.status().as_u16(), 200);
    let body = read_json(&mut listed);
    let rows = body["transfers"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|t| t["zone"].as_str().unwrap_or("").starts_with("alpha.")),
        "tenant should see alpha transfers: {body}"
    );
    for t in rows {
        let zone = t["zone"].as_str().unwrap_or("");
        assert!(
            !zone.starts_with("beta."),
            "tenant must not see beta transfers: {body}"
        );
    }

    let foreign = agent
        .get(&format!("{url}/v1/zones/beta.example./transfers"))
        .header("X-API-Key", &secret)
        .call()
        .unwrap();
    assert_eq!(foreign.status().as_u16(), 404);
}
