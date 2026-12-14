//! Optional interop with local BIND and ldns (headline algs 8 + 13).
//!
//! Soft-skips when `dnssec-verify` / `ldns-verify-zone` are absent unless
//! `DWG_REQUIRE_BIND_TOOLS=1` (set by prep-release integration).

use assert_cmd::Command;
use std::fs;
use std::process::Command as StdCommand;
use tempfile::tempdir;

fn require_tools() -> bool {
    std::env::var_os("DWG_REQUIRE_BIND_TOOLS").is_some()
        || std::env::var_os("DWG_REQUIRE_BIND_CONTAINER").is_some()
}

fn tool_available(tool: &str) -> bool {
    StdCommand::new("sh")
        .args(["-c", &format!("command -v {tool} >/dev/null 2>&1")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn ensure_tool(tool: &str) {
    if tool_available(tool) {
        return;
    }
    if require_tools() {
        panic!("{tool} required (DWG_REQUIRE_BIND_TOOLS / DWG_REQUIRE_BIND_CONTAINER set)");
    }
    eprintln!("skipping: {tool} not installed");
}

fn sign_zone(alg: &str, bits: Option<&str>) {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    fs::write(
        &zone,
        "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
",
    )
    .unwrap();
    let out = dir.path().join("example.com.signed");

    for role in ["ksk", "zsk"] {
        let mut cmd = Command::cargo_bin("dwg-dnssec-signer").unwrap();
        cmd.args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            alg,
            "--role",
            role,
            "--out-dir",
        ])
        .arg(&keys);
        if let Some(b) = bits {
            cmd.args(["--bits", b]);
        }
        cmd.assert().success();
    }

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            "nsec",
            "--inception",
            "-1h",
            "--memory-limit",
            "64M",
        ])
        .arg("--input")
        .arg(&zone)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp"))
        .assert()
        .success();

    let mut ran_any = false;
    for (tool, args) in [
        ("dnssec-verify", &["-o", "example.com"][..]),
        ("ldns-verify-zone", &[][..]),
    ] {
        if !tool_available(tool) {
            ensure_tool(tool);
            continue;
        }
        ran_any = true;
        let status = StdCommand::new(tool).args(args).arg(&out).status().unwrap();
        assert!(status.success(), "{tool} failed for algorithm {alg}");
    }
    if !ran_any && require_tools() {
        panic!("no BIND/ldns verify tools available but required");
    }
}

#[test]
fn bind_dnssec_verify_alg13() {
    sign_zone("ecdsap256sha256", None);
}

#[test]
fn bind_dnssec_verify_alg8() {
    sign_zone("rsasha256", Some("2048"));
}
