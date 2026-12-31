//! Offline `checkzone`: unsigned RFC validity, signed DNSSEC, and `--stats`.

use assert_cmd::Command;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const ZONE: &str = "example.com.";

fn cli() -> Command {
    Command::cargo_bin("dwg-dnssec-signer").unwrap()
}

fn unsigned_ok() -> &'static str {
    "\
example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 300
example.com. 86400 IN NS ns1.example.com.
ns1.example.com. 86400 IN A 192.0.2.1
www.example.com. 300 IN A 192.0.2.2
deleg.example.com. 300 IN NS ns.deleg.example.com.
ns.deleg.example.com. 300 IN A 192.0.2.3
sec.example.com. 300 IN NS ns.elsewhere.net.
sec.example.com. 300 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899
"
}

fn write_zone(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).unwrap();
    path
}

fn stderr_of(assert: assert_cmd::assert::Assert) -> String {
    String::from_utf8(assert.get_output().stderr.clone()).unwrap()
}

fn checkzone(dir: &Path, input: &Path) -> Command {
    let mut cmd = cli();
    cmd.args([
        "checkzone",
        "--zone",
        ZONE,
        "--memory-limit",
        "64M",
        "--quiet",
    ])
    .arg("--input")
    .arg(input)
    .arg("--tmpdir")
    .arg(dir.join("spill"));
    cmd
}

fn keygen(dir: &Path) -> PathBuf {
    let keys = dir.join("keys");
    fs::create_dir_all(&keys).unwrap();
    cli()
        .args([
            "keygen",
            "--zone",
            ZONE,
            "--algorithm",
            "ecdsap256sha256",
            "--role",
            "csk",
            "--out-dir",
        ])
        .arg(&keys)
        .assert()
        .success();
    keys
}

fn sign(dir: &Path, keys: &Path, input: &Path, extra: &[&str]) -> PathBuf {
    let out = dir.join("out.signed");
    let mut cmd = cli();
    cmd.args(["sign", "--zone", ZONE, "--memory-limit", "64M", "--quiet"])
        .args(extra)
        .arg("--input")
        .arg(input)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(keys)
        .arg("--tmpdir")
        .arg(dir.join("spill-sign"));
    cmd.assert().success();
    out
}

#[test]
fn unsigned_valid_zone_succeeds() {
    let dir = tempdir().unwrap();
    let input = write_zone(dir.path(), "in.zone", unsigned_ok());
    checkzone(dir.path(), &input).assert().success();
}

#[test]
fn unsigned_cname_with_a_fails() {
    let dir = tempdir().unwrap();
    let mut text = unsigned_ok().to_string();
    text.push_str("bad.example.com. 300 IN CNAME www.example.com.\n");
    text.push_str("bad.example.com. 300 IN A 192.0.2.9\n");
    let input = write_zone(dir.path(), "in.zone", &text);
    let err = stderr_of(checkzone(dir.path(), &input).assert().failure());
    assert!(err.contains("CNAME"), "{err}");
}

#[test]
fn unsigned_missing_apex_ns_fails() {
    let dir = tempdir().unwrap();
    let text = "\
example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 300
www.example.com. 300 IN A 192.0.2.2
";
    let input = write_zone(dir.path(), "in.zone", text);
    let err = stderr_of(checkzone(dir.path(), &input).assert().failure());
    assert!(err.contains("NS"), "{err}");
}

#[test]
fn unsigned_soa_at_child_fails() {
    let dir = tempdir().unwrap();
    let mut text = unsigned_ok().to_string();
    text.push_str(
        "child.example.com. 300 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 300\n",
    );
    let input = write_zone(dir.path(), "in.zone", &text);
    let err = stderr_of(checkzone(dir.path(), &input).assert().failure());
    assert!(err.contains("SOA"), "{err}");
}

#[test]
fn unsigned_mixed_ttl_fails() {
    let dir = tempdir().unwrap();
    let mut text = unsigned_ok().to_string();
    text.push_str("mix.example.com. 300 IN A 192.0.2.8\n");
    text.push_str("mix.example.com. 600 IN A 192.0.2.8\n");
    let input = write_zone(dir.path(), "in.zone", &text);
    let err = stderr_of(checkzone(dir.path(), &input).assert().failure());
    assert!(err.contains("TTL"), "{err}");
}

#[test]
fn unsigned_missing_glue_fails() {
    let dir = tempdir().unwrap();
    let text = "\
example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 300
example.com. 86400 IN NS ns1.example.com.
";
    let input = write_zone(dir.path(), "in.zone", text);
    let err = stderr_of(checkzone(dir.path(), &input).assert().failure());
    assert!(err.contains("glue"), "{err}");
}

#[test]
fn signed_nsec_and_nsec3_succeed_and_match_verify() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let input = write_zone(dir.path(), "in.zone", unsigned_ok());
    for denial in ["nsec", "nsec3"] {
        let signed = sign(dir.path(), &keys, &input, &["--denial", denial]);
        checkzone(dir.path(), &signed).assert().success();
        cli()
            .args(["verify", "--zone", ZONE, "--memory-limit", "64M"])
            .arg("--input")
            .arg(&signed)
            .arg("--tmpdir")
            .arg(dir.path().join(format!("spill-verify-{denial}")))
            .assert()
            .success();
    }
}

#[test]
fn signed_stripped_signatures_fail() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let input = write_zone(dir.path(), "in.zone", unsigned_ok());
    let signed = sign(dir.path(), &keys, &input, &["--denial", "nsec"]);
    let stripped: String = fs::read_to_string(&signed)
        .unwrap()
        .lines()
        .filter(|l| !l.contains(" IN RRSIG "))
        .map(|l| format!("{l}\n"))
        .collect();
    let bad = write_zone(dir.path(), "stripped.zone", &stripped);
    checkzone(dir.path(), &bad).assert().failure();
}

#[test]
fn signed_broken_nsec3_fails() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let input = write_zone(dir.path(), "in.zone", unsigned_ok());
    let signed = sign(dir.path(), &keys, &input, &["--denial", "nsec3"]);
    let broken: String = fs::read_to_string(&signed)
        .unwrap()
        .lines()
        .filter(|l| !l.contains(" IN NSEC3 "))
        .map(|l| format!("{l}\n"))
        .collect();
    let bad = write_zone(dir.path(), "broken.zone", &broken);
    checkzone(dir.path(), &bad).assert().failure();
}

#[test]
fn stats_include_expiry_histogram_and_delegation_pct() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let input = write_zone(dir.path(), "in.zone", unsigned_ok());
    let signed = sign(dir.path(), &keys, &input, &["--denial", "nsec3"]);
    let out = checkzone(dir.path(), &signed)
        .args(["--stats"])
        .assert()
        .success()
        .get_output()
        .stderr
        .clone();
    let text = String::from_utf8(out).unwrap();
    for key in [
        "soonest_expiration",
        "remaining_secs",
        "[stats.expiry_histogram]",
        "lt_1d",
        "d1_7",
        "d7_14",
        "d14_30",
        "d30_90",
        "ge_90d",
        "signed_delegations_pct",
    ] {
        assert!(text.contains(key), "missing {key} in stats:\n{text}");
    }
}

#[test]
fn expire_in_fails_soon_expiring_signature() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let input = write_zone(dir.path(), "in.zone", unsigned_ok());
    let signed = sign(dir.path(), &keys, &input, &["--denial", "nsec"]);
    checkzone(dir.path(), &signed)
        .args(["--expire-in", "40d"])
        .assert()
        .failure();
}

#[test]
fn help_lists_tui() {
    let out = cli()
        .args(["checkzone", "--help"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("--tui"), "{text}");
}
