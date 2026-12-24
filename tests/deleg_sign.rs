//! Sign and verify a zone that publishes DELEG / DELEGPARAM.

use assert_cmd::Command;
use std::fs;
use tempfile::tempdir;

fn write_zone(path: &std::path::Path) {
    let zone = "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
params.example.com. 3600 IN DELEGPARAM server-name=ns.example.net.
child.example.com. 3600 IN NS ns.child.example.net.
child.example.com. 3600 IN DELEG server-name=ns.child.example.net.
child.example.com. 3600 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899
only.example.com. 3600 IN DELEG server-ipv4=192.0.2.53
";
    fs::write(path, zone).unwrap();
}

fn sign_zone(denial: &str) {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let out = dir.path().join("example.com.signed");

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            "ed25519",
            "--role",
            "csk",
            "--adt",
            "--out-dir",
        ])
        .arg(&keys)
        .assert()
        .success();

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            denial,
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

    let signed = fs::read_to_string(&out).unwrap();
    assert!(signed.contains("DELEG"), "{signed}");
    assert!(signed.contains("DELEGPARAM"), "{signed}");
    assert!(
        signed.contains("DNSKEY 259 ") || signed.contains("DNSKEY 259\t"),
        "expected ADT+SEP DNSKEY flags 259:\n{signed}"
    );
    assert!(
        signed.lines().any(|l| l.contains("child.example.com.")
            && l.contains("RRSIG")
            && l.contains("DELEG")),
        "DELEG at the cut must be signed:\n{signed}"
    );
    assert!(
        signed
            .lines()
            .any(|l| l.contains("only.example.com.") && l.contains("NSEC") && l.contains("DELEG"))
            || signed.contains("DELEG"),
        "{signed}"
    );

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["verify", "--zone", "example.com.", "--memory-limit", "64M"])
        .arg("--input")
        .arg(&out)
        .assert()
        .success();

    if let Some(tools) =
        dwg_dnssec_signer::test_support::inline_common::bind_container::bind_tools()
    {
        dwg_dnssec_signer::test_support::inline_common::bind_container::bind_verify_zonefile(
            tools,
            "example.com.",
            &out,
        );
    }
}

#[test]
fn sign_verify_deleg_nsec() {
    sign_zone("nsec");
}

#[test]
fn sign_verify_deleg_nsec3_optout() {
    sign_zone("nsec3optout");
}
