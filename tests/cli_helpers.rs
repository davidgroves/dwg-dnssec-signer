//! Offline operator helpers: nsec3-hash, revoke, tsig-keygen, ds --from-zone,
//! keygen --rrtype key, verify --expire-in, settime --print, CDS SHA-384.

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::keyfile::load_key_pair;
use dwg_dnssec_signer::denial::nsec3::{base32hex_encode, nsec3_hash_owner};
use std::fs;
use tempfile::tempdir;

fn cli() -> Command {
    Command::cargo_bin("dwg-dnssec-signer").unwrap()
}

#[test]
fn nsec3_hash_matches_rfc5155() {
    let out = cli()
        .args([
            "nsec3-hash",
            "--name",
            "example.",
            "--salt",
            "aabbccdd",
            "--iterations",
            "12",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(out).unwrap();
    let expect = nsec3_hash_owner("example.", &hex::decode("aabbccdd").unwrap(), 12).unwrap();
    assert!(
        text.contains(&base32hex_encode(&expect)),
        "unexpected nsec3-hash output: {text}"
    );
}

#[test]
fn revoke_sets_rfc5011_bit_and_new_tag() {
    let dir = tempdir().unwrap();
    let stdout = cli()
        .args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            "ed25519",
            "--role",
            "ksk",
            "--out-dir",
        ])
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let base = String::from_utf8(stdout).unwrap().trim().to_string();
    let before = load_key_pair(std::path::Path::new(&base)).unwrap();
    cli().args(["revoke", "--key", &base]).assert().success();
    let after = load_key_pair(std::path::Path::new(&base)).unwrap();
    assert_eq!(after.flags, 385);
    assert_ne!(after.key_tag, before.key_tag);
    cli().args(["revoke", "--key", &base]).assert().failure();
}

#[test]
fn tsig_keygen_writes_bind_block() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("transfer.key");
    cli()
        .args(["tsig-keygen", "--name", "transfer.example.", "--out"])
        .arg(&path)
        .assert()
        .success();
    let text = fs::read_to_string(&path).unwrap();
    let keys = dwg_dnssec_signer::inline::tsig::parse_bind_key_file(&text).unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "transfer.example.");
    assert!(!keys[0].secret.is_empty());
}

#[test]
fn keygen_rrtype_key_is_sig0_and_not_zone_dnskey() {
    let dir = tempdir().unwrap();
    let stdout = cli()
        .args([
            "keygen",
            "--zone",
            "update.example.",
            "--algorithm",
            "13",
            "--rrtype",
            "key",
            "--out-dir",
        ])
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let base = String::from_utf8(stdout).unwrap().trim().to_string();
    let key_txt = fs::read_to_string(format!("{base}.key")).unwrap();
    assert!(key_txt.contains(" IN KEY 0 3 13 "));
    assert!(load_key_pair(std::path::Path::new(&base)).is_err());
    dwg_dnssec_signer::inline::sig0::load_sig0_key(std::path::Path::new(&base), None).unwrap();
}

#[test]
fn settime_print_does_not_mutate() {
    let dir = tempdir().unwrap();
    let stdout = cli()
        .args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            "ed25519",
            "--role",
            "zsk",
            "--out-dir",
        ])
        .arg(dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let base = String::from_utf8(stdout).unwrap().trim().to_string();
    let priv_before = fs::read(format!("{base}.private")).unwrap();
    cli()
        .args(["settime", "--key", &base, "--print"])
        .assert()
        .success();
    let priv_after = fs::read(format!("{base}.private")).unwrap();
    assert_eq!(priv_before, priv_after);
}

fn write_zone(path: &std::path::Path) {
    fs::write(
        path,
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n\
         www.example.com. 3600 IN A 192.0.2.2\n",
    )
    .unwrap();
}

#[test]
fn ds_from_zone_and_cds_sha384_and_expire_in() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    cli()
        .args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            "ed25519",
            "--role",
            "csk",
            "--out-dir",
        ])
        .arg(&keys)
        .assert()
        .success();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let signed = dir.path().join("example.com.signed");
    cli()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            "nsec",
            "--memory-limit",
            "64M",
            "--cds",
            "--cds-digest",
            "sha256,sha384",
        ])
        .arg("--input")
        .arg(&zone)
        .arg("--output")
        .arg(&signed)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp-sign"))
        .assert()
        .success();
    let text = fs::read_to_string(&signed).unwrap();
    assert!(text
        .lines()
        .any(|l| l.contains(" IN CDS ") && l.contains(" 15 2 ")));
    assert!(text
        .lines()
        .any(|l| l.contains(" IN CDS ") && l.contains(" 15 4 ")));

    let ds_out = cli()
        .args(["ds", "--from-zone"])
        .arg(&signed)
        .args(["--zone", "example.com.", "--digest", "sha256"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let ds_text = String::from_utf8(ds_out).unwrap();
    assert!(ds_text.contains(" IN DS "));

    cli()
        .args(["verify", "--zone", "example.com.", "--memory-limit", "64M"])
        .arg("--input")
        .arg(&signed)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp-verify"))
        .assert()
        .success();

    cli()
        .args([
            "verify",
            "--zone",
            "example.com.",
            "--memory-limit",
            "64M",
            "--expire-in",
            "40d",
        ])
        .arg("--input")
        .arg(&signed)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp-expire"))
        .assert()
        .failure();
}
