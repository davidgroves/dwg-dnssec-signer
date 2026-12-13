//! Optional interop with local BIND and ldns (alg 13 ZSK+KSK).

use assert_cmd::Command;
use std::fs;
use std::process::Command as StdCommand;
use tempfile::tempdir;

#[test]
fn bind_dnssec_verify_alg13() {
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
        Command::cargo_bin("dwg-dnssec-signer")
            .unwrap()
            .args([
                "keygen",
                "--zone",
                "example.com.",
                "--algorithm",
                "ecdsap256sha256",
                "--role",
                role,
                "--out-dir",
            ])
            .arg(&keys)
            .assert()
            .success();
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

    for (tool, args) in [
        ("dnssec-verify", &["-o", "example.com"][..]),
        ("ldns-verify-zone", &[][..]),
    ] {
        match StdCommand::new(tool).args(args).arg(&out).status() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipping: {tool} not installed");
            }
            result => assert!(result.unwrap().success(), "{tool} failed"),
        }
    }
}
