//! Env-gated interop with Verisign `pqc_ldns` (patched for draft cSHAKE + alg 19).
//!
//! Skips unless `docker` can run image `DWG_PQC_LDNS_IMAGE` (default `pqc_ldns:latest`).
//! Force failure when missing with `DWG_REQUIRE_PQC_LDNS=1`.

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::{keygen::generate_key, Algorithm};
use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;
use tempfile::tempdir;

fn image() -> String {
    std::env::var("DWG_PQC_LDNS_IMAGE").unwrap_or_else(|_| "pqc_ldns:latest".into())
}

fn require() -> bool {
    matches!(
        std::env::var("DWG_REQUIRE_PQC_LDNS").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

fn docker_image_ready(img: &str) -> Result<(), String> {
    let out = StdCommand::new("docker")
        .args(["image", "inspect", img])
        .output()
        .map_err(|e| format!("docker not available: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("image {img} not present"))
    }
}

fn skip_or_fail(why: &str) {
    if require() {
        panic!("DWG_REQUIRE_PQC_LDNS set but {why}");
    }
    eprintln!("skipping mtl interop: {why}");
}

fn write_zone(path: &Path) {
    fs::write(
        path,
        "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
",
    )
    .unwrap();
}

#[test]
fn verisign_ldns_verifies_our_alg19_zone() {
    let img = image();
    if let Err(e) = docker_image_ready(&img) {
        skip_or_fail(&e);
        return;
    }

    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    let signed = dir.path().join("example.com.signed");
    write_zone(&zone);
    generate_key("example.com.", Algorithm::Mtlmldsa44, true, 0, &keys).unwrap();

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            "nsec",
            "--memory-limit",
            "64M",
            "--verify-after",
        ])
        .arg("--input")
        .arg(&zone)
        .arg("--output")
        .arg(&signed)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp"))
        .assert()
        .success();

    // Trust anchor: apex DNSKEY lines from the signed zone.
    let body = fs::read_to_string(&signed).unwrap();
    let anchors: String = body
        .lines()
        .filter(|l| {
            let mut w = l.split_whitespace().skip(3);
            w.next() == Some("DNSKEY")
        })
        .fold(String::new(), |mut acc, l| {
            acc.push_str(l);
            acc.push('\n');
            acc
        });
    let anchor = dir.path().join("trust.dnskey");
    fs::write(&anchor, anchors).unwrap();

    let mount = dir.path().to_str().unwrap();
    let out = StdCommand::new("docker")
        .args([
            "run",
            "--rm",
            "-v",
            &format!("{mount}:/work:ro"),
            &img,
            "ldns-verify-zone",
            "-k",
            "/work/trust.dnskey",
            "/work/example.com.signed",
        ])
        .output()
        .expect("docker run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "ldns-verify-zone failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
