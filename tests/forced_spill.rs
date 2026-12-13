//! Force external sort spill with a tiny memory limit.

use assert_cmd::Command;
use std::fs;
use tempfile::tempdir;

#[cfg(not(target_os = "linux"))]
#[test]
fn unsupported_direct_io_is_rejected_before_scratch_cleanup() {
    let dir = tempdir().unwrap();
    let marker = dir.path().join("marker");
    fs::write(&marker, "keep").unwrap();
    for action in ["sign", "verify"] {
        let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("dwg-dnssec-signer");
        cmd.args([
            action,
            "--zone",
            "example.",
            "--input",
            "zone",
            "--direct-io",
            "--start-clean",
            "--tmpdir",
        ])
        .arg(dir.path());
        if action == "sign" {
            cmd.args(["--output", "signed", "--key", "key"]);
        }
        let result = cmd.assert().failure();
        assert!(String::from_utf8_lossy(&result.get_output().stderr).contains("requires Linux"));
        assert_eq!(fs::read(&marker).unwrap(), b"keep");
    }
}

#[test]
fn spill_with_tiny_limit() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();

    // Build a zone with many owners so the arena must spill under 8M usable.
    let mut zone = String::from(
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n",
    );
    for i in 0..5000 {
        zone.push_str(&format!(
            "h{i}.example.com. 3600 IN A 192.0.2.{}\n",
            (i % 250) + 1
        ));
    }
    let zone_path = dir.path().join("big.zone");
    fs::write(&zone_path, zone).unwrap();
    let out = dir.path().join("big.signed");
    let tmp = dir.path().join("tmp");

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
            "nsec3",
            "--nsec3-opt-out",
            "--memory-limit",
            "8M",
            "--stats",
        ])
        .arg("--input")
        .arg(&zone_path)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(&tmp)
        .assert()
        .success();

    let signed = fs::read_to_string(&out).unwrap();
    assert!(signed.contains("h0.example.com."));
    assert!(signed.contains("h4999.example.com."));
    assert!(signed.contains("RRSIG"));
}

#[cfg(target_os = "linux")]
#[test]
fn direct_and_buffered_spills_produce_identical_verified_zones() -> anyhow::Result<()> {
    use dwg_dnssec_signer::crypto::{keygen::generate_key, Algorithm};
    use dwg_dnssec_signer::mem::SpillWriter;
    let dir = tempfile::tempdir_in(".")?;
    let root = dir.path();
    match SpillWriter::create(&root.join("probe"), true) {
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return Ok(()),
        result => drop(result?),
    }
    let key = generate_key("example.", Algorithm::Ed25519, true, 0, root)?;
    let clock = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let input = root.join("input");
    let out = root.join("signed");
    fs::write(
        &input,
        "$TTL 300\n@ SOA ns admin 1 2 3 4 5\n  NS ns\nns A 192.0.2.1\n\
        cut NS ns.cut\n$GENERATE 1-4096 g$.cut A 192.0.2.2\n$GENERATE 1-1024 h$ A 192.0.2.3\n",
    )?;
    for denial in ["nsec", "nsec3"] {
        let sign = |direct| -> anyhow::Result<Vec<u8>> {
            let mut cmd = assert_cmd::cargo::cargo_bin_cmd!("dwg-dnssec-signer");
            cmd.args([
                "sign",
                "--zone",
                "example.",
                "--denial",
                denial,
                "--memory-limit",
                "8M",
                "--verify-after",
                "--threads",
                "4",
                "--quiet",
                "--now",
                &clock,
                "--zonemd",
                "sha384",
            ])
            .arg("--key")
            .arg(&key)
            .arg("--input")
            .arg(&input)
            .arg("--output")
            .arg(&out)
            .arg("--tmpdir")
            .arg(root.join("spill"));
            if direct {
                cmd.arg("--direct-io");
            }
            cmd.assert().success();
            Ok(fs::read(&out)?)
        };
        assert!(sign(false)? == sign(true)?, "different {denial} output");
    }
    Ok(())
}
