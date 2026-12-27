//! End-to-end: keygen → sign → verify for a small zone (alg 13 and 15).

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::{keygen::generate_key, Algorithm};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

fn write_zone(path: &std::path::Path) {
    let zone = "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
www.example.com. 3600 IN A 192.0.2.2
deleg.example.com. 3600 IN NS ns.other.example.
secure.example.com. 3600 IN NS ns.secure.example.
secure.example.com. 3600 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899
";
    fs::write(path, zone).unwrap();
}

#[test]
fn sign_and_verify_ecdsa_p256() {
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
            "ecdsap256sha256",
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
            "nsec3optout",
            "--memory-limit",
            "64M",
            "--stats",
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

    let tmp_dir = dir.path().join("tmp");
    assert!(tmp_dir.is_dir(), "--tmpdir should remain");
    let leftover: Vec<_> = fs::read_dir(&tmp_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        leftover.is_empty(),
        "tmpdir should be emptied after sign: {:?}",
        leftover.iter().map(|e| e.path()).collect::<Vec<_>>()
    );

    let signed = fs::read_to_string(&out).unwrap();
    assert!(signed.contains("DNSKEY"));
    assert!(signed.contains("RRSIG"));
    assert!(signed.contains("NSEC3"));
    assert!(signed.contains("NSEC3PARAM"));

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["verify", "--zone", "example.com.", "--memory-limit", "64M"])
        .arg("--input")
        .arg(&out)
        .assert()
        .success();
}

#[test]
fn low_memory_warning_is_once_per_invocation_before_stats() {
    let dir = tempdir().unwrap();
    let zone = dir.path().join("example.com.zone");
    let signed = dir.path().join("example.com.signed");
    write_zone(&zone);
    let cli = || Command::cargo_bin("dwg-dnssec-signer").unwrap();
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
        .arg(dir.path())
        .assert()
        .success();

    // The runner's cgroup may put auto on either side of the threshold.
    let auto = dwg_dnssec_signer::mem::parse_memory_limit("auto").unwrap();
    for (limit, warn) in [
        ("512M", true),
        ("1073741823", true),
        ("1G", false),
        ("1024M", false),
        ("1073741825", false),
        ("auto", auto < 1 << 30),
    ] {
        for op in ["sign", "verify"] {
            let mut cmd = cli();
            cmd.args([
                op,
                "--zone",
                "example.com.",
                "--memory-limit",
                limit,
                "--stats",
            ]);
            if op == "sign" {
                cmd.args(["--quiet", "--verify-after", "--key-dir"])
                    .arg(dir.path())
                    .arg("--input")
                    .arg(&zone)
                    .arg("--output")
                    .arg(&signed);
            } else {
                cmd.arg("--input").arg(&signed);
            }
            let result = cmd.assert().success();
            let err = String::from_utf8_lossy(&result.get_output().stderr);
            let (before, stats) = err.split_once("[stats]\n").expect("missing TOML stats");
            let prefix = "WARNING: --memory-limit";
            assert_eq!(
                before.matches(prefix).count(),
                usize::from(warn),
                "{op} {limit}: {err}"
            );
            assert!(!stats.contains(prefix), "{op} {limit}: {err}");
            if warn {
                assert!(
                    before.contains("less than 1 GiB of memory is untested"),
                    "{err}"
                );
            }
            if limit == "1073741823" {
                assert!(before.contains("1073741823 bytes"), "{err}");
            }
        }
    }
}

#[test]
fn sign_nsec_ed25519() {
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
            "nsec",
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
    assert!(signed.contains("NSEC"));
    assert!(!signed.contains("NSEC3PARAM"));
}

fn assert_signed_parity(dir: &Path, zone: &Path, extra: &[&str]) {
    let keys = dir.join("keys");
    fs::create_dir(&keys).unwrap();
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
    // Freeze *after* keygen. A fixed historical --now excludes the test
    // key entirely and used to compare two unsigned outputs successfully.
    let now = time::OffsetDateTime::now_utc().unix_timestamp().to_string();
    let sign = |threads: &str| {
        let out = dir.join(format!("out{threads}.signed"));
        Command::cargo_bin("dwg-dnssec-signer")
            .unwrap()
            .args([
                "sign",
                "--zone",
                "example.com.",
                "--denial",
                "nsec3optout",
                "--memory-limit",
                "512M",
                "--threads",
                threads,
                "--now",
                &now,
                "--verify-after",
                "--quiet",
            ])
            .args(extra)
            .arg("--input")
            .arg(zone)
            .arg("--output")
            .arg(&out)
            .arg("--key-dir")
            .arg(&keys)
            .arg("--tmpdir")
            .arg(dir.join(format!("tmp{threads}")))
            .assert()
            .success();
        let signed = fs::read_to_string(out).unwrap();
        for fields in [
            &["DNSKEY", "257", "3", "15"][..],
            &["RRSIG", "DNSKEY", "15"],
            &["RRSIG", "A", "15"],
        ] {
            assert!(
                signed.lines().any(|line| {
                    line.split_whitespace()
                        .skip(3)
                        .take(fields.len())
                        .eq(fields.iter().copied())
                }),
                "missing {fields:?} with {threads} threads"
            );
        }
        signed
    };
    let serial = sign("1");
    let parallel = sign("4");
    assert!(
        serial == parallel,
        "signed output differs across thread counts"
    );
}

#[test]
fn threads_parity_large_flat_zone() {
    // >8 MiB flat dump exercises the parallel parse path; Ed25519 signatures
    // are deterministic, so --threads 1 and --threads 4 must produce
    // byte-identical output (validates the ordered sign window).
    let dir = tempdir().unwrap();
    let zone = dir.path().join("big.zone");
    let mut text = String::from(
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 7 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n",
    );
    // 8 A records per owner (one RRset): pads the file past the parallel
    // parse threshold without adding signatures per byte.
    for i in 0..32_000u32 {
        for j in 0..8u32 {
            text.push_str(&format!("h{i}.example.com. 3600 IN A 192.0.2.{j}\n"));
        }
    }
    assert!(text.len() > 8 * 1024 * 1024);
    fs::write(&zone, text).unwrap();
    assert_signed_parity(dir.path(), &zone, &[]);
}

#[test]
fn threads_parity_segmented_delegations_opt_out() {
    // Segmented scan+sign (threads > 1, NSEC3) must be byte-identical to
    // the serial path on a zone with delegation cuts, glue/occluded names,
    // secure (DS) and insecure delegations, and empty non-terminals.
    // Tiny --segment-* limits force splits at many child boundaries; a
    // split inside a delegation subtree would lose the cut state and leak
    // glue/occluded owners into the output and the NSEC3 chain.
    let dir = tempdir().unwrap();
    let zone = dir.path().join("seg.zone");
    let mut text = String::from(
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 7 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n",
    );
    for i in 0..60u32 {
        let c = format!("c{i}.example.com.");
        match i % 4 {
            0 => {
                text.push_str(&format!("{c} 3600 IN NS ns1.{c}\n"));
                text.push_str(&format!("{c} 3600 IN NS ns2.example.com.\n"));
                text.push_str(&format!("ns1.{c} 3600 IN A 192.0.2.53\n"));
                text.push_str(&format!("hidden.{c} 3600 IN A 192.0.2.99\n"));
            }
            1 => {
                text.push_str(&format!("{c} 3600 IN NS ns1.{c}\n"));
                text.push_str(&format!(
                    "{c} 3600 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\n"
                ));
                text.push_str(&format!("ns1.{c} 3600 IN A 192.0.2.53\n"));
            }
            2 => {
                text.push_str(&format!("{c} 3600 IN A 192.0.2.1\n"));
                text.push_str(&format!("a.b.{c} 3600 IN A 192.0.2.2\n"));
                text.push_str(&format!("x.y.b.{c} 3600 IN A 192.0.2.3\n"));
            }
            _ => {
                text.push_str(&format!("{c} 3600 IN A 192.0.2.1\n"));
                text.push_str(&format!("www.{c} 3600 IN A 192.0.2.2\n"));
            }
        }
    }
    fs::write(&zone, text).unwrap();
    assert_signed_parity(
        dir.path(),
        &zone,
        &["--segment-owners", "3", "--segment-bytes", "1K"],
    );
}

#[test]
fn keygen_mldsa44_and_ds() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();

    let assert = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            "18",
            "--role",
            "ksk",
            "--out-dir",
        ])
        .arg(&keys)
        .assert()
        .success();
    let base = String::from_utf8_lossy(&assert.get_output().stdout)
        .trim()
        .to_string();
    assert!(std::path::Path::new(&format!("{base}.key")).exists());
    assert!(std::path::Path::new(&format!("{base}.private")).exists());

    let priv_txt = fs::read_to_string(format!("{base}.private")).unwrap();
    assert!(priv_txt.contains("Algorithm: 18"));
    assert!(priv_txt.contains("PrivateKey:"));

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["ds", "--key", &base, "--digest", "2", "--cds", "--cdnskey"])
        .assert()
        .success();
}

#[test]
fn generate_and_include() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("gen.zone");
    fs::write(
        &zone,
        "\
$ORIGIN example.com.
$TTL 3600
@ SOA ns hostmaster 1 7200 3600 1209600 3600
@ NS ns
ns A 192.0.2.1
$GENERATE 1-3 host$ A 192.0.2.$
",
    )
    .unwrap();
    let out = dir.path().join("out.signed");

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
            "nsec",
            "--memory-limit",
            "32M",
            "--zonemd",
            "sha384",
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
    assert!(signed.contains("host1.example.com."));
    assert!(signed.contains("host3.example.com."));
    assert!(signed.contains("ZONEMD"));
}

#[test]
fn tmpdir_refuse_start_clean_and_skip_clean() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let tmp = dir.path().join("tmp");
    fs::create_dir_all(&tmp).unwrap();
    fs::write(tmp.join("stale.bin"), b"x").unwrap();

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            "ecdsap256sha256",
            "--role",
            "csk",
            "--out-dir",
        ])
        .arg(&keys)
        .assert()
        .success();

    let out = dir.path().join("example.com.signed");
    let refuse = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            "nsec",
            "--memory-limit",
            "64M",
            "--quiet",
        ])
        .arg("--input")
        .arg(&zone)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(&tmp)
        .output()
        .unwrap();
    assert!(!refuse.status.success());
    let refuse_err = String::from_utf8_lossy(&refuse.stderr);
    assert!(
        refuse_err.contains("not empty"),
        "expected non-empty tmpdir error, got: {refuse_err}"
    );
    assert!(tmp.join("stale.bin").exists());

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
            "--quiet",
            "--start-clean",
            "--skip-clean",
        ])
        .arg("--input")
        .arg(&zone)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(&tmp)
        .assert()
        .success();

    assert!(
        !tmp.join("stale.bin").exists(),
        "--start-clean should remove stale files"
    );
    let retained: Vec<_> = fs::read_dir(&tmp).unwrap().filter_map(|e| e.ok()).collect();
    assert!(
        !retained.is_empty(),
        "--skip-clean should leave spill files: {retained:?}"
    );
}

/// In-bailiwick glue at the delegation owner (NS target == the cut itself)
/// is not authoritative: the NSEC3 bitmap must be NS/DS/RRSIG, not A.
#[test]
fn nsec3_bitmap_excludes_glue_at_cut_owner() {
    let zone_text = "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
secure.example.com. 172800 IN A 192.0.2.10
secure.example.com. 172800 IN NS secure.example.com.
secure.example.com. 172800 IN NS ns.other.example.
secure.example.com. 86400 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899
insecure.example.com. 172800 IN A 192.0.2.11
insecure.example.com. 172800 IN NS insecure.example.com.
";
    for (opt_out, threads) in [(false, "1"), (false, "4"), (true, "1"), (true, "4")] {
        let dir = tempdir().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        let zone = dir.path().join("example.com.zone");
        fs::write(&zone, zone_text).unwrap();
        let out = dir.path().join("example.com.signed");

        Command::cargo_bin("dwg-dnssec-signer")
            .unwrap()
            .args([
                "keygen",
                "--zone",
                "example.com.",
                "--algorithm",
                "ecdsap256sha256",
                "--role",
                "csk",
                "--out-dir",
            ])
            .arg(&keys)
            .assert()
            .success();

        let mut cmd = Command::cargo_bin("dwg-dnssec-signer").unwrap();
        cmd.args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            if opt_out { "nsec3optout" } else { "nsec3" },
            "--memory-limit",
            "64M",
            "--threads",
            threads,
        ]);
        cmd.arg("--input")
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
        let mut cut_bitmaps = 0;
        for line in signed.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.get(3) != Some(&"NSEC3") {
                continue;
            }
            let types = &f[9..];
            if types.contains(&"NS") && !types.contains(&"SOA") {
                cut_bitmaps += 1;
                assert!(
                    !types.contains(&"A"),
                    "glue A leaked into NSEC3 bitmap (opt_out={opt_out} threads={threads}): {line}"
                );
            }
        }
        // secure always chained; insecure only without opt-out.
        assert_eq!(
            cut_bitmaps,
            if opt_out { 1 } else { 2 },
            "opt_out={opt_out}\n{signed}"
        );
    }
}

#[test]
fn sign_and_verify_mtl_mldsa44_nsec3() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let out = dir.path().join("example.com.signed");
    generate_key("example.com.", Algorithm::Mtlmldsa44, true, 0, &keys).unwrap();

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            "nsec3optout",
            "--sign-batch-tasks",
            "4",
            "--memory-limit",
            "64M",
            "--verify-after",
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
    assert!(signed.contains("DNSKEY"));
    assert!(signed.lines().any(|l| {
        l.split_whitespace()
            .skip(3)
            .take(4)
            .eq(["DNSKEY", "257", "3", "19"].into_iter())
    }));
    assert!(signed.contains("RRSIG"));
    assert!(signed.contains("NSEC3"));
}

#[test]
fn sign_and_verify_mtl_mldsa44_nsec_ksk_zsk() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let out = dir.path().join("example.com.signed");
    generate_key("example.com.", Algorithm::Mtlmldsa44, true, 0, &keys).unwrap();
    generate_key("example.com.", Algorithm::Mtlmldsa44, false, 0, &keys).unwrap();

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            "nsec",
            "--sign-batch-tasks",
            "3",
            "--memory-limit",
            "64M",
            "--verify-after",
            "--zonemd",
            "sha384",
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
    assert!(signed.contains("ZONEMD"));
    assert!(signed.contains("NSEC"));
}

#[test]
fn missing_input_names_the_path() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    generate_key("example.com.", Algorithm::Ecdsap256sha256, true, 0, &keys).unwrap();
    let missing = dir.path().join("no-such.zone");
    let out = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["sign", "--zone", "example.com.", "--input"])
        .arg(&missing)
        .arg("--output")
        .arg(dir.path().join("out.signed"))
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp"))
        .arg("--start-clean")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains(missing.to_str().unwrap()),
        "stderr should name the missing input:\n{err}"
    );
}

#[test]
fn apex_txt_annotation_is_signed() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let out = dir.path().join("example.com.signed");
    generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            "example.com.",
            "--denial",
            "nsec",
            "--memory-limit",
            "32M",
            "--apex-txt",
            "match=^#Unsigned_Serial:;template=#Unsigned_Serial: {serial}",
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
    assert!(
        signed.contains("#Unsigned_Serial: 1"),
        "signed zone should include owned apex TXT:\n{signed}"
    );
    assert!(
        signed
            .lines()
            .any(|l| l.contains("IN RRSIG TXT") && l.contains("example.com.")),
        "apex TXT should be signed:\n{signed}"
    );
}

#[test]
fn review_signed_reject_leaves_output_untouched() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let out = dir.path().join("example.com.signed");
    fs::write(&out, "pre-existing\n").unwrap();

    generate_key("example.com.", Algorithm::Ecdsap256sha256, true, 0, &keys).unwrap();

    let reject = dir.path().join("reject.sh");
    fs::write(&reject, "#!/bin/sh\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&reject).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&reject, perms).unwrap();
    }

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
            "--review-signed",
        ])
        .arg(&reject)
        .arg("--input")
        .arg(&zone)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(dir.path().join("tmp"))
        .assert()
        .failure();

    let left = fs::read_to_string(&out).unwrap();
    assert_eq!(left, "pre-existing\n");
}

#[test]
fn review_signed_approve_publishes() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = dir.path().join("example.com.zone");
    write_zone(&zone);
    let out = dir.path().join("example.com.signed");

    generate_key("example.com.", Algorithm::Ecdsap256sha256, true, 0, &keys).unwrap();

    let ok = dir.path().join("ok.sh");
    fs::write(
        &ok,
        "#!/bin/sh\ntest -f \"$DWG_ZONEFILE\" && grep -q RRSIG \"$DWG_ZONEFILE\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&ok).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&ok, perms).unwrap();
    }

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
            "--review-signed",
        ])
        .arg(&ok)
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
    assert!(signed.contains("RRSIG"));
}

#[test]
fn sign_and_verify_svcb_https_naptr() {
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
svc.example.com. 3600 IN SVCB 1 Svc.Example.COM. alpn=h2 port=443
www.example.com. 3600 IN HTTPS 1 .
naptr.example.com. 3600 IN NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.com!\" .
",
    )
    .unwrap();
    let out = dir.path().join("example.com.signed");

    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "keygen",
            "--zone",
            "example.com.",
            "--algorithm",
            "ecdsap256sha256",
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
            "nsec",
            "--memory-limit",
            "64M",
            "--verify-after",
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
    assert!(signed.contains("SVCB"), "{signed}");
    assert!(signed.contains("HTTPS"), "{signed}");
    assert!(signed.contains("NAPTR"), "{signed}");
    assert!(
        signed.to_ascii_lowercase().contains("svc.example.com."),
        "{signed}"
    );
}
