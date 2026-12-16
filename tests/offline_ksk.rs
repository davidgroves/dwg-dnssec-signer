//! Opt-in air-gapped KSK ceremony: KSR → SKR → sign --skr → verify.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use tempfile::tempdir;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dwg-dnssec-signer"))
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("spawn dwg-dnssec-signer")
}

fn assert_ok(out: &std::process::Output, ctx: &str) {
    if !out.status.success() {
        panic!(
            "{ctx} failed\nstatus={:?}\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn ceremony_sign_and_verify() {
    let root = tempdir().unwrap();
    let air = root.path().join("airgap");
    let online = root.path().join("online");
    fs::create_dir_all(&air).unwrap();
    fs::create_dir_all(&online).unwrap();

    let zone = "example.com.";
    let zonefile = root.path().join("example.com.zone");
    fs::write(
        &zonefile,
        "\
$TTL 3600
@ IN SOA ns hostmaster 1 3600 600 86400 3600
@ IN NS ns
ns IN A 192.0.2.1
www IN A 192.0.2.2
",
    )
    .unwrap();

    // Air gap: real KSK + ZSK (ZSK will also live online).
    let ksk_out = run(&[
        "keygen",
        "--zone",
        zone,
        "--algorithm",
        "ed25519",
        "--role",
        "ksk",
        "--out-dir",
        air.to_str().unwrap(),
    ]);
    assert_ok(&ksk_out, "keygen ksk");
    let ksk_base = String::from_utf8_lossy(&ksk_out.stdout).trim().to_string();

    let zsk_out = run(&[
        "keygen",
        "--zone",
        zone,
        "--algorithm",
        "ed25519",
        "--role",
        "zsk",
        "--out-dir",
        air.to_str().unwrap(),
    ]);
    assert_ok(&zsk_out, "keygen zsk");
    let zsk_base = String::from_utf8_lossy(&zsk_out.stdout).trim().to_string();

    // Copy ZSK pair to online; export KSK stub only.
    for ext in [".key", ".private"] {
        let name = format!(
            "{}{ext}",
            PathBuf::from(&zsk_base)
                .file_name()
                .unwrap()
                .to_string_lossy()
        );
        fs::copy(format!("{zsk_base}{ext}"), online.join(&name)).unwrap();
    }
    let stub_out = run(&[
        "ksk",
        "export-public",
        "--key",
        &ksk_base,
        "--out-dir",
        online.to_str().unwrap(),
    ]);
    assert_ok(&stub_out, "export-public");

    // Default path must still work without offline stubs (regression elsewhere).
    // Online with stub alone must refuse sign without --skr.
    let signed_bad = root.path().join("bad.signed");
    let bad = run(&[
        "sign",
        "--zone",
        zone,
        "--input",
        zonefile.to_str().unwrap(),
        "--output",
        signed_bad.to_str().unwrap(),
        "--key-dir",
        online.to_str().unwrap(),
        "--denial",
        "nsec",
        "--memory-limit",
        "512M",
        "--tmpdir",
        root.path().join("tmp-bad").to_str().unwrap(),
        "--start-clean",
        "--quiet",
    ]);
    assert!(
        !bad.status.success(),
        "sign without --skr must fail when Engine: offline is present"
    );
    let err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        err.contains("--skr") || err.contains("offline"),
        "unexpected error: {err}"
    );

    let ksr_path = root.path().join("req.ksr");
    let req = run(&[
        "ksk",
        "request",
        "--zone",
        zone,
        "--key-dir",
        online.to_str().unwrap(),
        "-o",
        ksr_path.to_str().unwrap(),
        "--from",
        "now",
        "--to",
        "now+30d",
        "--slot-secs",
        "86400",
        "--validity-secs",
        "172800",
        "--dnskey-ttl",
        "3600",
    ]);
    assert_ok(&req, "ksk request");

    let skr_path = root.path().join("resp.skr");
    let sign_skr = run(&[
        "ksk",
        "sign",
        "--ksr",
        ksr_path.to_str().unwrap(),
        "--key-dir",
        air.to_str().unwrap(),
        "-o",
        skr_path.to_str().unwrap(),
    ]);
    assert_ok(&sign_skr, "ksk sign");

    let import = run(&[
        "ksk",
        "import",
        "--skr",
        skr_path.to_str().unwrap(),
        "--key-dir",
        online.to_str().unwrap(),
        "--zone",
        zone,
    ]);
    assert_ok(&import, "ksk import");
    let import_msg = String::from_utf8_lossy(&import.stderr);
    let skr_for_sign = import_msg
        .split("use --skr ")
        .nth(1)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| skr_path.display().to_string());

    let signed = root.path().join("example.com.signed");
    let tmp = root.path().join("tmp-sign");
    let sign = run(&[
        "sign",
        "--zone",
        zone,
        "--input",
        zonefile.to_str().unwrap(),
        "--output",
        signed.to_str().unwrap(),
        "--key-dir",
        online.to_str().unwrap(),
        "--skr",
        &skr_for_sign,
        "--cds",
        "--cdnskey",
        "--dnskey-ttl",
        "3600",
        "--cds-ttl",
        "3600",
        "--denial",
        "nsec",
        "--memory-limit",
        "512M",
        "--tmpdir",
        tmp.to_str().unwrap(),
        "--start-clean",
        "--quiet",
        "--verify-after",
    ]);
    assert_ok(&sign, "sign --skr");

    let verify = run(&[
        "verify",
        "--zone",
        zone,
        "--input",
        signed.to_str().unwrap(),
        "--memory-limit",
        "512M",
        "--tmpdir",
        root.path().join("tmp-v").to_str().unwrap(),
        "--start-clean",
    ]);
    assert_ok(&verify, "verify");
}

#[test]
fn default_csk_sign_unchanged_without_skr() {
    let root = tempdir().unwrap();
    let keys = root.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone = "example.com.";
    let zonefile = root.path().join("z");
    fs::write(
        &zonefile,
        "$TTL 300\n@ IN SOA ns h 1 1 1 1 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let kg = run(&[
        "keygen",
        "--zone",
        zone,
        "--algorithm",
        "ed25519",
        "--role",
        "csk",
        "--out-dir",
        keys.to_str().unwrap(),
    ]);
    assert_ok(&kg, "keygen csk");
    let out = root.path().join("out.signed");
    let sign = run(&[
        "sign",
        "--zone",
        zone,
        "--input",
        zonefile.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--key-dir",
        keys.to_str().unwrap(),
        "--denial",
        "nsec",
        "--memory-limit",
        "512M",
        "--tmpdir",
        root.path().join("t").to_str().unwrap(),
        "--start-clean",
        "--quiet",
    ]);
    assert_ok(&sign, "default CSK sign");
}
