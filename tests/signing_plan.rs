//! Clocked publication checks; failures must precede any unsigned output.

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::{keygen::generate_key, load_key_pair, Algorithm, DnssecKey};
use dwg_dnssec_signer::name::encode_sort_key;
use dwg_dnssec_signer::rr::{types, OwnerBlock};
use dwg_dnssec_signer::sign::rrsig::SigningPlan;
use std::fs;
use std::path::Path;
use tempfile::{tempdir, TempDir};

const ZONE: &str = "example.com.";
const NOW: u32 = 1_700_000_000;

fn fixture() -> TempDir {
    let dir = tempdir().unwrap();
    fs::create_dir(dir.path().join("keys")).unwrap();
    fs::write(
        dir.path().join("zone"),
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n",
    )
    .unwrap();
    dir
}

fn key(dir: &Path, alg: Algorithm, sep: bool, timing: &str) -> DnssecKey {
    let base = generate_key(ZONE, alg, sep, 0, &dir.join("keys")).unwrap();
    let private = load_key_pair(&base).unwrap().private_file;
    let text = fs::read_to_string(&private).unwrap();
    let (material, _) = text.split_once("Created:").unwrap();
    fs::write(private, format!("{material}{timing}\n")).unwrap();
    load_key_pair(&base).unwrap()
}

fn sign(dir: &Path, offset: u32) -> Command {
    let mut cmd = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    cmd.current_dir(dir)
        .args([
            "sign",
            "--zone",
            ZONE,
            "--input",
            "zone",
            "--output",
            "signed",
            "--key-dir",
            "keys",
            "--denial",
            "nsec",
            "--memory-limit",
            "64M",
            "--threads",
            "1",
            "--quiet",
            "--now",
        ])
        .arg((NOW + offset).to_string());
    cmd
}

fn signed(dir: &Path, offset: u32) -> String {
    sign(dir, offset).arg("--verify-after").assert().success();
    fs::read_to_string(dir.join("signed")).unwrap()
}

fn signatures(text: &str, covered: &str) -> Vec<(u8, u16)> {
    let mut signers = Vec::new();
    for line in text.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.get(3) == Some(&"RRSIG") && f[4] == covered {
            signers.push((f[5].parse().unwrap(), f[10].parse().unwrap()));
        }
    }
    signers.sort_unstable();
    signers
}

#[test]
fn no_unsigned_output_before_activation_or_after_retirement() {
    let root = fixture();
    let dir = root.path();
    let k = key(
        dir,
        Algorithm::Ed25519,
        true,
        "Publish: 1700000001\nActivate: 1700000002\nInactive: 1700000004\nDelete: 1700000005",
    );
    let out = dir.join("signed");
    for t in [0, 1] {
        sign(dir, t).assert().failure();
        assert!(!out.exists());
    }
    let good = signed(dir, 2);
    for covered in ["DNSKEY", "SOA", "A"] {
        assert_eq!(signatures(&good, covered), [(15, k.key_tag)]);
    }
    for t in [4, 5] {
        sign(dir, t).assert().failure();
        assert_eq!(fs::read_to_string(&out).unwrap(), good);
    }
}

#[test]
fn split_roles_and_algorithm_rollover_require_complete_coverage() {
    let root = fixture();
    let dir = root.path();
    let ksk = key(
        dir,
        Algorithm::Ed25519,
        true,
        "Inactive: 1700000020\nDelete: 1700000030",
    );
    let zsk = key(
        dir,
        Algorithm::Ed25519,
        false,
        "Activate: 1700000001\nDelete: 1700000030",
    );
    let csk = key(
        dir,
        Algorithm::Ecdsap256sha256,
        true,
        "Publish: 1700000005\nActivate: 1700000010",
    );
    // A prepublished ZSK is not permission to repurpose the KSK.
    sign(dir, 0).assert().failure();
    let split = signed(dir, 1);
    assert_eq!(signatures(&split, "DNSKEY"), [(15, ksk.key_tag)]);
    assert_eq!(signatures(&split, "A"), [(15, zsk.key_tag)]);
    sign(dir, 5).assert().failure();
    assert_eq!(fs::read_to_string(dir.join("signed")).unwrap(), split);
    let both = signed(dir, 10);
    assert_eq!(
        signatures(&both, "DNSKEY"),
        [(13, csk.key_tag), (15, ksk.key_tag)]
    );
    assert_eq!(
        signatures(&both, "A"),
        [(13, csk.key_tag), (15, zsk.key_tag)]
    );
    sign(dir, 20).assert().failure();
    let new = signed(dir, 30);
    for covered in ["DNSKEY", "A"] {
        assert_eq!(signatures(&new, covered), [(13, csk.key_tag)]);
    }
}

#[test]
fn invalid_lifecycle_is_not_silently_skipped_in_a_key_directory() {
    let root = fixture();
    let dir = root.path();
    key(dir, Algorithm::Ed25519, true, "");
    let other = key(dir, Algorithm::Ecdsap256sha256, true, "");
    let original = fs::read_to_string(&other.private_file).unwrap();
    for bad in [
        "Publish: garbage",
        "Activate: 20270231000000",
        "Inactive: ",
        "Delete: 2027020123595",
        "Activate: 1\nactivate: 2",
        "Publish: 2\nActivate: 1",
        "Activate: 2\nInactive: 2",
        "Inactive: 3\nDelete: 2",
    ] {
        fs::write(&other.private_file, format!("{original}{bad}\n")).unwrap();
        sign(dir, 0).assert().failure();
        assert!(!dir.join("signed").exists(), "{bad}");
    }
    fs::write(&other.private_file, original).unwrap();
    assert_eq!(signatures(&signed(dir, 0), "SOA").len(), 2);
}

#[test]
fn explicit_foreign_key_and_uncovered_retained_algorithm_fail() {
    let root = fixture();
    let dir = root.path();
    key(dir, Algorithm::Ed25519, true, "");
    let foreign = generate_key("other.", Algorithm::Ed25519, true, 0, dir).unwrap();
    sign(dir, 0).arg("--key").arg(foreign).assert().failure();
    assert!(!dir.join("signed").exists());
    let retained = generate_key(ZONE, Algorithm::Ecdsap256sha256, true, 0, dir).unwrap();
    let zone = dir.join("zone");
    let input = fs::read_to_string(&zone).unwrap();
    let dnskey = load_key_pair(&retained).unwrap().to_presentation();
    fs::write(&zone, format!("{input}{dnskey}\n")).unwrap();
    sign(dir, 0).args(["--dnskey", "keep"]).assert().failure();
    assert!(!dir.join("signed").exists());
    assert_eq!(signatures(&signed(dir, 0), "DNSKEY").len(), 1);
}

#[test]
fn signing_clock_and_jitter_have_unambiguous_bounds() {
    let root = fixture();
    let keys = [key(root.path(), Algorithm::Ed25519, true, "")];
    let plan = |start, expiry, jitter| {
        SigningPlan::new(&keys, "EXAMPLE.com", i64::from(NOW), start, expiry, jitter)
    };
    assert!(plan(NOW, NOW + 60, 5).is_ok());
    assert!(plan(NOW + 1, NOW + 60, 0).is_err());
    assert!(plan(NOW - 1, NOW, 0).is_err());
    assert!(plan(NOW, NOW + (1 << 31), 0).is_err());
    assert!(plan(NOW, NOW + i32::MAX as u32, 2).is_err());
    assert!(plan(NOW, NOW + 1, u32::MAX).is_err());
}

#[test]
fn same_algorithm_handoff_requires_the_actual_signing_key_at_the_apex() {
    let old = fixture();
    let new = fixture();
    let keys = [
        key(old.path(), Algorithm::Ed25519, true, "Inactive: 1700000001"),
        key(new.path(), Algorithm::Ed25519, true, "Activate: 1700000001"),
    ];
    let mut apex = OwnerBlock::new(encode_sort_key(ZONE, ZONE).unwrap(), ZONE.into());
    apex.push(types::T_DNSKEY, 3600, keys[0].dnskey_rdata());
    for i in 0..2 {
        let plan =
            SigningPlan::new(&keys, ZONE, i64::from(NOW) + i as i64, NOW, NOW + 60, 0).unwrap();
        for rr in [
            types::T_DNSKEY,
            types::T_CDS,
            types::T_CDNSKEY,
            types::T_SOA,
            types::T_ZONEMD,
        ] {
            let mut signers = plan.keys(&keys, rr);
            assert_eq!(signers.len(), 1);
            assert!(std::ptr::eq(signers.next().unwrap(), &keys[i]));
        }
        if i == 1 {
            assert!(plan.check_apex(&apex).is_err());
            apex.push(types::T_DNSKEY, 3600, keys[i].dnskey_rdata());
        }
        plan.check_apex(&apex).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn start_clean_rejects_key_alias_before_removing_anything() {
    let root = fixture();
    let dir = root.path();
    let k = key(dir, Algorithm::Ed25519, true, "");
    std::os::unix::fs::symlink("keys", dir.join("spill")).unwrap();
    sign(dir, 0)
        .args(["--tmpdir", "spill", "--start-clean"])
        .assert()
        .failure();
    assert!(k.private_file.exists() && k.key_file.exists());
    signed(dir, 0);
}
