//! Opt-in draft-ietf-dnsop-multi-alg-rules selective RRSIG coverage.
//!
//! This is multi-signer / pre-publish permission to omit RRSIGs — not a way to
//! make orphan PQC DNSKEYs meaningful on a single signer.

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::{keygen::generate_key, load_key_pair, Algorithm};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

const ZONE: &str = "example.com.";
const NOW: u32 = 1_700_000_000;

fn mint(dir: &Path, alg: Algorithm) {
    let base = generate_key(ZONE, alg, true, 0, &dir.join("keys")).unwrap();
    let private = load_key_pair(&base).unwrap().private_file;
    let text = fs::read_to_string(&private).unwrap();
    let (material, _) = text.split_once("Created:").unwrap();
    fs::write(private, format!("{material}\n")).unwrap();
}

fn sign_cmd(dir: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    cmd.current_dir(dir).args([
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
        &NOW.to_string(),
    ]);
    cmd
}

fn rrsig_algs(text: &str, covered: &str) -> Vec<u8> {
    let mut algs = Vec::new();
    for line in text.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.get(3) == Some(&"RRSIG") && f.get(4) == Some(&covered) {
            algs.push(f[5].parse().unwrap());
        }
    }
    algs.sort_unstable();
    algs.dedup();
    algs
}

#[test]
fn multi_alg_rules_signs_universal_only_by_default() {
    let root = tempdir().unwrap();
    let dir = root.path();
    fs::create_dir(dir.join("keys")).unwrap();
    fs::write(
        dir.join("zone"),
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n",
    )
    .unwrap();
    mint(dir, Algorithm::Ecdsap256sha256);
    mint(dir, Algorithm::Mldsa44);

    // RFC 4035 default: both algorithms must sign (or plan fails / dual-signs).
    sign_cmd(dir).assert().success();
    let both = fs::read_to_string(dir.join("signed")).unwrap();
    assert_eq!(rrsig_algs(&both, "SOA"), vec![13, 18]);

    // Selective: only UNIVERSAL (13) RRSIGs; alg 18 DNSKEY may remain published.
    sign_cmd(dir)
        .args(["--multi-alg-policy", "multi-alg-rules", "--verify-after"])
        .assert()
        .success();
    let selective = fs::read_to_string(dir.join("signed")).unwrap();
    assert_eq!(rrsig_algs(&selective, "SOA"), vec![13]);
    assert_eq!(rrsig_algs(&selective, "DNSKEY"), vec![13]);
    let dnskey_algs: Vec<u8> = selective
        .lines()
        .filter_map(|l| {
            let f: Vec<_> = l.split_whitespace().collect();
            (f.get(3) == Some(&"DNSKEY")).then(|| f[6].parse().ok())?
        })
        .collect();
    assert!(
        dnskey_algs.contains(&18),
        "alg 18 DNSKEY should still be published; got {dnskey_algs:?}"
    );

    // Strict publication verify must fail; multi-alg-rules verify must pass.
    let mut pub_v = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    pub_v
        .current_dir(dir)
        .args([
            "verify",
            "--zone",
            ZONE,
            "--input",
            "signed",
            "--memory-limit",
            "64M",
            "--publication",
            "--now",
            &NOW.to_string(),
        ])
        .assert()
        .failure();

    let mut draft_v = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    draft_v
        .current_dir(dir)
        .args([
            "verify",
            "--zone",
            ZONE,
            "--input",
            "signed",
            "--memory-limit",
            "64M",
            "--multi-alg-rules",
            "--now",
            &NOW.to_string(),
        ])
        .assert()
        .success();
}

#[test]
fn rrsig_algorithms_can_opt_into_dual_sign() {
    let root = tempdir().unwrap();
    let dir = root.path();
    fs::create_dir(dir.join("keys")).unwrap();
    fs::write(
        dir.join("zone"),
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n",
    )
    .unwrap();
    mint(dir, Algorithm::Ecdsap256sha256);
    mint(dir, Algorithm::Mldsa44);

    sign_cmd(dir)
        .args(["--rrsig-algorithms", "13,18", "--verify-after"])
        .assert()
        .success();
    let text = fs::read_to_string(dir.join("signed")).unwrap();
    assert_eq!(rrsig_algs(&text, "SOA"), vec![13, 18]);
}
