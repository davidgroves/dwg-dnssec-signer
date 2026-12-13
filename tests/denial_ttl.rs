//! TTLs of records the signer generates (RFC 9077, RFC 2308, RFC 8976).
//!
//! NSEC / NSEC3 / NSEC3PARAM default to `min(SOA TTL, SOA MINIMUM)`; DNSKEY,
//! CDS/CDNSKEY and ZONEMD default to the SOA TTL. All are overridable on the
//! CLI, with explicit opt-in for nonstandard NSEC/NSEC3 TTLs. The RRSIG over
//! each record carries the same TTL and original TTL.

use assert_cmd::Command;
use dwg_dnssec_signer::crypto::{keygen::generate_key, load_key_pair, Algorithm};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

const ZONE: &str = "example.com.";
const ALLOW: &str = "--allow-nonstandard-denial-ttl";

fn zone_text(soa_ttl: u32, soa_min: u32) -> String {
    format!(
        "\
example.com. {soa_ttl} IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 {soa_min}
example.com. 86400 IN NS ns1.example.com.
ns1.example.com. 86400 IN A 192.0.2.1
www.example.com. 4242 IN A 192.0.2.2
deleg.example.com. 172800 IN NS ns.elsewhere.net.
sec.example.com. 172800 IN NS ns.elsewhere.net.
sec.example.com. 86400 IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899
"
    )
}

fn keygen(dir: &Path) -> PathBuf {
    let keys = dir.join("keys");
    fs::create_dir_all(&keys).unwrap();
    Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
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

fn sign_cmd(dir: &Path, keys: &Path, zone: &str, extra: &[&str]) -> (Command, PathBuf) {
    let input = dir.join("in.zone");
    fs::write(&input, zone).unwrap();
    let out = dir.join("out.signed");
    let _ = fs::remove_dir_all(dir.join("spill"));
    let mut cmd = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    cmd.args(["sign", "--zone", ZONE, "--memory-limit", "64M", "--quiet"])
        .args(extra)
        .arg("--input")
        .arg(&input)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(keys)
        .arg("--tmpdir")
        .arg(dir.join("spill"));
    (cmd, out)
}

fn sign(dir: &Path, keys: &Path, zone: &str, extra: &[&str]) -> PathBuf {
    let (mut cmd, out) = sign_cmd(dir, keys, zone, extra);
    cmd.assert().success();
    out
}

struct Seen {
    /// (type, ttl) of every NSEC / NSEC3 / NSEC3PARAM record.
    records: Vec<(String, u32)>,
    /// (covered type, rrsig ttl, original ttl) of RRSIGs over those types.
    sigs: Vec<(String, u32, u32)>,
}

fn scan(path: &Path) -> Seen {
    let mut seen = Seen {
        records: Vec::new(),
        sigs: Vec::new(),
    };
    for l in fs::read_to_string(path).unwrap().lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let ttl: u32 = f[1].parse().unwrap();
        match f[3] {
            t @ ("NSEC" | "NSEC3" | "NSEC3PARAM") => seen.records.push((t.to_string(), ttl)),
            "RRSIG" if matches!(f[4], "NSEC" | "NSEC3" | "NSEC3PARAM") => {
                // owner ttl IN RRSIG type alg labels origttl ...
                seen.sigs
                    .push((f[4].to_string(), ttl, f[7].parse().unwrap()));
            }
            _ => {}
        }
    }
    seen
}

fn ttl_of(seen: &Seen, ty: &str) -> Vec<u32> {
    let mut v: Vec<u32> = seen
        .records
        .iter()
        .filter(|(t, _)| t == ty)
        .map(|(_, ttl)| *ttl)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

fn assert_sigs_match(seen: &Seen, ty: &str, want: u32) {
    let sigs: Vec<_> = seen.sigs.iter().filter(|(t, _, _)| t == ty).collect();
    assert!(!sigs.is_empty(), "no RRSIG over {ty}");
    for (_, ttl, orig) in sigs {
        assert_eq!((*ttl, *orig), (want, want), "RRSIG over {ty}");
    }
}

fn verify(path: &Path) -> (bool, String) {
    verify_with(path, &[])
}

fn verify_with(path: &Path, extra: &[&str]) -> (bool, String) {
    let o = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["verify", "--zone", ZONE, "--memory-limit", "64M", "--input"])
        .arg(path)
        .args(extra)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn modes() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("nsec", vec!["--denial", "nsec"]),
        ("nsec3", vec!["--denial", "nsec3"]),
        (
            "nsec3 opt-out",
            vec!["--denial", "nsec3", "--nsec3-opt-out"],
        ),
        (
            "nsec3 segmented",
            vec![
                "--denial",
                "nsec3",
                "--threads",
                "4",
                "--segment-owners",
                "1",
                "--segment-bytes",
                "1K",
            ],
        ),
    ]
}

#[test]
fn default_is_min_of_soa_ttl_and_minimum() {
    // (SOA TTL, SOA MINIMUM) → expected: the lesser of the two.
    for (soa_ttl, soa_min, want) in [(3600, 900, 900), (300, 3600, 300), (1234, 1234, 1234)] {
        for (name, args) in modes() {
            let dir = tempdir().unwrap();
            let keys = keygen(dir.path());
            let out = sign(dir.path(), &keys, &zone_text(soa_ttl, soa_min), &args);
            let seen = scan(&out);
            let what = format!("{name} soa=({soa_ttl},{soa_min})");
            let denial = if name == "nsec" { "NSEC" } else { "NSEC3" };
            assert_eq!(ttl_of(&seen, denial), vec![want], "{what}");
            assert_sigs_match(&seen, denial, want);
            if denial == "NSEC3" {
                // NSEC3PARAM follows the NSEC3 TTL unless told otherwise.
                assert_eq!(ttl_of(&seen, "NSEC3PARAM"), vec![want], "{what}");
                assert_sigs_match(&seen, "NSEC3PARAM", want);
            }
            let (ok, err) = verify(&out);
            assert!(ok, "{what}: {err}");
            assert!(!err.contains("RFC 9077"), "{what}: {err}");
        }
    }
}

fn assert_ttl_warning(stderr: &str) {
    assert!(
        stderr
            .to_ascii_lowercase()
            .lines()
            .any(|line| { line.contains("warning") && line.contains("rfc 9077") }),
        "{stderr}"
    );
}

#[test]
fn nonstandard_denial_ttls_require_opt_in_for_sign_and_verify() {
    let zone = zone_text(3600, 900);
    for (name, args) in modes() {
        let dir = tempdir().unwrap();
        let keys = keygen(dir.path());
        let denial = if name == "nsec" { "NSEC" } else { "NSEC3" };
        for (value, want) in [("2h", 7200), ("60", 60)] {
            let mut flags = args.clone();
            flags.extend(["--nsec-ttl", value, "--nsec3param-ttl", "0"]);
            let (mut strict, _) = sign_cmd(dir.path(), &keys, &zone, &flags);
            let rejected = strict.assert().failure();
            let err = String::from_utf8_lossy(&rejected.get_output().stderr);
            assert!(
                err.contains("9077") || err.contains(ALLOW),
                "{name} {value}: {err}"
            );

            // Check the signer's own warning separately from staged verification.
            let (mut allowed, out) = sign_cmd(dir.path(), &keys, &zone, &flags);
            let signed = allowed.arg(ALLOW).assert().success();
            assert_ttl_warning(&String::from_utf8_lossy(&signed.get_output().stderr));
            let seen = scan(&out);
            assert_eq!(ttl_of(&seen, denial), vec![want], "{name}");
            assert_sigs_match(&seen, denial, want);
            if denial == "NSEC3" {
                assert_eq!(ttl_of(&seen, "NSEC3PARAM"), vec![0], "{name}");
                assert_sigs_match(&seen, "NSEC3PARAM", 0);
            }
            let (ok, err) = verify(&out);
            assert!(!ok && err.contains("RFC 9077"), "{name} {value}: {err}");
            let (ok, err) = verify_with(&out, &[ALLOW]);
            assert!(ok, "{name} {value}: {err}");
            assert_ttl_warning(&err);
        }
    }
}

#[test]
fn nsec3param_can_track_soa_independently() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(3600, 900),
        &[
            "--denial",
            "nsec3",
            "--nsec-ttl",
            "60",
            "--nsec3param-ttl",
            "negative",
            ALLOW,
            "--verify-after",
        ],
    );
    let seen = scan(&out);
    assert_eq!(ttl_of(&seen, "NSEC3"), vec![60]);
    assert_eq!(ttl_of(&seen, "NSEC3PARAM"), vec![900]);
    assert_sigs_match(&seen, "NSEC3", 60);
    assert_sigs_match(&seen, "NSEC3PARAM", 900);
    assert!(verify_with(&out, &[ALLOW]).0);

    // NSEC3PARAM alone may deviate without opting in.
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(3600, 900),
        &["--denial", "nsec3", "--nsec3param-ttl", "0"],
    );
    let seen = scan(&out);
    assert_eq!(ttl_of(&seen, "NSEC3"), vec![900]);
    assert_eq!(ttl_of(&seen, "NSEC3PARAM"), vec![0]);
    assert_sigs_match(&seen, "NSEC3PARAM", 0);
    let (ok, err) = verify(&out);
    assert!(ok && !err.contains("RFC 9077"), "{err}");
}

#[test]
fn ttl_units_and_bad_values() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(3600, 900),
        &[
            "--denial",
            "nsec",
            "--nsec-ttl",
            "1d",
            ALLOW,
            "--verify-after",
        ],
    );
    let seen = scan(&out);
    assert_eq!(ttl_of(&seen, "NSEC"), vec![86400]);
    assert_sigs_match(&seen, "NSEC", 86400);
    assert!(verify_with(&out, &[ALLOW]).0);

    for bad in ["bogus", "10x", "", "nsec", "99999999999", "4294967295"] {
        let (mut cmd, _) = sign_cmd(
            dir.path(),
            &keys,
            &zone_text(3600, 900),
            &["--nsec-ttl", bad],
        );
        cmd.assert().failure();
    }
}

#[test]
fn data_ttls_are_untouched() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(3600, 900),
        &["--denial", "nsec3"],
    );
    let text = fs::read_to_string(&out).unwrap();
    assert!(text
        .lines()
        .any(|l| l.starts_with("www.example.com. 4242 IN A ")));
    assert!(text
        .lines()
        .any(|l| l.starts_with("www.example.com. 4242 IN RRSIG A ")));
    assert!(text
        .lines()
        .any(|l| l.starts_with("example.com. 3600 IN SOA ")));
}

#[test]
fn verify_rejects_ttl_above_rrsig_original_ttl() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(3600, 900),
        &["--denial", "nsec3"],
    );
    let bad: Vec<String> = fs::read_to_string(&out)
        .unwrap()
        .lines()
        .map(|l| {
            if l.starts_with("www.example.com. 4242 IN A ") {
                l.replacen("4242", "9999", 1)
            } else {
                l.to_string()
            }
        })
        .collect();
    let p = dir.path().join("bad.signed");
    fs::write(&p, bad.join("\n") + "\n").unwrap();
    let (ok, err) = verify(&p);
    assert!(!ok);
    assert!(err.contains("exceeds the RRSIG original TTL"), "{err}");

    // Mixed TTLs inside a signed RRset are rejected too.
    let mixed: Vec<String> = fs::read_to_string(&out)
        .unwrap()
        .lines()
        .flat_map(|l| {
            if l.starts_with("ns1.example.com. 86400 IN A ") {
                vec![
                    l.to_string(),
                    l.replacen("86400", "100", 1)
                        .replace("192.0.2.1", "192.0.2.9"),
                ]
            } else {
                vec![l.to_string()]
            }
        })
        .collect();
    let p = dir.path().join("mixed.signed");
    fs::write(&p, mixed.join("\n") + "\n").unwrap();
    let (ok, err) = verify(&p);
    assert!(!ok);
    assert!(err.contains("differing TTLs"), "{err}");
}

#[test]
fn bind_accepts_configured_ttls() {
    let Ok(_) = std::process::Command::new("dnssec-verify")
        .arg("-h")
        .output()
    else {
        eprintln!("skipping BIND dnssec-verify: not installed");
        return;
    };
    for (name, args) in modes() {
        let dir = tempdir().unwrap();
        let keys = keygen(dir.path());
        let out = sign(dir.path(), &keys, &zone_text(7200, 600), &args);
        let o = std::process::Command::new("dnssec-verify")
            .args(["-z", "-o", "example.com"])
            .arg(&out)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "[{name}] {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// (ttl of the rrset, ttl and original ttl of each covering RRSIG) per type at the apex.
fn apex_ttl(path: &Path, ty: &str) -> (Vec<u32>, Vec<(u32, u32)>) {
    let mut recs = Vec::new();
    let mut sigs = Vec::new();
    for l in fs::read_to_string(path).unwrap().lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 || f[0] != ZONE {
            continue;
        }
        if f[3] == ty {
            recs.push(f[1].parse().unwrap());
        } else if f[3] == "RRSIG" && f[4] == ty {
            sigs.push((f[1].parse().unwrap(), f[7].parse().unwrap()));
        }
    }
    recs.sort_unstable();
    recs.dedup();
    (recs, sigs)
}

#[test]
fn dnskey_cds_zonemd_default_to_soa_ttl() {
    // SOA TTL 7200, MINIMUM 600: denial uses 600, the rest the SOA TTL.
    for denial in ["nsec", "nsec3"] {
        let dir = tempdir().unwrap();
        let keys = keygen(dir.path());
        let out = sign(
            dir.path(),
            &keys,
            &zone_text(7200, 600),
            &[
                "--denial",
                denial,
                "--cds",
                "--cdnskey",
                "--zonemd",
                "sha384",
            ],
        );
        for ty in ["DNSKEY", "CDS", "CDNSKEY", "ZONEMD"] {
            let (recs, sigs) = apex_ttl(&out, ty);
            assert_eq!(recs, vec![7200], "{denial} {ty}");
            assert!(!sigs.is_empty(), "{denial} no RRSIG over {ty}");
            assert!(
                sigs.iter().all(|&s| s == (7200, 7200)),
                "{denial} {ty}: {sigs:?}"
            );
        }
        assert_eq!(
            ttl_of(&scan(&out), if denial == "nsec" { "NSEC" } else { "NSEC3" }),
            vec![600]
        );
        let (ok, err) = verify(&out);
        assert!(ok, "{denial}: {err}");
    }
}

#[test]
fn dnskey_cds_zonemd_overrides() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(7200, 600),
        &[
            "--denial",
            "nsec3",
            "--cds",
            "--cdnskey",
            "--zonemd",
            "sha384",
            "--dnskey-ttl",
            "1h",
            "--cds-ttl",
            "5m",
            "--zonemd-ttl",
            "soa-minimum",
        ],
    );
    for (ty, want) in [
        ("DNSKEY", 3600),
        ("CDS", 300),
        ("CDNSKEY", 300),
        ("ZONEMD", 600),
    ] {
        let (recs, sigs) = apex_ttl(&out, ty);
        assert_eq!(recs, vec![want], "{ty}");
        assert!(sigs.iter().all(|&s| s == (want, want)), "{ty}: {sigs:?}");
    }
    assert!(verify(&out).0);

    // CDS/CDNSKEY follow DNSKEY unless overridden.
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(7200, 600),
        &[
            "--denial",
            "nsec",
            "--cds",
            "--cdnskey",
            "--dnskey-ttl",
            "negative",
        ],
    );
    for ty in ["DNSKEY", "CDS", "CDNSKEY"] {
        assert_eq!(apex_ttl(&out, ty).0, vec![600], "{ty}");
    }
}

#[test]
fn reference_ttls_are_validated() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    for flags in [
        ["--nsec-ttl", "dnskey"],
        ["--nsec-ttl", "nsec"],
        ["--dnskey-ttl", "nsec"],
        ["--zonemd-ttl", "dnskey"],
    ] {
        let (mut cmd, _) = sign_cmd(dir.path(), &keys, &zone_text(3600, 900), &flags);
        cmd.assert().failure();
    }
}

/// Generate a key with an explicit `.key` TTL and return its DNSKEY RDATA.
fn key_with_ttl(keys: &Path, sep: bool, ttl: u32) -> String {
    fs::create_dir_all(keys).unwrap();
    let base = generate_key(ZONE, Algorithm::Ed25519, sep, 0, keys).unwrap();
    let key = load_key_pair(&base).unwrap();
    let text = key.to_presentation();
    let (_, rdata) = text.split_once(" IN DNSKEY ").unwrap();
    fs::write(key.key_file, format!("{ZONE} {ttl} IN DNSKEY {rdata}\n")).unwrap();
    rdata.to_string()
}

#[test]
fn keep_normalizes_retained_and_generated_dnskeys_before_deriving_cds_ttls() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    let ksk = key_with_ttl(&keys, true, 1800);
    let zsk = key_with_ttl(&keys, false, 1200);
    let retained = key_with_ttl(&dir.path().join("other"), false, 100);
    // One input key duplicates a published key. The other has no local signer.
    let zone = format!(
        "{}{ZONE} 100 IN DNSKEY {ksk}\n{ZONE} 100 IN DNSKEY {retained}\n",
        zone_text(7200, 600)
    );
    let mut expected = [ksk.as_str(), zsk.as_str(), retained.as_str()];
    expected.sort_unstable();
    for (dnskey, cds, key_ttl, cds_ttl) in [
        ("5m", "dnskey", 300, 300),
        ("key", "dnskey", 1200, 1200), // minimum across published keys
        ("key", "key", 1200, 1800),    // explicit CDS key policy uses SEP only
    ] {
        let out = sign(
            dir.path(),
            &keys,
            &zone,
            &[
                "--dnskey",
                "keep",
                "--dnskey-ttl",
                dnskey,
                "--cds",
                "--cdnskey",
                "--cds-ttl",
                cds,
                "--verify-after",
            ],
        );
        let text = fs::read_to_string(&out).unwrap();
        let mut actual: Vec<_> = text
            .lines()
            .filter_map(|line| line.split_once(" IN DNSKEY ").map(|(_, rd)| rd))
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, expected);
        for (ty, want) in [("DNSKEY", key_ttl), ("CDS", cds_ttl), ("CDNSKEY", cds_ttl)] {
            let (recs, sigs) = apex_ttl(&out, ty);
            assert_eq!(recs, [want], "{ty}");
            assert_eq!(sigs, [(want, want)], "RRSIG over {ty}");
        }
    }
}

#[test]
fn key_ttl_option_uses_key_files() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    key_with_ttl(&keys, true, 1800);
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(7200, 600),
        &[
            "--denial",
            "nsec3",
            "--cds",
            "--cdnskey",
            "--dnskey-ttl",
            "key",
        ],
    );
    // CDS / CDNSKEY follow DNSKEY by default.
    for ty in ["DNSKEY", "CDS", "CDNSKEY"] {
        let (recs, sigs) = apex_ttl(&out, ty);
        assert_eq!(recs, vec![1800], "{ty}");
        assert!(sigs.iter().all(|&s| s == (1800, 1800)), "{ty}: {sigs:?}");
    }
    assert!(verify(&out).0);

    // `--cds-ttl key` independently of `--dnskey-ttl`.
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(7200, 600),
        &["--denial", "nsec", "--cds", "--cdnskey", "--cds-ttl", "key"],
    );
    assert_eq!(apex_ttl(&out, "DNSKEY").0, vec![7200]);
    assert_eq!(apex_ttl(&out, "CDS").0, vec![1800]);
    assert_eq!(apex_ttl(&out, "CDNSKEY").0, vec![1800]);
}

#[test]
fn key_ttl_falls_back_to_soa_ttl() {
    // Key files written by keygen carry no TTL.
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    let out = sign(
        dir.path(),
        &keys,
        &zone_text(7200, 600),
        &["--denial", "nsec", "--dnskey-ttl", "key"],
    );
    assert_eq!(apex_ttl(&out, "DNSKEY").0, vec![7200]);
}

#[test]
fn key_ttl_rejected_for_other_records() {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path());
    for flag in ["--nsec-ttl", "--nsec3param-ttl", "--zonemd-ttl"] {
        let (mut cmd, _) = sign_cmd(
            dir.path(),
            &keys,
            &zone_text(3600, 900),
            &[flag, "key", "--zonemd", "sha384"],
        );
        cmd.assert().failure();
    }
}
