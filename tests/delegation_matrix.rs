//! Delegation-centric zone matrix.
//!
//! Every shape a delegation-heavy zone throws at the signer (secure /
//! insecure cuts, glue below the cut, glue *at* the cut owner, junk at the
//! cut, nested cuts, occluded data, DNAME, ENT chains, wildcards, names that
//! sort next to a cut) is signed under every denial configuration and thread
//! mode, then checked three ways:
//!
//! 1. our own `verify` subcommand (independent re-derivation of the chain),
//! 2. a hand-written expectation table of NSEC/NSEC3 owners + bitmaps,
//! 3. ISC BIND 9.21 container `dnssec-verify -z` (always; requires Docker/Podman).
//!
//! Negative tests then corrupt good output and require `verify` to notice.

use assert_cmd::Command;
use dwg_dnssec_signer::denial::nsec3::{base32hex_encode, nsec3_hash_owner};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use tempfile::tempdir;

use dwg_dnssec_signer::test_support::inline_common::bind_container;

const ZONE: &str = "example.com.";
const DS_A: &str = "DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
const DS_B: &str = "DS 11111 13 4 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
const DS_C: &str = "DS 22222 8 2 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF";

fn kitchen_sink() -> String {
    let ds_a = DS_A;
    let ds_b = DS_B;
    let ds_c = DS_C;
    format!(
        "\
example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns1.example.com.
example.com. 3600 IN NS ns2.example.net.
example.com. 3600 IN MX 10 mail.example.com.
example.com. 3600 IN TXT \"v=spf1 -all\"
ns1.example.com. 3600 IN A 192.0.2.1
ns1.example.com. 3600 IN AAAA 2001:db8::1
mail.example.com. 3600 IN A 192.0.2.25
www.example.com. 3600 IN CNAME web.example.com.
web.example.com. 3600 IN A 192.0.2.80
*.example.com. 3600 IN TXT \"wild\"
_dmarc.example.com. 3600 IN TXT \"v=DMARC1; p=none\"
txt-esc.example.com. 3600 IN TXT \"say \\\"hi\\\" c:\\\\\" \"\\200\\010x\" bare
UPPER.Example.COM. 3600 IN A 192.0.2.99
leaf.b.c.example.com. 3600 IN A 192.0.2.30
ins-plain.example.com. 172800 IN NS ns.elsewhere.net.
ins-glue-below.example.com. 172800 IN NS ns.ins-glue-below.example.com.
ns.ins-glue-below.example.com. 172800 IN A 192.0.2.40
ns.ins-glue-below.example.com. 172800 IN AAAA 2001:db8::40
ins-glue-at-cut.example.com. 172800 IN NS ins-glue-at-cut.example.com.
ins-glue-at-cut.example.com. 172800 IN NS ns.elsewhere.net.
ins-glue-at-cut.example.com. 172800 IN A 192.0.2.41
ins-glue-at-cut.example.com. 172800 IN AAAA 2001:db8::41
ins-txt-at-cut.example.com. 172800 IN NS ns.elsewhere.net.
ins-txt-at-cut.example.com. 172800 IN TXT \"not authoritative here\"
sec-plain.example.com. 172800 IN NS ns.elsewhere.net.
sec-plain.example.com. 86400 IN {ds_a}
sec-multi.example.com. 172800 IN NS ns1.sec-multi.example.com.
sec-multi.example.com. 172800 IN NS ns2.sec-multi.example.com.
sec-multi.example.com. 172800 IN NS ns.elsewhere.net.
sec-multi.example.com. 86400 IN {ds_a}
sec-multi.example.com. 86400 IN {ds_b}
sec-multi.example.com. 86400 IN {ds_c}
ns1.sec-multi.example.com. 172800 IN A 192.0.2.51
ns2.sec-multi.example.com. 172800 IN AAAA 2001:db8::52
sec-glue-at-cut.example.com. 172800 IN NS sec-glue-at-cut.example.com.
sec-glue-at-cut.example.com. 172800 IN A 192.0.2.50
sec-glue-at-cut.example.com. 172800 IN AAAA 2001:db8::50
sec-glue-at-cut.example.com. 86400 IN {ds_a}
www.sec-plain.example.com. 3600 IN A 192.0.2.60
deep.sec-plain.example.com. 172800 IN NS ns.elsewhere.net.
a.example.com. 172800 IN NS ns.elsewhere.net.
x.a.example.com. 172800 IN A 192.0.2.61
aa.example.com. 3600 IN A 192.0.2.62
a-b.example.com. 3600 IN A 192.0.2.63
d1.d2.example.com. 172800 IN NS ns.elsewhere.net.
s1.s2.example.com. 172800 IN NS ns.elsewhere.net.
s1.s2.example.com. 86400 IN {ds_a}
m.n.example.com. 172800 IN NS ns.elsewhere.net.
k.n.example.com. 3600 IN A 192.0.2.64
dn.example.com. 3600 IN DNAME target.example.net.
dn.example.com. 3600 IN TXT \"dname owner has data\"
x1.y1.z1.example.com. 172800 IN NS ns.elsewhere.net.
"
    )
}

// ---------------------------------------------------------------------------
// Hand-written expectations
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Kind {
    /// Authoritative name; types listed WITHOUT RRSIG.
    Auth,
    /// Delegation with DS (types: NS DS).
    Secure,
    /// Delegation without DS (types: NS).
    Insecure,
    /// Empty non-terminal needed even under opt-out.
    EntAlways,
    /// Empty non-terminal that exists only because of insecure delegations.
    EntInsecureOnly,
}

struct Entry {
    name: &'static str,
    kind: Kind,
    types: &'static [&'static str],
}

fn e(name: &'static str, kind: Kind, types: &'static [&'static str]) -> Entry {
    Entry { name, kind, types }
}

fn table() -> Vec<Entry> {
    use Kind::*;
    vec![
        // apex handled separately
        e("ns1.example.com.", Auth, &["A", "AAAA"]),
        e("mail.example.com.", Auth, &["A"]),
        e("www.example.com.", Auth, &["CNAME"]),
        e("web.example.com.", Auth, &["A"]),
        e("*.example.com.", Auth, &["TXT"]),
        e("_dmarc.example.com.", Auth, &["TXT"]),
        e("txt-esc.example.com.", Auth, &["TXT"]),
        e("upper.example.com.", Auth, &["A"]),
        e("c.example.com.", EntAlways, &[]),
        e("b.c.example.com.", EntAlways, &[]),
        e("leaf.b.c.example.com.", Auth, &["A"]),
        e("ins-plain.example.com.", Insecure, &["NS"]),
        e("ins-glue-below.example.com.", Insecure, &["NS"]),
        e("ins-glue-at-cut.example.com.", Insecure, &["NS"]),
        e("ins-txt-at-cut.example.com.", Insecure, &["NS"]),
        e("sec-plain.example.com.", Secure, &["NS", "DS"]),
        e("sec-multi.example.com.", Secure, &["NS", "DS"]),
        e("sec-glue-at-cut.example.com.", Secure, &["NS", "DS"]),
        e("a.example.com.", Insecure, &["NS"]),
        e("aa.example.com.", Auth, &["A"]),
        e("a-b.example.com.", Auth, &["A"]),
        e("d2.example.com.", EntInsecureOnly, &[]),
        e("d1.d2.example.com.", Insecure, &["NS"]),
        e("s2.example.com.", EntAlways, &[]),
        e("s1.s2.example.com.", Secure, &["NS", "DS"]),
        e("n.example.com.", EntAlways, &[]),
        e("m.n.example.com.", Insecure, &["NS"]),
        e("k.n.example.com.", Auth, &["A"]),
        e("dn.example.com.", Auth, &["DNAME", "TXT"]),
        e("z1.example.com.", EntInsecureOnly, &[]),
        e("y1.z1.example.com.", EntInsecureOnly, &[]),
        e("x1.y1.z1.example.com.", Insecure, &["NS"]),
        // NOT listed (must have no NSEC/NSEC3): ns.ins-glue-below, ns1/ns2.sec-multi,
        // www.sec-plain, deep.sec-plain, x.a.
    ]
}

#[derive(Clone)]
struct Cfg {
    denial: &'static str,
    opt_out: bool,
    salt: &'static str,
    iters: u16,
    threads: &'static str,
    zonemd: bool,
    split_keys: bool,
}

impl Cfg {
    fn nsec() -> Self {
        Self {
            denial: "nsec",
            opt_out: false,
            salt: "",
            iters: 0,
            threads: "1",
            zonemd: false,
            split_keys: false,
        }
    }
    fn nsec3(opt_out: bool) -> Self {
        Self {
            denial: if opt_out { "nsec3optout" } else { "nsec3" },
            opt_out,
            ..Self::nsec()
        }
    }
    fn threads(mut self, t: &'static str) -> Self {
        self.threads = t;
        self
    }
    fn salted(mut self) -> Self {
        self.salt = "abcd01";
        self.iters = 3;
        self
    }
    fn zonemd(mut self) -> Self {
        self.zonemd = true;
        self
    }
    fn split(mut self) -> Self {
        self.split_keys = true;
        self
    }
    fn label(&self) -> String {
        format!(
            "{} optout={} salt={} iters={} threads={} zonemd={} split={}",
            self.denial,
            self.opt_out,
            self.salt,
            self.iters,
            self.threads,
            self.zonemd,
            self.split_keys
        )
    }
}

fn expected_nsec3(cfg: &Cfg) -> BTreeMap<String, BTreeSet<String>> {
    let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let salt = hex_decode(cfg.salt);
    let mut add = |name: &str, types: &[&str]| {
        let h = nsec3_hash_owner(name, &salt, cfg.iters).unwrap();
        m.insert(
            base32hex_encode(&h),
            types.iter().map(|s| s.to_string()).collect(),
        );
    };
    let mut apex = vec!["NS", "SOA", "MX", "TXT", "RRSIG", "DNSKEY", "NSEC3PARAM"];
    if cfg.zonemd {
        apex.push("ZONEMD");
    }
    add(ZONE, &apex);
    for en in table() {
        match en.kind {
            Kind::Auth => {
                let mut t: Vec<&str> = en.types.to_vec();
                t.push("RRSIG");
                add(en.name, &t);
            }
            Kind::Secure => add(en.name, &["NS", "DS", "RRSIG"]),
            Kind::Insecure => {
                if !cfg.opt_out {
                    add(en.name, &["NS"]);
                }
            }
            Kind::EntAlways => add(en.name, &[]),
            Kind::EntInsecureOnly => {
                if !cfg.opt_out {
                    add(en.name, &[]);
                }
            }
        }
    }
    m
}

fn expected_nsec(cfg: &Cfg) -> BTreeMap<String, BTreeSet<String>> {
    let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut apex: Vec<&str> = vec!["NS", "SOA", "MX", "TXT", "RRSIG", "DNSKEY", "NSEC"];
    if cfg.zonemd {
        apex.push("ZONEMD");
    }
    m.insert(
        ZONE.to_string(),
        apex.iter().map(|s| s.to_string()).collect(),
    );
    for en in table() {
        let types: Vec<&str> = match en.kind {
            Kind::Auth => en.types.iter().copied().chain(["RRSIG", "NSEC"]).collect(),
            Kind::Secure => vec!["NS", "DS", "RRSIG", "NSEC"],
            Kind::Insecure => vec!["NS", "RRSIG", "NSEC"],
            Kind::EntAlways | Kind::EntInsecureOnly => continue, // NSEC has no ENTs
        };
        m.insert(
            en.name.to_string(),
            types.iter().map(|s| s.to_string()).collect(),
        );
    }
    m
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn keygen(dir: &Path, split: bool) -> PathBuf {
    let keys = dir.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let roles: &[&str] = if split { &["ksk", "zsk"] } else { &["csk"] };
    for role in roles {
        Command::cargo_bin("dwg-dnssec-signer")
            .unwrap()
            .args([
                "keygen",
                "--zone",
                ZONE,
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
    keys
}

fn sign(dir: &Path, keys: &Path, zone_text: &str, cfg: &Cfg, extra: &[&str]) -> PathBuf {
    sign_with_stderr(dir, keys, zone_text, cfg, extra).0
}

fn sign_with_stderr(
    dir: &Path,
    keys: &Path,
    zone_text: &str,
    cfg: &Cfg,
    extra: &[&str],
) -> (PathBuf, String) {
    let input = dir.join("in.zone");
    fs::write(&input, zone_text).unwrap();
    let out = dir.join("out.signed");
    let tmp = dir.join("spill");
    let _ = fs::remove_dir_all(&tmp);
    let mut cmd = Command::cargo_bin("dwg-dnssec-signer").unwrap();
    cmd.args([
        "sign",
        "--zone",
        ZONE,
        "--denial",
        cfg.denial,
        "--memory-limit",
        "64M",
        "--threads",
        cfg.threads,
        "--quiet",
    ]);
    if cfg.denial == "nsec3" || cfg.denial == "nsec3optout" {
        if !cfg.salt.is_empty() {
            cmd.args(["--nsec3-salt", cfg.salt]);
        }
        cmd.args(["--nsec3-iterations", &cfg.iters.to_string()]);
    }
    if cfg.zonemd {
        cmd.args(["--zonemd", "sha384"]);
    }
    cmd.args(extra);
    let result = cmd
        .arg("--input")
        .arg(&input)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(keys)
        .arg("--tmpdir")
        .arg(&tmp)
        .assert()
        .success();
    (
        out,
        String::from_utf8_lossy(&result.get_output().stderr).into_owned(),
    )
}

fn run_verify(path: &Path) -> (bool, String) {
    let o = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["verify", "--zone", ZONE, "--memory-limit", "64M", "--input"])
        .arg(path)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn assert_verify_ok(path: &Path, what: &str) {
    let (ok, err) = run_verify(path);
    assert!(ok, "verify failed for [{what}]:\n{err}");
}

fn bind_verify(path: &Path, what: &str) {
    let Some(tools) = bind_container::bind_tools() else {
        // Soft-skip only when the operator asked; otherwise this suite always
        // needs the ISC BIND 9.21 image so dnssec-verify is present.
        let skip = matches!(
            std::env::var("DWG_SKIP_BIND_CONTAINER").as_deref(),
            Ok("1") | Ok("true") | Ok("yes")
        );
        assert!(
            skip,
            "delegation_matrix requires ISC BIND 9.21 container \
             (docker/podman + internetsystemsconsortium/bind9:9.21); \
             set DWG_SKIP_BIND_CONTAINER=1 to skip intentionally [{what}]"
        );
        return;
    };
    bind_container::bind_verify_zonefile(tools, ZONE, path);
}

/// Independent ZONEMD check via dnspython (skipped when not installed).
fn dnspython_zonemd(path: &Path, what: &str) {
    const SCRIPT: &str = "import sys\nimport dns.zone\n\
z = dns.zone.from_file(sys.argv[1], 'example.com.', relativize=False)\n\
z.verify_digest()\n";
    let probe = StdCommand::new("python3")
        .args(["-c", "import dns.zone; dns.zone.Zone.verify_digest"])
        .output();
    if !matches!(probe, Ok(ref o) if o.status.success()) {
        eprintln!("skipping dnspython ZONEMD check: python3/dnspython not available");
        return;
    }
    let out = StdCommand::new("python3")
        .args(["-c", SCRIPT])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "dnspython rejected ZONEMD [{what}]:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// owner → set of types for every record of `rtype` in the signed output.
fn denial_records(signed: &str, rtype: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut m = BTreeMap::new();
    for line in signed.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 || f[3] != rtype {
            continue;
        }
        let (owner, types): (String, BTreeSet<String>) = if rtype == "NSEC3" {
            // owner ttl IN NSEC3 alg flags iter salt next types...
            let label = f[0].split('.').next().unwrap().to_string();
            (label, f[9..].iter().map(|s| s.to_string()).collect())
        } else {
            // owner ttl IN NSEC next types...
            (
                f[0].to_string(),
                f[5..].iter().map(|s| s.to_string()).collect(),
            )
        };
        assert!(
            m.insert(owner, types).is_none(),
            "duplicate {rtype}: {line}"
        );
    }
    m
}

fn diff(
    want: &BTreeMap<String, BTreeSet<String>>,
    have: &BTreeMap<String, BTreeSet<String>>,
) -> String {
    let mut out = String::new();
    for (k, v) in want {
        match have.get(k) {
            None => out.push_str(&format!("  missing {k} {v:?}\n")),
            Some(h) if h != v => out.push_str(&format!("  {k}: have {h:?} want {v:?}\n")),
            _ => {}
        }
    }
    for k in have.keys() {
        if !want.contains_key(k) {
            out.push_str(&format!("  unexpected {k} {:?}\n", have[k]));
        }
    }
    out
}

// Verify sorts its input. Check the actual file independently, comparing
// these fixtures' plain ASCII labels from the root down (RFC 4034 §6.1).
fn assert_canonical_owners(text: &str) {
    let mut owners = text.lines().filter_map(|l| l.split_whitespace().next());
    let mut previous = owners.next().expect("empty signed zone");
    assert_eq!(previous, ZONE);
    for owner in owners {
        assert!(
            previous.rsplit('.').cmp(owner.rsplit('.')).is_le(),
            "noncanonical owner order: {previous} before {owner}"
        );
        previous = owner;
    }
}

fn check_kitchen(dir: &Path, cfg: &Cfg, extra: &[&str]) -> PathBuf {
    let keys = keygen(dir, cfg.split_keys);
    let out = sign(dir, &keys, &kitchen_sink(), cfg, extra);
    let what = cfg.label();
    assert_verify_ok(&out, &what);

    let signed = fs::read_to_string(&out).unwrap();
    if cfg.zonemd
        || extra
            .windows(2)
            .any(|args| args == ["--order", "canonical"])
    {
        assert_canonical_owners(&signed);
    }
    let nsec3 = cfg.denial == "nsec3" || cfg.denial == "nsec3optout";
    let (rtype, want) = if nsec3 {
        ("NSEC3", expected_nsec3(cfg))
    } else {
        ("NSEC", expected_nsec(cfg))
    };
    let have = denial_records(&signed, rtype);
    let d = diff(&want, &have);
    assert!(
        d.is_empty(),
        "[{what}] {rtype} set differs from hand-written table:\n{d}"
    );
    if nsec3 {
        assert!(
            !signed
                .lines()
                .any(|l| l.split_whitespace().nth(3) == Some("NSEC")),
            "[{what}] stray NSEC in NSEC3 zone"
        );
    }

    // Non-authoritative data stays unsigned.
    for l in signed.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() > 4 && f[3] == "RRSIG" {
            let owner = f[0];
            let covered = f[4];
            if owner.ends_with(".ins-glue-at-cut.example.com.")
                || owner == "ins-glue-at-cut.example.com."
                || owner == "sec-glue-at-cut.example.com."
                || owner == "ins-txt-at-cut.example.com."
            {
                assert!(
                    covered == "NSEC" || covered == "DS",
                    "[{what}] RRSIG({covered}) at cut owner {owner}"
                );
            }
            for unsigned in [
                "ns.ins-glue-below.example.com.",
                "ns1.sec-multi.example.com.",
                "ns2.sec-multi.example.com.",
                "www.sec-plain.example.com.",
                "deep.sec-plain.example.com.",
                "x.a.example.com.",
            ] {
                assert_ne!(
                    owner, unsigned,
                    "[{what}] signed non-authoritative {unsigned}"
                );
            }
        }
    }

    // Nothing may be lost: glue (below and at a cut) is kept unsigned,
    // occluded names (delegations below a cut) are dropped.
    let present: BTreeSet<(String, String)> = signed
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() > 4).then(|| (f[0].to_string(), f[3].to_string()))
        })
        .collect();
    for (owner, ty) in [
        ("ns.ins-glue-below.example.com.", "A"),
        ("ns.ins-glue-below.example.com.", "AAAA"),
        ("ins-glue-at-cut.example.com.", "A"),
        ("ins-glue-at-cut.example.com.", "AAAA"),
        ("ins-txt-at-cut.example.com.", "TXT"),
        ("sec-glue-at-cut.example.com.", "A"),
        ("sec-glue-at-cut.example.com.", "AAAA"),
        ("ns1.sec-multi.example.com.", "A"),
        ("ns2.sec-multi.example.com.", "AAAA"),
        ("www.sec-plain.example.com.", "A"),
        ("x.a.example.com.", "A"),
        ("dn.example.com.", "DNAME"),
        ("dn.example.com.", "TXT"),
        ("upper.example.com.", "A"),
    ] {
        assert!(
            present.contains(&(owner.to_string(), ty.to_string())),
            "[{what}] {owner} {ty} missing from output"
        );
    }
    assert!(
        !present
            .iter()
            .any(|(o, _)| o == "deep.sec-plain.example.com."),
        "[{what}] occluded delegation below a cut was emitted"
    );
    bind_verify(&out, &what);
    if cfg.zonemd {
        dnspython_zonemd(&out, &what);
    }
    out
}

// ---------------------------------------------------------------------------
// Positive matrix: denial mode × threads × key layout × zonemd
// ---------------------------------------------------------------------------

fn matrix(base: Cfg) {
    for threads in ["1", "4"] {
        let dir = tempdir().unwrap();
        let cfg = base.clone().threads(threads);
        // Tiny segments so even this small zone takes the parallel path.
        check_kitchen(
            dir.path(),
            &cfg,
            &["--segment-owners", "4", "--segment-bytes", "1K"],
        );
    }
}

#[test]
fn matrix_nsec() {
    matrix(Cfg::nsec());
}

#[test]
fn matrix_nsec3_full_chain() {
    matrix(Cfg::nsec3(false));
}

#[test]
fn matrix_nsec3_opt_out() {
    matrix(Cfg::nsec3(true));
}

#[test]
fn matrix_nsec3_salted_iterated() {
    matrix(Cfg::nsec3(false).salted());
    matrix(Cfg::nsec3(true).salted());
}

#[test]
fn matrix_zonemd_canonical() {
    matrix(Cfg::nsec().zonemd());
    matrix(Cfg::nsec3(false).zonemd());
    matrix(Cfg::nsec3(true).zonemd());
}

#[test]
fn matrix_split_ksk_zsk() {
    matrix(Cfg::nsec3(true).split());
    matrix(Cfg::nsec().split());
}

#[test]
fn matrix_canonical_order_output() {
    for cfg in [Cfg::nsec3(true), Cfg::nsec3(false), Cfg::nsec()] {
        let dir = tempdir().unwrap();
        check_kitchen(dir.path(), &cfg.threads("4"), &["--order", "canonical"]);
    }
}

fn check_digest(path: &Path, serial: &str, algorithm: &str, hex_len: usize) -> String {
    let text = fs::read_to_string(path).unwrap();
    assert_canonical_owners(&text);
    let soa = text.lines().find(|l| is_rec(l, "SOA")).unwrap();
    assert_eq!(soa.split_whitespace().nth(6), Some(serial));
    let mut digests = text.lines().filter(|l| is_rec(l, "ZONEMD"));
    let fields: Vec<_> = digests.next().unwrap().split_whitespace().collect();
    assert!(digests.next().is_none(), "stale ZONEMD retained");
    assert_eq!(fields[0], ZONE);
    assert_eq!(&fields[4..7], &[serial, "1", algorithm]);
    assert_eq!(fields[7].len(), hex_len);
    assert_eq!(text.matches(" IN RRSIG ZONEMD ").count(), 1);
    assert_verify_ok(path, "re-sign with ZONEMD");
    dnspython_zonemd(path, "re-sign with ZONEMD");
    text
}

#[test]
fn resign_replaces_or_strips_apex_zonemd() {
    for cfg in [Cfg::nsec(), Cfg::nsec3(true).threads("4")] {
        let dir = tempdir().unwrap();
        let keys = keygen(dir.path(), false);
        let zone = apex_only() + "zzz.example.com. 3600 IN A 192.0.2.9\n";
        let first = sign(dir.path(), &keys, &zone, &cfg.clone().zonemd(), &[]);
        let signed = check_digest(&first, "1", "1", 96);

        // Re-sign the same input with and without a change of hash or serial.
        for (hash, algorithm, len) in [("sha384", "1", 96), ("sha512", "2", 128)] {
            for (policy, serial) in [("keep", "1"), ("increment", "2")] {
                let out = sign(
                    dir.path(),
                    &keys,
                    &signed,
                    &cfg,
                    &["--zonemd", hash, "--serial", policy],
                );
                check_digest(&out, serial, algorithm, len);
            }
        }

        let (out, stderr) = sign_with_stderr(dir.path(), &keys, &signed, &cfg, &[]);
        let warnings = stderr
            .to_ascii_lowercase()
            .lines()
            .filter(|l| l.contains("warning") && l.contains("zonemd"))
            .count();
        assert_eq!(warnings, 1, "{stderr}");
        let stripped = fs::read_to_string(&out).unwrap();
        // This also checks the covering signature and the apex denial bitmap.
        assert!(!stripped.split_whitespace().any(|word| word == "ZONEMD"));
        assert_verify_ok(&out, "re-sign without ZONEMD");
    }
}

// ---------------------------------------------------------------------------
// Focused shapes (small zones, all denial modes)
// ---------------------------------------------------------------------------

fn apex_only() -> String {
    "\
example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns1.example.com.
ns1.example.com. 3600 IN A 192.0.2.1
"
    .to_string()
}

#[test]
fn opt_out_stitches_first_included_siblings_across_empty_segments() {
    // Split at every apex child. The p/q and t/u segments contribute no
    // hashes. In both s and w the first owner is an omitted insecure cut.
    let zone = format!(
        "{}a.p.example.com. 3600 IN NS ns.other.\n\
         a.q.example.com. 3600 IN NS ns.other.\n\
         a.branch.s.example.com. 3600 IN NS ns.other.\n\
         z.branch.s.example.com. 3600 IN NS ns.other.\n\
         z.branch.s.example.com. 3600 IN {DS_A}\n\
         a.t.example.com. 3600 IN NS ns.other.\n\
         a.u.example.com. 3600 IN NS ns.other.\n\
         a.branch.w.example.com. 3600 IN NS ns.other.\n\
         z.branch.w.example.com. 3600 IN A 192.0.2.9\n",
        apex_only()
    );
    // Independent base32hex(SHA-1(wire name)), no salt or extra iterations.
    let expected: BTreeMap<String, BTreeSet<String>> = [
        (
            "onib9mgub9h0rml3cdf5bgrj59dkjhvk",
            "NS SOA DNSKEY RRSIG NSEC3PARAM",
        ),
        ("gufvra2sfio8rsfp7uo41e8ad1kr41fh", "A RRSIG"), // ns1
        ("lsub1j8pmikl11ulufqo67cnklb8ca5g", ""),        // s
        ("8fi03ambstjg8jcn356l7gltni146snr", ""),        // branch.s
        ("ebhe255rvs0d9r7jqvvc7m448n6sags8", "NS DS RRSIG"), // z.branch.s
        ("8f17cvjb1q76bk78d4q0e88g41nies2c", ""),        // w
        ("4l5fljpcgo4bbf4do5e67c3tii53pehe", ""),        // branch.w
        ("qevv2ie1itgrqdpg59n5qura81g8pva9", "A RRSIG"), // z.branch.w
    ]
    .into_iter()
    .map(|(hash, types)| {
        (
            hash.to_string(),
            types.split_whitespace().map(String::from).collect(),
        )
    })
    .collect();
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path(), false);
    for threads in ["1", "4"] {
        let cfg = Cfg::nsec3(true).threads(threads);
        let out = sign(dir.path(), &keys, &zone, &cfg, &["--segment-owners", "1"]);
        let text = fs::read_to_string(&out).unwrap();
        assert_eq!(
            denial_records(&text, "NSEC3"),
            expected,
            "threads={threads}"
        );
        // Opt-out omits the hashes, not the delegation data.
        for ns in zone
            .lines()
            .filter(|line| line.ends_with(" IN NS ns.other."))
        {
            assert!(text.lines().any(|line| line == ns), "lost delegation {ns}");
        }
        assert_verify_ok(&out, &cfg.label());
    }
}

fn shapes() -> Vec<(&'static str, String)> {
    let base = apex_only();
    let ds = DS_A;
    vec![
        ("apex-only", base.clone()),
        (
            "single-insecure-delegation",
            format!("{base}only.example.com. 172800 IN NS ns.elsewhere.net.\n"),
        ),
        (
            "single-secure-delegation",
            format!("{base}only.example.com. 172800 IN NS ns.elsewhere.net.\nonly.example.com. 86400 IN {ds}\n"),
        ),
        (
            "glue-at-cut-first-and-last-name",
            format!(
                "{base}0-first.example.com. 172800 IN NS 0-first.example.com.\n0-first.example.com. 172800 IN A 192.0.2.7\n\
                 zzz-last.example.com. 172800 IN NS zzz-last.example.com.\nzzz-last.example.com. 172800 IN A 192.0.2.8\n"
            ),
        ),
        (
            "only-delegations-under-deep-ent",
            format!(
                "{base}a.b.c.d.example.com. 172800 IN NS ns.elsewhere.net.\n\
                 e.b.c.d.example.com. 172800 IN NS ns.elsewhere.net.\ne.b.c.d.example.com. 86400 IN {ds}\n"
            ),
        ),
        (
            "cut-owner-sorting-neighbours",
            format!(
                "{base}a.example.com. 172800 IN NS ns.elsewhere.net.\nns.a.example.com. 172800 IN A 192.0.2.9\n\
                 a.a.example.com. 172800 IN A 192.0.2.10\naa.example.com. 3600 IN A 192.0.2.11\n\
                 a0.example.com. 3600 IN A 192.0.2.12\na-.example.com. 3600 IN A 192.0.2.13\n\
                 b.example.com. 172800 IN NS ns.elsewhere.net.\nb.example.com. 86400 IN {ds}\n"
            ),
        ),
        (
            "nested-and-occluded",
            format!(
                "{base}up.example.com. 172800 IN NS ns.elsewhere.net.\nup.example.com. 86400 IN {ds}\n\
                 mid.up.example.com. 172800 IN NS ns.elsewhere.net.\nmid.up.example.com. 86400 IN {ds}\n\
                 txt.mid.up.example.com. 3600 IN TXT \"occluded\"\nafter.example.com. 3600 IN A 192.0.2.14\n"
            ),
        ),
        (
            "dname-with-owner-data",
            format!(
                "{base}d.example.com. 3600 IN DNAME elsewhere.net.\n\
                 d.example.com. 3600 IN TXT \"dname owner has data\"\n\
                 e.example.com. 3600 IN A 192.0.2.16\n"
            ),
        ),
        (
            "wildcards-and-ents",
            format!(
                "{base}*.w.example.com. 3600 IN TXT \"w\"\n*.example.com. 3600 IN TXT \"top\"\n\
                 deep.er.w.example.com. 3600 IN A 192.0.2.17\n"
            ),
        ),
        (
            "ns-targets-all-in-bailiwick",
            format!(
                "{base}dd.example.com. 172800 IN NS ns1.dd.example.com.\ndd.example.com. 172800 IN NS ns2.dd.example.com.\n\
                 dd.example.com. 172800 IN NS dd.example.com.\ndd.example.com. 172800 IN A 192.0.2.18\n\
                 dd.example.com. 86400 IN {ds}\nns1.dd.example.com. 172800 IN A 192.0.2.19\nns2.dd.example.com. 172800 IN AAAA 2001:db8::19\n"
            ),
        ),
    ]
}

#[test]
fn shapes_all_denial_modes() {
    let cfgs = [
        Cfg::nsec(),
        Cfg::nsec3(false),
        Cfg::nsec3(true),
        Cfg::nsec3(true).salted().threads("4"),
        Cfg::nsec3(false).threads("4"),
        Cfg::nsec().threads("4"),
        Cfg::nsec3(true).zonemd().threads("4"),
    ];
    for (name, text) in shapes() {
        for cfg in &cfgs {
            let dir = tempdir().unwrap();
            let keys = keygen(dir.path(), cfg.split_keys);
            let out = sign(
                dir.path(),
                &keys,
                &text,
                cfg,
                &["--segment-owners", "2", "--segment-bytes", "1K"],
            );
            let what = format!("{name} / {}", cfg.label());
            assert_verify_ok(&out, &what);
            bind_verify(&out, &what);
        }
    }
}

#[test]
fn many_delegations_parallel_segments() {
    let mut z = apex_only();
    for i in 0..3000 {
        let n = format!("d{i:05}.example.com.");
        match i % 8 {
            0 => z.push_str(&format!("{n} 172800 IN NS ns.elsewhere.net.\n")),
            1 => z.push_str(&format!(
                "{n} 172800 IN NS ns.{n}\nns.{n} 172800 IN A 192.0.2.{}\n",
                i % 200 + 1
            )),
            2 => z.push_str(&format!(
                "{n} 172800 IN NS {n}\n{n} 172800 IN A 192.0.2.{}\n",
                i % 200 + 1
            )),
            3 => z.push_str(&format!("{n} 172800 IN NS ns.elsewhere.net.\n{n} 86400 IN {DS_A}\n")),
            4 => z.push_str(&format!(
                "{n} 172800 IN NS {n}\n{n} 172800 IN A 192.0.2.{}\n{n} 172800 IN AAAA 2001:db8::{:x}\n{n} 86400 IN {DS_B}\n",
                i % 200 + 1,
                i
            )),
            5 => z.push_str(&format!("h.g{}.example.com. 3600 IN A 192.0.2.{}\n", i % 40, i % 200 + 1)),
            6 => z.push_str(&format!("{n} 3600 IN A 192.0.2.{}\n", i % 200 + 1)),
            _ => z.push_str(&format!(
                "{n} 172800 IN NS ns.elsewhere.net.\nx.{n} 3600 IN A 192.0.2.1\n"
            )),
        }
    }
    for cfg in [
        Cfg::nsec3(true).threads("4"),
        Cfg::nsec3(false).threads("4"),
        Cfg::nsec().threads("4"),
        Cfg::nsec3(true).threads("1"),
    ] {
        let dir = tempdir().unwrap();
        let keys = keygen(dir.path(), false);
        let out = sign(
            dir.path(),
            &keys,
            &z,
            &cfg,
            &["--segment-owners", "64", "--segment-bytes", "4K"],
        );
        assert_verify_ok(&out, &cfg.label());
        bind_verify(&out, &cfg.label());
    }
}

// ---------------------------------------------------------------------------
// Verifier robustness
// ---------------------------------------------------------------------------

#[test]
fn verify_is_order_independent() {
    let dir = tempdir().unwrap();
    let cfg = Cfg::nsec3(true).threads("4");
    let out = check_kitchen(dir.path(), &cfg, &[]);
    let text = fs::read_to_string(&out).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.reverse();
    let shuffled = dir.path().join("reversed.signed");
    fs::write(&shuffled, lines.join("\n") + "\n").unwrap();
    assert_verify_ok(&shuffled, "reversed line order");
}

#[test]
fn verify_forced_spill_small_budget() {
    let mut z = apex_only();
    for i in 0..4000 {
        z.push_str(&format!(
            "d{i:05}.example.com. 172800 IN NS ns.elsewhere.net.\n"
        ));
        z.push_str(&format!("d{i:05}.example.com. 86400 IN {DS_A}\n"));
        z.push_str(&format!("h{i:05}.example.com. 3600 IN A 192.0.2.1\n"));
    }
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path(), false);
    let cfg = Cfg::nsec3(false).threads("4");
    let out = sign(dir.path(), &keys, &z, &cfg, &[]);
    let o = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args(["verify", "--zone", ZONE, "--memory-limit", "8M", "--input"])
        .arg(&out)
        .arg("--tmpdir")
        .arg(dir.path().join("vspill"))
        .arg("--start-clean")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

// ---------------------------------------------------------------------------
// Negative tests: corrupt good output, the verifier must object.
// ---------------------------------------------------------------------------

struct Good {
    _dir: tempfile::TempDir,
    path: PathBuf,
    lines: Vec<String>,
    cfg: Cfg,
}

fn good(cfg: Cfg) -> Good {
    let dir = tempdir().unwrap();
    let path = check_kitchen(dir.path(), &cfg, &[]);
    let lines = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    Good {
        _dir: dir,
        path,
        lines,
        cfg,
    }
}

impl Good {
    /// Write a mutated copy and return verify's stderr (asserting failure).
    fn expect_failure(&self, name: &str, mutate: impl FnOnce(&mut Vec<String>)) -> String {
        let mut lines = self.lines.clone();
        mutate(&mut lines);
        let p = self.path.with_file_name(format!("{name}.signed"));
        fs::write(&p, lines.join("\n") + "\n").unwrap();
        let (ok, err) = run_verify(&p);
        assert!(!ok, "verify accepted corrupted zone [{name}]");
        err
    }

    fn nsec3_hash(&self, name: &str) -> String {
        let h = nsec3_hash_owner(name, &hex_decode(self.cfg.salt), self.cfg.iters).unwrap();
        base32hex_encode(&h)
    }
}

fn is_rec(line: &str, rtype: &str) -> bool {
    line.split_whitespace().nth(3) == Some(rtype)
}

fn nsec3_lines_for(lines: &[String], label: &str) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with(&format!("{label}.")))
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn verify_catches_glue_in_nsec3_bitmap() {
    // The original bug: glue A at the cut owner leaking into the NSEC3 bitmap.
    let g = good(Cfg::nsec3(false));
    let label = g.nsec3_hash("ins-glue-at-cut.example.com.");
    let err = g.expect_failure("glue-bitmap", |lines| {
        for i in nsec3_lines_for(lines, &label) {
            if is_rec(&lines[i], "NSEC3") {
                let mut f: Vec<String> = lines[i].split_whitespace().map(String::from).collect();
                f.insert(9, "A".into());
                lines[i] = f.join(" ");
            }
        }
    });
    assert!(err.contains("bit map mismatch"), "{err}");
}

#[test]
fn verify_catches_missing_nsec3_for_delegation() {
    let g = good(Cfg::nsec3(true));
    let label = g.nsec3_hash("sec-plain.example.com.");
    let err = g.expect_failure("missing-nsec3", |lines| {
        let idx = nsec3_lines_for(lines, &label);
        assert!(!idx.is_empty());
        let drop: BTreeSet<usize> = idx.into_iter().collect();
        let kept: Vec<String> = lines
            .iter()
            .enumerate()
            .filter(|(i, _)| !drop.contains(i))
            .map(|(_, l)| l.clone())
            .collect();
        *lines = kept;
    });
    assert!(err.contains("missing NSEC3"), "{err}");
    assert!(err.contains("Break in NSEC3 chain"), "{err}");
}

#[test]
fn verify_catches_unlinked_nsec3_insertion() {
    // An insecure delegation can be included in a mixed opt-out chain.
    // Insert a validly signed member without updating its predecessor.
    let optout = good(Cfg::nsec3(true));
    let keys = optout._dir.path().join("keys");
    let dir = tempdir().unwrap();
    let full = sign(dir.path(), &keys, &kitchen_sink(), &Cfg::nsec3(false), &[]);
    assert_verify_ok(&full, "source of inserted NSEC3");
    let label = optout.nsec3_hash("ins-plain.example.com.");
    let extra: Vec<String> = fs::read_to_string(full)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with(&format!("{label}.")))
        .map(String::from)
        .collect();
    assert_eq!(extra.len(), 2); // NSEC3 and its RRSIG
    let err = optout.expect_failure("unlinked-nsec3", |lines| lines.extend(extra));
    assert!(err.contains("Break in NSEC3 chain"), "{err}");
    assert!(!err.contains("unexpected NSEC3"), "{err}");
}

#[test]
fn verify_catches_broken_next_pointer() {
    let g = good(Cfg::nsec3(false));
    let label = g.nsec3_hash("www.example.com.");
    let err = g.expect_failure("bad-next", |lines| {
        for i in nsec3_lines_for(lines, &label) {
            if is_rec(&lines[i], "NSEC3") {
                let mut f: Vec<String> = lines[i].split_whitespace().map(String::from).collect();
                f[8] = "0".repeat(32);
                lines[i] = f.join(" ");
            }
        }
    });
    assert!(err.contains("Break in NSEC3 chain"), "{err}");
}

#[test]
fn verify_catches_missing_rrsig() {
    let g = good(Cfg::nsec3(true));
    let err = g.expect_failure("no-rrsig", |lines| {
        lines.retain(|l| !(l.starts_with("mail.example.com.") && is_rec(l, "RRSIG")));
    });
    assert!(
        err.contains("mail.example.com.: no valid RRSIG covering A"),
        "{err}"
    );
}

#[test]
fn verify_catches_signed_glue_and_signed_delegation_ns() {
    let g = good(Cfg::nsec3(true));
    let a_sig = g
        .lines
        .iter()
        .find(|l| l.starts_with("ns1.example.com.") && is_rec(l, "RRSIG") && l.contains(" A "))
        .cloned()
        .unwrap();
    // RRSIG over glue below a cut.
    let err = g.expect_failure("signed-glue", |lines| {
        lines.push(a_sig.replacen("ns1.example.com.", "ns.ins-glue-below.example.com.", 1));
    });
    assert!(err.contains("below a zone cut"), "{err}");
    // RRSIG over glue at the cut owner.
    let err = g.expect_failure("signed-cut-glue", |lines| {
        lines.push(a_sig.replacen("ns1.example.com.", "sec-glue-at-cut.example.com.", 1));
    });
    assert!(err.contains("non-authoritative A at a delegation"), "{err}");
}

#[test]
fn verify_catches_tampered_data() {
    let g = good(Cfg::nsec3(true));
    let err = g.expect_failure("tampered", |lines| {
        for l in lines.iter_mut() {
            if l.starts_with("web.example.com.") && is_rec(l, "A") {
                *l = l.replace("192.0.2.80", "192.0.2.81");
            }
        }
    });
    assert!(
        err.contains("bad RRSIG") && err.contains("web.example.com."),
        "{err}"
    );
}

#[test]
fn verify_catches_unsigned_zone_and_missing_denial() {
    let g = good(Cfg::nsec3(true));
    let err = g.expect_failure("no-denial", |lines| {
        lines.retain(|l| !(is_rec(l, "NSEC3") || (is_rec(l, "RRSIG") && l.contains(" NSEC3 "))));
    });
    assert!(err.contains("no NSEC or NSEC3"), "{err}");
}

#[test]
fn verify_catches_nsec_bitmap_and_chain_errors() {
    let g = good(Cfg::nsec());
    let err = g.expect_failure("nsec-bitmap", |lines| {
        for l in lines.iter_mut() {
            if l.starts_with("ins-glue-at-cut.example.com.") && is_rec(l, "NSEC") {
                *l = l.replace(" NS ", " A NS ");
            }
        }
    });
    assert!(err.contains("bit map mismatch"), "{err}");
    let err = g.expect_failure("nsec-next", |lines| {
        for l in lines.iter_mut() {
            if l.starts_with("mail.example.com.") && is_rec(l, "NSEC") {
                let mut f: Vec<String> = l.split_whitespace().map(String::from).collect();
                f[4] = "zzz.example.com.".into();
                *l = f.join(" ");
            }
        }
    });
    assert!(err.contains("NSEC chain"), "{err}");
}

#[test]
fn verify_checks_zonemd_over_unsigned_glue() {
    // Glue is unsigned, so only ZONEMD protects it.
    let g = good(Cfg::nsec3(true).zonemd());
    let err = g.expect_failure("zonemd-glue", |lines| {
        for l in lines.iter_mut() {
            if l.starts_with("ns.ins-glue-below.example.com.") && is_rec(l, "A") {
                *l = l.replace("192.0.2.40", "192.0.2.41");
            }
        }
    });
    assert!(
        err.contains("ZONEMD") && err.contains("digest mismatch"),
        "{err}"
    );

    // Control: without ZONEMD the same edit is (correctly) not detectable.
    let plain = good(Cfg::nsec3(true));
    let mut lines = plain.lines.clone();
    for l in lines.iter_mut() {
        if l.starts_with("ns.ins-glue-below.example.com.") && is_rec(l, "A") {
            *l = l.replace("192.0.2.40", "192.0.2.41");
        }
    }
    let p = plain.path.with_file_name("glue-edit.signed");
    fs::write(&p, lines.join("\n") + "\n").unwrap();
    assert_verify_ok(&p, "glue edit without ZONEMD");
}

fn sign_expect_fail(zone_text: &str, needle: &str) {
    let dir = tempdir().unwrap();
    let keys = keygen(dir.path(), false);
    let input = dir.path().join("in.zone");
    fs::write(&input, zone_text).unwrap();
    let out = dir.path().join("out.signed");
    let tmp = dir.path().join("spill");
    let output = Command::cargo_bin("dwg-dnssec-signer")
        .unwrap()
        .args([
            "sign",
            "--zone",
            ZONE,
            "--denial",
            "nsec3optout",
            "--memory-limit",
            "64M",
            "--quiet",
        ])
        .arg("--input")
        .arg(&input)
        .arg("--output")
        .arg(&out)
        .arg("--key-dir")
        .arg(&keys)
        .arg("--tmpdir")
        .arg(&tmp)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "sign unexpectedly succeeded; stderr:\n{err}"
    );
    assert!(
        err.contains(needle),
        "sign error missing {needle:?}:\n{err}"
    );
}

#[test]
fn sign_refuses_dname_occluded_data() {
    let zone = format!(
        "{}dn.example.com. 3600 IN DNAME target.example.net.\n\
         below.dn.example.com. 3600 IN A 192.0.2.70\n",
        apex_only()
    );
    sign_expect_fail(&zone, "occluded");
}

#[test]
fn sign_refuses_cname_with_other_data() {
    let zone = format!(
        "{}www.example.com. 3600 IN CNAME web.example.com.\n\
         www.example.com. 3600 IN A 192.0.2.80\n\
         web.example.com. 3600 IN A 192.0.2.81\n",
        apex_only()
    );
    sign_expect_fail(&zone, "CNAME");
}

#[test]
fn sign_refuses_mixed_rrset_ttl() {
    let zone = format!(
        "{}www.example.com. 300 IN A 192.0.2.80\n\
         www.example.com. 600 IN A 192.0.2.81\n",
        apex_only()
    );
    sign_expect_fail(&zone, "TTL");
}

#[test]
fn verify_catches_dname_occluded_data() {
    let g = good(Cfg::nsec());
    let mut lines = g.lines.clone();
    lines.push("below.dn.example.com. 3600 IN A 192.0.2.70".into());
    let p = g.path.with_file_name("dname-occluded.signed");
    fs::write(&p, lines.join("\n") + "\n").unwrap();
    let (ok, err) = run_verify(&p);
    assert!(!ok, "verify accepted DNAME-occluded data");
    assert!(err.contains("occluded") || err.contains("DNAME"), "{err}");
}
