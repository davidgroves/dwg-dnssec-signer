//! Shared helpers for offline + inline ZSK rollover E2E tests.

use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::{keygen::generate_key, Algorithm, DnssecKey};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use tempfile::TempDir;

pub const ZONE: &str = "example.com.";
pub const T0: i64 = 1_700_000_000;

/// Compressed RFC 7583-style timings so ipublish = 3s and iretire stays small.
pub const FAST_TTL_DNSKEY: u32 = 1;
pub const FAST_PROPAGATION: u32 = 1;
pub const FAST_PUBLISH_SAFETY: u32 = 1;
pub const FAST_SIGNATURE_VALIDITY: u32 = 5;
pub const FAST_RETIRE_SAFETY: u32 = 1;

pub fn ipublish_secs() -> i64 {
    i64::from(FAST_PROPAGATION + FAST_TTL_DNSKEY + FAST_PUBLISH_SAFETY)
}

/// Algorithm-roll `wait_rrsig_drain` dwell (prop + data TTL + retire).
pub fn idrain_secs() -> i64 {
    i64::from(FAST_PROPAGATION + FAST_TTL_DNSKEY + FAST_RETIRE_SAFETY)
}

pub fn iretire_secs() -> i64 {
    i64::from(FAST_SIGNATURE_VALIDITY + FAST_PROPAGATION + FAST_TTL_DNSKEY + FAST_RETIRE_SAFETY)
}

/// ids after parent DS ack: DprpP + TTLds + registration + publish_safety.
pub fn ids_secs() -> i64 {
    i64::from(FAST_PROPAGATION + 1 + FAST_PUBLISH_SAFETY) // ttl_ds=1 in fast_start_body
}

pub struct SplitKeys {
    pub dir: TempDir,
    pub keys: PathBuf,
    pub zone_file: PathBuf,
    pub ksk: DnssecKey,
    pub zsk: DnssecKey,
}

pub fn fixture_split_keys() -> SplitKeys {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let zone_file = dir.path().join("zone");
    fs::write(
        &zone_file,
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n\
         www.example.com. 300 IN A 192.0.2.80\n",
    )
    .unwrap();

    let ksk_base = generate_key(ZONE, Algorithm::Ed25519, true, 0, &keys).unwrap();
    let zsk_base = generate_key(ZONE, Algorithm::Ed25519, false, 0, &keys).unwrap();
    // Ensure both are active at T0 (keygen already writes Publish/Activate=now, but
    // wall-clock may differ from the synthetic --now used by the offline E2E).
    for base in [&ksk_base, &zsk_base] {
        settime_activate(base, T0);
    }
    let loaded = load_keys_from_dir(&keys, ZONE).unwrap();
    let ksk = loaded
        .iter()
        .find(|k| k.signer.is_sep())
        .cloned()
        .expect("ksk");
    let zsk = loaded
        .iter()
        .find(|k| !k.signer.is_sep())
        .cloned()
        .expect("zsk");
    SplitKeys {
        dir,
        keys,
        zone_file,
        ksk,
        zsk,
    }
}

fn settime_activate(base: &Path, now: i64) {
    let status = bin()
        .args([
            "settime",
            "--key",
            &base.display().to_string(),
            "--publish",
            &now.to_string(),
            "--activate",
            &now.to_string(),
            "--inactive",
            "none",
            "--delete",
            "none",
        ])
        .status()
        .expect("spawn dwg-dnssec-signer settime");
    assert!(status.success(), "settime failed: {status}");
}

pub fn bin() -> std::process::Command {
    std::process::Command::new(crate::test_support::cargo_bin("dwg-dnssec-signer"))
}

pub fn rollover_start(key_dir: &Path, now: i64) -> Value {
    rollover_start_with(key_dir, now, "zsk_pre_publication", None)
}

pub fn rollover_start_with(
    key_dir: &Path,
    now: i64,
    method: &str,
    algorithm: Option<&str>,
) -> Value {
    let mut args = vec![
        "rollover".into(),
        "--now".into(),
        now.to_string(),
        "start".into(),
        "--zone".into(),
        ZONE.into(),
        "--key-dir".into(),
        key_dir.display().to_string(),
        "--method".into(),
        method.into(),
        "--timing-ttl-dnskey".into(),
        FAST_TTL_DNSKEY.to_string(),
        "--timing-propagation-delay".into(),
        FAST_PROPAGATION.to_string(),
        "--timing-publish-safety".into(),
        FAST_PUBLISH_SAFETY.to_string(),
        "--timing-signature-validity".into(),
        FAST_SIGNATURE_VALIDITY.to_string(),
        "--timing-retire-safety".into(),
        FAST_RETIRE_SAFETY.to_string(),
        "--timing-ttl-ds".into(),
        "1".into(),
    ];
    if let Some(alg) = algorithm {
        args.push("--algorithm".into());
        args.push(alg.into());
    }
    let out = bin().args(&args).output().unwrap();
    assert_success(&out, "rollover start");
    first_json_object(&out.stdout)
}

pub fn rollover_ack(key_dir: &Path, now: i64, kind: &str) -> Value {
    let out = bin()
        .args([
            "rollover",
            "--now",
            &now.to_string(),
            "ack",
            "--key-dir",
            &key_dir.display().to_string(),
            "--kind",
            kind,
        ])
        .output()
        .unwrap();
    assert_success(&out, "rollover ack");
    first_json_object(&out.stdout)
}

pub fn rollover_advance(key_dir: &Path, now: i64, resign_percent: u8) -> Value {
    let out = bin()
        .args([
            "rollover",
            "--now",
            &now.to_string(),
            "advance",
            "--key-dir",
            &key_dir.display().to_string(),
            "--resign-percent",
            &resign_percent.to_string(),
        ])
        .output()
        .unwrap();
    assert_success(&out, "rollover advance");
    first_json_object(&out.stdout)
}

pub fn rollover_show(key_dir: &Path) -> Value {
    let out = bin()
        .args([
            "rollover",
            "show",
            "--key-dir",
            &key_dir.display().to_string(),
        ])
        .output()
        .unwrap();
    assert_success(&out, "rollover show");
    first_json_object(&out.stdout)
}

pub fn sign_zone(dir: &Path, key_dir: &Path, zone_file: &Path, output: &Path, now: i64) {
    let status = bin()
        .current_dir(dir)
        .args([
            "sign",
            "--zone",
            ZONE,
            "--input",
            &zone_file.display().to_string(),
            "--output",
            &output.display().to_string(),
            "--key-dir",
            &key_dir.display().to_string(),
            "--denial",
            "nsec",
            "--memory-limit",
            "64M",
            "--threads",
            "1",
            "--quiet",
            "--verify-after",
            "--now",
            &now.to_string(),
        ])
        .status()
        .expect("spawn dwg-dnssec-signer sign");
    assert!(status.success(), "sign failed: {status}");
}

pub fn rrsig_keytags(text: &str, covered: &str) -> Vec<u16> {
    let mut tags = Vec::new();
    for line in text.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        if f.get(3) == Some(&"RRSIG") && f.get(4) == Some(&covered) {
            tags.push(f[10].parse().unwrap());
        }
    }
    tags.sort_unstable();
    tags.dedup();
    tags
}

/// Public-key material as presentation base64 (matches zone DNSKEY RDATA).
pub fn key_public_b64(key: &DnssecKey) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(&key.public_key)
}

pub fn zone_has_key_material(text: &str, key: &DnssecKey) -> bool {
    let b64 = key_public_b64(key);
    text.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .contains(
            &b64.chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
}

pub fn phase_of(state: &Value) -> &str {
    state["phase"].as_str().expect("phase")
}

pub fn assert_success(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn first_json_object(stdout: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stdout);
    // CLI prints pretty JSON then a "recommended: …" line.
    let start = text.find('{').expect("json object");
    let mut depth = 0i32;
    let mut end = start;
    for (i, c) in text[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = start + i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    serde_json::from_str(&text[start..end]).expect("parse roll json")
}

pub fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

pub fn read_json(resp: &mut ureq::http::Response<ureq::Body>) -> Value {
    let text = resp.body_mut().read_to_string().unwrap();
    serde_json::from_str(&text).unwrap_or_else(|_| serde_json::json!({"raw": text}))
}

// ---------------------------------------------------------------------------
// KSK / CSK parent-DS roll helpers
// ---------------------------------------------------------------------------

use crate::crypto::ds::{compute_ds, DigestType};
use crate::inline::view::WireRr;
use crate::rr::types::{T_CDNSKEY, T_CDS};
use std::time::{Duration, Instant};

pub struct CskKey {
    pub dir: TempDir,
    pub keys: PathBuf,
    pub csk: DnssecKey,
}

/// Single combined signing key (SEP, signs everything).
pub fn fixture_csk_key() -> CskKey {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    let base = generate_key(ZONE, Algorithm::Ed25519, true, 0, &keys).unwrap();
    settime_activate(&base, T0);
    let csk = load_keys_from_dir(&keys, ZONE)
        .unwrap()
        .into_iter()
        .find(|k| k.signer.is_sep())
        .expect("csk");
    CskKey { dir, keys, csk }
}

/// Copy BIND key files from `src` into `dst` (created if needed).
pub fn copy_keys_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
        }
    }
}

/// SHA-256 DS RDATA (`tag alg dt digest`) for a SEP key.
pub fn ds_rdata_for_key(key: &DnssecKey) -> Vec<u8> {
    let ds = compute_ds(key, DigestType::Sha256).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&ds.key_tag.to_be_bytes());
    out.push(ds.algorithm);
    out.push(ds.digest_type);
    out.extend_from_slice(&ds.digest);
    out
}

/// Key by tag from a key directory.
pub fn key_by_tag(keys: &Path, tag: u16) -> DnssecKey {
    load_keys_from_dir(keys, ZONE)
        .unwrap()
        .into_iter()
        .find(|k| k.key_tag == tag)
        .unwrap_or_else(|| panic!("no key with tag {tag}"))
}

/// Decoded CDS RDATA: `(key_tag, algorithm, digest_type, digest)`.
pub fn parse_cds_rdata(rdata: &[u8]) -> Option<(u16, u8, u8, Vec<u8>)> {
    if rdata.len() < 4 {
        return None;
    }
    Some((
        u16::from_be_bytes([rdata[0], rdata[1]]),
        rdata[2],
        rdata[3],
        rdata[4..].to_vec(),
    ))
}

/// Apex CDS RRset as decoded tuples.
pub fn cds_records(rrs: &[WireRr]) -> Vec<(u16, u8, u8, Vec<u8>)> {
    rrs.iter()
        .filter(|r| r.rtype == T_CDS && r.owner.eq_ignore_ascii_case(ZONE))
        .filter_map(|r| parse_cds_rdata(&r.rdata))
        .collect()
}

/// Sorted CDS key tags at the apex.
pub fn cds_tags(rrs: &[WireRr]) -> Vec<u16> {
    let mut t: Vec<u16> = cds_records(rrs).iter().map(|c| c.0).collect();
    t.sort_unstable();
    t.dedup();
    t
}

pub fn cdnskey_rdatas(rrs: &[WireRr]) -> Vec<Vec<u8>> {
    rrs.iter()
        .filter(|r| r.rtype == T_CDNSKEY && r.owner.eq_ignore_ascii_case(ZONE))
        .map(|r| r.rdata.clone())
        .collect()
}

pub fn ctl_get(url: &str, token: &str, path: &str) -> Value {
    let mut resp = agent()
        .get(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200, "GET {path}");
    read_json(&mut resp)
}

/// POST returning `(http_status, json_body)` without asserting the status.
pub fn ctl_post_status(
    url: &str,
    token: &str,
    path: &str,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    let mut req = agent()
        .post(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json");
    for (k, v) in extra_headers {
        req = req.header(*k, *v);
    }
    let mut resp = req.send(body).unwrap();
    let status = resp.status().as_u16();
    (status, read_json(&mut resp))
}

pub fn ctl_post(url: &str, token: &str, path: &str, body: &str) -> Value {
    let (s, v) = ctl_post_status(url, token, path, body, &[]);
    assert_eq!(s, 200, "POST {path} failed: {v}");
    v
}

pub fn roll_path() -> String {
    format!("/v1/zones/{ZONE}/rollover")
}

/// `GET .../rollover` → the `roll` object (`null` when no roll).
pub fn ctl_roll(url: &str, token: &str) -> Value {
    ctl_get(url, token, &roll_path())["roll"].clone()
}

/// Poll the roll status until `pred` holds; panics with the last status on timeout.
pub fn wait_roll(url: &str, token: &str, secs: u64, mut pred: impl FnMut(&Value) -> bool) -> Value {
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut last = Value::Null;
    while Instant::now() < deadline {
        last = ctl_roll(url, token);
        if pred(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("roll condition not met within {secs}s; last roll status: {last:#}");
}

/// Advance, retrying while local timing gates (propagation / resign) still block.
/// Returns the new roll state JSON. Parent waits are NOT retried past `secs`.
pub fn advance_when_ready(url: &str, token: &str, secs: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let (s, v) = ctl_post_status(
            url,
            token,
            &format!("{}/advance", roll_path()),
            r#"{"resign_percent":100}"#,
            &[],
        );
        if s == 200 {
            return v;
        }
        assert!(
            Instant::now() < deadline,
            "advance did not succeed within {secs}s: HTTP {s} {v}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Body for `POST .../rollover` with the compressed E2E timings.
pub fn fast_start_body(method: &str) -> Value {
    serde_json::json!({
        "method": method,
        "timing_ttl_dnskey": FAST_TTL_DNSKEY,
        "timing_propagation_delay": FAST_PROPAGATION,
        "timing_publish_safety": FAST_PUBLISH_SAFETY,
        "timing_signature_validity": FAST_SIGNATURE_VALIDITY,
        "timing_retire_safety": FAST_RETIRE_SAFETY,
        "timing_ttl_ds": 1,
    })
}
