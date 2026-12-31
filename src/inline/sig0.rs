//! SIG(0) request signatures (RFC 2931) with KEY / DNSKEY material.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::awslc;
use crate::crypto::keyfile::{compute_key_tag, parse_private_file};
use crate::crypto::traits::Signer;
use crate::inline::dnsmsg::{parse_message, skip_name};
use crate::name::wire::to_wire_name;
use crate::verify::{verify_sig, DnskeyInfo};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// SIG RR type (RFC 2535 / RFC 2931).
pub const T_SIG: u16 = 24;
/// KEY RR type (RFC 2535). DNSKEY (48) uses the same RDATA layout.
pub const T_KEY: u16 = 25;
/// Default SIG(0) inception/expiration fudge, in seconds (RFC 2931 §3.3).
pub const DEFAULT_FUDGE_SECS: u32 = 300;
const CLASS_ANY: u16 = 255;

/// Public KEY plus optional private signer for SIG(0).
#[derive(Clone)]
pub struct Sig0Key {
    pub name: String,
    pub algorithm: Algorithm,
    pub flags: u16,
    pub protocol: u8,
    pub key_tag: u16,
    pub public_key: Vec<u8>,
    pub signer: Option<Arc<dyn Signer>>,
}

impl std::fmt::Debug for Sig0Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sig0Key")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("key_tag", &self.key_tag)
            .finish()
    }
}

impl Sig0Key {
    pub fn dnskey_info(&self) -> DnskeyInfo {
        DnskeyInfo {
            algorithm: self.algorithm.number(),
            key_tag: self.key_tag,
            flags: self.flags,
            public_key: self.public_key.clone(),
            approved: true,
        }
    }
}

/// Named SIG(0) keys accepted on inbound requests and used for outbound signing.
#[derive(Clone, Default, Debug)]
pub struct Sig0KeyStore {
    keys: HashMap<String, Sig0Key>,
}

impl Sig0KeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: Sig0Key) {
        self.keys.insert(normalize_name(&key.name), key);
    }

    pub fn get(&self, name: &str) -> Option<&Sig0Key> {
        self.keys.get(&normalize_name(name))
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

fn normalize_name(name: &str) -> String {
    let mut n = name.trim().to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

fn now_unix() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn alg_ok(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::Rsasha256
            | Algorithm::Ecdsap256sha256
            | Algorithm::Ecdsap384sha384
            | Algorithm::Ed25519
            | Algorithm::Ed448
            | Algorithm::Mldsa44
            | Algorithm::Mtlmldsa44
    )
}

/// Load a BIND `.key` (KEY or DNSKEY) and optional `.private` for SIG(0).
///
/// `path` may be the key file, the private file, or the base path without suffix.
pub fn load_sig0_key(path: &Path, name_override: Option<&str>) -> Result<Sig0Key> {
    let (key_path, priv_path) = key_paths(path);
    let key_txt = std::fs::read_to_string(&key_path)
        .with_context(|| format!("reading SIG(0) KEY {}", key_path.display()))?;
    let (file_name, flags, protocol, alg_num, public_key) = parse_key_rdata(&key_txt)
        .with_context(|| format!("parsing SIG(0) KEY {}", key_path.display()))?;
    ensure!(protocol == 3, "SIG(0) KEY protocol must be 3");
    let algorithm = Algorithm::from_number(alg_num)?;
    ensure!(
        alg_ok(algorithm),
        "SIG(0) supports algorithms 8, 13, 14, 15, 16, 18, and 19"
    );
    let name = normalize_name(name_override.unwrap_or(&file_name));
    let key_tag = compute_key_tag(flags, protocol, alg_num, &public_key);
    let signer = if priv_path.is_file() {
        Some(load_signer(&priv_path, algorithm, flags, &public_key)?)
    } else {
        None
    };
    Ok(Sig0Key {
        name,
        algorithm,
        flags,
        protocol,
        key_tag,
        public_key,
        signer,
    })
}

fn key_paths(path: &Path) -> (PathBuf, PathBuf) {
    let s = path.to_string_lossy();
    if s.ends_with(".key") {
        let base = PathBuf::from(s.trim_end_matches(".key"));
        (path.to_path_buf(), with_priv(&base))
    } else if s.ends_with(".private") {
        let base = PathBuf::from(s.trim_end_matches(".private"));
        (with_key(&base), path.to_path_buf())
    } else {
        (with_key(path), with_priv(path))
    }
}

fn with_key(base: &Path) -> PathBuf {
    PathBuf::from(format!("{}.key", base.display()))
}

fn with_priv(base: &Path) -> PathBuf {
    PathBuf::from(format!("{}.private", base.display()))
}

fn parse_key_rdata(txt: &str) -> Result<(String, u16, u8, u8, Vec<u8>)> {
    for line in txt.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = line
            .split(';')
            .next()
            .expect("split always yields at least one item")
            .split_whitespace()
            .collect();
        if parts.len() < 6 {
            continue;
        }
        let mut i = 0;
        let name = parts[i].to_string();
        i += 1;
        if parts[i].parse::<u32>().is_ok() {
            i += 1;
        }
        if parts.get(i).is_some_and(|p| p.eq_ignore_ascii_case("IN")) {
            i += 1;
        }
        let Some(typ) = parts.get(i) else {
            continue;
        };
        if !typ.eq_ignore_ascii_case("DNSKEY") && !typ.eq_ignore_ascii_case("KEY") {
            continue;
        }
        i += 1;
        ensure!(parts.len() >= i + 4, "incomplete KEY record");
        let flags: u16 = parts[i].parse()?;
        let protocol: u8 = parts[i + 1].parse()?;
        let alg: u8 = parts[i + 2].parse()?;
        let b64 = parts[i + 3..].join("");
        let public_key = base64::engine::general_purpose::STANDARD.decode(b64)?;
        return Ok((name, flags, protocol, alg, public_key));
    }
    bail!("no KEY or DNSKEY record found");
}

fn load_signer(
    priv_path: &Path,
    algorithm: Algorithm,
    flags: u16,
    public_key: &[u8],
) -> Result<Arc<dyn Signer>> {
    let txt = std::fs::read_to_string(priv_path)
        .with_context(|| format!("reading {}", priv_path.display()))?;
    let fields = parse_private_file(&txt)?;
    if let Some(engine) = fields.get("Engine") {
        bail!("SIG(0) private key Engine {engine:?} is not supported");
    }
    Ok(match algorithm {
        Algorithm::Rsasha256 => {
            Arc::new(awslc::RsaSha256Key::from_bind(&fields, flags, public_key)?)
        }
        Algorithm::Ecdsap256sha256 => {
            Arc::new(awslc::EcdsaP256Key::from_bind(&fields, flags, public_key)?)
        }
        Algorithm::Ecdsap384sha384 => {
            Arc::new(awslc::EcdsaP384Key::from_bind(&fields, flags, public_key)?)
        }
        Algorithm::Ed25519 => Arc::new(awslc::Ed25519Key::from_bind(&fields, flags, public_key)?),
        Algorithm::Ed448 => Arc::new(crate::crypto::ed448::Ed448Key::from_bind(
            &fields, flags, public_key,
        )?),
        Algorithm::Mldsa44 => Arc::new(awslc::MlDsa44Key::from_bind(&fields, flags, public_key)?),
        Algorithm::Mtlmldsa44 => Arc::new(crate::crypto::mtl::MtlMlDsa44Key::from_bind(
            &fields, flags, public_key,
        )?),
    })
}

struct ParsedSig0 {
    algorithm: u8,
    inception: u32,
    expiration: u32,
    key_tag: u16,
    signer_name: String,
    signature: Vec<u8>,
    rdata_without_sig: Vec<u8>,
    rr_start: usize,
}

fn find_sig0(msg: &[u8]) -> Result<Option<ParsedSig0>> {
    if msg.len() < 12 {
        return Ok(None);
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;
    if ar == 0 {
        return Ok(None);
    }
    let mut i = 12usize;
    for _ in 0..qd {
        i = skip_name(msg, i)?;
        ensure!(i + 4 <= msg.len(), "question truncated");
        i += 4;
    }
    for _ in 0..(an + ns) {
        i = skip_rr(msg, i)?;
    }
    let mut last = None;
    for idx in 0..ar {
        let start = i;
        i = skip_name(msg, i)?;
        ensure!(i + 10 <= msg.len(), "RR header truncated");
        let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
        i += 10;
        ensure!(i + rdlen <= msg.len(), "RDATA truncated");
        if idx + 1 == ar && rtype == T_SIG {
            last = Some((start, i, rdlen));
        }
        i += rdlen;
    }
    let Some((_start, rdata_at, rdlen)) = last else {
        return Ok(None);
    };
    let rdata = &msg[rdata_at..rdata_at + rdlen];
    ensure!(rdata.len() >= 18, "SIG(0) RDATA too short");
    let type_covered = u16::from_be_bytes([rdata[0], rdata[1]]);
    if type_covered != 0 {
        return Ok(None);
    }
    let (signer_name, used) = read_name_nocompress(rdata, 18)?;
    let sig_at = 18 + used;
    ensure!(sig_at <= rdata.len(), "SIG(0) signer name truncated");
    Ok(Some(ParsedSig0 {
        algorithm: rdata[2],
        expiration: u32::from_be_bytes([rdata[8], rdata[9], rdata[10], rdata[11]]),
        inception: u32::from_be_bytes([rdata[12], rdata[13], rdata[14], rdata[15]]),
        key_tag: u16::from_be_bytes([rdata[16], rdata[17]]),
        signer_name: normalize_name(&signer_name),
        signature: rdata[sig_at..].to_vec(),
        rdata_without_sig: rdata[..sig_at].to_vec(),
        rr_start: _start,
    }))
}

fn skip_rr(msg: &[u8], i: usize) -> Result<usize> {
    let i = skip_name(msg, i)?;
    ensure!(i + 10 <= msg.len(), "RR header truncated");
    let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
    let end = i + 10 + rdlen;
    ensure!(end <= msg.len(), "RDATA truncated");
    Ok(end)
}

fn read_name_nocompress(buf: &[u8], mut i: usize) -> Result<(String, usize)> {
    let start = i;
    let mut labels = Vec::new();
    loop {
        ensure!(i < buf.len(), "name truncated");
        let len = buf[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        ensure!(len <= 63, "compressed SIG(0) signer name");
        ensure!(i + len <= buf.len(), "label truncated");
        labels.push(String::from_utf8_lossy(&buf[i..i + len]).to_ascii_lowercase());
        i += len;
    }
    let mut name = labels.join(".");
    name.push('.');
    Ok((name, i - start))
}

fn strip_sig0(msg: &[u8], sig: &ParsedSig0) -> Result<Vec<u8>> {
    ensure!(sig.rr_start < msg.len(), "SIG(0) offset past message");
    let mut out = msg[..sig.rr_start].to_vec();
    let ar = u16::from_be_bytes([msg[10], msg[11]]);
    ensure!(ar > 0, "ARCOUNT underflow");
    out[10..12].copy_from_slice(&(ar - 1).to_be_bytes());
    Ok(out)
}

fn sig_rdata_prefix(
    algorithm: u8,
    expiration: u32,
    inception: u32,
    key_tag: u16,
    signer_name: &str,
) -> Result<Vec<u8>> {
    let mut rd = Vec::new();
    rd.extend_from_slice(&0u16.to_be_bytes()); // type covered
    rd.push(algorithm);
    rd.push(0); // labels
    rd.extend_from_slice(&0u32.to_be_bytes()); // original TTL
    rd.extend_from_slice(&expiration.to_be_bytes());
    rd.extend_from_slice(&inception.to_be_bytes());
    rd.extend_from_slice(&key_tag.to_be_bytes());
    rd.extend(to_wire_name(signer_name)?);
    Ok(rd)
}

/// RFC 2931: inception and expiration are the validity bracket.
/// Fudge is applied when those timestamps are chosen at sign time.
fn time_ok(now: u32, inception: u32, expiration: u32) -> bool {
    now >= inception && now <= expiration
}

/// True when the last additional RR is a SIG(0).
pub fn message_has_sig0(msg: &[u8]) -> Result<bool> {
    Ok(find_sig0(msg)?.is_some())
}

/// True when the additional section carries both a TSIG and a SIG(0).
pub fn message_has_tsig_and_sig0(msg: &[u8]) -> Result<bool> {
    let parsed = parse_message(msg)?;
    let has_tsig = parsed
        .additional
        .iter()
        .any(|rr| rr.rtype == crate::inline::tsig::T_TSIG);
    let has_sig0 = parsed.additional.iter().any(|rr| {
        rr.rtype == T_SIG
            && rr.rdata.len() >= 2
            && u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]) == 0
    });
    Ok(has_tsig && has_sig0)
}

/// Sign a DNS request with SIG(0). The SIG RR is appended last.
pub fn sign_request(msg: Vec<u8>, key: &Sig0Key) -> Result<Vec<u8>> {
    sign_request_at(msg, key, now_unix(), crate::tune::sig0_fudge_secs())
}

pub fn sign_request_at(mut msg: Vec<u8>, key: &Sig0Key, now: u32, fudge: u32) -> Result<Vec<u8>> {
    let signer = key
        .signer
        .as_ref()
        .context("SIG(0) key has no private material")?;
    ensure!(!message_has_sig0(&msg)?, "message already has SIG(0)");
    ensure!(
        !crate::inline::tsig::message_has_tsig(&msg)?,
        "message already has TSIG"
    );
    let inception = now.saturating_sub(fudge);
    let expiration = now.saturating_add(fudge);
    let prefix = sig_rdata_prefix(
        key.algorithm.number(),
        expiration,
        inception,
        key.key_tag,
        &key.name,
    )?;
    let mut data = prefix.clone();
    data.extend_from_slice(&msg);
    let signature = signer.sign(&data)?;
    let mut rdata = prefix;
    rdata.extend_from_slice(&signature);
    ensure!(
        rdata.len() <= u16::MAX as usize,
        "SIG(0) RDATA exceeds 65535 bytes"
    );
    // Owner root, CLASS ANY, TTL 0.
    msg.push(0);
    msg.extend_from_slice(&T_SIG.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&rdata);
    let ar = u16::from_be_bytes([msg[10], msg[11]]).saturating_add(1);
    msg[10..12].copy_from_slice(&ar.to_be_bytes());
    Ok(msg)
}

#[derive(Debug)]
pub enum Sig0Fail {
    BadKey,
    BadSig,
    BadTime,
    BadName,
}

/// Verify a request SIG(0). Returns the message with the SIG RR removed.
pub fn verify_request(msg: &[u8], store: &Sig0KeyStore) -> Result<(Vec<u8>, String)> {
    verify_request_at(msg, store, now_unix(), crate::tune::sig0_fudge_secs())
}

pub fn verify_request_at(
    msg: &[u8],
    store: &Sig0KeyStore,
    now: u32,
    _fudge: u32,
) -> Result<(Vec<u8>, String)> {
    let sig = find_sig0(msg)?.context("missing SIG(0)")?;
    if message_has_tsig_and_sig0(msg)? {
        bail!("message has both TSIG and SIG(0)");
    }
    let Some(key) = store.get(&sig.signer_name) else {
        bail!(Sig0Fail::BadKey);
    };
    if key.algorithm.number() != sig.algorithm || key.key_tag != sig.key_tag {
        bail!(Sig0Fail::BadKey);
    }
    if !names_eq(&key.name, &sig.signer_name) {
        bail!(Sig0Fail::BadName);
    }
    if !time_ok(now, sig.inception, sig.expiration) {
        bail!(Sig0Fail::BadTime);
    }
    let stripped = strip_sig0(msg, &sig)?;
    let mut data = sig.rdata_without_sig.clone();
    data.extend_from_slice(&stripped);
    verify_sig(&key.dnskey_info(), &data, &sig.signature).map_err(|_| Sig0Fail::BadSig)?;
    // Confirm the stripped bytes still parse.
    let _ = parse_message(&stripped)?;
    Ok((stripped, key.name.clone()))
}

fn names_eq(a: &str, b: &str) -> bool {
    normalize_name(a) == normalize_name(b)
}

impl std::fmt::Display for Sig0Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadKey => write!(f, "SIG(0) BADKEY"),
            Self::BadSig => write!(f, "SIG(0) BADSIG"),
            Self::BadTime => write!(f, "SIG(0) BADTIME"),
            Self::BadName => write!(f, "SIG(0) signer name mismatch"),
        }
    }
}

impl std::error::Error for Sig0Fail {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keygen::generate_key;
    use crate::inline::dnsmsg::{build_response, Question, OPCODE_QUERY, QTYPE_SOA, RCODE_NOERROR};
    use tempfile::TempDir;

    fn sample_query() -> Vec<u8> {
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: 1,
        };
        let mut req = build_response(9, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        req
    }

    fn load_generated(dir: &TempDir, name: &str) -> Sig0Key {
        load_generated_alg(dir, name, Algorithm::Ed25519)
    }

    fn load_generated_alg(dir: &TempDir, name: &str, alg: Algorithm) -> Sig0Key {
        generate_key(name, alg, false, 0, dir.path()).unwrap();
        let mut found = None;
        for ent in std::fs::read_dir(dir.path()).unwrap() {
            let p = ent.unwrap().path();
            if p.extension().and_then(|s| s.to_str()) == Some("private") {
                found = Some(p);
                break;
            }
        }
        load_sig0_key(&found.unwrap(), Some(name)).unwrap()
    }

    #[test]
    fn sign_verify_round_trip() {
        let dir = TempDir::new().unwrap();
        let key = load_generated(&dir, "sig0.example.");
        let signed = sign_request(sample_query(), &key).unwrap();
        let mut store = Sig0KeyStore::new();
        store.insert(key.clone());
        let (stripped, name) = verify_request(&signed, &store).unwrap();
        assert_eq!(name, "sig0.example.");
        assert_eq!(stripped, sample_query());
    }

    #[test]
    fn mixed_tsig_and_sig0_is_detected_and_rejected() {
        let dir = TempDir::new().unwrap();
        let key = load_generated(&dir, "sig0.example.");
        let signed = sign_request(sample_query(), &key).unwrap();
        assert!(!message_has_tsig_and_sig0(&signed).unwrap());

        // TSIG after SIG(0): SIG is no longer last, but both RRs are present.
        let mut mixed = signed.clone();
        mixed.extend_from_slice(&[
            0x04, b't', b's', b'i', b'g', 0x00, // owner tsig.
            0x00, 0xfa, // TYPE TSIG
            0x00, 0xff, // CLASS ANY
            0x00, 0x00, 0x00, 0x00, // TTL
            0x00, 0x00, // RDLEN
        ]);
        let ar = u16::from_be_bytes([mixed[10], mixed[11]]).saturating_add(1);
        mixed[10..12].copy_from_slice(&ar.to_be_bytes());
        assert!(message_has_tsig_and_sig0(&mixed).unwrap());

        // SIG(0) last with a preceding TSIG: verify must refuse the pair.
        let query = sample_query();
        let sig_rr = signed[query.len()..].to_vec();
        let mut mixed_last_sig = query;
        mixed_last_sig.extend_from_slice(&[
            0x04, b't', b's', b'i', b'g', 0x00, 0x00, 0xfa, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ]);
        let ar = u16::from_be_bytes([mixed_last_sig[10], mixed_last_sig[11]]).saturating_add(1);
        mixed_last_sig[10..12].copy_from_slice(&ar.to_be_bytes());
        mixed_last_sig.extend_from_slice(&sig_rr);
        let ar = u16::from_be_bytes([mixed_last_sig[10], mixed_last_sig[11]]).saturating_add(1);
        mixed_last_sig[10..12].copy_from_slice(&ar.to_be_bytes());
        assert!(message_has_tsig_and_sig0(&mixed_last_sig).unwrap());
        let mut store = Sig0KeyStore::new();
        store.insert(key);
        let err = verify_request(&mixed_last_sig, &store).unwrap_err();
        assert!(
            err.to_string().contains("both TSIG and SIG(0)"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn replay_outside_time_window_fails() {
        let dir = TempDir::new().unwrap();
        let key = load_generated(&dir, "sig0.example.");
        let now = 1_700_000_000u32;
        let signed = sign_request_at(sample_query(), &key, now, DEFAULT_FUDGE_SECS).unwrap();
        let mut store = Sig0KeyStore::new();
        store.insert(key);
        let err = verify_request_at(&signed, &store, now + 1_000, DEFAULT_FUDGE_SECS).unwrap_err();
        assert!(
            err.to_string().contains("BADTIME") || format!("{err:#}").contains("BADTIME"),
            "{err:#}"
        );
    }

    #[test]
    fn verify_one_second_later_succeeds() {
        let dir = TempDir::new().unwrap();
        let key = load_generated(&dir, "sig0.example.");
        let now = 1_700_000_000u32;
        let signed = sign_request_at(sample_query(), &key, now, DEFAULT_FUDGE_SECS).unwrap();
        let mut store = Sig0KeyStore::new();
        store.insert(key);
        let (stripped, name) =
            verify_request_at(&signed, &store, now + 1, DEFAULT_FUDGE_SECS).unwrap();
        assert_eq!(name, "sig0.example.");
        assert_eq!(stripped, sample_query());
    }

    #[test]
    fn live_clock_verify_one_second_later_succeeds() {
        let dir = TempDir::new().unwrap();
        let key = load_generated(&dir, "sig0.example.");
        let signed = sign_request(sample_query(), &key).unwrap();
        let mut store = Sig0KeyStore::new();
        store.insert(key);
        std::thread::sleep(std::time::Duration::from_secs(1));
        let (stripped, name) = verify_request(&signed, &store).unwrap();
        assert_eq!(name, "sig0.example.");
        assert_eq!(stripped, sample_query());
    }

    #[test]
    fn outside_bracket_fails() {
        let dir = TempDir::new().unwrap();
        let key = load_generated(&dir, "sig0.example.");
        let now = 1_700_000_000u32;
        let signed = sign_request_at(sample_query(), &key, now, DEFAULT_FUDGE_SECS).unwrap();
        let mut store = Sig0KeyStore::new();
        store.insert(key);
        let err = verify_request_at(
            &signed,
            &store,
            now + DEFAULT_FUDGE_SECS + 1,
            DEFAULT_FUDGE_SECS,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("BADTIME") || format!("{err:#}").contains("BADTIME"),
            "{err:#}"
        );
        let err = verify_request_at(
            &signed,
            &store,
            now - DEFAULT_FUDGE_SECS - 1,
            DEFAULT_FUDGE_SECS,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("BADTIME") || format!("{err:#}").contains("BADTIME"),
            "{err:#}"
        );
    }

    #[test]
    fn wrong_key_fails() {
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let a = load_generated(&dir_a, "a.example.");
        let b = load_generated(&dir_b, "a.example.");
        let signed = sign_request(sample_query(), &a).unwrap();
        let mut store = Sig0KeyStore::new();
        store.insert(b);
        assert!(verify_request(&signed, &store).is_err());
    }

    #[test]
    fn sign_verify_ed448_mldsa_and_mtl() {
        for alg in [Algorithm::Ed448, Algorithm::Mldsa44, Algorithm::Mtlmldsa44] {
            let dir = TempDir::new().unwrap();
            let key = load_generated_alg(&dir, "sig0.example.", alg);
            assert_eq!(key.algorithm, alg);
            let signed = sign_request(sample_query(), &key).unwrap();
            let mut store = Sig0KeyStore::new();
            store.insert(key);
            let (stripped, name) = verify_request(&signed, &store).unwrap();
            assert_eq!(name, "sig0.example.");
            assert_eq!(stripped, sample_query());
        }
    }
}
