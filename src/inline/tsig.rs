//! TSIG (RFC 8945) for transfers and NOTIFY — HMAC-SHA1/256/384/512 via aws-lc-rs.

use crate::inline::dnsmsg::{parse_message, skip_name};
use crate::name::wire::to_wire_name;
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::hmac;
use base64::Engine;
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const T_TSIG: u16 = 250;
pub const CLASS_ANY: u16 = 255;
pub const RCODE_BADSIG: u16 = 16;
pub const RCODE_BADKEY: u16 = 17;
pub const RCODE_BADTIME: u16 = 18;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TsigAlgorithm {
    HmacSha1,
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl TsigAlgorithm {
    pub fn parse(s: &str) -> Result<Self> {
        let mut name = s
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if let Some(stripped) = name.strip_suffix(".sig-alg.reg.int") {
            name = stripped.to_string();
        }
        Ok(match name.as_str() {
            "hmac-sha1" | "hmac_sha1" => Self::HmacSha1,
            "hmac-sha256" | "hmac_sha256" => Self::HmacSha256,
            "hmac-sha384" | "hmac_sha384" => Self::HmacSha384,
            "hmac-sha512" | "hmac_sha512" => Self::HmacSha512,
            "hmac-md5" | "hmac_md5" => {
                bail!("TSIG algorithm hmac-md5 is unsupported; use hmac-sha256 or stronger")
            }
            other => bail!("unsupported TSIG algorithm {other}"),
        })
    }

    pub fn wire_name(self) -> &'static str {
        match self {
            Self::HmacSha1 => "hmac-sha1.",
            Self::HmacSha256 => "hmac-sha256.",
            Self::HmacSha384 => "hmac-sha384.",
            Self::HmacSha512 => "hmac-sha512.",
        }
    }

    pub fn mac_len(self) -> usize {
        match self {
            Self::HmacSha1 => 20,
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::HmacSha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::HmacSha256 => hmac::HMAC_SHA256,
            Self::HmacSha384 => hmac::HMAC_SHA384,
            Self::HmacSha512 => hmac::HMAC_SHA512,
        }
    }
}

#[derive(Clone, Debug)]
pub struct TsigKey {
    pub name: String,
    pub algorithm: TsigAlgorithm,
    pub secret: Vec<u8>,
    pub fudge: u16,
}

impl TsigKey {
    pub fn new(name: &str, algorithm: TsigAlgorithm, secret: Vec<u8>) -> Self {
        let mut name = name.trim().to_ascii_lowercase();
        if !name.ends_with('.') {
            name.push('.');
        }
        Self {
            name,
            algorithm,
            secret,
            fudge: crate::tune::tsig_fudge_secs(),
        }
    }

    /// `name:hmac-sha256:base64secret`
    pub fn parse_cli(spec: &str) -> Result<Self> {
        let parts: Vec<_> = spec.splitn(3, ':').collect();
        ensure!(
            parts.len() == 3,
            "TSIG key must be name:algorithm:base64secret"
        );
        let algorithm = TsigAlgorithm::parse(parts[1])?;
        let secret = base64::engine::general_purpose::STANDARD
            .decode(parts[2].trim())
            .context("decoding TSIG secret")?;
        Ok(Self::new(parts[0], algorithm, secret))
    }

    fn hmac_key(&self) -> hmac::Key {
        hmac::Key::new(self.algorithm.hmac_alg(), &self.secret)
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        hmac::sign(&self.hmac_key(), data).as_ref().to_vec()
    }
}

#[derive(Clone, Debug, Default)]
pub struct TsigKeyStore {
    keys: HashMap<String, TsigKey>,
}

impl TsigKeyStore {
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    pub fn insert(&mut self, key: TsigKey) {
        self.keys.insert(key.name.clone(), key);
    }

    pub fn get(&self, name: &str) -> Option<&TsigKey> {
        let mut n = name.trim().to_ascii_lowercase();
        if !n.ends_with('.') {
            n.push('.');
        }
        self.keys.get(&n)
    }

    pub fn primary(&self) -> Option<&TsigKey> {
        self.keys.values().next()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &TsigKey> {
        self.keys.values()
    }

    /// True when both stores contain the same key names, algorithms, and secrets.
    pub fn content_eq(&self, other: &Self) -> bool {
        if self.keys.len() != other.keys.len() {
            return false;
        }
        for (name, key) in &self.keys {
            let Some(o) = other.keys.get(name) else {
                return false;
            };
            if key.algorithm != o.algorithm || key.secret != o.secret || key.fudge != o.fudge {
                return false;
            }
        }
        true
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading TSIG key file {}", path.display()))?;
        let mut store = Self::new();
        for key in parse_bind_key_file(&text)? {
            store.insert(key);
        }
        ensure!(!store.is_empty(), "no TSIG keys in {}", path.display());
        Ok(store)
    }
}

/// Parse a BIND `named.conf` TSIG key file.
///
/// Accepts one or more `key "name" { algorithm ...; secret "..."; };` blocks,
/// `#` / `//` comments, and common algorithm spellings (`hmac-sha256`,
/// `hmac-sha256.`, `hmac-sha256.sig-alg.reg.int`).
pub fn parse_bind_key_file(text: &str) -> Result<Vec<TsigKey>> {
    let stripped = strip_bind_comments(text);
    parse_key_file(&stripped)
}

fn strip_bind_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.lines().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(strip_bind_comment_line(line));
    }
    out
}

fn strip_bind_comment_line(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => in_quote = !in_quote,
            b'#' if !in_quote => return line[..i].trim_end(),
            b'/' if !in_quote && bytes.get(i + 1) == Some(&b'/') => return line[..i].trim_end(),
            _ => {}
        }
        i += 1;
    }
    line
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_key_file(text: &str) -> Result<Vec<TsigKey>> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut search = 0;
    while let Some(rel) = lower[search..].find("key") {
        let start = search + rel;
        // Avoid matching inside "secret" etc.: require `key "` or `key name`
        let after = text.get(start..start + 4).unwrap_or("");
        if !after.eq_ignore_ascii_case("key ") && !after.eq_ignore_ascii_case("key\t") {
            search = start + 1;
            continue;
        }
        // `key` must start a statement, not sit inside another token.
        if start > 0 {
            let prev = text.as_bytes()[start - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' {
                search = start + 1;
                continue;
            }
        }
        let Some(brace) = text[start..].find('{') else {
            break;
        };
        let body_start = start + brace + 1;
        let Some(end_rel) = text[body_start..].find('}') else {
            bail!("unclosed key block");
        };
        let header = text[start..start + brace].trim();
        let name = header
            .trim_start_matches(|c: char| c.is_ascii_whitespace())
            .get(3..)
            .unwrap_or("")
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_string();
        ensure!(!name.is_empty(), "key block missing name");
        let body = &text[body_start..body_start + end_rel];
        let mut algorithm = None;
        let mut secret = None;
        for line in body.lines() {
            let line = line.trim().trim_end_matches(';').trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = strip_prefix_ignore_ascii_case(line, "algorithm") {
                algorithm = Some(TsigAlgorithm::parse(rest.trim())?);
            } else if let Some(rest) = strip_prefix_ignore_ascii_case(line, "secret") {
                let s = rest.trim().trim_matches(|c| c == '"' || c == '\'').trim();
                secret = Some(
                    base64::engine::general_purpose::STANDARD
                        .decode(s)
                        .context("secret base64")?,
                );
            }
        }
        let algorithm = algorithm.context("key block missing algorithm")?;
        let secret = secret.context("key block missing secret")?;
        ensure!(!secret.is_empty(), "key block secret is empty");
        out.push(TsigKey::new(&name, algorithm, secret));
        search = body_start + end_rel + 1;
    }
    Ok(out)
}

/// True when `msg` carries a TSIG RR in the additional section.
pub fn message_has_tsig(msg: &[u8]) -> Result<bool> {
    Ok(find_tsig(msg)?.is_some())
}

/// TSIG algorithm name of the last additional RR, if it is a TSIG.
pub fn peek_tsig_algorithm(msg: &[u8]) -> Result<Option<String>> {
    Ok(find_tsig(msg)?.map(|t| t.algorithm))
}

/// Key name, time signed, fudge, MAC, original ID, and TSIG RR start.
pub type TsigParts = (String, u64, u16, Vec<u8>, u16, usize);

/// Parsed TSIG fields needed by GSS-TSIG verification.
pub fn peek_tsig_parts(msg: &[u8]) -> Result<Option<TsigParts>> {
    Ok(find_tsig(msg)?.map(|t| {
        (
            t.key_name,
            t.time_signed,
            t.fudge,
            t.mac,
            t.original_id,
            t.rr_start,
        )
    }))
}

/// Current unix time used by TSIG (exported for GSS-TSIG).
pub fn now_unix_pub() -> u64 {
    now_unix()
}

#[derive(Clone, Debug)]
pub struct TsigContext {
    pub key: TsigKey,
    pub request_mac: Vec<u8>,
    pub original_id: u16,
    /// True when this context is a negotiated GSS-TSIG key (RFC 3645).
    pub gss: bool,
}

#[derive(Clone, Debug)]
struct ParsedTsig {
    key_name: String,
    algorithm: String,
    time_signed: u64,
    fudge: u16,
    mac: Vec<u8>,
    original_id: u16,
    rr_start: usize,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_name_nocompress(buf: &[u8], mut i: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        ensure!(i < buf.len(), "name truncated");
        let len = buf[i];
        ensure!(len & 0xc0 == 0, "compressed name in TSIG");
        i += 1;
        if len == 0 {
            break;
        }
        let n = len as usize;
        ensure!(i + n <= buf.len(), "label truncated");
        labels.push(
            std::str::from_utf8(&buf[i..i + n])
                .context("utf8")?
                .to_ascii_lowercase(),
        );
        i += n;
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((name, i))
}

fn skip_question(msg: &[u8], mut i: usize) -> Result<usize> {
    i = skip_name(msg, i)?;
    ensure!(i + 4 <= msg.len(), "question truncated");
    Ok(i + 4)
}

fn skip_rr(msg: &[u8], mut i: usize) -> Result<(usize, u16, usize, usize)> {
    let rr_start = i;
    i = skip_name(msg, i)?;
    ensure!(i + 10 <= msg.len(), "RR truncated");
    let rtype = u16::from_be_bytes([msg[i], msg[i + 1]]);
    let rdlen = u16::from_be_bytes([msg[i + 8], msg[i + 9]]) as usize;
    i += 10;
    ensure!(i + rdlen <= msg.len(), "RDATA truncated");
    Ok((rr_start, rtype, i, i + rdlen))
}

fn find_tsig(msg: &[u8]) -> Result<Option<ParsedTsig>> {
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
    let mut i = 12;
    for _ in 0..qd {
        i = skip_question(msg, i)?;
    }
    for _ in 0..(an + ns) {
        let (_start, _ty, _rd, end) = skip_rr(msg, i)?;
        i = end;
    }
    for idx in 0..ar {
        let (rr_start, rtype, rdata_off, rdata_end) = skip_rr(msg, i)?;
        if idx + 1 == ar && rtype == T_TSIG {
            let key_name = {
                let parsed = parse_message(msg)?;
                parsed
                    .additional
                    .last()
                    .map(|r| {
                        let mut o = r.owner.to_ascii_lowercase();
                        if !o.ends_with('.') {
                            o.push('.');
                        }
                        o
                    })
                    .unwrap_or_else(|| ".".into())
            };
            let rdata = &msg[rdata_off..rdata_end];
            let (alg, mut p) = read_name_nocompress(rdata, 0)?;
            ensure!(p + 10 <= rdata.len(), "TSIG rdata short");
            let time_hi = u16::from_be_bytes([rdata[p], rdata[p + 1]]);
            let time_lo =
                u32::from_be_bytes([rdata[p + 2], rdata[p + 3], rdata[p + 4], rdata[p + 5]]);
            let time_signed = ((time_hi as u64) << 32) | time_lo as u64;
            let fudge = u16::from_be_bytes([rdata[p + 6], rdata[p + 7]]);
            let mac_size = u16::from_be_bytes([rdata[p + 8], rdata[p + 9]]) as usize;
            p += 10;
            ensure!(p + mac_size + 6 <= rdata.len(), "TSIG MAC truncated");
            let mac = rdata[p..p + mac_size].to_vec();
            p += mac_size;
            let original_id = u16::from_be_bytes([rdata[p], rdata[p + 1]]);
            return Ok(Some(ParsedTsig {
                key_name,
                algorithm: alg,
                time_signed,
                fudge,
                mac,
                original_id,
                rr_start,
            }));
        }
        i = rdata_end;
    }
    Ok(None)
}

fn strip_tsig(msg: &[u8], tsig: &ParsedTsig) -> Result<Vec<u8>> {
    let mut out = msg[..tsig.rr_start].to_vec();
    ensure!(out.len() >= 12, "stripped message too short");
    let ar = u16::from_be_bytes([out[10], out[11]]);
    ensure!(ar >= 1, "ARCOUNT");
    out[10..12].copy_from_slice(&(ar - 1).to_be_bytes());
    out[0..2].copy_from_slice(&tsig.original_id.to_be_bytes());
    Ok(out)
}

fn tsig_variables(
    key: &TsigKey,
    time_signed: u64,
    fudge: u16,
    error: u16,
    other: &[u8],
) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    v.extend(to_wire_name(&key.name)?);
    v.extend_from_slice(&CLASS_ANY.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v.extend(to_wire_name(key.algorithm.wire_name())?);
    let time_hi = ((time_signed >> 32) & 0xffff) as u16;
    let time_lo = (time_signed & 0xffff_ffff) as u32;
    v.extend_from_slice(&time_hi.to_be_bytes());
    v.extend_from_slice(&time_lo.to_be_bytes());
    v.extend_from_slice(&fudge.to_be_bytes());
    v.extend_from_slice(&error.to_be_bytes());
    v.extend_from_slice(&(other.len() as u16).to_be_bytes());
    v.extend_from_slice(other);
    Ok(v)
}

fn mac_request(key: &TsigKey, message: &[u8], time_signed: u64, fudge: u16) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    data.extend_from_slice(message);
    data.extend(tsig_variables(key, time_signed, fudge, 0, &[])?);
    Ok(key.sign(&data))
}

/// HMAC input for a signed message that follows a prior MAC (request or previous response).
///
/// RFC 2845 §3.4.1 / BIND / dnspython: the first message in a TCP exchange digests the full
/// TSIG variables; continuation messages (AXFR/IXFR message 2+) digest only Time Signed and
/// Fudge ("timers only"). RFC 8945 still requires the DNS message itself in every digest.
fn mac_with_prior(
    key: &TsigKey,
    prior_mac: &[u8],
    message: &[u8],
    time_signed: u64,
    fudge: u16,
    continued: bool,
) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    data.extend_from_slice(&(prior_mac.len() as u16).to_be_bytes());
    data.extend_from_slice(prior_mac);
    data.extend_from_slice(message);
    if continued {
        let time_hi = ((time_signed >> 32) & 0xffff) as u16;
        let time_lo = (time_signed & 0xffff_ffff) as u32;
        data.extend_from_slice(&time_hi.to_be_bytes());
        data.extend_from_slice(&time_lo.to_be_bytes());
        data.extend_from_slice(&fudge.to_be_bytes());
    } else {
        data.extend(tsig_variables(key, time_signed, fudge, 0, &[])?);
    }
    Ok(key.sign(&data))
}

fn append_tsig_rr(
    msg: &mut Vec<u8>,
    key: &TsigKey,
    time_signed: u64,
    fudge: u16,
    mac: &[u8],
    original_id: u16,
    error: u16,
    other: &[u8],
) -> Result<()> {
    ensure!(msg.len() >= 12, "message too short");
    let ar = u16::from_be_bytes([msg[10], msg[11]]);
    msg[10..12].copy_from_slice(&(ar + 1).to_be_bytes());
    msg.extend(to_wire_name(&key.name)?);
    msg.extend_from_slice(&T_TSIG.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());

    let mut rdata = Vec::new();
    rdata.extend(to_wire_name(key.algorithm.wire_name())?);
    let time_hi = ((time_signed >> 32) & 0xffff) as u16;
    let time_lo = (time_signed & 0xffff_ffff) as u32;
    rdata.extend_from_slice(&time_hi.to_be_bytes());
    rdata.extend_from_slice(&time_lo.to_be_bytes());
    rdata.extend_from_slice(&fudge.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(mac);
    rdata.extend_from_slice(&original_id.to_be_bytes());
    rdata.extend_from_slice(&error.to_be_bytes());
    rdata.extend_from_slice(&(other.len() as u16).to_be_bytes());
    rdata.extend_from_slice(other);
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&rdata);
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug)]
pub enum TsigFail {
    Missing,
    BadKey,
    BadSig,
    BadTime,
}

#[derive(Debug)]
pub enum VerifyOutcome {
    /// No TSIG present (only when not required).
    Unsigned,
    Signed(TsigContext),
    Failed(TsigFail),
}

/// Verify inbound TSIG. Returns stripped message when signed.
pub fn verify_inbound(
    msg: &[u8],
    store: &TsigKeyStore,
    required: bool,
) -> Result<(Vec<u8>, VerifyOutcome)> {
    let Some(tsig) = find_tsig(msg)? else {
        if required {
            return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::Missing)));
        }
        return Ok((msg.to_vec(), VerifyOutcome::Unsigned));
    };

    let Some(key) = store.get(&tsig.key_name) else {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadKey)));
    };
    let alg_ok = TsigAlgorithm::parse(&tsig.algorithm)
        .map(|a| a == key.algorithm)
        .unwrap_or(false);
    if !alg_ok {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadKey)));
    }

    let now = now_unix();
    if now.abs_diff(tsig.time_signed) > u64::from(tsig.fudge) {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadTime)));
    }

    let stripped = strip_tsig(msg, &tsig)?;
    let expect = mac_request(key, &stripped, tsig.time_signed, tsig.fudge)?;
    if !constant_time_eq(&expect, &tsig.mac) {
        return Ok((msg.to_vec(), VerifyOutcome::Failed(TsigFail::BadSig)));
    }

    Ok((
        stripped,
        VerifyOutcome::Signed(TsigContext {
            key: key.clone(),
            request_mac: tsig.mac,
            original_id: tsig.original_id,
            gss: false,
        }),
    ))
}

/// Verify a response MAC (client side), using the request MAC or previous response MAC.
///
/// Set `continued` for the second and later messages of a TCP multi-message exchange
/// (AXFR/IXFR); the first response uses `continued = false` with the request MAC.
pub fn verify_response(
    msg: &[u8],
    key: &TsigKey,
    request_or_prev_mac: &[u8],
    continued: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let tsig = find_tsig(msg)?.context("response missing TSIG")?;
    ensure!(
        store_name_eq(&tsig.key_name, &key.name),
        "TSIG key name mismatch"
    );
    let now = now_unix();
    ensure!(
        now.abs_diff(tsig.time_signed) <= u64::from(tsig.fudge),
        "TSIG BADTIME"
    );
    let stripped = strip_tsig(msg, &tsig)?;
    let expect = mac_with_prior(
        key,
        request_or_prev_mac,
        &stripped,
        tsig.time_signed,
        tsig.fudge,
        continued,
    )?;
    ensure!(constant_time_eq(&expect, &tsig.mac), "TSIG BADSIG");
    Ok((stripped, tsig.mac))
}

fn store_name_eq(a: &str, b: &str) -> bool {
    let mut aa = a.to_ascii_lowercase();
    let mut bb = b.to_ascii_lowercase();
    if !aa.ends_with('.') {
        aa.push('.');
    }
    if !bb.ends_with('.') {
        bb.push('.');
    }
    aa == bb
}

/// Wire length of the TSIG RR `sign_request` / `sign_response` will append.
pub fn tsig_rr_wire_len(key: &TsigKey) -> Result<usize> {
    let name = to_wire_name(&key.name)?;
    let alg = to_wire_name(key.algorithm.wire_name())?;
    // name + type/class/ttl/rdlen + rdata (alg, time, fudge, mac, orig id, error, other)
    Ok(name.len() + 10 + alg.len() + 16 + key.algorithm.mac_len())
}

pub fn sign_request(mut msg: Vec<u8>, key: &TsigKey) -> Result<(Vec<u8>, Vec<u8>)> {
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let time = now_unix();
    let mac = mac_request(key, &msg, time, key.fudge)?;
    append_tsig_rr(&mut msg, key, time, key.fudge, &mac, id, 0, &[])?;
    Ok((msg, mac))
}

/// Sign a response. `continued` must be false for the first message after the request
/// and true for subsequent TCP messages in the same exchange (AXFR/IXFR).
pub fn sign_response(
    mut msg: Vec<u8>,
    ctx: &TsigContext,
    prior_mac: &[u8],
    continued: bool,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let time = now_unix();
    let mac = mac_with_prior(&ctx.key, prior_mac, &msg, time, ctx.key.fudge, continued)?;
    append_tsig_rr(
        &mut msg,
        &ctx.key,
        time,
        ctx.key.fudge,
        &mac,
        ctx.original_id,
        0,
        &[],
    )?;
    Ok((msg, mac))
}

pub fn error_tsig(id: u16, opcode: u8, fail: TsigFail, key: Option<&TsigKey>) -> Result<Vec<u8>> {
    use crate::inline::dnsmsg::{build_response, RCODE_NOTAUTH, RCODE_REFUSED};
    let (rcode, terr) = match fail {
        TsigFail::Missing => (RCODE_REFUSED, 0),
        TsigFail::BadKey => (RCODE_NOTAUTH, RCODE_BADKEY),
        TsigFail::BadSig => (RCODE_NOTAUTH, RCODE_BADSIG),
        TsigFail::BadTime => (RCODE_NOTAUTH, RCODE_BADTIME),
    };
    let mut msg = build_response(id, opcode, rcode, None, &[])?;
    if let Some(key) = key {
        if terr != 0 {
            let time = now_unix();
            let mut other = Vec::new();
            if terr == RCODE_BADTIME {
                let time_hi = ((time >> 32) & 0xffff) as u16;
                let time_lo = (time & 0xffff_ffff) as u32;
                other.extend_from_slice(&time_hi.to_be_bytes());
                other.extend_from_slice(&time_lo.to_be_bytes());
            }
            append_tsig_rr(&mut msg, key, time, key.fudge, &[], id, terr, &other)?;
        }
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::dnsmsg::{build_response, Question, OPCODE_QUERY, QTYPE_SOA, RCODE_NOERROR};

    #[test]
    fn sign_and_verify_request() {
        let key = TsigKey::new(
            "test.key.",
            TsigAlgorithm::HmacSha256,
            b"01234567890123456789012345678901".to_vec(),
        );
        let mut store = TsigKeyStore::new();
        store.insert(key.clone());
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: 1,
        };
        let mut msg = build_response(0x99, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        msg[2] &= !0x80;
        let (signed, mac) = sign_request(msg, &key).unwrap();
        assert_eq!(mac.len(), 32);
        let (stripped, outcome) = verify_inbound(&signed, &store, true).unwrap();
        match outcome {
            VerifyOutcome::Signed(ctx) => {
                assert_eq!(ctx.key.name, "test.key.");
                assert!(!stripped.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn response_binds_request_mac() {
        let key = TsigKey::new(
            "test.key.",
            TsigAlgorithm::HmacSha256,
            b"abcdefghijklmnopqrstuvwxyz012345".to_vec(),
        );
        let mut store = TsigKeyStore::new();
        store.insert(key.clone());
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: 1,
        };
        let mut req = build_response(7, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let (signed_req, req_mac) = sign_request(req, &key).unwrap();
        let (_, outcome) = verify_inbound(&signed_req, &store, true).unwrap();
        let VerifyOutcome::Signed(ctx) = outcome else {
            panic!();
        };
        let resp = build_response(7, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        let (signed_resp, resp_mac) = sign_response(resp, &ctx, &req_mac, false).unwrap();
        let (stripped, got_mac) = verify_response(&signed_resp, &key, &req_mac, false).unwrap();
        assert_eq!(got_mac, resp_mac);
        assert!(stripped.len() >= 12);
        assert_eq!(
            signed_resp.len() - stripped.len(),
            tsig_rr_wire_len(&key).unwrap()
        );
    }

    #[test]
    fn multi_message_response_uses_timers_only() {
        let key = TsigKey::new(
            "test.key.",
            TsigAlgorithm::HmacSha512,
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_vec(),
        );
        let mut store = TsigKeyStore::new();
        store.insert(key.clone());
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: 1,
        };
        let mut req = build_response(42, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let (signed_req, req_mac) = sign_request(req, &key).unwrap();
        let (_, outcome) = verify_inbound(&signed_req, &store, true).unwrap();
        let VerifyOutcome::Signed(ctx) = outcome else {
            panic!();
        };

        let msg1 = build_response(42, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        let msg2 = build_response(42, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        let (s1, mac1) = sign_response(msg1, &ctx, &req_mac, false).unwrap();
        let (s2, mac2) = sign_response(msg2, &ctx, &mac1, true).unwrap();

        let (_, got1) = verify_response(&s1, &key, &req_mac, false).unwrap();
        assert_eq!(got1, mac1);
        let (_, got2) = verify_response(&s2, &key, &mac1, true).unwrap();
        assert_eq!(got2, mac2);

        // Continuation digested with full TSIG variables must not match.
        assert!(verify_response(&s2, &key, &mac1, false).is_err());
    }

    #[test]
    fn bind_key_file_parses_comments_and_algorithm_names() {
        let text = r#"
# transfer key
key "transfer-key" {
    algorithm hmac-sha256.; // trailing dot
    secret "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
};
key sha1key {
    algorithm HMAC-SHA1;
    secret "c2VjcmV0";
};
key "sha384." {
    algorithm hmac-sha384.sig-alg.reg.int.;
    secret "c2VjcmV0";
};
"#;
        let keys = parse_bind_key_file(text).unwrap();
        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0].name, "transfer-key.");
        assert_eq!(keys[0].algorithm, TsigAlgorithm::HmacSha256);
        assert_eq!(keys[1].algorithm, TsigAlgorithm::HmacSha1);
        assert_eq!(keys[2].algorithm, TsigAlgorithm::HmacSha384);
        assert!(TsigAlgorithm::parse("hmac-sha512").is_ok());
        assert!(TsigAlgorithm::parse("hmac-sha256.").is_ok());
        let md5 = TsigAlgorithm::parse("hmac-md5").unwrap_err().to_string();
        assert!(md5.contains("hmac-md5"), "{md5}");
    }

    #[test]
    fn bind_key_file_rejects_missing_fields_and_bad_base64() {
        let missing_alg = r#"
key "k" {
    secret "c2VjcmV0";
};
"#;
        let err = parse_bind_key_file(missing_alg).unwrap_err().to_string();
        assert!(err.contains("algorithm"), "{err}");

        let missing_secret = r#"
key "k" {
    algorithm hmac-sha256;
};
"#;
        let err = parse_bind_key_file(missing_secret).unwrap_err().to_string();
        assert!(err.contains("secret"), "{err}");

        let missing_name = r#"
key "" {
    algorithm hmac-sha256;
    secret "c2VjcmV0";
};
"#;
        let err = parse_bind_key_file(missing_name).unwrap_err().to_string();
        assert!(err.contains("name"), "{err}");

        let bad_b64 = r#"
key "k" {
    algorithm hmac-sha256;
    secret "not-valid-base64!!!";
};
"#;
        let err = parse_bind_key_file(bad_b64).unwrap_err().to_string();
        assert!(err.contains("base64") || err.contains("secret"), "{err}");

        let unclosed = "key \"k\" {\n    algorithm hmac-sha256;\n";
        assert!(parse_bind_key_file(unclosed).is_err());
    }
}
