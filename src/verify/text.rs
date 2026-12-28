//! Signed-zone text → sort records.
//!
//! One RR per line with absolute owner names (what `dwg-dnssec-signer sign`
//! and `dnssec-signzone -O full` emit). Lines are parsed in parallel
//! batches and streamed into the external sort, so memory stays bounded.

use crate::mem::MemoryBudget;
use crate::name::encode_sort_key;
use crate::rr::types::{self, RrType};
use crate::sort::SortArena;
use crate::zonefile::ParsedRecord;
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

// Room for a maximally escaped RDATA, plus the record header.
fn max_line() -> usize {
    crate::tune::verify_max_line()
}

/// What the loader saw (drives mode detection before the check pass).
#[derive(Default)]
pub struct Census {
    pub records: u64,
    pub nsec: u64,
    pub nsec3: u64,
    pub has_opt_out: bool,
}

pub fn load(
    input: &Path,
    zone: &str,
    arena: &mut SortArena,
    budget: &MemoryBudget,
    workers: usize,
) -> Result<Census> {
    let mut f = BufReader::new(
        std::fs::File::open(input).with_context(|| format!("opening {}", input.display()))?,
    );
    let mut census = Census::default();
    // Cap both the input bytes and number of tasks: even a long run of
    // blank lines or a single unterminated line must have bounded cost.
    let target = (budget.remaining() / 128).clamp(8 << 10, 2 << 20);
    let max_lines = target / 128;
    let _memory = budget.reserve(4 * (target + max_line()) + 512 * max_lines)?;
    let mut buf = Vec::with_capacity(target + max_line() + 1);
    let mut ends = Vec::with_capacity(max_lines + 1);
    let mut line_no = 1u64;
    loop {
        buf.clear();
        ends.clear();
        ends.push(0);
        while buf.len() < target && ends.len() <= max_lines {
            let n = (&mut f)
                .take(max_line() as u64 + 1)
                .read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if n > max_line() {
                bail!(
                    "verify: line {} exceeds {} bytes",
                    line_no + ends.len() as u64 - 1,
                    max_line()
                );
            }
            ends.push(buf.len());
        }
        if buf.is_empty() {
            break;
        }
        crate::mem::check_rss(budget.hard_limit())?;
        let parsed: Vec<_> = ends
            .par_windows(2)
            .with_min_len((ends.len() - 1).div_ceil(workers))
            .map(|w| parse_line(&buf[w[0]..w[1]], zone, false))
            .collect();
        for r in parsed {
            if let Some(rec) = r.with_context(|| format!("verify: line {line_no}"))? {
                census.records += 1;
                match rec.rtype {
                    types::T_NSEC => census.nsec += 1,
                    types::T_NSEC3 => {
                        census.nsec3 += 1;
                        census.has_opt_out |= rec.rdata[1] == 1;
                    }
                    _ => {}
                }
                arena.push_record(rec)?;
            }
            line_no += 1;
        }
    }
    Ok(census)
}

/// Next whitespace-delimited token and the byte offset just past it.
fn next_token(s: &str, pos: usize) -> Option<(&str, usize)> {
    let rest = &s[pos..];
    let start = rest.find(|c: char| !c.is_whitespace())?;
    let tail = &rest[start..];
    let len = tail.find(char::is_whitespace).unwrap_or(tail.len());
    Some((&tail[..len], pos + start + len))
}

/// Only one complete RR per physical line. A comment may follow quoted or
/// escaped semicolons. Never reinterpret a continuation as a new owner.
fn record_text(line: &str) -> Result<&str> {
    let mut quoted = false;
    let mut escaped = false;
    for (i, b) in line.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' => escaped = true,
            b'"' => quoted = !quoted,
            b';' if !quoted => return Ok(line[..i].trim_end()),
            b'(' | b')' if !quoted => {
                bail!("unsupported multiline notation; verify requires one RR per line")
            }
            _ => {}
        }
    }
    if quoted || escaped {
        bail!("unterminated quote or escape");
    }
    Ok(line.trim_end())
}

fn absolute(name: &str) -> Result<()> {
    if !name.ends_with('.') || name.contains(['\\', '"']) || name.len() > 254 {
        bail!("verify requires an absolute, unescaped domain name: {name}");
    }
    if name != "."
        && name[..name.len() - 1]
            .split('.')
            .any(|s| s.is_empty() || s.len() > 63)
    {
        bail!("invalid domain name: {name}");
    }
    Ok(())
}

pub(super) fn parse_line(line: &[u8], zone: &str, anchor: bool) -> Result<Option<ParsedRecord>> {
    let text = record_text(
        std::str::from_utf8(line)
            .context("not UTF-8")?
            .trim_end_matches(['\n', '\r']),
    )?;
    if text.is_empty() {
        return Ok(None);
    }
    if text.trim_start().starts_with('$') {
        bail!("unsupported directive: verify requires expanded records");
    }
    if text.starts_with(char::is_whitespace) {
        bail!("unsupported inherited owner: verify requires explicit absolute owners");
    }
    let (owner_tok, mut pos) = next_token(text, 0).context("empty line")?;
    absolute(owner_tok)?;
    let owner = owner_tok.to_ascii_lowercase();
    let (mut tok, p) = next_token(text, pos).context("missing type")?;
    pos = p;
    let mut ttl = 0;
    if let Ok(v) = tok.parse::<u32>() {
        ttl = v;
        let (t, p) = next_token(text, pos).context("missing type")?;
        tok = t;
        pos = p;
    } else if !anchor {
        bail!("verify requires an explicit numeric TTL after the owner");
    }
    if tok.eq_ignore_ascii_case("IN") {
        let (t, p) = next_token(text, pos).context("missing type")?;
        tok = t;
        pos = p;
    }
    let rtype = types::rr_type_from_str(tok).with_context(|| format!("unknown type {tok}"))?;
    if anchor && !matches!(rtype, types::T_DS | types::T_DNSKEY) {
        bail!("trust anchor must contain only DNSKEY or DS records");
    }
    let rest = text[pos..].trim();
    let key =
        encode_sort_key(&owner, zone).with_context(|| format!("{owner} is outside zone {zone}"))?;
    let rdata = rdata_to_wire(rtype, rest, zone)
        .with_context(|| format!("{owner} {}", types::rr_type_to_str(rtype)))?;
    if rdata.len() > u16::MAX as usize {
        bail!("RDATA longer than 65535 octets");
    }
    Ok(Some(ParsedRecord {
        owner,
        key,
        rtype,
        ttl,
        rdata,
        strip: false,
    }))
}

fn rdata_to_wire(rtype: RrType, rest: &str, zone: &str) -> Result<Vec<u8>> {
    match rtype {
        types::T_RRSIG => parse_rrsig_text(rest),
        types::T_NSEC3 => parse_nsec3_text(rest),
        types::T_NSEC3PARAM => parse_nsec3param_text(rest),
        types::T_NSEC => parse_nsec_text(rest),
        _ => {
            if rest.starts_with("\\#") {
                return crate::zonefile::general::parse_rdata_general(rtype, rest, zone);
            }
            let mut fields = rest.split_whitespace();
            match rtype {
                types::T_NS | types::T_CNAME | types::T_PTR | types::T_DNAME => {
                    absolute(fields.next().context("missing domain name")?)?
                }
                types::T_SOA => {
                    absolute(fields.next().context("missing SOA primary")?)?;
                    absolute(fields.next().context("missing SOA mailbox")?)?;
                }
                types::T_MX | types::T_SVCB | types::T_HTTPS => {
                    absolute(fields.nth(1).context("missing target")?)?
                }
                types::T_SRV => absolute(fields.nth(3).context("missing target")?)?,
                _ => {}
            }
            // Hot types (A, NS, SOA, DS, DNSKEY, ...) through the fast parser,
            // everything else through the general one.
            let line = format!("x. 0 IN {} {rest}", types::rr_type_to_str(rtype));
            if let Some(res) = crate::zonefile::fastpath::try_parse_line(line.as_bytes(), ".") {
                return Ok(res?.rdata);
            }
            crate::zonefile::general::parse_rdata_general(rtype, rest, zone)
        }
    }
}

fn parse_types<'a>(tokens: impl Iterator<Item = &'a str>) -> Result<Vec<RrType>> {
    tokens
        .map(|t| types::rr_type_from_str(t).with_context(|| format!("unknown type {t} in bitmap")))
        .collect()
}

fn parse_rrsig_text(rest: &str) -> Result<Vec<u8>> {
    let mut parts = rest.split_whitespace();
    let covered = parts
        .next()
        .and_then(types::rr_type_from_str)
        .context("RRSIG type covered")?;
    let alg: u8 = parts.next().context("RRSIG algorithm")?.parse()?;
    let labels: u8 = parts.next().context("RRSIG labels")?.parse()?;
    let ottl: u32 = parts.next().context("RRSIG original TTL")?.parse()?;
    let exp = parse_yyyymmddhhmmss(parts.next().context("RRSIG expiration")?)?;
    let inc = parse_yyyymmddhhmmss(parts.next().context("RRSIG inception")?)?;
    let tag: u16 = parts.next().context("RRSIG key tag")?.parse()?;
    let signer = parts.next().context("RRSIG signer")?;
    absolute(signer)?;
    let signer = crate::name::to_wire_name(signer)?;
    use base64::Engine;
    let sig = base64::engine::general_purpose::STANDARD.decode(parts.collect::<String>())?;
    if sig.is_empty() {
        bail!("missing RRSIG signature");
    }
    let mut out = Vec::with_capacity(18 + signer.len() + sig.len());
    out.extend_from_slice(&covered.to_be_bytes());
    out.push(alg);
    out.push(labels);
    out.extend_from_slice(&ottl.to_be_bytes());
    out.extend_from_slice(&exp.to_be_bytes());
    out.extend_from_slice(&inc.to_be_bytes());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&signer);
    out.extend_from_slice(&sig);
    Ok(out)
}

fn parse_yyyymmddhhmmss(s: &str) -> Result<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid RRSIG time");
    }
    if s.len() == 14 {
        let y: i32 = s[0..4].parse()?;
        let mo: u8 = s[4..6].parse()?;
        let d: u8 = s[6..8].parse()?;
        let h: u8 = s[8..10].parse()?;
        let mi: u8 = s[10..12].parse()?;
        let se: u8 = s[12..14].parse()?;
        let date = time::Date::from_calendar_date(y, time::Month::try_from(mo)?, d)?;
        let tod = time::Time::from_hms(h, mi, se)?;
        return Ok(date.with_time(tod).assume_utc().unix_timestamp() as u32);
    }
    Ok(s.parse()?)
}

fn parse_salt(s: &str) -> Result<Vec<u8>> {
    if s == "-" {
        Ok(Vec::new())
    } else if s.len() > 510 {
        bail!("NSEC3 salt longer than 255 octets");
    } else {
        Ok(hex::decode(s)?)
    }
}

fn nsec3_prefix(parts: &mut std::str::SplitWhitespace<'_>) -> Result<Vec<u8>> {
    let hash: u8 = parts.next().context("NSEC3 algorithm")?.parse()?;
    let flags: u8 = parts.next().context("NSEC3 flags")?.parse()?;
    let iter: u16 = parts.next().context("NSEC3 iterations")?.parse()?;
    let salt = parse_salt(parts.next().context("NSEC3 salt")?)?;
    let mut out = Vec::with_capacity(5 + salt.len());
    out.push(hash);
    out.push(flags);
    out.extend_from_slice(&iter.to_be_bytes());
    out.push(salt.len() as u8);
    out.extend_from_slice(&salt);
    Ok(out)
}

fn parse_nsec3param_text(rest: &str) -> Result<Vec<u8>> {
    let mut parts = rest.split_whitespace();
    let out = nsec3_prefix(&mut parts)?;
    if parts.next().is_some() {
        bail!("NSEC3PARAM needs 4 fields");
    }
    Ok(out)
}

fn parse_nsec3_text(rest: &str) -> Result<Vec<u8>> {
    // hash flags iterations salt next-hashed-owner types...
    let mut parts = rest.split_whitespace();
    let mut out = nsec3_prefix(&mut parts)?;
    let next = parts.next().context("NSEC3 successor")?;
    if next.len() != 32 {
        bail!("NSEC3 requires a 32-character SHA-1 successor hash");
    }
    let next = base32hex_decode(next)?;
    let bm = crate::rr::TypeBitmap::from_types(&parse_types(parts)?);
    out.push(next.len() as u8);
    out.extend_from_slice(&next);
    out.extend_from_slice(bm.as_bytes());
    Ok(out)
}

fn parse_nsec_text(rest: &str) -> Result<Vec<u8>> {
    let mut parts = rest.split_whitespace();
    let next = parts.next().context("NSEC needs a next name")?;
    absolute(next)?;
    let mut out = crate::name::to_wire_name(next)?;
    let bm = crate::rr::TypeBitmap::from_types(&parse_types(parts)?);
    out.extend_from_slice(bm.as_bytes());
    Ok(out)
}

pub fn base32hex_decode(s: &str) -> Result<Vec<u8>> {
    const ALPHA: &[u8] = b"0123456789abcdefghijklmnopqrstuv";
    let mut bits: u32 = 0;
    let mut nbits: u32 = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        let c = c.to_ascii_lowercase();
        let val = ALPHA
            .iter()
            .position(|&a| a == c)
            .ok_or_else(|| anyhow::anyhow!("bad base32hex"))? as u32;
        bits = (bits << 5) | val;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    Ok(out)
}
