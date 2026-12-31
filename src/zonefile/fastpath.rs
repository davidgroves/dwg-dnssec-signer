//! Fast path for one-RR-per-line dumps (absolute names, IN class, hot types).

use crate::name::key::encode_sort_key;
use crate::name::wire::to_wire_name;
use crate::rr::types::{self, RrType};
use crate::simd::classify::simple_record;
use crate::simd::name::{lowercase_ascii, validate_label_lengths};
use crate::zonefile::ParsedRecord;
use anyhow::{bail, Result};
use std::net::{Ipv4Addr, Ipv6Addr};

/// An independent record needs neither owner, TTL nor origin from a preceding
/// line. Use the same predicate for parallel admission and the fast parser.
fn independent<'a>(
    line: &'a [u8],
    fields: &mut [&'a [u8]; 16],
) -> Option<(&'a [u8], u32, RrType, usize)> {
    if line.first()?.is_ascii_whitespace() || line[0] == b'$' {
        return None;
    }
    let line = simple_record(line)?;
    let mut tokens = line
        .split(u8::is_ascii_whitespace)
        .filter(|t| !t.is_empty());
    let owner = tokens.next()?;
    if !owner.ends_with(b".") || owner.len() > 254 || !validate_label_lengths(owner) {
        return None;
    }
    let first = tokens.next()?;
    let class_first = first.eq_ignore_ascii_case(b"IN");
    let ttl = if class_first { tokens.next()? } else { first };
    let ttl = std::str::from_utf8(ttl).ok()?.parse().ok()?;
    let mut kind = tokens.next()?;
    if !class_first && kind.eq_ignore_ascii_case(b"IN") {
        kind = tokens.next()?;
    }
    let rtype = types::rr_type_from_str(std::str::from_utf8(kind).ok()?)?;
    if !types::is_hot_type(rtype) && !types::is_dnssec_meta(rtype) {
        return None;
    }
    let mut n = 0;
    for token in tokens {
        *fields.get_mut(n)? = token;
        n += 1;
    }
    let absolute = |i: usize| i < n && fields[i].len() <= 254 && fields[i].ends_with(b".");
    let ready = match rtype {
        types::T_NS | types::T_CNAME | types::T_PTR | types::T_DNAME => absolute(0),
        types::T_MX => absolute(1),
        types::T_SRV => absolute(3),
        types::T_SOA => {
            absolute(0)
                && absolute(1)
                && fields[2..n]
                    .iter()
                    .all(|s| s.iter().all(u8::is_ascii_digit))
        }
        _ => true,
    };
    (ready && n > 0).then_some((owner, ttl, rtype, n))
}

pub(super) fn is_independent(line: &[u8]) -> bool {
    independent(line, &mut [&[]; 16]).is_some()
}

/// Try one absolute, simple RR. `None` means the general parser must resolve it.
pub fn try_parse_line(line: &[u8], apex: &str) -> Option<Result<ParsedRecord>> {
    try_parse_line_keep(line, apex, false)
}

/// Like [`try_parse_line`], optionally retaining DNSSEC meta records.
pub fn try_parse_line_keep(
    line: &[u8],
    apex: &str,
    keep_dnssec: bool,
) -> Option<Result<ParsedRecord>> {
    let mut fields: [&[u8]; 16] = [&[]; 16];
    let (raw, ttl, rtype, n) = independent(line, &mut fields)?;
    let mut owner_buf = raw.to_vec();
    lowercase_ascii(&mut owner_buf);
    let owner = String::from_utf8(owner_buf).ok()?;
    let dnssec = types::is_dnssec_meta(rtype);
    let strip = dnssec && !keep_dnssec;
    Some((|| {
        let key = encode_sort_key(&owner, apex)
            .ok_or_else(|| anyhow::anyhow!("name {owner} outside apex {apex}"))?;
        let rdata = if strip {
            Vec::new()
        } else if dnssec {
            let text = fields[..n]
                .iter()
                .map(|t| std::str::from_utf8(t).unwrap_or(""))
                .collect::<Vec<_>>()
                .join(" ");
            crate::zonefile::general::parse_rdata_general(rtype, &text, apex)?
        } else {
            parse_hot_rdata(rtype, &fields[..n])?
        };
        Ok(ParsedRecord {
            owner,
            key,
            rtype,
            ttl,
            rdata,
            strip,
        })
    })())
}

pub(super) fn parse_hot_rdata(rtype: RrType, tokens: &[&[u8]]) -> Result<Vec<u8>> {
    match rtype {
        types::T_A => {
            if tokens.len() != 1 {
                bail!("A needs 1 token");
            }
            let s = std::str::from_utf8(tokens[0])?;
            let ip: Ipv4Addr = s.parse()?;
            Ok(ip.octets().to_vec())
        }
        types::T_AAAA => {
            if tokens.len() != 1 {
                bail!("AAAA needs 1 token");
            }
            let s = std::str::from_utf8(tokens[0])?;
            let ip: Ipv6Addr = s.parse()?;
            Ok(ip.octets().to_vec())
        }
        types::T_NS | types::T_CNAME | types::T_PTR | types::T_DNAME => {
            if tokens.len() != 1 {
                bail!("name rdata needs 1 token");
            }
            let s = std::str::from_utf8(tokens[0])?;
            to_wire_name(s)
        }
        types::T_MX => {
            if tokens.len() != 2 {
                bail!("MX needs preference and exchange");
            }
            let pref: u16 = std::str::from_utf8(tokens[0])?.parse()?;
            let mut out = pref.to_be_bytes().to_vec();
            out.extend(to_wire_name(std::str::from_utf8(tokens[1])?)?);
            Ok(out)
        }
        types::T_SOA => {
            if tokens.len() != 7 {
                bail!("SOA needs 7 tokens");
            }
            let mut out = to_wire_name(std::str::from_utf8(tokens[0])?)?;
            out.extend(to_wire_name(std::str::from_utf8(tokens[1])?)?);
            for t in &tokens[2..] {
                let v: u32 = std::str::from_utf8(t)?.parse()?;
                out.extend_from_slice(&v.to_be_bytes());
            }
            Ok(out)
        }
        types::T_TXT => {
            // Each unquoted token is a separate character-string.
            let mut out = Vec::new();
            for t in tokens {
                if t.len() > 255 {
                    bail!("TXT string too long");
                }
                out.push(t.len() as u8);
                out.extend_from_slice(t);
            }
            Ok(out)
        }
        types::T_SRV => {
            if tokens.len() != 4 {
                bail!("SRV needs 4 tokens");
            }
            let mut out = Vec::new();
            for t in &tokens[..3] {
                let v: u16 = std::str::from_utf8(t)?.parse()?;
                out.extend_from_slice(&v.to_be_bytes());
            }
            out.extend(to_wire_name(std::str::from_utf8(tokens[3])?)?);
            Ok(out)
        }
        types::T_DS => {
            if tokens.len() < 4 {
                bail!("DS needs keytag alg digesttype digest");
            }
            let keytag: u16 = std::str::from_utf8(tokens[0])?.parse()?;
            let alg: u8 = std::str::from_utf8(tokens[1])?.parse()?;
            let dt: u8 = std::str::from_utf8(tokens[2])?.parse()?;
            let digest = hex::decode(tokens[3..].concat())?;
            let mut out = Vec::with_capacity(4 + digest.len());
            out.extend_from_slice(&keytag.to_be_bytes());
            out.push(alg);
            out.push(dt);
            out.extend_from_slice(&digest);
            Ok(out)
        }
        types::T_DNSKEY => {
            if tokens.len() < 4 {
                bail!("DNSKEY needs flags protocol alg pubkey");
            }
            let flags: u16 = std::str::from_utf8(tokens[0])?.parse()?;
            let proto: u8 = std::str::from_utf8(tokens[1])?.parse()?;
            let alg: u8 = std::str::from_utf8(tokens[2])?.parse()?;
            use base64::Engine;
            let key = base64::engine::general_purpose::STANDARD.decode(tokens[3..].concat())?;
            let mut out = Vec::with_capacity(4 + key.len());
            out.extend_from_slice(&flags.to_be_bytes());
            out.push(proto);
            out.push(alg);
            out.extend_from_slice(&key);
            Ok(out)
        }
        _ => bail!("not a hot type"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_admission_and_parse_agree_on_master_syntax() {
        let rr = "MixedCase.LongLabel.example. 60 IN TXT ";
        for suffix in ["\"quoted;value\"", "escaped\\;value", "( multi", "end )"] {
            let line = format!("{rr}{suffix}");
            assert!(!is_independent(line.as_bytes()));
            assert!(try_parse_line(line.as_bytes(), "example.").is_none());
        }
        let line = format!("{rr}value; ignored \" ) \\");
        assert!(is_independent(line.as_bytes()));
        let parsed = try_parse_line(line.as_bytes(), "example.")
            .unwrap()
            .unwrap();
        assert_eq!(parsed.owner, "mixedcase.longlabel.example.");
        assert_eq!(parsed.rdata, b"\x05value");
        for prefix in [" ", "\t", "$"] {
            assert!(!is_independent(format!("{prefix}{line}").as_bytes()));
        }
    }
}
