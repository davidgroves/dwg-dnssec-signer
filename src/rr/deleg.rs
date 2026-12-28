//! DELEG / DELEGPARAM RDATA (draft-ietf-deleg).
//!
//! Wire and presentation follow SVCB SvcParams (RFC 9460) with DelegInfo keys.

use crate::name::wire::{from_wire_name, to_wire_name};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const KEY_MANDATORY: u16 = 0;
pub const KEY_SERVER_IPV4: u16 = 1;
pub const KEY_SERVER_IPV6: u16 = 2;
pub const KEY_SERVER_NAME: u16 = 3;
pub const KEY_INCLUDE_DELEGPARAM: u16 = 4;

/// DNSKEY ADT flag (bit 14): Authoritative Delegation Types.
pub const DNSKEY_FLAG_ADT: u16 = 0x0002;

pub fn key_from_name(name: &str) -> Result<u16> {
    let n = name.to_ascii_lowercase();
    Ok(match n.as_str() {
        "mandatory" => KEY_MANDATORY,
        "server-ipv4" => KEY_SERVER_IPV4,
        "server-ipv6" => KEY_SERVER_IPV6,
        "server-name" => KEY_SERVER_NAME,
        "include-delegparam" => KEY_INCLUDE_DELEGPARAM,
        other => {
            if let Some(rest) = other.strip_prefix("key") {
                rest.parse()
                    .with_context(|| format!("bad DELEG key {name}"))?
            } else {
                bail!("unknown DELEG key {name}");
            }
        }
    })
}

pub fn key_to_name(key: u16) -> String {
    match key {
        KEY_MANDATORY => "mandatory".into(),
        KEY_SERVER_IPV4 => "server-ipv4".into(),
        KEY_SERVER_IPV6 => "server-ipv6".into(),
        KEY_SERVER_NAME => "server-name".into(),
        KEY_INCLUDE_DELEGPARAM => "include-delegparam".into(),
        other => format!("key{other}"),
    }
}

/// Parse presentation DelegInfos into canonical wire RDATA.
pub fn parse_presentation(text: &str, origin: &str) -> Result<Vec<u8>> {
    let tokens = tokenize(text)?;
    let mut params: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    for tok in tokens {
        let (key, value) = split_key_value(&tok)?;
        ensure!(
            params
                .insert(key, encode_value(key, value.as_deref(), origin)?)
                .is_none(),
            "duplicate DELEG key {}",
            key_to_name(key)
        );
    }
    if let Some(mand) = params.get(&KEY_MANDATORY) {
        ensure!(
            !mand.is_empty() && mand.len().is_multiple_of(2),
            "bad mandatory list"
        );
        for chunk in mand.as_chunks::<2>().0 {
            let k = u16::from_be_bytes(*chunk);
            ensure!(
                params.contains_key(&k),
                "mandatory DELEG key {} is missing",
                key_to_name(k)
            );
        }
    }
    encode_params(&params)
}

/// Render wire RDATA as presentation DelegInfos.
pub fn to_presentation(rdata: &[u8]) -> Result<String> {
    let params = decode_params(rdata)?;
    let mut parts = Vec::new();
    for (key, value) in params {
        let name = key_to_name(key);
        if value.is_empty()
            && !matches!(
                key,
                KEY_MANDATORY
                    | KEY_SERVER_IPV4
                    | KEY_SERVER_IPV6
                    | KEY_SERVER_NAME
                    | KEY_INCLUDE_DELEGPARAM
            )
        {
            parts.push(name);
            continue;
        }
        let rendered = decode_value(key, &value)?;
        if rendered.contains(',') || rendered.contains(' ') || rendered.contains('"') {
            parts.push(format!("{name}=\"{}\"", escape_quoted(&rendered)));
        } else {
            parts.push(format!("{name}={rendered}"));
        }
    }
    Ok(parts.join(" "))
}

fn encode_params(params: &BTreeMap<u16, Vec<u8>>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (key, value) in params {
        ensure!(value.len() <= u16::MAX as usize, "DELEG value too long");
        out.extend_from_slice(&key.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }
    Ok(out)
}

fn decode_params(rdata: &[u8]) -> Result<BTreeMap<u16, Vec<u8>>> {
    let mut i = 0;
    let mut params = BTreeMap::new();
    let mut last: Option<u16> = None;
    while i < rdata.len() {
        ensure!(i + 4 <= rdata.len(), "truncated DELEG param");
        let key = u16::from_be_bytes([rdata[i], rdata[i + 1]]);
        let len = u16::from_be_bytes([rdata[i + 2], rdata[i + 3]]) as usize;
        i += 4;
        ensure!(i + len <= rdata.len(), "truncated DELEG value");
        if let Some(prev) = last {
            ensure!(key > prev, "DELEG keys must be strictly increasing");
        }
        last = Some(key);
        params.insert(key, rdata[i..i + len].to_vec());
        i += len;
    }
    Ok(params)
}

fn encode_value(key: u16, value: Option<&str>, origin: &str) -> Result<Vec<u8>> {
    match key {
        KEY_MANDATORY => {
            let v = value.context("mandatory requires a value")?;
            let mut keys: Vec<u16> = split_comma_list(v)?
                .into_iter()
                .map(|s| key_from_name(&s))
                .collect::<Result<_>>()?;
            keys.sort_unstable();
            keys.dedup();
            ensure!(!keys.is_empty(), "mandatory list is empty");
            let mut out = Vec::with_capacity(keys.len() * 2);
            for k in keys {
                out.extend_from_slice(&k.to_be_bytes());
            }
            Ok(out)
        }
        KEY_SERVER_IPV4 => {
            let v = value.context("server-ipv4 requires a value")?;
            let mut out = Vec::new();
            for item in split_comma_list(v)? {
                let ip: Ipv4Addr = item.parse().with_context(|| format!("bad IPv4 {item}"))?;
                out.extend_from_slice(&ip.octets());
            }
            ensure!(!out.is_empty(), "server-ipv4 is empty");
            Ok(out)
        }
        KEY_SERVER_IPV6 => {
            let v = value.context("server-ipv6 requires a value")?;
            let mut out = Vec::new();
            for item in split_comma_list(v)? {
                let ip: Ipv6Addr = item.parse().with_context(|| format!("bad IPv6 {item}"))?;
                out.extend_from_slice(&ip.octets());
            }
            ensure!(!out.is_empty(), "server-ipv6 is empty");
            Ok(out)
        }
        KEY_SERVER_NAME | KEY_INCLUDE_DELEGPARAM => {
            let v = value.with_context(|| format!("{} requires a value", key_to_name(key)))?;
            let mut out = Vec::new();
            for item in split_comma_list(v)? {
                out.extend(to_wire_name(&absolute_name(&item, origin)?)?);
            }
            ensure!(!out.is_empty(), "{} is empty", key_to_name(key));
            Ok(out)
        }
        _ => {
            // Unknown keys: escaped value bytes, or empty if the key is standalone.
            match value {
                None => Ok(Vec::new()),
                Some(v) => Ok(unescape_value(v)?),
            }
        }
    }
}

fn decode_value(key: u16, value: &[u8]) -> Result<String> {
    match key {
        KEY_MANDATORY => {
            ensure!(value.len().is_multiple_of(2), "bad mandatory wire length");
            let mut names = Vec::new();
            for chunk in value.as_chunks::<2>().0 {
                names.push(key_to_name(u16::from_be_bytes(*chunk)));
            }
            Ok(names.join(","))
        }
        KEY_SERVER_IPV4 => {
            ensure!(
                value.len().is_multiple_of(4) && !value.is_empty(),
                "bad server-ipv4"
            );
            let mut ips = Vec::new();
            for chunk in value.as_chunks::<4>().0 {
                ips.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]).to_string());
            }
            Ok(ips.join(","))
        }
        KEY_SERVER_IPV6 => {
            ensure!(
                value.len().is_multiple_of(16) && !value.is_empty(),
                "bad server-ipv6"
            );
            let mut ips = Vec::new();
            for chunk in value.as_chunks::<16>().0 {
                ips.push(Ipv6Addr::from(*chunk).to_string());
            }
            Ok(ips.join(","))
        }
        KEY_SERVER_NAME | KEY_INCLUDE_DELEGPARAM => {
            let mut names = Vec::new();
            let mut i = 0;
            while i < value.len() {
                let (name, n) = from_wire_name(&value[i..])?;
                names.push(name);
                i += n;
            }
            ensure!(!names.is_empty(), "empty name list");
            Ok(names.join(","))
        }
        _ => Ok(escape_generic(value)),
    }
}

fn split_key_value(tok: &str) -> Result<(u16, Option<String>)> {
    if let Some((k, v)) = tok.split_once('=') {
        Ok((key_from_name(k)?, Some(unquote(v)?)))
    } else {
        Ok((key_from_name(tok)?, None))
    }
}

fn tokenize(text: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quote = false;
    while let Some(c) = chars.next() {
        if in_quote {
            cur.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else if c == '"' {
                in_quote = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_quote = true;
                cur.push(c);
            }
            '\\' => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            c if c.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    ensure!(!in_quote, "unterminated quote in DELEG RDATA");
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn unquote(v: &str) -> Result<String> {
    if v.starts_with('"') {
        ensure!(
            v.ends_with('"') && v.len() >= 2,
            "unterminated quoted DELEG value"
        );
        Ok(v[1..v.len() - 1].to_string())
    } else {
        Ok(v.to_string())
    }
}

fn split_comma_list(v: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            cur.push(c);
            if let Some(n) = chars.next() {
                cur.push(n);
            }
            continue;
        }
        if c == ',' {
            ensure!(!cur.is_empty(), "empty DELEG list item");
            out.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(c);
    }
    ensure!(!cur.is_empty(), "empty DELEG list item");
    out.push(cur);
    Ok(out)
}

fn absolute_name(name: &str, origin: &str) -> Result<String> {
    let n = unescape_name(name)?;
    if n.ends_with('.') {
        return Ok(n);
    }
    if origin == "." {
        Ok(format!("{n}."))
    } else {
        Ok(format!("{n}.{origin}"))
    }
}

fn unescape_name(name: &str) -> Result<String> {
    let mut out = String::new();
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(n) = chars.next() else {
            bail!("dangling backslash in DELEG name");
        };
        if n.is_ascii_digit() {
            let mut v = n.to_digit(10).expect("ascii digit");
            for _ in 0..2 {
                let d = chars
                    .next()
                    .and_then(|c| c.to_digit(10))
                    .context("bad \\DDD escape in DELEG name")?;
                v = v * 10 + d;
            }
            ensure!(v <= 255, "\\DDD escape out of range");
            out.push(char::from(v as u8));
        } else {
            out.push(n);
        }
    }
    Ok(out)
}

fn unescape_value(v: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        let Some(n) = chars.next() else {
            bail!("dangling backslash in DELEG value");
        };
        if n.is_ascii_digit() {
            let mut v = n.to_digit(10).expect("ascii digit");
            for _ in 0..2 {
                let d = chars
                    .next()
                    .and_then(|c| c.to_digit(10))
                    .context("bad \\DDD escape in DELEG value")?;
                v = v * 10 + d;
            }
            ensure!(v <= 255, "\\DDD escape out of range");
            out.push(v as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(n.encode_utf8(&mut buf).as_bytes());
        }
    }
    Ok(out)
}

fn escape_generic(value: &[u8]) -> String {
    let mut s = String::new();
    for &b in value {
        match b {
            b'\\' | b'"' | b',' => {
                s.push('\\');
                s.push(b as char);
            }
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\{b:03}")),
        }
    }
    s
}

fn escape_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn draft_mandatory_ipv4() {
        let rd = parse_presentation("mandatory=server-ipv4 server-ipv4=192.0.2.1,192.0.2.2", ".")
            .unwrap();
        assert_eq!(rd, hex("00000002000100010008c0000201c0000202"));
        let text = to_presentation(&rd).unwrap();
        let again = parse_presentation(&text, ".").unwrap();
        assert_eq!(again, rd);
    }

    #[test]
    fn draft_ipv6_quoted() {
        let rd = parse_presentation(r#"server-ipv6="2001:db8::1,2001:db8::53:1""#, ".").unwrap();
        assert_eq!(
            rd,
            hex("0002002020010db800000000000000000000000120010db8000000000000000000530001")
        );
    }

    #[test]
    fn draft_server_name_lowercases() {
        let rd = parse_presentation("server-name=NS2.EXAMPLE.NET.,ns3.example.org.", ".").unwrap();
        let quoted =
            parse_presentation(r#"server-name="NS2.EXAMPLE.NET.,ns3.example.org.""#, ".").unwrap();
        assert_eq!(rd, quoted);
        // Names are lowercased on the wire, matching this signer's v1 canonical form.
        assert_eq!(
            rd,
            hex("00030022036e7332076578616d706c65036e657400036e7333076578616d706c65036f726700")
        );
    }

    #[test]
    fn draft_include_delegparam() {
        let rd = parse_presentation("include-delegparam=param.example.net.", ".").unwrap();
        assert_eq!(rd, hex("0004001305706172616d076578616d706c65036e657400"));
    }

    #[test]
    fn empty_rdata_round_trip() {
        let rd = parse_presentation("", ".").unwrap();
        assert!(rd.is_empty());
        assert_eq!(to_presentation(&rd).unwrap(), "");
    }
}
