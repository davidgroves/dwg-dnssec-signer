//! SVCB / HTTPS RDATA (RFC 9460). HTTPS shares the SVCB wire format.

use crate::name::wire::{from_wire_name, to_wire_name};
use crate::zonefile::general::absolute_name;
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const KEY_MANDATORY: u16 = 0;
pub const KEY_ALPN: u16 = 1;
pub const KEY_NO_DEFAULT_ALPN: u16 = 2;
pub const KEY_PORT: u16 = 3;
pub const KEY_IPV4HINT: u16 = 4;
pub const KEY_ECH: u16 = 5;
pub const KEY_IPV6HINT: u16 = 6;

/// Parse presentation SVCB/HTTPS into canonical wire RDATA.
pub fn parse_presentation(text: &str, origin: &str) -> Result<Vec<u8>> {
    let tokens = tokenize(text)?;
    ensure!(tokens.len() >= 2, "SVCB needs priority and TargetName");
    let priority: u16 = tokens[0].parse().context("SVCB priority")?;
    let target = if tokens[1] == "." {
        ".".to_string()
    } else {
        absolute_name(&tokens[1], origin)?
    };
    let mut params: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    for tok in &tokens[2..] {
        let (key, value) = split_key_value(tok)?;
        ensure!(
            params
                .insert(key, encode_value(key, value.as_deref())?)
                .is_none(),
            "duplicate SVCB key {}",
            key_to_name(key)
        );
    }
    if priority == 0 {
        ensure!(params.is_empty(), "SVCB AliasMode must not carry SvcParams");
    }
    if let Some(mand) = params.get(&KEY_MANDATORY) {
        ensure!(
            !mand.is_empty() && mand.len().is_multiple_of(2),
            "bad mandatory list"
        );
        for chunk in mand.as_chunks::<2>().0 {
            let k = u16::from_be_bytes(*chunk);
            ensure!(k != KEY_MANDATORY, "mandatory must not list itself");
            ensure!(
                params.contains_key(&k),
                "mandatory SVCB key {} is missing",
                key_to_name(k)
            );
        }
    }
    if params.contains_key(&KEY_NO_DEFAULT_ALPN) {
        ensure!(
            params.contains_key(&KEY_ALPN),
            "no-default-alpn requires alpn"
        );
        ensure!(
            params.get(&KEY_NO_DEFAULT_ALPN).is_some_and(Vec::is_empty),
            "no-default-alpn must be empty"
        );
    }

    let mut out = Vec::new();
    out.extend_from_slice(&priority.to_be_bytes());
    out.extend(to_wire_name(&target)?);
    for (key, value) in params {
        ensure!(value.len() <= u16::MAX as usize, "SVCB value too long");
        out.extend_from_slice(&key.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(&value);
    }
    Ok(out)
}

/// Render wire SVCB/HTTPS as presentation.
pub fn to_presentation(rdata: &[u8]) -> Result<String> {
    ensure!(rdata.len() >= 3, "short SVCB");
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    let (target, n) = from_wire_name(&rdata[2..])?;
    let params = decode_params(&rdata[2 + n..])?;
    if priority == 0 {
        ensure!(params.is_empty(), "SVCB AliasMode must not carry SvcParams");
    }
    let mut parts = vec![priority.to_string(), target];
    for (key, value) in params {
        let name = key_to_name(key);
        if value.is_empty() && key == KEY_NO_DEFAULT_ALPN {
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

/// Downcase the TargetName in wire SVCB/HTTPS RDATA.
pub fn downcase_target(rdata: &[u8]) -> Result<Vec<u8>> {
    ensure!(rdata.len() >= 3, "short SVCB");
    let (name, n) = from_wire_name(&rdata[2..])?;
    let mut out = rdata[..2].to_vec();
    out.extend(to_wire_name(&name)?);
    out.extend_from_slice(&rdata[2 + n..]);
    Ok(out)
}

fn key_from_name(name: &str) -> Result<u16> {
    let n = name.to_ascii_lowercase();
    Ok(match n.as_str() {
        "mandatory" => KEY_MANDATORY,
        "alpn" => KEY_ALPN,
        "no-default-alpn" => KEY_NO_DEFAULT_ALPN,
        "port" => KEY_PORT,
        "ipv4hint" => KEY_IPV4HINT,
        "ech" => KEY_ECH,
        "ipv6hint" => KEY_IPV6HINT,
        other => {
            if let Some(rest) = other.strip_prefix("key") {
                rest.parse()
                    .with_context(|| format!("bad SVCB key {name}"))?
            } else {
                bail!("unknown SVCB key {name}");
            }
        }
    })
}

fn key_to_name(key: u16) -> String {
    match key {
        KEY_MANDATORY => "mandatory".into(),
        KEY_ALPN => "alpn".into(),
        KEY_NO_DEFAULT_ALPN => "no-default-alpn".into(),
        KEY_PORT => "port".into(),
        KEY_IPV4HINT => "ipv4hint".into(),
        KEY_ECH => "ech".into(),
        KEY_IPV6HINT => "ipv6hint".into(),
        other => format!("key{other}"),
    }
}

fn encode_value(key: u16, value: Option<&str>) -> Result<Vec<u8>> {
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
        KEY_ALPN => {
            let v = value.context("alpn requires a value")?;
            let mut out = Vec::new();
            for item in split_comma_list(v)? {
                ensure!(!item.is_empty() && item.len() <= 255, "bad alpn value");
                out.push(item.len() as u8);
                out.extend_from_slice(item.as_bytes());
            }
            ensure!(!out.is_empty(), "alpn is empty");
            Ok(out)
        }
        KEY_NO_DEFAULT_ALPN => {
            ensure!(value.is_none(), "no-default-alpn takes no value");
            Ok(Vec::new())
        }
        KEY_PORT => {
            let v = value.context("port requires a value")?;
            let port: u16 = v.parse().context("bad SVCB port")?;
            Ok(port.to_be_bytes().to_vec())
        }
        KEY_IPV4HINT => {
            let v = value.context("ipv4hint requires a value")?;
            let mut out = Vec::new();
            for item in split_comma_list(v)? {
                let ip: Ipv4Addr = item.parse().with_context(|| format!("bad IPv4 {item}"))?;
                out.extend_from_slice(&ip.octets());
            }
            ensure!(!out.is_empty(), "ipv4hint is empty");
            Ok(out)
        }
        KEY_ECH => {
            let v = value.context("ech requires a value")?;
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, v)
                .context("bad SVCB ech base64")
        }
        KEY_IPV6HINT => {
            let v = value.context("ipv6hint requires a value")?;
            let mut out = Vec::new();
            for item in split_comma_list(v)? {
                let ip: Ipv6Addr = item.parse().with_context(|| format!("bad IPv6 {item}"))?;
                out.extend_from_slice(&ip.octets());
            }
            ensure!(!out.is_empty(), "ipv6hint is empty");
            Ok(out)
        }
        _ => match value {
            None => Ok(Vec::new()),
            Some(v) => Ok(v.as_bytes().to_vec()),
        },
    }
}

fn decode_params(rdata: &[u8]) -> Result<BTreeMap<u16, Vec<u8>>> {
    let mut i = 0;
    let mut params = BTreeMap::new();
    let mut last: Option<u16> = None;
    while i < rdata.len() {
        ensure!(i + 4 <= rdata.len(), "truncated SVCB param");
        let key = u16::from_be_bytes([rdata[i], rdata[i + 1]]);
        let len = u16::from_be_bytes([rdata[i + 2], rdata[i + 3]]) as usize;
        i += 4;
        ensure!(i + len <= rdata.len(), "truncated SVCB value");
        if let Some(prev) = last {
            ensure!(key > prev, "SVCB keys must be strictly increasing");
        }
        last = Some(key);
        params.insert(key, rdata[i..i + len].to_vec());
        i += len;
    }
    Ok(params)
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
        KEY_ALPN => {
            let mut i = 0;
            let mut items = Vec::new();
            while i < value.len() {
                let n = value[i] as usize;
                i += 1;
                ensure!(i + n <= value.len(), "truncated alpn");
                items.push(String::from_utf8_lossy(&value[i..i + n]).into_owned());
                i += n;
            }
            ensure!(!items.is_empty(), "empty alpn");
            Ok(items.join(","))
        }
        KEY_PORT => {
            ensure!(value.len() == 2, "bad SVCB port");
            Ok(u16::from_be_bytes([value[0], value[1]]).to_string())
        }
        KEY_IPV4HINT => {
            ensure!(
                value.len().is_multiple_of(4) && !value.is_empty(),
                "bad ipv4hint"
            );
            let mut ips = Vec::new();
            for chunk in value.as_chunks::<4>().0 {
                ips.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]).to_string());
            }
            Ok(ips.join(","))
        }
        KEY_ECH => Ok(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            value,
        )),
        KEY_IPV6HINT => {
            ensure!(
                value.len().is_multiple_of(16) && !value.is_empty(),
                "bad ipv6hint"
            );
            let mut ips = Vec::new();
            for chunk in value.as_chunks::<16>().0 {
                ips.push(Ipv6Addr::from(*chunk).to_string());
            }
            Ok(ips.join(","))
        }
        _ => Ok(String::from_utf8_lossy(value).into_owned()),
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
    ensure!(!in_quote, "unterminated quote in SVCB RDATA");
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn unquote(v: &str) -> Result<String> {
    if v.starts_with('"') {
        ensure!(
            v.ends_with('"') && v.len() >= 2,
            "unterminated quoted SVCB value"
        );
        Ok(v[1..v.len() - 1].to_string())
    } else {
        Ok(v.to_string())
    }
}

fn split_comma_list(v: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in v.chars() {
        if c == ',' {
            ensure!(!cur.is_empty(), "empty SVCB list item");
            out.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(c);
    }
    ensure!(!cur.is_empty(), "empty SVCB list item");
    out.push(cur);
    Ok(out)
}

fn escape_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_round_trip_downcases_target() {
        let rd = parse_presentation(
            r#"1 Svc.EXAMPLE.COM. alpn=h2,h3 port=443 ipv4hint=192.0.2.1"#,
            "example.",
        )
        .unwrap();
        let text = to_presentation(&rd).unwrap();
        assert!(text.starts_with("1 svc.example.com."), "{text}");
        let again = parse_presentation(&text, ".").unwrap();
        assert_eq!(rd, again);
    }

    #[test]
    fn alias_mode_dot_target() {
        let rd = parse_presentation("0 .", "example.").unwrap();
        assert_eq!(to_presentation(&rd).unwrap(), "0 .");
        assert!(parse_presentation("0 . alpn=h2", "example.").is_err());
    }

    #[test]
    fn mandatory_requires_listed_keys() {
        assert!(parse_presentation("1 . mandatory=alpn", "example.").is_err());
        let rd = parse_presentation("1 . mandatory=alpn alpn=h2", "example.").unwrap();
        let text = to_presentation(&rd).unwrap();
        assert!(text.contains("mandatory=alpn"), "{text}");
        assert!(text.contains("alpn=h2"), "{text}");
    }
}
