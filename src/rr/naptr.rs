//! NAPTR RDATA (RFC 3403).

use crate::name::wire::{from_wire_name, to_wire_name};
use crate::zonefile::general::absolute_name;
use anyhow::{ensure, Context, Result};

/// Parse presentation NAPTR into canonical wire RDATA.
pub fn parse_presentation(text: &str, origin: &str) -> Result<Vec<u8>> {
    let mut rest = text.trim();
    let order = parse_u16(next_token(&mut rest)?, "NAPTR order")?;
    let preference = parse_u16(next_token(&mut rest)?, "NAPTR preference")?;
    let flags = parse_char_string(&mut rest).context("NAPTR flags")?;
    let service = parse_char_string(&mut rest).context("NAPTR service")?;
    let regexp = parse_char_string(&mut rest).context("NAPTR regexp")?;
    let replacement = next_token(&mut rest).context("NAPTR replacement")?;
    ensure!(rest.trim().is_empty(), "unexpected trailing NAPTR RDATA");

    let mut out = Vec::new();
    out.extend_from_slice(&order.to_be_bytes());
    out.extend_from_slice(&preference.to_be_bytes());
    write_char_string(&mut out, &flags)?;
    write_char_string(&mut out, &service)?;
    write_char_string(&mut out, &regexp)?;
    let name = if replacement == "." {
        ".".to_string()
    } else {
        absolute_name(replacement, origin)?
    };
    out.extend(to_wire_name(&name)?);
    Ok(out)
}

/// Render wire NAPTR as presentation.
pub fn to_presentation(rdata: &[u8]) -> Result<String> {
    ensure!(rdata.len() >= 7, "short NAPTR");
    let order = u16::from_be_bytes([rdata[0], rdata[1]]);
    let preference = u16::from_be_bytes([rdata[2], rdata[3]]);
    let mut i = 4;
    let flags = read_char_string(rdata, &mut i)?;
    let service = read_char_string(rdata, &mut i)?;
    let regexp = read_char_string(rdata, &mut i)?;
    let (replacement, n) = from_wire_name(&rdata[i..])?;
    ensure!(i + n == rdata.len(), "trailing NAPTR RDATA");
    Ok(format!(
        "{order} {preference} {} {} {} {replacement}",
        quote_char_string(&flags),
        quote_char_string(&service),
        quote_char_string(&regexp)
    ))
}

fn parse_u16(tok: &str, what: &str) -> Result<u16> {
    tok.parse().with_context(|| format!("bad {what}"))
}

fn next_token<'a>(rest: &mut &'a str) -> Result<&'a str> {
    *rest = rest.trim_start();
    ensure!(!rest.is_empty(), "missing NAPTR field");
    if rest.starts_with('"') {
        anyhow::bail!("quoted NAPTR token where a bare field was expected");
    }
    let end = rest
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(rest.len());
    let tok = &rest[..end];
    *rest = &rest[end..];
    Ok(tok)
}

fn parse_char_string(rest: &mut &str) -> Result<Vec<u8>> {
    *rest = rest.trim_start();
    ensure!(!rest.is_empty(), "missing NAPTR character-string");
    let bytes = rest.as_bytes();
    let mut i = 0;
    let quoted = bytes[0] == b'"';
    if quoted {
        i = 1;
    }
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if quoted && b == b'"' {
            *rest = std::str::from_utf8(&bytes[i..]).context("NAPTR UTF-8")?;
            ensure!(out.len() <= 255, "NAPTR character-string longer than 255");
            return Ok(out);
        }
        if !quoted && b.is_ascii_whitespace() {
            i -= 1;
            break;
        }
        if b != b'\\' {
            out.push(b);
            continue;
        }
        ensure!(i < bytes.len(), "dangling backslash in NAPTR");
        let next = bytes[i];
        i += 1;
        if next.is_ascii_digit() {
            ensure!(i + 1 < bytes.len(), "bad \\DDD escape in NAPTR");
            let d1 = bytes[i];
            let d2 = bytes[i + 1];
            ensure!(
                d1.is_ascii_digit() && d2.is_ascii_digit(),
                "bad \\DDD escape in NAPTR"
            );
            i += 2;
            let v = (next - b'0') as u16 * 100 + (d1 - b'0') as u16 * 10 + (d2 - b'0') as u16;
            out.push(u8::try_from(v).context("\\DDD escape out of range in NAPTR")?);
        } else {
            out.push(next);
        }
    }
    ensure!(!quoted, "unterminated quote in NAPTR");
    *rest = std::str::from_utf8(&bytes[i..]).context("NAPTR UTF-8")?;
    ensure!(out.len() <= 255, "NAPTR character-string longer than 255");
    Ok(out)
}

fn write_char_string(out: &mut Vec<u8>, s: &[u8]) -> Result<()> {
    ensure!(s.len() <= 255, "NAPTR character-string longer than 255");
    out.push(s.len() as u8);
    out.extend_from_slice(s);
    Ok(())
}

fn read_char_string(rdata: &[u8], i: &mut usize) -> Result<Vec<u8>> {
    ensure!(*i < rdata.len(), "truncated NAPTR character-string");
    let n = rdata[*i] as usize;
    *i += 1;
    ensure!(*i + n <= rdata.len(), "truncated NAPTR character-string");
    let s = rdata[*i..*i + n].to_vec();
    *i += n;
    Ok(s)
}

fn quote_char_string(s: &[u8]) -> String {
    let mut out = String::from("\"");
    for &c in s {
        match c {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(c as char);
            }
            0x20..=0x7e => out.push(c as char),
            _ => out.push_str(&format!("\\{c:03}")),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naptr_round_trip_downcases_replacement() {
        let rd = parse_presentation(
            r#"100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" Replacement.EXAMPLE."#,
            "example.",
        )
        .unwrap();
        let text = to_presentation(&rd).unwrap();
        assert!(text.contains("replacement.example."), "{text}");
        let again = parse_presentation(&text, ".").unwrap();
        assert_eq!(rd, again);
    }

    #[test]
    fn naptr_dot_replacement() {
        let rd = parse_presentation(r#"0 0 "s" "SIP+D2U" "" ."#, "example.").unwrap();
        let text = to_presentation(&rd).unwrap();
        assert!(text.ends_with(" ."), "{text}");
    }
}
