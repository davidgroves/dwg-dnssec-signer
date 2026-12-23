//! TKEY (RFC 2930) wire helpers used by GSS-TSIG negotiation.

use crate::inline::dnsmsg::{parse_message, skip_name};
use crate::name::wire::to_wire_name;
use anyhow::{ensure, Result};

/// TKEY RR type (RFC 2930).
pub const T_TKEY: u16 = 249;
/// TKEY mode GSS-API (RFC 2930 §2.4).
pub const TKEY_MODE_GSSAPI: u16 = 3;
/// CLASS ANY, used on TKEY records.
pub const CLASS_ANY: u16 = 255;

/// Parsed TKEY RDATA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TkeyRr {
    pub name: String,
    pub algorithm: String,
    pub inception: u32,
    pub expiration: u32,
    pub mode: u16,
    pub error: u16,
    pub key: Vec<u8>,
    pub other: Vec<u8>,
}

/// Encode TKEY RDATA.
pub fn encode_tkey_rdata(rr: &TkeyRr) -> Result<Vec<u8>> {
    let mut rd = Vec::new();
    rd.extend(to_wire_name(&rr.algorithm)?);
    rd.extend_from_slice(&rr.inception.to_be_bytes());
    rd.extend_from_slice(&rr.expiration.to_be_bytes());
    rd.extend_from_slice(&rr.mode.to_be_bytes());
    rd.extend_from_slice(&rr.error.to_be_bytes());
    rd.extend_from_slice(&(rr.key.len() as u16).to_be_bytes());
    rd.extend_from_slice(&rr.key);
    rd.extend_from_slice(&(rr.other.len() as u16).to_be_bytes());
    rd.extend_from_slice(&rr.other);
    Ok(rd)
}

/// Decode TKEY RDATA. Names in RDATA are uncompressed.
pub fn decode_tkey_rdata(name: &str, rdata: &[u8]) -> Result<TkeyRr> {
    let (algorithm, mut i) = read_name_nocompress(rdata, 0)?;
    ensure!(i + 16 <= rdata.len(), "TKEY RDATA truncated");
    let inception = u32::from_be_bytes(rdata[i..i + 4].try_into()?);
    let expiration = u32::from_be_bytes(rdata[i + 4..i + 8].try_into()?);
    let mode = u16::from_be_bytes(rdata[i + 8..i + 10].try_into()?);
    let error = u16::from_be_bytes(rdata[i + 10..i + 12].try_into()?);
    let key_len = u16::from_be_bytes(rdata[i + 12..i + 14].try_into()?) as usize;
    i += 14;
    ensure!(i + key_len + 2 <= rdata.len(), "TKEY key truncated");
    let key = rdata[i..i + key_len].to_vec();
    i += key_len;
    let other_len = u16::from_be_bytes(rdata[i..i + 2].try_into()?) as usize;
    i += 2;
    ensure!(i + other_len <= rdata.len(), "TKEY other truncated");
    Ok(TkeyRr {
        name: normalize_name(name),
        algorithm,
        inception,
        expiration,
        mode,
        error,
        key,
        other: rdata[i..i + other_len].to_vec(),
    })
}

/// First TKEY RR in the answer or additional section.
pub fn find_tkey(msg: &[u8]) -> Result<Option<TkeyRr>> {
    let parsed = parse_message(msg)?;
    for rr in parsed.answers.iter().chain(parsed.additional.iter()) {
        if rr.rtype == T_TKEY {
            return Ok(Some(decode_tkey_rdata(&rr.owner, &rr.rdata)?));
        }
    }
    Ok(None)
}

/// Build a TKEY query carrying `token` in the additional section.
pub fn build_tkey_query(id: u16, rr: &TkeyRr) -> Result<Vec<u8>> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend(to_wire_name(&rr.name)?);
    msg.extend_from_slice(&T_TKEY.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    append_tkey_rr(&mut msg, rr)?;
    Ok(msg)
}

/// Build a TKEY response with `rr` in the answer section.
pub fn build_tkey_response(id: u16, qname: &str, rcode: u8, rr: &TkeyRr) -> Result<Vec<u8>> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    let flags = 0x8000u16 | u16::from(rcode);
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend(to_wire_name(qname)?);
    msg.extend_from_slice(&T_TKEY.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    append_tkey_rr(&mut msg, rr)?;
    Ok(msg)
}

fn append_tkey_rr(msg: &mut Vec<u8>, rr: &TkeyRr) -> Result<()> {
    msg.extend(to_wire_name(&rr.name)?);
    msg.extend_from_slice(&T_TKEY.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    let rdata = encode_tkey_rdata(rr)?;
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&rdata);
    Ok(())
}

fn read_name_nocompress(buf: &[u8], mut i: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        ensure!(i < buf.len(), "TKEY name truncated");
        let len = buf[i] as usize;
        ensure!(len & 0xc0 == 0, "compressed TKEY name");
        i += 1;
        if len == 0 {
            break;
        }
        ensure!(len <= 63, "TKEY label too long");
        ensure!(i + len <= buf.len(), "TKEY label truncated");
        labels.push(String::from_utf8_lossy(&buf[i..i + len]).to_ascii_lowercase());
        i += len;
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((name, i))
}

fn normalize_name(name: &str) -> String {
    let mut n = name.trim().to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

/// Skip a DNS name; exported for tests that walk TKEY messages.
pub fn skip_dns_name(msg: &[u8], i: usize) -> Result<usize> {
    skip_name(msg, i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tkey_query_round_trip() {
        let rr = TkeyRr {
            name: "1234.sig.example.".into(),
            algorithm: "gss-tsig.".into(),
            inception: 1,
            expiration: 2,
            mode: TKEY_MODE_GSSAPI,
            error: 0,
            key: b"token".to_vec(),
            other: Vec::new(),
        };
        let msg = build_tkey_query(9, &rr).unwrap();
        let parsed = find_tkey(&msg).unwrap().unwrap();
        assert_eq!(parsed.name, "1234.sig.example.");
        assert_eq!(parsed.algorithm, "gss-tsig.");
        assert_eq!(parsed.key, b"token");
        assert_eq!(parsed.mode, TKEY_MODE_GSSAPI);
    }
}
