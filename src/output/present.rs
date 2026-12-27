//! Presentation-format RR rendering.

use crate::denial::nsec3::hash::base32hex_encode;
use crate::name::wire::from_wire_name;
use crate::rr::types::{self, RrType};
use crate::rr::TypeBitmap;
use anyhow::{Context, Result};
use base64::Engine;
use std::net::{Ipv4Addr, Ipv6Addr};

pub fn write_presentation_rr(owner: &str, ttl: u32, rtype: RrType, rdata: &[u8]) -> Result<String> {
    let rdata_txt = rdata_to_text(rtype, rdata)?;
    Ok(format!(
        "{owner} {ttl} IN {} {rdata_txt}",
        types::rr_type_to_str(rtype)
    ))
}

fn rdata_to_text(rtype: RrType, rdata: &[u8]) -> Result<String> {
    match rtype {
        types::T_A => {
            if rdata.len() != 4 {
                anyhow::bail!("bad A");
            }
            Ok(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string())
        }
        types::T_AAAA => {
            if rdata.len() != 16 {
                anyhow::bail!("bad AAAA");
            }
            let arr: [u8; 16] = rdata.try_into().unwrap();
            Ok(Ipv6Addr::from(arr).to_string())
        }
        types::T_NS | types::T_CNAME | types::T_PTR | types::T_DNAME => wire_name_text(rdata),
        types::T_MX => {
            if rdata.len() < 3 {
                anyhow::bail!("bad MX");
            }
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            let name = wire_name_text(&rdata[2..])?;
            Ok(format!("{pref} {name}"))
        }
        types::T_SOA => {
            let (mname, i) = split_wire_name(rdata)?;
            let (rname, j) = split_wire_name(&rdata[i..])?;
            let rest = &rdata[i + j..];
            if rest.len() < 20 {
                anyhow::bail!("bad SOA");
            }
            let serial = u32::from_be_bytes(rest[0..4].try_into().unwrap());
            let refresh = u32::from_be_bytes(rest[4..8].try_into().unwrap());
            let retry = u32::from_be_bytes(rest[8..12].try_into().unwrap());
            let expire = u32::from_be_bytes(rest[12..16].try_into().unwrap());
            let minimum = u32::from_be_bytes(rest[16..20].try_into().unwrap());
            Ok(format!(
                "{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
            ))
        }
        types::T_TXT => {
            let mut out = Vec::new();
            let mut i = 0;
            while i < rdata.len() {
                let len = rdata[i] as usize;
                i += 1;
                if i + len > rdata.len() {
                    break;
                }
                let mut s = String::with_capacity(len + 2);
                s.push('"');
                for &c in &rdata[i..i + len] {
                    match c {
                        b'"' | b'\\' => {
                            s.push('\\');
                            s.push(c as char);
                        }
                        0x20..=0x7e => s.push(c as char),
                        _ => s.push_str(&format!("\\{c:03}")),
                    }
                }
                s.push('"');
                out.push(s);
                i += len;
            }
            Ok(out.join(" "))
        }
        types::T_SRV => {
            if rdata.len() < 7 {
                anyhow::bail!("bad SRV");
            }
            let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let target = wire_name_text(&rdata[6..])?;
            Ok(format!("{prio} {weight} {port} {target}"))
        }
        types::T_DS | types::T_CDS => {
            if rdata.len() < 4 {
                anyhow::bail!("bad DS");
            }
            let tag = u16::from_be_bytes([rdata[0], rdata[1]]);
            Ok(format!(
                "{tag} {} {} {}",
                rdata[2],
                rdata[3],
                hex::encode_upper(&rdata[4..])
            ))
        }
        types::T_DNSKEY | types::T_CDNSKEY => {
            if rdata.len() < 4 {
                anyhow::bail!("bad DNSKEY");
            }
            let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&rdata[4..]);
            Ok(format!("{flags} {} {} {b64}", rdata[2], rdata[3]))
        }
        types::T_NSEC3PARAM => {
            if rdata.len() < 5 {
                anyhow::bail!("bad NSEC3PARAM");
            }
            let salt_len = rdata[4] as usize;
            let salt = if salt_len == 0 {
                "-".to_string()
            } else {
                hex::encode(&rdata[5..5 + salt_len])
            };
            let iter = u16::from_be_bytes([rdata[2], rdata[3]]);
            Ok(format!("{} {} {iter} {salt}", rdata[0], rdata[1]))
        }
        types::T_DELEG | types::T_DELEGPARAM => crate::rr::deleg::to_presentation(rdata),
        types::T_NAPTR => crate::rr::naptr::to_presentation(rdata),
        types::T_SVCB | types::T_HTTPS => crate::rr::svcb::to_presentation(rdata),
        types::T_ZONEMD => {
            if rdata.len() < 6 {
                anyhow::bail!("bad ZONEMD");
            }
            let serial = u32::from_be_bytes(rdata[0..4].try_into().unwrap());
            Ok(format!(
                "{serial} {} {} {}",
                rdata[4],
                rdata[5],
                hex::encode(&rdata[6..])
            ))
        }
        types::T_NSEC => {
            let (next, i) = from_wire_name(rdata).context("NSEC next domain")?;
            let types = TypeBitmap(rdata[i..].to_vec())
                .to_presentation_list()
                .join(" ");
            Ok(format!("{next} {types}"))
        }
        types::T_NSEC3 => {
            if rdata.len() < 6 {
                anyhow::bail!("bad NSEC3");
            }
            let hash_alg = rdata[0];
            let flags = rdata[1];
            let iterations = u16::from_be_bytes([rdata[2], rdata[3]]);
            let salt_len = rdata[4] as usize;
            if rdata.len() < 5 + salt_len + 1 {
                anyhow::bail!("bad NSEC3 salt");
            }
            let salt = if salt_len == 0 {
                "-".to_string()
            } else {
                hex::encode(&rdata[5..5 + salt_len])
            };
            let mut i = 5 + salt_len;
            let hash_len = rdata[i] as usize;
            i += 1;
            if hash_len != 20 || rdata.len() < i + hash_len {
                anyhow::bail!("bad NSEC3 next hash");
            }
            let next = base32hex_encode(&rdata[i..i + hash_len]);
            i += hash_len;
            let types = TypeBitmap(rdata[i..].to_vec())
                .to_presentation_list()
                .join(" ");
            Ok(format!(
                "{hash_alg} {flags} {iterations} {salt} {next} {types}"
            ))
        }
        types::T_RRSIG => {
            // Full owner/TTL/IN/RRSIG line is built via rrsig_to_presentation.
            anyhow::bail!("RRSIG presentation requires rrsig_to_presentation")
        }
        _ => {
            // RFC 3597
            Ok(format!("\\# {} {}", rdata.len(), hex::encode_upper(rdata)))
        }
    }
}

fn wire_name_text(wire: &[u8]) -> Result<String> {
    let (name, _) = split_wire_name(wire)?;
    Ok(name)
}

fn split_wire_name(wire: &[u8]) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut i = 0;
    while i < wire.len() {
        let len = wire[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 || i + len > wire.len() {
            anyhow::bail!("bad wire name");
        }
        labels.push(
            std::str::from_utf8(&wire[i..i + len])
                .context("label utf8")?
                .to_string(),
        );
        i += len;
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((name, i))
}
