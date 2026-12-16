//! APL (RFC 3123) wire and presentation encoding.

use anyhow::{bail, ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One address-prefix list item from an APL RDATA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AplItem {
    pub family: u16,
    pub prefix: u8,
    pub negation: bool,
    /// Network address bytes (full family width; trailing zeros beyond prefix ignored).
    pub address: Vec<u8>,
}

impl AplItem {
    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self.family, ip) {
            (1, IpAddr::V4(v4)) => prefix_match_v4(v4, &self.address, self.prefix),
            (2, IpAddr::V6(v6)) => prefix_match_v6(v6, &self.address, self.prefix),
            _ => false,
        }
    }
}

fn prefix_match_v4(ip: Ipv4Addr, net: &[u8], prefix: u8) -> bool {
    if prefix > 32 || net.len() > 4 {
        return false;
    }
    let mut n = [0u8; 4];
    n[..net.len().min(4)].copy_from_slice(&net[..net.len().min(4)]);
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from_be_bytes(n) & mask)
}

fn prefix_match_v6(ip: Ipv6Addr, net: &[u8], prefix: u8) -> bool {
    if prefix > 128 || net.len() > 16 {
        return false;
    }
    let mut n = [0u8; 16];
    n[..net.len().min(16)].copy_from_slice(&net[..net.len().min(16)]);
    let ipb = ip.octets();
    let full = (prefix / 8) as usize;
    let rem = prefix % 8;
    if ipb[..full] != n[..full] {
        return false;
    }
    if rem == 0 {
        return true;
    }
    let mask = !((1u8 << (8 - rem)) - 1);
    (ipb[full] & mask) == (n[full] & mask)
}

/// Decode one or more APL items from wire RDATA.
pub fn decode_apl(rdata: &[u8]) -> Result<Vec<AplItem>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < rdata.len() {
        ensure!(i + 4 <= rdata.len(), "truncated APL item header");
        let family = u16::from_be_bytes([rdata[i], rdata[i + 1]]);
        let prefix = rdata[i + 2];
        let afdlen_byte = rdata[i + 3];
        let negation = afdlen_byte & 0x80 != 0;
        let afdlen = (afdlen_byte & 0x7f) as usize;
        i += 4;
        ensure!(i + afdlen <= rdata.len(), "truncated APL AFDPART");
        let max = match family {
            1 => 4usize,
            2 => 16usize,
            _ => bail!("unsupported APL address family {family}"),
        };
        ensure!(
            afdlen <= max,
            "APL AFDLENGTH {afdlen} exceeds family {family}"
        );
        let mut address = vec![0u8; max];
        address[..afdlen].copy_from_slice(&rdata[i..i + afdlen]);
        i += afdlen;
        out.push(AplItem {
            family,
            prefix,
            negation,
            address,
        });
    }
    Ok(out)
}

/// Encode APL items to wire RDATA.
pub fn encode_apl(items: &[AplItem]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for it in items {
        let max = match it.family {
            1 => 4usize,
            2 => 16usize,
            _ => bail!("unsupported APL address family {}", it.family),
        };
        ensure!(it.address.len() == max, "APL address width mismatch");
        let mut afdlen = max;
        while afdlen > 0 && it.address[afdlen - 1] == 0 {
            afdlen -= 1;
        }
        // Keep enough bytes to cover the prefix.
        let need = (it.prefix as usize).div_ceil(8).min(max);
        if afdlen < need {
            afdlen = need;
        }
        ensure!(afdlen <= 127, "APL AFDLENGTH overflow");
        out.extend_from_slice(&it.family.to_be_bytes());
        out.push(it.prefix);
        let mut len_byte = afdlen as u8;
        if it.negation {
            len_byte |= 0x80;
        }
        out.push(len_byte);
        out.extend_from_slice(&it.address[..afdlen]);
    }
    Ok(out)
}

/// Parse presentation form into wire RDATA.
///
/// Items: `[!]1:a.b.c.d/p` or `[!]2:addr/p` separated by whitespace.
pub fn encode_apl_presentation(text: &str) -> Result<Vec<u8>> {
    let mut items = Vec::new();
    for tok in text.split_ascii_whitespace() {
        items.push(parse_apl_item(tok)?);
    }
    ensure!(!items.is_empty(), "APL needs at least one prefix");
    encode_apl(&items)
}

fn parse_apl_item(tok: &str) -> Result<AplItem> {
    let (negation, rest) = if let Some(r) = tok.strip_prefix('!') {
        (true, r)
    } else {
        (false, tok)
    };
    let (fam_s, addr_pref) = rest
        .split_once(':')
        .context("APL item needs family:address/prefix")?;
    let family: u16 = fam_s.parse().context("APL family")?;
    let (addr_s, pref_s) = addr_pref
        .rsplit_once('/')
        .context("APL item needs /prefix")?;
    let prefix: u8 = pref_s.parse().context("APL prefix")?;
    match family {
        1 => {
            ensure!(prefix <= 32, "IPv4 APL prefix > 32");
            let ip: Ipv4Addr = addr_s.parse().context("APL IPv4 address")?;
            Ok(AplItem {
                family: 1,
                prefix,
                negation,
                address: ip.octets().to_vec(),
            })
        }
        2 => {
            ensure!(prefix <= 128, "IPv6 APL prefix > 128");
            let ip: Ipv6Addr = addr_s.parse().context("APL IPv6 address")?;
            Ok(AplItem {
                family: 2,
                prefix,
                negation,
                address: ip.octets().to_vec(),
            })
        }
        other => bail!("unsupported APL family {other}"),
    }
}

/// Evaluate an ordered APL list: first matching prefix wins (negation → deny).
/// No match → not decided by this list (caller supplies default).
pub fn apl_first_match(items: &[AplItem], ip: IpAddr) -> Option<bool> {
    for it in items {
        if it.matches(ip) {
            return Some(!it.negation);
        }
    }
    None
}

/// Draft deny-all APL (both families negated /0).
pub fn deny_all_apl_wire() -> Vec<u8> {
    encode_apl(&[
        AplItem {
            family: 1,
            prefix: 0,
            negation: true,
            address: vec![0, 0, 0, 0],
        },
        AplItem {
            family: 2,
            prefix: 0,
            negation: true,
            address: vec![0u8; 16],
        },
    ])
    .expect("deny-all APL")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presentation_roundtrip_v4() {
        let wire = encode_apl_presentation("1:192.0.2.0/24 !1:10.0.0.0/8").unwrap();
        let items = decode_apl(&wire).unwrap();
        assert_eq!(items.len(), 2);
        assert!(!items[0].negation);
        assert!(items[1].negation);
        assert_eq!(
            apl_first_match(&items, "192.0.2.10".parse().unwrap()),
            Some(true)
        );
        assert_eq!(
            apl_first_match(&items, "10.1.2.3".parse().unwrap()),
            Some(false)
        );
        assert_eq!(
            apl_first_match(&items, "203.0.113.1".parse().unwrap()),
            None
        );
    }

    #[test]
    fn ipv6_prefix_match() {
        let wire = encode_apl_presentation("2:2001:db8::/32").unwrap();
        let items = decode_apl(&wire).unwrap();
        assert_eq!(
            apl_first_match(&items, "2001:db8::1".parse().unwrap()),
            Some(true)
        );
        assert_eq!(
            apl_first_match(&items, "2001:db9::1".parse().unwrap()),
            None
        );
    }
}
