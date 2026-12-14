//! Access-control helpers for catalog XFR properties (APL + optional TSIG names)
//! and per-zone peer IP ACLs (`allow_update` / `allow_notify`).

use crate::rr::apl::{apl_first_match, decode_apl, deny_all_apl_wire, AplItem};
use anyhow::{ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One ACL row: optional APL prefixes and/or required TSIG key names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclEntry {
    /// Owner label used for canonical ordering (empty = property apex).
    pub label: String,
    pub prefixes: Vec<AplItem>,
    /// When non-empty, a matching TSIG key name is also required (after IP allow).
    pub tsig_names: Vec<String>,
}

/// Ordered ACL policy for allow-query / allow-transfer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclPolicy {
    pub entries: Vec<AclEntry>,
}

impl AclPolicy {
    /// Build from a single APL RDATA; multi-RR APL becomes deny-all (draft).
    pub fn from_single_apl(rdata: &[u8], label: &str, tsig_names: Vec<String>) -> Result<Self> {
        let prefixes = decode_apl(rdata)?;
        Ok(Self {
            entries: vec![AclEntry {
                label: label.to_string(),
                prefixes,
                tsig_names,
            }],
        })
    }

    /// Multi-RR APL RRset → single deny-all entry (draft §4.3 / §4.4).
    pub fn deny_all(label: &str) -> Self {
        let prefixes = decode_apl(&deny_all_apl_wire()).expect("deny-all");
        Self {
            entries: vec![AclEntry {
                label: label.to_string(),
                prefixes,
                tsig_names: Vec::new(),
            }],
        }
    }

    /// Sort entries: empty label first, then remaining labels in DNS canonical order.
    pub fn sort_canonical(&mut self) {
        self.entries.sort_by(|a, b| {
            match (a.label.is_empty(), b.label.is_empty()) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.label.to_ascii_lowercase().cmp(&b.label.to_ascii_lowercase()),
            }
        });
    }

    /// Evaluate peer IP + optional TSIG key name.
    ///
    /// Returns true when access is allowed.
    pub fn allows(&self, ip: IpAddr, tsig_key: Option<&str>) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        // Walk entries in order. For each entry:
        // - APL present: IP must match an allow prefix (first-match within entry).
        // - TXT only: any IP, but TSIG must match.
        // - Both: APL allow then TSIG must match.
        for ent in &self.entries {
            let ip_ok = if ent.prefixes.is_empty() {
                // TXT-only entry: IP unrestricted for this entry.
                true
            } else {
                match apl_first_match(&ent.prefixes, ip) {
                    Some(true) => true,
                    Some(false) => continue, // explicit deny for this entry → try next
                    None => continue,        // no match → next entry
                }
            };
            if !ip_ok {
                continue;
            }
            if ent.tsig_names.is_empty() {
                return true;
            }
            if let Some(k) = tsig_key {
                let kn = normalize_tsig_name(k);
                if ent
                    .tsig_names
                    .iter()
                    .any(|n| normalize_tsig_name(n) == kn)
                {
                    return true;
                }
            }
            // IP allowed but TSIG required and missing/mismatched → try next entry
        }
        false
    }
}

fn normalize_tsig_name(s: &str) -> String {
    let mut n = s.to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

/// Peer IP ACL for UPDATE / NOTIFY (CIDR list, `any`, or `none`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerAcl {
    /// Allow every peer address.
    Any,
    /// Deny every peer address.
    None,
    /// Allow when the peer matches any listed prefix (exact IP ⇒ /32 or /128).
    Cidrs(Vec<Cidr>),
}

impl Default for PeerAcl {
    fn default() -> Self {
        Self::Any
    }
}

/// One IPv4 or IPv6 network prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl PeerAcl {
    /// Parse TOML string list: `"any"` / `"*"` / `"none"` / `"127.0.0.1"` / `"192.0.2.0/24"`.
    ///
    /// A single `"any"` or `"none"` entry (case-insensitive) selects that mode.
    /// Otherwise every entry must be an IP or CIDR.
    pub fn parse_list(entries: &[String]) -> Result<Self> {
        if entries.is_empty() {
            return Ok(Self::None);
        }
        if entries.len() == 1 {
            let s = entries[0].trim();
            match s.to_ascii_lowercase().as_str() {
                "any" | "*" => return Ok(Self::Any),
                "none" => return Ok(Self::None),
                _ => {}
            }
        }
        let mut cidrs = Vec::with_capacity(entries.len());
        for e in entries {
            cidrs.push(parse_cidr(e.trim()).with_context(|| format!("peer ACL entry {e:?}"))?);
        }
        Ok(Self::Cidrs(cidrs))
    }

    /// Loopback-only default for `allow_update` (safer than open).
    pub fn loopback() -> Self {
        Self::Cidrs(vec![
            Cidr {
                addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                prefix: 32,
            },
            Cidr {
                addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                prefix: 128,
            },
        ])
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::None => false,
            Self::Cidrs(list) => list.iter().any(|c| c.contains(ip)),
        }
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(peer)) => {
                if self.prefix > 32 {
                    return false;
                }
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(net) & mask) == (u32::from(peer) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(peer)) => {
                if self.prefix > 128 {
                    return false;
                }
                let nb = net.octets();
                let pb = peer.octets();
                let full = (self.prefix / 8) as usize;
                let rem = self.prefix % 8;
                if nb[..full] != pb[..full] {
                    return false;
                }
                if rem == 0 {
                    return true;
                }
                let mask = !((1u8 << (8 - rem)) - 1);
                (nb[full] & mask) == (pb[full] & mask)
            }
            _ => false,
        }
    }
}

fn parse_cidr(s: &str) -> Result<Cidr> {
    if let Some((addr_s, pref_s)) = s.split_once('/') {
        let addr: IpAddr = addr_s
            .parse()
            .with_context(|| format!("IP in CIDR {s:?}"))?;
        let prefix: u8 = pref_s
            .parse()
            .with_context(|| format!("prefix in CIDR {s:?}"))?;
        let max = match addr {
            IpAddr::V4(_) => 32u8,
            IpAddr::V6(_) => 128u8,
        };
        ensure!(prefix <= max, "prefix {prefix} exceeds max {max} for {s}");
        Ok(Cidr { addr, prefix })
    } else {
        let addr: IpAddr = s.parse().with_context(|| format!("IP {s:?}"))?;
        let prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok(Cidr { addr, prefix })
    }
}

/// Parse APL RDATA list; more than one RR → deny-all wire items.
pub fn apl_rrset_to_prefixes(rrdatas: &[&[u8]]) -> Result<Vec<AplItem>> {
    ensure!(!rrdatas.is_empty(), "empty APL RRset");
    if rrdatas.len() > 1 {
        return Ok(decode_apl(&deny_all_apl_wire())?);
    }
    decode_apl(rrdatas[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rr::apl::{apl_first_match, encode_apl_presentation};

    #[test]
    fn acl_ip_then_tsig() {
        let wire = encode_apl_presentation("1:10.0.0.0/8").unwrap();
        let mut pol = AclPolicy::from_single_apl(&wire, "00-internal", vec!["k.".into()]).unwrap();
        pol.sort_canonical();
        assert!(pol.allows("10.1.2.3".parse().unwrap(), Some("k.")));
        assert!(!pol.allows("10.1.2.3".parse().unwrap(), None));
        assert!(!pol.allows("192.0.2.1".parse().unwrap(), Some("k.")));
    }

    #[test]
    fn txt_only_requires_tsig() {
        let pol = AclPolicy {
            entries: vec![AclEntry {
                label: "50-ext".into(),
                prefixes: Vec::new(),
                tsig_names: vec!["xfer.".into()],
            }],
        };
        assert!(pol.allows("203.0.113.1".parse().unwrap(), Some("xfer.")));
        assert!(!pol.allows("203.0.113.1".parse().unwrap(), None));
    }

    #[test]
    fn multi_apl_is_deny_all() {
        let a = encode_apl_presentation("1:10.0.0.0/8").unwrap();
        let b = encode_apl_presentation("1:192.0.2.0/24").unwrap();
        let prefixes = apl_rrset_to_prefixes(&[a.as_slice(), b.as_slice()]).unwrap();
        assert_eq!(
            apl_first_match(&prefixes, "10.0.0.1".parse().unwrap()),
            Some(false)
        );
    }

    #[test]
    fn peer_acl_loopback_and_cidr() {
        let lb = PeerAcl::loopback();
        assert!(lb.allows("127.0.0.1".parse().unwrap()));
        assert!(lb.allows("::1".parse().unwrap()));
        assert!(!lb.allows("192.0.2.1".parse().unwrap()));

        let cidr = PeerAcl::parse_list(&["192.0.2.0/24".into()]).unwrap();
        assert!(cidr.allows("192.0.2.10".parse().unwrap()));
        assert!(!cidr.allows("198.51.100.1".parse().unwrap()));

        assert!(matches!(
            PeerAcl::parse_list(&["any".into()]).unwrap(),
            PeerAcl::Any
        ));
        assert!(matches!(
            PeerAcl::parse_list(&["none".into()]).unwrap(),
            PeerAcl::None
        ));
    }
}
