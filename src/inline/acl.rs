//! Access-control helpers for catalog XFR properties (APL + optional TSIG / TLS names)
//! and per-zone peer IP ACLs (`allow_update` / `allow_notify`).

use crate::rr::apl::{apl_first_match, decode_apl, deny_all_apl_wire, AplItem};
use anyhow::{bail, ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Peer identity presented for transfer ACL evaluation.
#[derive(Clone, Debug, Default)]
pub struct AuthIds<'a> {
    pub tsig_key: Option<&'a str>,
    /// TLS client cert match names (SAN DNS / CN), already normalized.
    pub tls_names: &'a [String],
}

/// Per-zone transfer authentication mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransferAuth {
    /// IP / catalog ACL only (no identity required).
    #[default]
    Open,
    /// Verified TSIG key required.
    Tsig,
    /// Verified client cert identity required (XoT only).
    Mtls,
    /// TSIG **or** mTLS identity.
    Either,
    /// TSIG **and** mTLS identity.
    Both,
}

impl TransferAuth {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "open" | "none" | "ip" => Ok(Self::Open),
            "tsig" => Ok(Self::Tsig),
            "mtls" | "tls" => Ok(Self::Mtls),
            "either" | "any" | "or" => Ok(Self::Either),
            "both" | "all" | "and" => Ok(Self::Both),
            other => bail!("transfer_auth: unknown value {other:?}"),
        }
    }

    pub fn needs_tsig(self) -> bool {
        matches!(self, Self::Tsig | Self::Both)
    }

    pub fn needs_mtls(self) -> bool {
        matches!(self, Self::Mtls | Self::Both)
    }

    /// Whether the presented identities satisfy this mode (before ACL name lists).
    pub fn identities_ok(self, has_tsig: bool, has_tls: bool) -> bool {
        match self {
            Self::Open => true,
            Self::Tsig => has_tsig,
            Self::Mtls => has_tls,
            Self::Either => has_tsig || has_tls,
            Self::Both => has_tsig && has_tls,
        }
    }
}

/// One ACL row: optional APL prefixes and/or required TSIG / TLS names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclEntry {
    /// Owner label used for canonical ordering (empty = property apex).
    pub label: String,
    pub prefixes: Vec<AplItem>,
    /// When non-empty, a matching TSIG key name is required (after IP allow),
    /// unless `tls_names` also matches under the zone's transfer_auth gate.
    pub tsig_names: Vec<String>,
    /// When non-empty, a matching TLS client identity is required (after IP allow).
    pub tls_names: Vec<String>,
}

/// Ordered ACL policy for allow-query / allow-transfer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclPolicy {
    pub entries: Vec<AclEntry>,
}

impl AclPolicy {
    /// Build from a single APL RDATA; multi-RR APL becomes deny-all (draft).
    pub fn from_single_apl(
        rdata: &[u8],
        label: &str,
        tsig_names: Vec<String>,
        tls_names: Vec<String>,
    ) -> Result<Self> {
        let prefixes = decode_apl(rdata)?;
        Ok(Self {
            entries: vec![AclEntry {
                label: label.to_string(),
                prefixes,
                tsig_names,
                tls_names,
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
                tls_names: Vec::new(),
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

    /// Evaluate peer IP + optional TSIG / TLS identities.
    ///
    /// After an IP match:
    /// - No identity lists → allow (IP-only).
    /// - Only `tsig_names` → TSIG must match.
    /// - Only `tls_names` → a TLS name must match.
    /// - Both lists → TSIG match **or** TLS name match (zone `transfer_auth`
    ///   already enforced "both" / "either" at the call site).
    pub fn allows(&self, ip: IpAddr, auth: &AuthIds<'_>) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        for ent in &self.entries {
            let ip_ok = if ent.prefixes.is_empty() {
                true
            } else {
                match apl_first_match(&ent.prefixes, ip) {
                    Some(true) => true,
                    Some(false) => continue,
                    None => continue,
                }
            };
            if !ip_ok {
                continue;
            }

            let need_tsig = !ent.tsig_names.is_empty();
            let need_tls = !ent.tls_names.is_empty();
            if !need_tsig && !need_tls {
                return true;
            }

            let tsig_ok = if need_tsig {
                auth.tsig_key
                    .map(|k| {
                        let kn = normalize_dns_name(k);
                        ent.tsig_names
                            .iter()
                            .any(|n| normalize_dns_name(n) == kn)
                    })
                    .unwrap_or(false)
            } else {
                false
            };
            let tls_ok = if need_tls {
                auth.tls_names.iter().any(|peer| {
                    let pn = normalize_dns_name(peer);
                    ent.tls_names
                        .iter()
                        .any(|n| normalize_dns_name(n) == pn)
                })
            } else {
                false
            };

            if need_tsig && need_tls {
                if tsig_ok || tls_ok {
                    return true;
                }
            } else if need_tsig {
                if tsig_ok {
                    return true;
                }
            } else if tls_ok {
                return true;
            }
        }
        false
    }
}

pub fn normalize_dns_name(s: &str) -> String {
    let mut n = s.trim().to_ascii_lowercase();
    if !n.is_empty() && !n.ends_with('.') {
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

    /// CIDR items for building a transfer APL-style policy (empty if Any/None).
    pub fn cidrs(&self) -> &[Cidr] {
        match self {
            Self::Cidrs(c) => c,
            _ => &[],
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
        let mut pol =
            AclPolicy::from_single_apl(&wire, "00-internal", vec!["k.".into()], Vec::new())
                .unwrap();
        pol.sort_canonical();
        let auth_ok = AuthIds {
            tsig_key: Some("k."),
            tls_names: &[],
        };
        let auth_none = AuthIds {
            tsig_key: None,
            tls_names: &[],
        };
        assert!(pol.allows("10.1.2.3".parse().unwrap(), &auth_ok));
        assert!(!pol.allows("10.1.2.3".parse().unwrap(), &auth_none));
        assert!(!pol.allows("192.0.2.1".parse().unwrap(), &auth_ok));
    }

    #[test]
    fn txt_only_requires_tsig() {
        let pol = AclPolicy {
            entries: vec![AclEntry {
                label: "50-ext".into(),
                prefixes: Vec::new(),
                tsig_names: vec!["xfer.".into()],
                tls_names: Vec::new(),
            }],
        };
        assert!(pol.allows(
            "203.0.113.1".parse().unwrap(),
            &AuthIds {
                tsig_key: Some("xfer."),
                tls_names: &[],
            }
        ));
        assert!(!pol.allows(
            "203.0.113.1".parse().unwrap(),
            &AuthIds {
                tsig_key: None,
                tls_names: &[],
            }
        ));
    }

    #[test]
    fn tls_name_match() {
        let pol = AclPolicy {
            entries: vec![AclEntry {
                label: String::new(),
                prefixes: Vec::new(),
                tsig_names: Vec::new(),
                tls_names: vec!["ns2.example.net.".into()],
            }],
        };
        let names = vec!["ns2.example.net.".to_string()];
        assert!(pol.allows(
            "203.0.113.1".parse().unwrap(),
            &AuthIds {
                tsig_key: None,
                tls_names: &names,
            }
        ));
        assert!(!pol.allows(
            "203.0.113.1".parse().unwrap(),
            &AuthIds {
                tsig_key: None,
                tls_names: &[],
            }
        ));
    }

    #[test]
    fn either_tsig_or_tls_in_entry() {
        let pol = AclPolicy {
            entries: vec![AclEntry {
                label: String::new(),
                prefixes: Vec::new(),
                tsig_names: vec!["xfer.".into()],
                tls_names: vec!["ns2.example.net.".into()],
            }],
        };
        let tls = vec!["ns2.example.net.".to_string()];
        assert!(pol.allows(
            "203.0.113.1".parse().unwrap(),
            &AuthIds {
                tsig_key: Some("xfer."),
                tls_names: &[],
            }
        ));
        assert!(pol.allows(
            "203.0.113.1".parse().unwrap(),
            &AuthIds {
                tsig_key: None,
                tls_names: &tls,
            }
        ));
        assert!(!pol.allows(
            "203.0.113.1".parse().unwrap(),
            &AuthIds {
                tsig_key: None,
                tls_names: &[],
            }
        ));
    }

    #[test]
    fn transfer_auth_modes() {
        assert!(TransferAuth::Either.identities_ok(true, false));
        assert!(TransferAuth::Either.identities_ok(false, true));
        assert!(!TransferAuth::Either.identities_ok(false, false));
        assert!(TransferAuth::Both.identities_ok(true, true));
        assert!(!TransferAuth::Both.identities_ok(true, false));
        assert!(!TransferAuth::Mtls.identities_ok(true, false));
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
