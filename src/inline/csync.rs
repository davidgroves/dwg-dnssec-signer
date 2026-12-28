//! Signer-owned apex CSYNC (RFC 7477) for multi-signer / parent NS sync.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Desired apex CSYNC (serial filled from live SOA at publish time).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CsyncDesire {
    /// RFC 7477 flags: bit 0 = immediate, bit 1 = soaminimum.
    pub flags: u16,
    /// RR types the parent should copy (`NS`, and `A` / `AAAA` for in-bailiwick glue).
    pub types: Vec<u16>,
    pub ttl: u32,
}

impl Default for CsyncDesire {
    fn default() -> Self {
        Self {
            flags: 0x0001, // immediate
            types: vec![crate::rr::types::T_NS],
            ttl: 3600,
        }
    }
}

impl CsyncDesire {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.types.is_empty(),
            "CSYNC type bitmap must list at least one RR type"
        );
        // Only immediate (0x1) and soaminimum (0x2) are defined.
        ensure!(
            self.flags & !0x0003 == 0,
            "CSYNC flags {:#x} has undefined bits (only immediate|soaminimum)",
            self.flags
        );
        Ok(())
    }

    /// Build wire RDATA using `soa_serial` (copied into the CSYNC SOA Serial field).
    pub fn to_rdata(&self, soa_serial: u32) -> Result<Vec<u8>> {
        self.validate()?;
        let bm = crate::rr::TypeBitmap::from_types(&self.types);
        let mut out = Vec::with_capacity(6 + bm.as_bytes().len());
        out.extend_from_slice(&soa_serial.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(bm.as_bytes());
        Ok(out)
    }

    pub fn to_presentation(&self, soa_serial: u32) -> Result<String> {
        let names: Vec<String> = self
            .types
            .iter()
            .map(|&t| crate::rr::types::rr_type_to_str(t))
            .collect();
        Ok(format!("{soa_serial} {} {}", self.flags, names.join(" ")))
    }
}

/// Parse presentation `serial flags type [type…]` (owner/class/TTL omitted).
pub fn parse_csync_presentation(text: &str) -> Result<(u32, CsyncDesire)> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    ensure!(
        parts.len() >= 3,
        "CSYNC presentation needs: serial flags type [type…]"
    );
    let soa_serial: u32 = parts[0].parse().context("CSYNC SOA serial")?;
    let flags: u16 = parts[1].parse().context("CSYNC flags")?;
    let mut types = Vec::new();
    for t in &parts[2..] {
        let n = crate::rr::types::rr_type_from_str(t)
            .or_else(|| t.parse::<u16>().ok())
            .ok_or_else(|| anyhow::anyhow!("unknown CSYNC type {t}"))?;
        types.push(n);
    }
    let desire = CsyncDesire {
        flags,
        types,
        ttl: 3600,
    };
    desire.validate()?;
    Ok((soa_serial, desire))
}

pub fn decode_csync_rdata(rdata: &[u8]) -> Result<(u32, u16, Vec<u16>)> {
    ensure!(rdata.len() >= 6, "CSYNC rdata too short");
    let serial = u32::from_be_bytes(rdata[0..4].try_into().expect("CSYNC serial is 4 bytes"));
    let flags = u16::from_be_bytes(rdata[4..6].try_into().expect("CSYNC flags is 2 bytes"));
    let bm = crate::rr::TypeBitmap(rdata[6..].to_vec());
    let types: Vec<u16> = bm
        .to_presentation_list()
        .iter()
        .filter_map(|s| crate::rr::types::rr_type_from_str(s).or_else(|| s.parse().ok()))
        .collect();
    Ok((serial, flags, types))
}

pub const CSYNC_SIDECAR: &str = ".dwg-csync.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct CsyncSidecar {
    #[serde(default)]
    pub csync: Option<CsyncDesire>,
}

pub fn load_csync_sidecar(key_dir: &Path) -> Result<Option<CsyncDesire>> {
    let path = key_dir.join(CSYNC_SIDECAR);
    if !path.exists() {
        return Ok(None);
    }
    let txt =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let file: CsyncSidecar =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    if let Some(ref c) = file.csync {
        c.validate()?;
    }
    Ok(file.csync)
}

pub fn save_csync_sidecar(key_dir: &Path, desire: Option<&CsyncDesire>) -> Result<()> {
    let path = key_dir.join(CSYNC_SIDECAR);
    match desire {
        None => {
            if path.exists() {
                std::fs::remove_file(&path)
                    .with_context(|| format!("removing {}", path.display()))?;
            }
            Ok(())
        }
        Some(c) => {
            c.validate()?;
            let file = CsyncSidecar {
                csync: Some(c.clone()),
            };
            let txt = serde_json::to_string_pretty(&file)?;
            std::fs::write(&path, txt).with_context(|| format!("writing {}", path.display()))?;
            Ok(())
        }
    }
}

/// CSYNC for a delegation. Adds A and AAAA when any nameserver is in bailiwick
/// so the parent replaces glue as well as the NS set.
pub fn desire_for_ns(apex: &str, ns_names: &[String]) -> CsyncDesire {
    let mut types = vec![crate::rr::types::T_NS];
    if ns_names
        .iter()
        .any(|n| crate::inline::peer_ns::in_bailiwick(n, apex))
    {
        types.push(crate::rr::types::T_A);
        types.push(crate::rr::types::T_AAAA);
    }
    CsyncDesire {
        flags: 0x0001,
        types,
        ttl: 3600,
    }
}

/// Same as [`desire_for_ns`] with an explicit TTL.
pub fn desire_for_ns_ttl(apex: &str, ns_names: &[String], ttl: u32) -> CsyncDesire {
    let mut d = desire_for_ns(apex, ns_names);
    d.ttl = if ttl == 0 { 3600 } else { ttl };
    d
}

/// Parse type list from API (`NS`, `2`, …).
pub fn parse_type_list(types: &[String]) -> Result<Vec<u16>> {
    if types.is_empty() {
        bail!("CSYNC types list is empty");
    }
    let mut out = Vec::new();
    for t in types {
        let n = crate::rr::types::rr_type_from_str(t)
            .or_else(|| t.parse::<u16>().ok())
            .ok_or_else(|| anyhow::anyhow!("unknown CSYNC type {t}"))?;
        out.push(n);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rr::types::{T_A, T_NS};

    #[test]
    fn encode_decode_roundtrip() {
        let d = CsyncDesire {
            flags: 3,
            types: vec![T_A, T_NS],
            ttl: 3600,
        };
        let rd = d.to_rdata(66).unwrap();
        let (serial, flags, types) = decode_csync_rdata(&rd).unwrap();
        assert_eq!(serial, 66);
        assert_eq!(flags, 3);
        assert!(types.contains(&T_NS));
        assert!(types.contains(&T_A));
    }

    #[test]
    fn presentation_parse() {
        let (serial, d) = parse_csync_presentation("66 3 NS A").unwrap();
        assert_eq!(serial, 66);
        assert_eq!(d.flags, 3);
        assert_eq!(d.types, vec![T_NS, T_A]);
    }

    #[test]
    fn desire_adds_glue_types_for_in_bailiwick_ns() {
        let out = desire_for_ns("example.", &["ns.other.".into()]);
        assert_eq!(out.types, vec![T_NS]);
        let inn = desire_for_ns("example.", &["ns.example.".into(), "ns.other.".into()]);
        assert_eq!(inn.types, vec![T_NS, T_A, crate::rr::types::T_AAAA]);
    }
}
