//! DS / CDS computation.

use crate::crypto::keyfile::DnssecKey;
use crate::name::wire::to_wire_name;
use anyhow::{bail, Result};
use aws_lc_rs::digest::{self, SHA256, SHA384};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DigestType {
    Sha256 = 2,
    Sha384 = 4,
}

impl DigestType {
    pub fn from_number(n: u8) -> Result<Self> {
        Ok(match n {
            2 => Self::Sha256,
            4 => Self::Sha384,
            other => bail!("unsupported DS digest type {other}"),
        })
    }

    /// CLI / config parse: DNS number (`2`) or name (`sha256`).
    pub fn parse_cli(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Ok(n) = s.parse::<u8>() {
            return Self::from_number(n);
        }
        Ok(match s.to_ascii_uppercase().as_str() {
            "SHA256" | "SHA-256" => Self::Sha256,
            "SHA384" | "SHA-384" => Self::Sha384,
            other => bail!("unknown DS digest {other}"),
        })
    }
}

impl FromStr for DigestType {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_cli(s)
    }
}

/// SHA-256 only: BIND `cds-digest-types` default and this signer's historical CDS set.
pub fn default_cds_digests() -> Vec<DigestType> {
    vec![DigestType::Sha256]
}

/// Empty input selects [`default_cds_digests`]. Accepts comma/space lists.
pub fn parse_cds_digest_list(s: &str) -> Result<Vec<DigestType>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(default_cds_digests());
    }
    let mut out = Vec::new();
    for part in s.split(|c: char| c == ',' || c.is_whitespace()) {
        if part.is_empty() {
            continue;
        }
        let d = DigestType::parse_cli(part)?;
        if !out.contains(&d) {
            out.push(d);
        }
    }
    if out.is_empty() {
        bail!("CDS digest list is empty");
    }
    Ok(out)
}

pub fn cds_digests_or_default(digests: &[DigestType]) -> Vec<DigestType> {
    if digests.is_empty() {
        default_cds_digests()
    } else {
        digests.to_vec()
    }
}

pub struct DsRecord {
    pub name: String,
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl DsRecord {
    pub fn to_presentation(&self) -> String {
        self.to_presentation_with_ttl(3600)
    }

    pub fn to_presentation_with_ttl(&self, ttl: u32) -> String {
        format!(
            "{} {ttl} IN DS {} {} {} {}",
            self.name,
            self.key_tag,
            self.algorithm,
            self.digest_type,
            hex::encode_upper(&self.digest)
        )
    }

    pub fn to_cds_presentation(&self) -> String {
        self.to_cds_presentation_with_ttl(3600)
    }

    pub fn to_cds_presentation_with_ttl(&self, ttl: u32) -> String {
        format!(
            "{} {ttl} IN CDS {} {} {} {}",
            self.name,
            self.key_tag,
            self.algorithm,
            self.digest_type,
            hex::encode_upper(&self.digest)
        )
    }
}

pub fn compute_ds(key: &DnssecKey, digest: DigestType) -> Result<DsRecord> {
    compute_ds_from_dnskey_rdata(
        &key.name,
        key.key_tag,
        key.algorithm.number(),
        &key.dnskey_rdata(),
        digest,
    )
}

/// DS/CDS digest over `owner_wire ‖ DNSKEY RDATA` (RFC 4034 §5.1.4).
pub fn compute_ds_from_dnskey_rdata(
    owner: &str,
    key_tag: u16,
    algorithm: u8,
    dnskey_rdata: &[u8],
    digest: DigestType,
) -> Result<DsRecord> {
    let owner_wire = to_wire_name(owner)?;
    let mut msg = Vec::with_capacity(owner_wire.len() + dnskey_rdata.len());
    msg.extend_from_slice(&owner_wire);
    msg.extend_from_slice(dnskey_rdata);

    let dig = match digest {
        DigestType::Sha256 => digest::digest(&SHA256, &msg).as_ref().to_vec(),
        DigestType::Sha384 => digest::digest(&SHA384, &msg).as_ref().to_vec(),
    };

    Ok(DsRecord {
        name: owner.to_string(),
        key_tag,
        algorithm,
        digest_type: digest as u8,
        digest: dig,
    })
}

/// CDS RDATA (`key_tag algorithm digest_type digest`) for a DNSKEY RDATA blob.
pub fn cds_rdata_from_dnskey(
    owner: &str,
    key_tag: u16,
    algorithm: u8,
    dnskey_rdata: &[u8],
    digest: DigestType,
) -> Result<Vec<u8>> {
    let ds = compute_ds_from_dnskey_rdata(owner, key_tag, algorithm, dnskey_rdata, digest)?;
    let mut rdata = Vec::with_capacity(4 + ds.digest.len());
    rdata.extend_from_slice(&ds.key_tag.to_be_bytes());
    rdata.push(ds.algorithm);
    rdata.push(ds.digest_type);
    rdata.extend_from_slice(&ds.digest);
    Ok(rdata)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_accepts_number_and_name() {
        assert_eq!(DigestType::parse_cli("2").unwrap(), DigestType::Sha256);
        assert_eq!(DigestType::parse_cli("sha256").unwrap(), DigestType::Sha256);
        assert_eq!(DigestType::parse_cli("4").unwrap(), DigestType::Sha384);
        assert!(DigestType::parse_cli("1").is_err());
    }

    #[test]
    fn parse_cds_digest_list_defaults_and_dedups() {
        assert_eq!(parse_cds_digest_list("").unwrap(), default_cds_digests());
        assert_eq!(
            parse_cds_digest_list("sha256,sha384").unwrap(),
            vec![DigestType::Sha256, DigestType::Sha384]
        );
        assert_eq!(
            parse_cds_digest_list("4 2 4").unwrap(),
            vec![DigestType::Sha384, DigestType::Sha256]
        );
        assert!(parse_cds_digest_list("1").is_err());
    }
}
