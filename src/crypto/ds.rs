//! DS / CDS computation.

use crate::crypto::keyfile::DnssecKey;
use crate::name::wire::to_wire_name;
use anyhow::Result;
use aws_lc_rs::digest::{self, SHA256, SHA384};

#[derive(Debug, Clone, Copy)]
pub enum DigestType {
    Sha256 = 2,
    Sha384 = 4,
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
        format!(
            "{} 3600 IN DS {} {} {} {}",
            self.name,
            self.key_tag,
            self.algorithm,
            self.digest_type,
            hex::encode_upper(&self.digest)
        )
    }

    pub fn to_cds_presentation(&self) -> String {
        format!(
            "{} 3600 IN CDS {} {} {} {}",
            self.name,
            self.key_tag,
            self.algorithm,
            self.digest_type,
            hex::encode_upper(&self.digest)
        )
    }
}

pub fn compute_ds(key: &DnssecKey, digest: DigestType) -> Result<DsRecord> {
    let owner_wire = to_wire_name(&key.name)?;
    let mut msg = Vec::new();
    // lowercase owner already in wire
    msg.extend_from_slice(&owner_wire);
    msg.extend_from_slice(&key.dnskey_rdata());

    let dig = match digest {
        DigestType::Sha256 => digest::digest(&SHA256, &msg).as_ref().to_vec(),
        DigestType::Sha384 => digest::digest(&SHA384, &msg).as_ref().to_vec(),
    };

    Ok(DsRecord {
        name: key.name.clone(),
        key_tag: key.key_tag,
        algorithm: key.algorithm.number(),
        digest_type: digest as u8,
        digest: dig,
    })
}
