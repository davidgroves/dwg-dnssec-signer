//! ZONEMD (RFC 8976, scheme 1 SIMPLE) streaming digest.
//!
//! The hasher is fed wire-format RRs in canonical (owner, type, rdata) order
//! by the merge step in the pipeline; it streams into a SHA-384/512 context
//! and never retains the preimage. Only the apex digest and its signatures
//! are excluded per RFC 8976 §3.3.1.

use crate::cli::ZonemdHash;
use crate::name::wire::to_wire_name;
use crate::rr::types::{self, RrType};
use aws_lc_rs::digest::{Context, SHA384, SHA512};

pub struct ZonemdHasher {
    apex: String,
    hash: ZonemdHash,
    ctx: Context,
    serial: u32,
    count: u64,
}

impl ZonemdHasher {
    pub fn new(hash: ZonemdHash, apex: &str) -> Self {
        let ctx = match hash {
            ZonemdHash::Sha384 => Context::new(&SHA384),
            ZonemdHash::Sha512 => Context::new(&SHA512),
        };
        Self {
            apex: apex.to_owned(),
            hash,
            ctx,
            serial: 0,
            count: 0,
        }
    }

    pub fn set_serial(&mut self, serial: u32) {
        self.serial = serial;
    }

    pub fn serial(&self) -> u32 {
        self.serial
    }

    pub fn algorithm_number(&self) -> u8 {
        match self.hash {
            ZonemdHash::Sha384 => 1,
            ZonemdHash::Sha512 => 2,
        }
    }

    /// Feed one RR in wire form. Callers must feed in canonical order.
    pub fn feed_rr(
        &mut self,
        owner: &str,
        ttl: u32,
        rtype: RrType,
        rdata: &[u8],
    ) -> anyhow::Result<()> {
        if owner.eq_ignore_ascii_case(&self.apex)
            && (rtype == types::T_ZONEMD
                || (rtype == types::T_RRSIG && rdata.starts_with(&types::T_ZONEMD.to_be_bytes())))
        {
            return Ok(());
        }
        let owner_wire = to_wire_name(owner)?;
        let rdlen = u16::try_from(rdata.len())?;
        self.ctx.update(&owner_wire);
        self.ctx.update(&rtype.to_be_bytes());
        self.ctx.update(&1u16.to_be_bytes()); // class IN
        self.ctx.update(&ttl.to_be_bytes());
        self.ctx.update(&rdlen.to_be_bytes());
        self.ctx.update(rdata);
        self.count += 1;
        Ok(())
    }

    pub fn fed_count(&self) -> u64 {
        self.count
    }

    /// Consume and return (serial, scheme, hash_alg, digest_bytes).
    pub fn finish(self) -> (u32, u8, u8, Vec<u8>) {
        let alg = self.algorithm_number();
        let serial = self.serial;
        let digest = self.ctx.finish();
        (serial, 1u8, alg, digest.as_ref().to_vec())
    }

    /// Build the ZONEMD rdata for a computed digest.
    pub fn rdata(serial: u32, hash: ZonemdHash, digest: &[u8]) -> Vec<u8> {
        let alg = match hash {
            ZonemdHash::Sha384 => 1u8,
            ZonemdHash::Sha512 => 2u8,
        };
        let mut out = Vec::with_capacity(6 + digest.len());
        out.extend_from_slice(&serial.to_be_bytes());
        out.push(1u8); // SIMPLE
        out.push(alg);
        out.extend_from_slice(digest);
        out
    }

    pub fn presentation(
        owner: &str,
        ttl: u32,
        serial: u32,
        hash: ZonemdHash,
        digest: &[u8],
    ) -> String {
        let alg = match hash {
            ZonemdHash::Sha384 => 1u8,
            ZonemdHash::Sha512 => 2u8,
        };
        format!(
            "{} {ttl} IN ZONEMD {serial} 1 {alg} {}",
            owner,
            hex::encode(digest)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_zonemd_and_its_rrsig() -> anyhow::Result<()> {
        let mut h = ZonemdHasher::new(ZonemdHash::Sha384, "example.com.");
        h.set_serial(42);
        h.feed_rr("example.com.", 3600, types::T_ZONEMD, &[0u8; 10])?;
        // RRSIG covering ZONEMD (type 63)
        let mut sig = Vec::new();
        sig.extend_from_slice(&types::T_ZONEMD.to_be_bytes());
        sig.extend_from_slice(&[0u8; 30]);
        h.feed_rr("example.com.", 3600, types::T_RRSIG, &sig)?;
        assert_eq!(h.fed_count(), 0);
        h.feed_rr("example.com.", 3600, types::T_A, &[192, 0, 2, 1])?;
        h.feed_rr("sub.example.com.", 3600, types::T_RRSIG, &sig)?;
        h.feed_rr("sub.example.com.", 3600, types::T_ZONEMD, &[0u8; 10])?;
        assert_eq!(h.fed_count(), 3);
        let (serial, scheme, alg, d) = h.finish();
        assert_eq!((serial, scheme, alg), (42, 1, 1));
        assert_eq!(d.len(), 48);
        Ok(())
    }
}
