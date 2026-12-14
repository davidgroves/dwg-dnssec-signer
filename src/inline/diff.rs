//! Signed RR deltas produced by an incremental apply.

use crate::rr::types::RrType;

/// One RR add or delete in a signed (or unsigned) view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrChange {
    pub owner: String,
    pub rtype: RrType,
    pub ttl: u32,
    pub rdata: Vec<u8>,
    pub add: bool,
}

/// Result of one incremental update: exact RR changes for IXFR/DDNS egress.
#[derive(Clone, Debug, Default)]
pub struct SignedDiff {
    pub from_serial: u32,
    pub to_serial: u32,
    pub changes: Vec<RrChange>,
}

impl SignedDiff {
    pub fn push_add(&mut self, owner: impl Into<String>, rtype: RrType, ttl: u32, rdata: Vec<u8>) {
        self.changes.push(RrChange {
            owner: owner.into(),
            rtype,
            ttl,
            rdata,
            add: true,
        });
    }

    pub fn push_delete(
        &mut self,
        owner: impl Into<String>,
        rtype: RrType,
        ttl: u32,
        rdata: Vec<u8>,
    ) {
        self.changes.push(RrChange {
            owner: owner.into(),
            rtype,
            ttl,
            rdata,
            add: false,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}
