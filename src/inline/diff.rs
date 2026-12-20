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

    /// Collapse add/delete pairs that cancel inside one serial.
    ///
    /// IXFR and DDNS apply every delete before any add. A record created and
    /// replaced in the same serial (apex SOA resign, then apex TXT rewrite)
    /// must not appear as a delete of an RR the secondary never held.
    pub fn coalesce(&mut self) {
        self.changes = coalesce_changes(&self.changes);
    }
}

/// Net RR changes for one serial, cancelling opposite pairs of the same RR.
pub fn coalesce_changes(changes: &[RrChange]) -> Vec<RrChange> {
    let mut out: Vec<RrChange> = Vec::with_capacity(changes.len());
    for ch in changes {
        if let Some(i) = out.iter().position(|e| same_rr(e, ch)) {
            if out[i].add != ch.add {
                out.remove(i);
            }
            continue;
        }
        out.push(ch.clone());
    }
    out
}

fn same_rr(a: &RrChange, b: &RrChange) -> bool {
    a.owner == b.owner && a.rtype == b.rtype && a.ttl == b.ttl && a.rdata == b.rdata
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rr::types::{T_A, T_RRSIG};

    fn add(owner: &str, rtype: u16, rdata: &[u8]) -> RrChange {
        RrChange {
            owner: owner.into(),
            rtype,
            ttl: 300,
            rdata: rdata.to_vec(),
            add: true,
        }
    }

    fn del(owner: &str, rtype: u16, rdata: &[u8]) -> RrChange {
        RrChange {
            owner: owner.into(),
            rtype,
            ttl: 300,
            rdata: rdata.to_vec(),
            add: false,
        }
    }

    #[test]
    fn coalesce_cancels_intermediate_rrsig_rewrite() {
        let changes = vec![
            del("example.com.", T_RRSIG, b"bulk-txt"),
            add("example.com.", T_RRSIG, b"serial1-txt"),
            del("example.com.", T_A, b"old"),
            del("example.com.", T_RRSIG, b"serial1-txt"),
            add("example.com.", T_RRSIG, b"serial2-txt"),
            add("www.example.com.", T_A, b"new"),
        ];
        let net = coalesce_changes(&changes);
        assert_eq!(
            net,
            vec![
                del("example.com.", T_RRSIG, b"bulk-txt"),
                del("example.com.", T_A, b"old"),
                add("example.com.", T_RRSIG, b"serial2-txt"),
                add("www.example.com.", T_A, b"new"),
            ]
        );
    }

    #[test]
    fn coalesce_keeps_net_delete_after_rewrite() {
        let changes = vec![
            del("example.com.", T_RRSIG, b"old"),
            add("example.com.", T_RRSIG, b"tmp"),
            del("example.com.", T_RRSIG, b"tmp"),
        ];
        assert_eq!(
            coalesce_changes(&changes),
            vec![del("example.com.", T_RRSIG, b"old")]
        );
    }
}
