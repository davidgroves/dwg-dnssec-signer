//! Materialize the signed zone view for AXFR / dumps.

use crate::denial::nsec::NsecRecord;
use crate::denial::nsec3::Nsec3Record;
use crate::inline::state::{DenialMode, InlineZone};
use crate::rr::types;
use anyhow::{Context, Result};

#[derive(Clone, Debug)]
pub struct WireRr {
    pub owner: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// All signed RRs in a stable order suitable for AXFR (SOA first/last added by caller).
pub fn signed_rrs(zone: &InlineZone) -> Result<Vec<WireRr>> {
    let mut out = Vec::new();

    for (_key, data) in zone.store.iter_data()? {
        for r in &data.records {
            out.push(WireRr {
                owner: data.owner.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: r.rdata.clone(),
            });
        }
    }

    match zone.cfg.denial {
        DenialMode::Nsec => {
            for (key, node) in zone.store.iter_nsecs()? {
                let owner = zone
                    .store
                    .get_data(&key)?
                    .map(|d| d.owner)
                    .context("NSEC owner missing")?;
                let rec = NsecRecord {
                    owner: owner.clone(),
                    next: node.next.clone(),
                    bitmap: node.bitmap.clone(),
                };
                out.push(WireRr {
                    owner,
                    rtype: types::T_NSEC,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire()?,
                });
            }
        }
        DenialMode::Nsec3 => {
            let p = zone.cfg.nsec3.as_ref().context("NSEC3 params")?;
            for (_hash, node) in zone.store.iter_nsec3s()? {
                let rec = Nsec3Record {
                    owner: node.owner.clone(),
                    params: p.clone(),
                    next_hash: node.next_hash,
                    bitmap: node.bitmap.clone(),
                };
                out.push(WireRr {
                    owner: node.owner.clone(),
                    rtype: types::T_NSEC3,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire(),
                });
            }
        }
    }

    for (_k, sigs) in zone.store.iter_rrsigs()? {
        for s in sigs {
            out.push(WireRr {
                owner: s.owner.clone(),
                rtype: types::T_RRSIG,
                ttl: s.ttl,
                rdata: s.rdata.clone(),
            });
        }
    }

    out.sort_by(|a, b| {
        a.owner
            .cmp(&b.owner)
            .then(a.rtype.cmp(&b.rtype))
            .then(a.rdata.cmp(&b.rdata))
    });
    Ok(out)
}

pub fn soa_rr(zone: &InlineZone) -> Result<WireRr> {
    let apex_key = zone.apex_key()?;
    let data = zone.store.get_data(&apex_key)?.context("apex missing")?;
    let soa = data
        .records
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .context("apex SOA missing")?;
    Ok(WireRr {
        owner: data.owner.clone(),
        rtype: types::T_SOA,
        ttl: soa.ttl,
        rdata: soa.rdata.clone(),
    })
}
