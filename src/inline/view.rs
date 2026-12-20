//! Materialize the signed zone view for AXFR / dumps.

use crate::denial::nsec::NsecRecord;
use crate::denial::nsec3::{Nsec3Params, Nsec3Record};
use crate::inline::state::{DenialMode, InlineZone};
use crate::inline::store::{RedbSnap, RedbStore, SharedRedb, ZoneStore};
use crate::name::SortKey;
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
    signed_rrs_from_store(
        zone.store.as_ref(),
        zone.cfg.denial,
        zone.cfg.nsec3.as_ref(),
    )
}

/// Materialize signed RRs from an arbitrary store (published snapshot or working zone).
pub fn signed_rrs_from_store(
    store: &dyn ZoneStore,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
) -> Result<Vec<WireRr>> {
    let mut out = Vec::new();
    for_each_signed_rr(store, denial, nsec3, &mut |rr| {
        out.push(rr);
        Ok(true)
    })?;
    Ok(out)
}

/// Stream signed RRs without collecting the full zone (preferred under a memory cap).
pub fn for_each_signed_rr(
    store: &dyn ZoneStore,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    f: &mut dyn FnMut(WireRr) -> Result<bool>,
) -> Result<()> {
    store.for_each_data(&mut |_key, data| {
        for r in &data.records {
            let cont = f(WireRr {
                owner: data.owner.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: r.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;

    match denial {
        DenialMode::Nsec => {
            store.for_each_nsec(&mut |key, node| {
                let owner = store
                    .get_data(key)?
                    .map(|d| d.owner)
                    .context("NSEC owner missing")?;
                let rec = NsecRecord {
                    owner: owner.clone(),
                    next: node.next.clone(),
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner,
                    rtype: types::T_NSEC,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire()?,
                })
            })?;
        }
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            let p = nsec3.context("NSEC3 params")?;
            store.for_each_nsec3(&mut |_hash, node| {
                let rec = Nsec3Record {
                    owner: node.owner.clone(),
                    params: p.clone(),
                    next_hash: node.next_hash,
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner: node.owner.clone(),
                    rtype: types::T_NSEC3,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire(),
                })
            })?;
        }
    }

    store.for_each_rrsig(&mut |_k, sigs| {
        for s in sigs {
            let cont = f(WireRr {
                owner: s.owner.clone(),
                rtype: types::T_RRSIG,
                ttl: s.ttl,
                rdata: s.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    Ok(())
}

/// Stream signed RRs from redb published tables.
pub fn for_each_published_signed_rr(
    redb: &RedbStore,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    f: &mut dyn FnMut(WireRr) -> Result<bool>,
) -> Result<()> {
    for_each_published_signed_rr_shared(&redb.share(), denial, nsec3, f)
}

/// Like [`for_each_published_signed_rr`] but with a shareable DB handle.
pub fn for_each_published_signed_rr_shared(
    redb: &SharedRedb,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    f: &mut dyn FnMut(WireRr) -> Result<bool>,
) -> Result<()> {
    redb.for_each_published_data(&mut |_key, data| {
        for r in &data.records {
            let cont = f(WireRr {
                owner: data.owner.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: r.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;

    match denial {
        DenialMode::Nsec => {
            redb.for_each_published_nsec(&mut |key, node| {
                let owner = redb
                    .published_get_data(key)?
                    .map(|d| d.owner)
                    .context("published NSEC owner missing")?;
                let rec = NsecRecord {
                    owner: owner.clone(),
                    next: node.next.clone(),
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner,
                    rtype: types::T_NSEC,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire()?,
                })
            })?;
        }
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            let p = nsec3.context("NSEC3 params")?;
            redb.for_each_published_nsec3(&mut |_hash, node| {
                let rec = Nsec3Record {
                    owner: node.owner.clone(),
                    params: p.clone(),
                    next_hash: node.next_hash,
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner: node.owner.clone(),
                    rtype: types::T_NSEC3,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire(),
                })
            })?;
        }
    }

    redb.for_each_published_rrsig(&mut |_k, sigs| {
        for s in sigs {
            let cont = f(WireRr {
                owner: s.owner.clone(),
                rtype: types::T_RRSIG,
                ttl: s.ttl,
                rdata: s.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    Ok(())
}

/// Stream signed RRs from a captured published generation.
pub fn for_each_published_signed_rr_snap(
    snap: &RedbSnap,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    f: &mut dyn FnMut(WireRr) -> Result<bool>,
) -> Result<()> {
    snap.for_each_published_data(&mut |_key, data| {
        for r in &data.records {
            let cont = f(WireRr {
                owner: data.owner.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: r.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;

    match denial {
        DenialMode::Nsec => {
            snap.for_each_published_nsec(&mut |key, node| {
                let owner = snap
                    .published_get_data(key)?
                    .map(|d| d.owner)
                    .context("published NSEC owner missing")?;
                let rec = NsecRecord {
                    owner: owner.clone(),
                    next: node.next.clone(),
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner,
                    rtype: types::T_NSEC,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire()?,
                })
            })?;
        }
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            let p = nsec3.context("NSEC3 params")?;
            snap.for_each_published_nsec3(&mut |_hash, node| {
                let rec = Nsec3Record {
                    owner: node.owner.clone(),
                    params: p.clone(),
                    next_hash: node.next_hash,
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner: node.owner.clone(),
                    rtype: types::T_NSEC3,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire(),
                })
            })?;
        }
    }

    snap.for_each_published_rrsig(&mut |_k, sigs| {
        for s in sigs {
            let cont = f(WireRr {
                owner: s.owner.clone(),
                rtype: types::T_RRSIG,
                ttl: s.ttl,
                rdata: s.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    Ok(())
}

/// Stream signed RRs from redb working tables (stream-mode AXFR under a memory cap).
pub fn for_each_working_signed_rr_shared(
    redb: &SharedRedb,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    f: &mut dyn FnMut(WireRr) -> Result<bool>,
) -> Result<()> {
    redb.for_each_working_data(&mut |_key, data| {
        for r in &data.records {
            let cont = f(WireRr {
                owner: data.owner.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: r.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;

    match denial {
        DenialMode::Nsec => {
            redb.for_each_working_nsec(&mut |key, node| {
                let owner = redb
                    .working_get_data(key)?
                    .map(|d| d.owner)
                    .context("working NSEC owner missing")?;
                let rec = NsecRecord {
                    owner: owner.clone(),
                    next: node.next.clone(),
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner,
                    rtype: types::T_NSEC,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire()?,
                })
            })?;
        }
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            let p = nsec3.context("NSEC3 params")?;
            redb.for_each_working_nsec3(&mut |_hash, node| {
                let rec = Nsec3Record {
                    owner: node.owner.clone(),
                    params: p.clone(),
                    next_hash: node.next_hash,
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner: node.owner.clone(),
                    rtype: types::T_NSEC3,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire(),
                })
            })?;
        }
    }

    redb.for_each_working_rrsig(&mut |_k, sigs| {
        for s in sigs {
            let cont = f(WireRr {
                owner: s.owner.clone(),
                rtype: types::T_RRSIG,
                ttl: s.ttl,
                rdata: s.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    Ok(())
}

/// Stream signed RRs from a captured working generation.
pub fn for_each_working_signed_rr_snap(
    snap: &RedbSnap,
    denial: DenialMode,
    nsec3: Option<&Nsec3Params>,
    f: &mut dyn FnMut(WireRr) -> Result<bool>,
) -> Result<()> {
    snap.for_each_working_data(&mut |_key, data| {
        for r in &data.records {
            let cont = f(WireRr {
                owner: data.owner.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: r.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;

    match denial {
        DenialMode::Nsec => {
            snap.for_each_working_nsec(&mut |key, node| {
                let owner = snap
                    .working_get_data(key)?
                    .map(|d| d.owner)
                    .context("working NSEC owner missing")?;
                let rec = NsecRecord {
                    owner: owner.clone(),
                    next: node.next.clone(),
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner,
                    rtype: types::T_NSEC,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire()?,
                })
            })?;
        }
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            let p = nsec3.context("NSEC3 params")?;
            snap.for_each_working_nsec3(&mut |_hash, node| {
                let rec = Nsec3Record {
                    owner: node.owner.clone(),
                    params: p.clone(),
                    next_hash: node.next_hash,
                    bitmap: node.bitmap.clone(),
                };
                f(WireRr {
                    owner: node.owner.clone(),
                    rtype: types::T_NSEC3,
                    ttl: node.ttl,
                    rdata: rec.rdata_wire(),
                })
            })?;
        }
    }

    snap.for_each_working_rrsig(&mut |_k, sigs| {
        for s in sigs {
            let cont = f(WireRr {
                owner: s.owner.clone(),
                rtype: types::T_RRSIG,
                ttl: s.ttl,
                rdata: s.rdata.clone(),
            })?;
            if !cont {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    Ok(())
}

pub fn soa_rr(zone: &InlineZone) -> Result<WireRr> {
    let apex_key = zone.apex_key()?;
    soa_rr_from_store(zone.store.as_ref(), &apex_key)
}

pub fn soa_rr_from_store(store: &dyn ZoneStore, apex_key: &SortKey) -> Result<WireRr> {
    let data = store.get_data(apex_key)?.context("apex missing")?;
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

pub fn soa_rr_from_published(redb: &RedbStore, apex_key: &SortKey) -> Result<WireRr> {
    soa_rr_from_published_shared(&redb.share(), apex_key)
}

pub fn soa_rr_from_published_shared(redb: &SharedRedb, apex_key: &SortKey) -> Result<WireRr> {
    let data = redb
        .published_get_data(apex_key)?
        .context("published apex missing")?;
    let soa = data
        .records
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .context("published apex SOA missing")?;
    Ok(WireRr {
        owner: data.owner.clone(),
        rtype: types::T_SOA,
        ttl: soa.ttl,
        rdata: soa.rdata.clone(),
    })
}
