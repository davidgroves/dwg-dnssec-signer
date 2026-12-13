//! Load an unsigned zonefile into an [`InlineZone`] and build denial chains.

use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::state::{InlineZone, OwnerData};
use crate::rr::types;
use crate::zone::scan::apex_dnssec_records;
use crate::zonefile::{ZoneReader, ZoneReaderConfig};
use anyhow::{bail, Context, Result};
use std::path::Path;

/// Parse `path`, strip DNSSEC meta, inject published DNSKEYs, rebuild denial.
pub fn bootstrap_from_zonefile(
    zone: &mut InlineZone,
    path: &Path,
    now: i64,
    dnskey_ttl: u32,
) -> Result<()> {
    zone.begin_write()?;
    zone.store.clear_all()?;

    let apex = zone.cfg.apex.clone();
    let reader = ZoneReader::new(ZoneReaderConfig {
        apex: apex.clone(),
        chunk_size: 1 << 20,
        threads: 1,
    });
    let records = reader
        .parse_file(path)
        .with_context(|| format!("parsing {}", path.display()))?;

    for rec in records {
        if rec.strip || types::is_dnssec_meta(rec.rtype) {
            continue;
        }
        let owner = InlineZone::normalize_owner(&rec.owner);
        let key = zone.owner_key(&owner)?;
        let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
            owner: owner.clone(),
            records: Vec::new(),
        });
        entry.upsert_rr(rec.rtype, rec.ttl, rec.rdata);
        zone.store.insert_data(key, entry)?;
    }

    inject_apex_dnskeys(zone, now, dnskey_ttl)?;

    let apex_key = zone.apex_key()?;
    let Some(apex_data) = zone.store.get_data(&apex_key)? else {
        bail!("zonefile has no apex records for {}", zone.cfg.apex);
    };
    zone.set_soa_serial(read_soa_serial(&apex_data).context("reading apex SOA serial")?)?;

    match zone.cfg.denial {
        crate::inline::state::DenialMode::Nsec => {
            let _ = nsec_incr::nsec_rebuild_all(zone)?;
        }
        crate::inline::state::DenialMode::Nsec3 => {
            ensure_nsec3param(zone)?;
            let _ = nsec3_incr::nsec3_rebuild_all(zone)?;
        }
    }
    zone.commit_write()?;
    Ok(())
}

fn inject_apex_dnskeys(zone: &mut InlineZone, now: i64, dnskey_ttl: u32) -> Result<()> {
    let apex_key = zone.apex_key()?;
    let mut entry = zone.store.get_data(&apex_key)?.unwrap_or_else(|| OwnerData {
        owner: zone.cfg.apex.clone(),
        records: Vec::new(),
    });
    entry
        .records
        .retain(|r| !matches!(r.rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY));
    let extra = apex_dnssec_records(
        &zone.cfg.apex,
        &zone.keys,
        now,
        /*cds*/ false,
        /*cdnskey*/ false,
        dnskey_ttl,
        dnskey_ttl,
    )?;
    for (rtype, ttl, rdata) in extra {
        entry.upsert_rr(rtype, ttl, rdata);
    }
    zone.store.insert_data(apex_key, entry)?;
    Ok(())
}

fn ensure_nsec3param(zone: &mut InlineZone) -> Result<()> {
    let p = zone
        .cfg
        .nsec3
        .as_ref()
        .context("NSEC3 params required")?
        .clone();
    let apex_key = zone.apex_key()?;
    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .context("apex missing before NSEC3PARAM inject")?;
    entry.records.retain(|r| r.rtype != types::T_NSEC3PARAM);
    entry.upsert_rr(types::T_NSEC3PARAM, zone.cfg.nsec_ttl, p.nsec3param_rdata());
    zone.store.insert_data(apex_key, entry)?;
    Ok(())
}

pub fn read_soa_serial(data: &OwnerData) -> Result<u32> {
    let soa = data
        .records
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .context("no SOA at owner")?;
    let mut i = 0;
    for _ in 0..2 {
        while i < soa.rdata.len() {
            let len = soa.rdata[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            i += len;
        }
    }
    if i + 4 > soa.rdata.len() {
        bail!("truncated SOA");
    }
    Ok(u32::from_be_bytes(soa.rdata[i..i + 4].try_into().unwrap()))
}

/// Seed unsigned data from an already-built owner map (tests / adapters).
pub fn bootstrap_from_owners(zone: &mut InlineZone, owners: Vec<OwnerData>) -> Result<()> {
    zone.begin_write()?;
    zone.store.clear_all()?;
    for data in owners {
        let key = zone.owner_key(&data.owner)?;
        zone.store.insert_data(key, data)?;
    }
    let apex_key = zone.apex_key()?;
    let serial = zone
        .store
        .get_data(&apex_key)?
        .map(|d| read_soa_serial(&d))
        .transpose()?
        .unwrap_or(0);
    zone.set_soa_serial(serial)?;
    match zone.cfg.denial {
        crate::inline::state::DenialMode::Nsec => {
            let _ = nsec_incr::nsec_rebuild_all(zone)?;
        }
        crate::inline::state::DenialMode::Nsec3 => {
            ensure_nsec3param(zone)?;
            let _ = nsec3_incr::nsec3_rebuild_all(zone)?;
        }
    }
    zone.commit_write()?;
    Ok(())
}
