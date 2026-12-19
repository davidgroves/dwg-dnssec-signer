//! Load an unsigned zonefile into an [`InlineZone`] and build denial chains.

use crate::inline::keys::{sync_apex_dnssec, ApexDnssecPolicy};
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::state::{InlineZone, OwnerData};
use crate::inline::store::commit_redb_batch;
use crate::rr::types;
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
    bootstrap_from_zonefile_with(zone, path, now, dnskey_ttl, &[])
}

/// Like [`bootstrap_from_zonefile`] with signer-owned apex TXT rules.
pub fn bootstrap_from_zonefile_with(
    zone: &mut InlineZone,
    path: &Path,
    now: i64,
    dnskey_ttl: u32,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
) -> Result<()> {
    bootstrap_from_zonefile_full(zone, path, now, dnskey_ttl, apex_txt, false)
}

/// Bootstrap with apex TXT and optional `_backend-version` TXT.
pub fn bootstrap_from_zonefile_full(
    zone: &mut InlineZone,
    path: &Path,
    now: i64,
    dnskey_ttl: u32,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
) -> Result<()> {
    let result =
        bootstrap_from_zonefile_inner(zone, path, now, dnskey_ttl, apex_txt, backend_version_rr);
    if result.is_err() {
        zone.abort_write();
        let _ = zone.begin_write().and_then(|_| {
            zone.store.clear_all()?;
            zone.commit_write()
        });
    }
    result
}

fn bootstrap_from_zonefile_inner(
    zone: &mut InlineZone,
    path: &Path,
    now: i64,
    dnskey_ttl: u32,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
) -> Result<()> {
    zone.begin_write()?;
    zone.store.clear_all()?;

    let apex = zone.cfg.apex.clone();
    let reader = ZoneReader::new(ZoneReaderConfig {
        apex: apex.clone(),
        chunk_size: 1 << 20,
        threads: 1,
    });
    let mut inserted = 0usize;
    reader
        .parse_into(path, &mut |rec| {
            if rec.strip
                || types::is_dnssec_meta(rec.rtype)
                || rec.rtype == crate::rr::types::T_ZONEMD
            {
                return Ok(());
            }
            let owner = InlineZone::normalize_owner(&rec.owner);
            let key = zone.owner_key(&owner)?;
            let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
                owner: owner.clone(),
                records: Vec::new(),
            });
            entry.upsert_rr(rec.rtype, rec.ttl, rec.rdata);
            zone.store.insert_data(key, entry)?;
            commit_redb_batch(zone.store.as_mut(), &mut inserted)?;
            Ok(())
        })
        .with_context(|| format!("parsing {}", path.display()))?;

    let _ = sync_apex_dnssec(
        zone,
        now,
        &ApexDnssecPolicy {
            dnskey_ttl,
            ..ApexDnssecPolicy::default()
        },
    )?;

    let apex_key = zone.apex_key()?;
    let Some(mut apex_data) = zone.store.get_data(&apex_key)? else {
        bail!("zonefile has no apex records for {}", zone.cfg.apex);
    };
    let serial = read_soa_serial(&apex_data).context("reading apex SOA serial")?;
    crate::inline::apex_txt::inject_into_owner_data(&mut apex_data, apex_txt, serial)?;
    zone.store.insert_data(apex_key, apex_data)?;
    if backend_version_rr {
        crate::inline::backend_version::inject_into_zone(zone, serial)?;
    }
    zone.set_soa_serial(serial)?;
    zone.set_unsigned_soa_serial(serial)?;

    // Flush bulk inserts so denial rebuild can stream redb instead of merging
    // a full staging overlay into RAM.
    zone.store.commit_write()?;
    zone.store.begin_write()?;

    match zone.cfg.denial {
        crate::inline::state::DenialMode::Nsec => {
            let _ = nsec_incr::nsec_rebuild_all(zone)?;
        }
        crate::inline::state::DenialMode::Nsec3 | crate::inline::state::DenialMode::Nsec3OptOut => {
            ensure_nsec3param(zone)?;
            let _ = nsec3_incr::nsec3_rebuild_all(zone)?;
        }
    }
    zone.commit_write()?;
    if !apex_txt.is_empty() {
        crate::inline::apex_txt::note_inject(zone.cfg.apex.as_str(), serial);
    }
    if backend_version_rr {
        crate::inline::backend_version::note_inject(zone.cfg.apex.as_str(), serial);
    }
    Ok(())
}

pub(crate) fn ensure_nsec3param(zone: &mut InlineZone) -> Result<()> {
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

pub(crate) fn remove_nsec3param(zone: &mut InlineZone) -> Result<()> {
    let apex_key = zone.apex_key()?;
    let Some(mut entry) = zone.store.get_data(&apex_key)? else {
        return Ok(());
    };
    let before = entry.records.len();
    entry.records.retain(|r| r.rtype != types::T_NSEC3PARAM);
    if entry.records.len() != before {
        zone.store.insert_data(apex_key, entry)?;
    }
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
        crate::inline::state::DenialMode::Nsec3 | crate::inline::state::DenialMode::Nsec3OptOut => {
            ensure_nsec3param(zone)?;
            let _ = nsec3_incr::nsec3_rebuild_all(zone)?;
        }
    }
    zone.commit_write()?;
    Ok(())
}
