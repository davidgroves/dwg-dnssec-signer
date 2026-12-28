//! Load an unsigned zonefile into an [`InlineZone`] and build denial chains.

use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::state::{InlineZone, OwnerData};
use crate::rr::types;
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
    let mut opts = crate::inline::bulk::BulkSignOpts::new(now);
    opts.dnskey_ttl = dnskey_ttl;
    opts.apex_txt = apex_txt.to_vec();
    opts.backend_version = backend_version_rr;
    let serial = crate::inline::bulk::bulk_sign_unsigned_file(zone, path, &opts)
        .with_context(|| format!("bulk signing {}", path.display()))?;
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
    Ok(u32::from_be_bytes(
        soa.rdata[i..i + 4]
            .try_into()
            .expect("SOA serial is 4 bytes"),
    ))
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
