//! Replace or patch unsigned zone content from upstream XFR and resign.

use crate::inline::apply::apply_rr_delta_ingress;
use crate::inline::bootstrap::read_soa_serial;
use crate::inline::client::{self, IxfrResult};
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::state::{DenialMode, InlineZone, OwnerData};
use crate::inline::tsig::TsigKey;
use crate::inline::view::{soa_rr, WireRr};
use crate::rr::types;
use crate::zone::scan::apex_dnssec_records;
use anyhow::{bail, ensure, Context, Result};
use std::net::ToSocketAddrs;

/// Pull IXFR (then AXFR fallback) from `upstream` if remote SOA differs.
pub fn refresh_from_upstream(
    zone: &mut InlineZone,
    upstream: impl ToSocketAddrs,
    now: i64,
    force: bool,
    tsig: Option<&TsigKey>,
) -> Result<bool> {
    let apex = zone.cfg.apex.clone();
    let addrs: Vec<_> = upstream
        .to_socket_addrs()
        .context("resolve upstream")?
        .collect();
    ensure!(!addrs.is_empty(), "upstream resolved to no addresses");
    let addr = addrs[0];
    let empty = zone.store.backend_is_empty()?;
    let local_serial = zone.soa_serial();
    let (remote_serial, _) = client::query_soa_serial(addr, &apex, tsig)?;
    if empty || local_serial == 0 {
        crate::inline::observe::emit_lifecycle(
            "zone.xfr_in",
            &[
                ("zone", serde_json::json!(apex.as_str())),
                ("type", serde_json::json!("axfr")),
                ("peer", serde_json::json!(addr.to_string())),
                ("reason", serde_json::json!("empty")),
            ],
        );
        let rrs = client::axfr_pull(addr, &apex, tsig)?;
        load_axfr_into_zone(zone, &rrs, now)?;
        return Ok(true);
    }
    if !force && remote_serial == local_serial {
        return Ok(false);
    }
    if !force && remote_serial < local_serial {
        crate::inline::observe::emit_lifecycle(
            "zone.xfr_in",
            &[
                ("zone", serde_json::json!(apex.as_str())),
                ("peer", serde_json::json!(addr.to_string())),
                ("serial_local", serde_json::json!(local_serial)),
                ("serial_remote", serde_json::json!(remote_serial)),
                ("warning", serde_json::json!("upstream_behind")),
            ],
        );
    }

    let local_soa = soa_rr(zone)?;
    match client::ixfr_pull(addr, &apex, local_serial, &local_soa.rdata, tsig) {
        Ok(IxfrResult::UpToDate) => Ok(false),
        Ok(IxfrResult::Diffs(deltas)) if !deltas.is_empty() => {
            crate::inline::observe::emit_lifecycle(
                "zone.xfr_in",
                &[
                    ("zone", serde_json::json!(apex.as_str())),
                    ("type", serde_json::json!("ixfr")),
                    ("peer", serde_json::json!(addr.to_string())),
                    ("deltas", serde_json::json!(deltas.len())),
                    ("serial_to", serde_json::json!(remote_serial)),
                ],
            );
            let _ = apply_rr_delta_ingress(zone, &deltas)?;
            force_soa_serial(zone, remote_serial)?;
            let apex = zone.cfg.apex.clone();
            let mut fix = crate::inline::diff::SignedDiff {
                from_serial: remote_serial,
                to_serial: remote_serial,
                changes: Vec::new(),
            };
            zone.begin_write()?;
            nsec_incr::resign_owner_data(zone, &mut fix, &apex)?;
            zone.commit_write()?;
            Ok(true)
        }
        Ok(IxfrResult::Diffs(_)) => {
            let rrs = client::axfr_pull(addr, &apex, tsig)?;
            load_axfr_into_zone(zone, &rrs, now)?;
            Ok(true)
        }
        Ok(IxfrResult::Axfr(rrs)) => {
            crate::inline::observe::emit_lifecycle(
                "zone.xfr_in",
                &[
                    ("zone", serde_json::json!(apex.as_str())),
                    ("type", serde_json::json!("axfr")),
                    ("peer", serde_json::json!(addr.to_string())),
                    ("reason", serde_json::json!("upstream_axfr")),
                ],
            );
            load_axfr_into_zone(zone, &rrs, now)?;
            Ok(true)
        }
        Err(e) => {
            crate::inline::observe::emit_lifecycle(
                "zone.xfr_in",
                &[
                    ("zone", serde_json::json!(apex.as_str())),
                    ("type", serde_json::json!("axfr")),
                    ("peer", serde_json::json!(addr.to_string())),
                    ("reason", serde_json::json!("ixfr_fallback")),
                    ("error.message", serde_json::json!(format!("{e:#}"))),
                ],
            );
            let rrs = client::axfr_pull(addr, &apex, tsig)?;
            load_axfr_into_zone(zone, &rrs, now)?;
            Ok(true)
        }
    }
}

fn force_soa_serial(zone: &mut InlineZone, serial: u32) -> Result<()> {
    zone.begin_write()?;
    let apex_key = zone.apex_key()?;
    let mut data = zone.store.get_data(&apex_key)?.context("apex")?;
    let soa = data
        .records
        .iter_mut()
        .find(|r| r.rtype == types::T_SOA)
        .context("SOA")?;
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
    ensure!(i + 4 <= soa.rdata.len(), "short SOA");
    soa.rdata[i..i + 4].copy_from_slice(&serial.to_be_bytes());
    zone.store.insert_data(apex_key, data)?;
    zone.set_soa_serial(serial)?;
    zone.commit_write()?;
    Ok(())
}

pub fn load_axfr_into_zone(zone: &mut InlineZone, rrs: &[WireRr], now: i64) -> Result<()> {
    zone.begin_write()?;
    zone.store.clear_all()?;

    for rr in rrs {
        if types::is_dnssec_meta(rr.rtype) {
            continue;
        }
        let owner = InlineZone::normalize_owner(&rr.owner);
        let key = zone.owner_key(&owner)?;
        let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
            owner: owner.clone(),
            records: Vec::new(),
        });
        entry.upsert_rr(rr.rtype, rr.ttl, rr.rdata.clone());
        zone.store.insert_data(key, entry)?;
    }

    let apex_key = zone.apex_key()?;
    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .context("AXFR missing apex")?;
    entry
        .records
        .retain(|r| !matches!(r.rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY));
    for (rtype, ttl, rdata) in apex_dnssec_records(
        &zone.cfg.apex,
        &zone.keys,
        now,
        false,
        false,
        3600,
        3600,
    )? {
        entry.upsert_rr(rtype, ttl, rdata);
    }

    if zone.cfg.denial == DenialMode::Nsec3 {
        let p = zone
            .cfg
            .nsec3
            .as_ref()
            .context("NSEC3 params")?
            .clone();
        entry.records.retain(|r| r.rtype != types::T_NSEC3PARAM);
        entry.upsert_rr(types::T_NSEC3PARAM, zone.cfg.nsec_ttl, p.nsec3param_rdata());
    }
    zone.store.insert_data(apex_key.clone(), entry)?;

    let apex_data = zone.store.get_data(&apex_key)?.unwrap();
    zone.set_soa_serial(read_soa_serial(&apex_data)?)?;

    match zone.cfg.denial {
        DenialMode::Nsec => {
            let _ = nsec_incr::nsec_rebuild_all(zone)?;
        }
        DenialMode::Nsec3 => {
            let _ = nsec3_incr::nsec3_rebuild_all(zone)?;
        }
    }
    if zone.store.data_is_empty()? {
        bail!("AXFR produced empty zone");
    }
    zone.commit_write()?;
    Ok(())
}
