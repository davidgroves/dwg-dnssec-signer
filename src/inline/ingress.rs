//! Replace or patch unsigned zone content from upstream XFR and resign.

use crate::inline::apply::{apply_rr_delta_with, bump_soa_serial, ApplyOpts};
use crate::inline::bootstrap::read_soa_serial;
use crate::inline::client::{self, IxfrResult};
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::state::{DenialMode, InlineZone, OwnerData};
use crate::inline::tsig::TsigKey;
use crate::inline::view::{soa_rr, WireRr};
use crate::rr::types;
use crate::zone::scan::apex_dnssec_records;
use anyhow::{bail, ensure, Context, Result};
use std::net::ToSocketAddrs;

/// Result of an upstream refresh for journal / publish routing.
#[derive(Debug)]
pub enum RefreshOutcome {
    /// Remote SOA matches (or IXFR said up-to-date).
    Unchanged,
    /// Upstream IXFR applied; signed diff is safe to append to the outbound journal.
    Incremental(SignedDiff),
    /// Full AXFR reload; outbound IXFR history must be cleared.
    Replaced,
}

impl RefreshOutcome {
    pub fn changed(&self) -> bool {
        !matches!(self, Self::Unchanged)
    }
}

/// One upstream candidate for multi-primary refresh.
pub struct UpstreamTry<'a> {
    pub addr: &'a str,
    pub tsig: Option<&'a TsigKey>,
}

/// Try each upstream in order until one succeeds.
pub fn refresh_from_upstreams(
    zone: &mut InlineZone,
    upstreams: &[UpstreamTry<'_>],
    now: i64,
    force: bool,
    force_axfr: bool,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
) -> Result<RefreshOutcome> {
    ensure!(!upstreams.is_empty(), "no upstreams configured");
    let mut last_err: Option<anyhow::Error> = None;
    for (i, u) in upstreams.iter().enumerate() {
        match refresh_from_upstream(zone, u.addr, now, force, force_axfr, u.tsig, apex_txt) {
            Ok(o) => return Ok(o),
            Err(e) => {
                crate::inline::observe::emit_lifecycle(
                    "zone.xfr_in",
                    &[
                        ("zone", serde_json::json!(zone.cfg.apex.as_str())),
                        ("peer", serde_json::json!(u.addr)),
                        ("warning", serde_json::json!("upstream_try_failed")),
                        ("error.message", serde_json::json!(format!("{e:#}"))),
                        ("try", serde_json::json!(i)),
                    ],
                );
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all upstreams failed")))
}

/// Pull IXFR (then AXFR fallback) from `upstream` if remote SOA differs.
///
/// When `force_axfr` is set, skip IXFR and always pull a full AXFR.
pub fn refresh_from_upstream(
    zone: &mut InlineZone,
    upstream: impl ToSocketAddrs,
    now: i64,
    force: bool,
    force_axfr: bool,
    tsig: Option<&TsigKey>,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
) -> Result<RefreshOutcome> {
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
        load_axfr_into_zone(zone, &rrs, now, apex_txt)?;
        return Ok(RefreshOutcome::Replaced);
    }
    if force_axfr {
        crate::inline::observe::emit_lifecycle(
            "zone.xfr_in",
            &[
                ("zone", serde_json::json!(apex.as_str())),
                ("type", serde_json::json!("axfr")),
                ("peer", serde_json::json!(addr.to_string())),
                ("reason", serde_json::json!("force_axfr")),
            ],
        );
        let rrs = client::axfr_pull(addr, &apex, tsig)?;
        load_axfr_into_zone(zone, &rrs, now, apex_txt)?;
        return Ok(RefreshOutcome::Replaced);
    }
    if !force && remote_serial == local_serial {
        return Ok(RefreshOutcome::Unchanged);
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
        Ok(IxfrResult::UpToDate) => Ok(RefreshOutcome::Unchanged),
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
            let diff = apply_upstream_ixfr(zone, &deltas, remote_serial, apex_txt)?;
            Ok(RefreshOutcome::Incremental(diff))
        }
        Ok(IxfrResult::Diffs(_)) => {
            let rrs = client::axfr_pull(addr, &apex, tsig)?;
            load_axfr_into_zone(zone, &rrs, now, apex_txt)?;
            Ok(RefreshOutcome::Replaced)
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
            load_axfr_into_zone(zone, &rrs, now, apex_txt)?;
            Ok(RefreshOutcome::Replaced)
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
            load_axfr_into_zone(zone, &rrs, now, apex_txt)?;
            Ok(RefreshOutcome::Replaced)
        }
    }
}

/// Apply upstream IXFR deltas, set SOA to `remote_serial`, and return one signed
/// diff from the previous local serial → `remote_serial` for the outbound journal.
pub fn apply_upstream_ixfr(
    zone: &mut InlineZone,
    deltas: &[crate::inline::apply::UnsignedDelta],
    remote_serial: u32,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
) -> Result<SignedDiff> {
    let from = zone.soa_serial();
    let mut diff = apply_rr_delta_with(
        zone,
        deltas,
        ApplyOpts {
            // Defer SOA bump so the published tip matches upstream's serial.
            bump_serial: false,
            max_batch: None,
        },
    )?;
    zone.begin_write()?;
    match bump_soa_serial(zone, &mut diff, remote_serial)
        .and_then(|_| {
            zone.set_unsigned_soa_serial(remote_serial)?;
            crate::inline::apex_txt::sync_apex_txt(zone, &mut diff, apex_txt, remote_serial)?;
            crate::inline::sign_queue::flush_signatures(zone, &mut diff)?;
            zone.set_soa_serial(remote_serial)?;
            Ok(())
        })
    {
        Ok(()) => zone.commit_write()?,
        Err(e) => {
            zone.abort_write();
            return Err(e);
        }
    }
    diff.from_serial = from;
    diff.to_serial = remote_serial;
    Ok(diff)
}

pub fn load_axfr_into_zone(
    zone: &mut InlineZone,
    rrs: &[WireRr],
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
) -> Result<()> {
    zone.begin_write()?;
    zone.store.clear_all()?;

    for rr in rrs {
        if types::is_dnssec_meta(rr.rtype) || rr.rtype == types::T_ZONEMD {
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
    entry.records.retain(|r| {
        !matches!(
            r.rtype,
            types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY | types::T_ZONEMD
        )
    });
    for (rtype, ttl, rdata) in apex_dnssec_records(
        &zone.cfg.apex,
        &zone.keys,
        now,
        crate::zone::scan::CdsMode::None,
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
    let serial = read_soa_serial(&entry)?;
    crate::inline::apex_txt::inject_into_owner_data(&mut entry, apex_txt, serial)?;
    zone.store.insert_data(apex_key.clone(), entry)?;

    zone.set_soa_serial(serial)?;
    zone.set_unsigned_soa_serial(serial)?;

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
    if !apex_txt.is_empty() {
        crate::inline::apex_txt::note_inject(zone.cfg.apex.as_str(), serial);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::apply::UnsignedDelta;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::state::InlineConfig;
    use crate::rr::types::T_A;
    use std::fs;
    use tempfile::TempDir;

    fn zone_with_example() -> (TempDir, InlineZone) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let zonefile = dir.path().join("example.com.zone");
        fs::write(
            &zonefile,
            "example.com. 3600 IN SOA ns.example.com. a.example.com. 1 7200 3600 1209600 3600\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n\
             www.example.com. 300 IN A 192.0.2.80\n",
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec3,
            nsec3: Some(crate::denial::nsec3::Nsec3Params {
                hash_alg: 1,
                flags: 1,
                iterations: 0,
                salt: Vec::new(),
                apex: "example.com.".into(),
            }),
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 14 * 86400) as u32,
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        bootstrap_from_zonefile(&mut zone, &zonefile, now, 3600).unwrap();
        (dir, zone)
    }

    #[test]
    fn upstream_ixfr_diff_spans_local_to_remote_serial() {
        let (_dir, mut zone) = zone_with_example();
        assert_eq!(zone.soa_serial(), 1);
        let diff = apply_upstream_ixfr(
            &mut zone,
            &[UnsignedDelta::add(
                "lab.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 1],
            )],
            5,
            &[],
        )
        .unwrap();
        assert_eq!(diff.from_serial, 1);
        assert_eq!(diff.to_serial, 5);
        assert_eq!(zone.soa_serial(), 5);
        assert!(!diff.changes.is_empty());
        assert!(diff.changes.iter().any(|c| c.owner == "lab.example.com." && c.add));
        assert!(diff
            .changes
            .iter()
            .any(|c| c.rtype == types::T_SOA && c.add));
    }

    #[test]
    fn ixfr_updates_owned_apex_txt_serial() {
        let (_dir, mut zone) = zone_with_example();
        let rules = vec![crate::apex_txt::ApexTxtRule::new(
            "^#Unsigned_Serial:",
            "#Unsigned_Serial: {serial}",
            None,
        )
        .unwrap()];
        let diff = apply_upstream_ixfr(
            &mut zone,
            &[UnsignedDelta::add(
                "lab.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 1],
            )],
            5,
            &rules,
        )
        .unwrap();
        let apex = zone.store.get_data(&zone.apex_key().unwrap()).unwrap().unwrap();
        let texts: Vec<_> = apex
            .rrset(types::T_TXT)
            .iter()
            .map(|r| crate::apex_txt::decode_txt(&r.rdata).unwrap())
            .collect();
        assert!(texts.iter().any(|t| t == "#Unsigned_Serial: 5"));
        assert!(diff.changes.iter().any(|c| {
            c.rtype == types::T_TXT
                && c.add
                && crate::apex_txt::decode_txt(&c.rdata).ok().as_deref()
                    == Some("#Unsigned_Serial: 5")
        }));
        let sigs = zone
            .store
            .get_rrsigs(&zone.apex_key().unwrap(), types::T_TXT)
            .unwrap();
        assert!(sigs.map(|s| !s.is_empty()).unwrap_or(false));
        assert_eq!(zone.unsigned_soa_serial(), 5);

        // Local resign-style SOA bump must not change unsigned serial.
        zone.begin_write().unwrap();
        zone.set_soa_serial(50).unwrap();
        zone.commit_write().unwrap();
        assert_eq!(zone.soa_serial(), 50);
        assert_eq!(zone.unsigned_soa_serial(), 5);
    }
}
