//! Apply unsigned RR deltas and produce a signed diff.

use crate::inline::classify::under_dname_occlusion;
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::state::{DenialMode, InlineZone, OwnerData};
use crate::rr::types::{self, RrType};
use anyhow::{bail, Context, Result};

/// One unsigned RR change (ingress IXFR/DDNS unit).
#[derive(Clone, Debug)]
pub struct UnsignedDelta {
    pub owner: String,
    pub rtype: RrType,
    pub ttl: u32,
    pub rdata: Vec<u8>,
    pub add: bool,
    /// CLASS ANY + type: delete entire RRset at owner.
    pub delete_rrset: bool,
    /// CLASS ANY + ANY: delete all records at owner.
    pub delete_name: bool,
}

impl UnsignedDelta {
    pub fn add(owner: impl Into<String>, rtype: RrType, ttl: u32, rdata: Vec<u8>) -> Self {
        Self {
            owner: owner.into(),
            rtype,
            ttl,
            rdata,
            add: true,
            delete_rrset: false,
            delete_name: false,
        }
    }

    pub fn delete_rr(owner: impl Into<String>, rtype: RrType, rdata: Vec<u8>) -> Self {
        Self {
            owner: owner.into(),
            rtype,
            ttl: 0,
            rdata,
            add: false,
            delete_rrset: false,
            delete_name: false,
        }
    }

    pub fn delete_rrset(owner: impl Into<String>, rtype: RrType) -> Self {
        Self {
            owner: owner.into(),
            rtype,
            ttl: 0,
            rdata: Vec::new(),
            add: false,
            delete_rrset: true,
            delete_name: false,
        }
    }

    pub fn delete_name(owner: impl Into<String>) -> Self {
        Self {
            owner: owner.into(),
            rtype: types::T_ANY,
            ttl: 0,
            rdata: Vec::new(),
            add: false,
            delete_rrset: false,
            delete_name: true,
        }
    }
}

/// Options for [`apply_rr_delta_with`].
#[derive(Clone, Copy, Debug)]
pub struct ApplyOpts {
    /// When true (default), bump SOA serial and include SOA in the diff.
    pub bump_serial: bool,
    /// Reject batches larger than this (UPDATE hot path). `None` = unlimited (ingress).
    pub max_batch: Option<usize>,
    /// How to choose the next serial when [`Self::bump_serial`] is set.
    pub serial_policy: crate::serial::SerialPolicy,
    /// Unix seconds for time-based policies; `None` = wall clock at bump time.
    pub now_unix: Option<i64>,
    /// When true, skip denial maintenance and RRSIG work (ingress `unsign` mode).
    pub skip_dnssec: bool,
}

impl Default for ApplyOpts {
    fn default() -> Self {
        Self {
            bump_serial: true,
            max_batch: Some(256),
            serial_policy: crate::serial::SerialPolicy::Increment,
            now_unix: None,
            skip_dnssec: false,
        }
    }
}

/// Apply a small batch of unsigned RR changes. Bumps SOA serial by 1.
///
/// ZONEMD is not updated here; when enabled it is recomputed at periodic publish.
pub fn apply_rr_delta(zone: &mut InlineZone, deltas: &[UnsignedDelta]) -> Result<SignedDiff> {
    apply_rr_delta_with(zone, deltas, ApplyOpts::default())
}

/// Same as [`apply_rr_delta`] but allows large IXFR batches from upstream.
pub fn apply_rr_delta_ingress(
    zone: &mut InlineZone,
    deltas: &[UnsignedDelta],
) -> Result<SignedDiff> {
    apply_rr_delta_with(
        zone,
        deltas,
        ApplyOpts {
            bump_serial: true,
            max_batch: None,
            ..ApplyOpts::default()
        },
    )
}

/// Apply unsigned RR changes with explicit serial-bump / batch options.
pub fn apply_rr_delta_with(
    zone: &mut InlineZone,
    deltas: &[UnsignedDelta],
    opts: ApplyOpts,
) -> Result<SignedDiff> {
    if let Some(max) = opts.max_batch {
        if deltas.len() > max {
            bail!(
                "inline hot path rejects batches larger than {max} RR changes (got {}); use full resign",
                deltas.len()
            );
        }
    }

    zone.begin_write()?;
    match apply_rr_delta_inner(zone, deltas, opts) {
        Ok(diff) => {
            zone.commit_write()?;
            Ok(diff)
        }
        Err(e) => {
            zone.abort_write();
            Err(e)
        }
    }
}

fn apply_rr_delta_inner(
    zone: &mut InlineZone,
    deltas: &[UnsignedDelta],
    opts: ApplyOpts,
) -> Result<SignedDiff> {
    let need_full_denial = deltas.iter().any(|d| {
        (d.rtype == types::T_NS || d.rtype == types::T_DNAME || d.delete_name)
            && owner_has_descendants(zone, &InlineZone::normalize_owner(&d.owner)).unwrap_or(false)
    });

    let from = zone.soa_serial();
    let to = if opts.bump_serial {
        let now = opts
            .now_unix
            .unwrap_or_else(|| time::OffsetDateTime::now_utc().unix_timestamp());
        crate::serial::next_serial(opts.serial_policy, from, now)
    } else {
        from
    };
    let mut diff = SignedDiff {
        from_serial: from,
        to_serial: to,
        changes: Vec::new(),
    };

    let mut touched: Vec<String> = Vec::new();
    for d in deltas {
        if !d.delete_name && types::is_dnssec_meta(d.rtype) {
            bail!("unsigned delta must not carry DNSSEC meta type {}", d.rtype);
        }
        if !d.delete_name && d.rtype == types::T_ZONEMD {
            // Daemon owns apex ZONEMD; skip upstream/client digests.
            continue;
        }
        let owner = InlineZone::normalize_owner(&d.owner);
        let key = zone.owner_key(&owner)?;

        if d.delete_name {
            if let Some(old) = zone.store.remove_data(&key)? {
                for r in old.records {
                    diff.push_delete(owner.clone(), r.rtype, r.ttl, r.rdata);
                }
            }
        } else if d.delete_rrset {
            if let Some(mut entry) = zone.store.get_data(&key)? {
                let removed: Vec<_> = entry
                    .records
                    .iter()
                    .filter(|r| r.rtype == d.rtype)
                    .cloned()
                    .collect();
                entry.records.retain(|r| r.rtype != d.rtype);
                for r in removed {
                    diff.push_delete(owner.clone(), r.rtype, r.ttl, r.rdata);
                }
                if entry.records.is_empty() {
                    zone.store.remove_data(&key)?;
                } else {
                    zone.store.insert_data(key.clone(), entry)?;
                }
            }
        } else {
            let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
                owner: owner.clone(),
                records: Vec::new(),
            });
            if d.add {
                if entry.upsert_rr(d.rtype, d.ttl, d.rdata.clone()) {
                    diff.push_add(owner.clone(), d.rtype, d.ttl, d.rdata.clone());
                }
            } else if let Some(old) = entry.remove_rr(d.rtype, &d.rdata) {
                diff.push_delete(owner.clone(), old.rtype, old.ttl, old.rdata);
            }
            if entry.records.is_empty() {
                zone.store.remove_data(&key)?;
            } else {
                zone.store.insert_data(key.clone(), entry)?;
            }
        }

        if !touched.iter().any(|o| o == &owner) {
            touched.push(owner);
        }
    }

    check_applied_shape(zone, &touched)?;

    if opts.bump_serial {
        bump_soa_serial(zone, &mut diff, to)?;
    }

    if !opts.skip_dnssec {
        if need_full_denial {
            crate::inline::observe::emit_lifecycle(
                "zone.denial_rebuild",
                &[
                    ("zone", serde_json::json!(zone.cfg.apex.as_str())),
                    ("reason", serde_json::json!("ns_change_with_descendants")),
                ],
            );
            let rebuild = match zone.cfg.denial {
                DenialMode::Nsec => nsec_incr::nsec_rebuild_all(zone)?,
                DenialMode::Nsec3 | DenialMode::Nsec3OptOut => nsec3_incr::nsec3_rebuild_all(zone)?,
            };
            for ch in rebuild.changes {
                diff.changes.push(ch);
            }
        } else {
            // Removals before ensures, in ascending SortKey order. NSEC nodes do
            // not store the owner name — `nsec_ensure` / `nsec_remove` look it up
            // in `data`. Processing empties first (low→high) keeps predecessor
            // lookups valid when a same-batch add sits after a deleted owner, and
            // when two adjacent owners are both deleted.
            let mut removals: Vec<(crate::name::SortKey, String)> = Vec::new();
            let mut ensures: Vec<String> = Vec::new();
            for owner in &touched {
                let key = zone.owner_key(owner)?;
                if zone.store.contains_data(&key)? {
                    ensures.push(owner.clone());
                } else {
                    removals.push((key, owner.clone()));
                }
            }
            removals.sort_by(|a, b| a.0.cmp(&b.0));
            for (_key, owner) in &removals {
                match zone.cfg.denial {
                    DenialMode::Nsec => {
                        nsec_incr::nsec_remove(zone, &mut diff, owner)?;
                        nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
                    }
                    DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
                        nsec3_incr::nsec3_remove_owner(zone, &mut diff, owner)?;
                        nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
                    }
                }
            }
            for owner in &ensures {
                match zone.cfg.denial {
                    DenialMode::Nsec => {
                        nsec_incr::nsec_ensure(zone, &mut diff, owner)?;
                        nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
                    }
                    DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
                        nsec3_incr::nsec3_ensure(zone, &mut diff, owner)?;
                        nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
                    }
                }
            }
        }
    }

    if opts.bump_serial {
        zone.set_soa_serial(to)?;
    }
    if !opts.skip_dnssec {
        crate::inline::sign_queue::flush_signatures(zone, &mut diff)?;
    }
    Ok(diff)
}

fn owner_has_descendants(zone: &InlineZone, owner: &str) -> Result<bool> {
    let key = zone.owner_key(owner)?;
    zone.store.has_descendants(&key)
}

fn check_applied_shape(zone: &InlineZone, touched: &[String]) -> Result<()> {
    for owner in touched {
        if under_dname_occlusion(zone, owner) {
            bail!("{owner}: data below a DNAME is occluded (RFC 6672)");
        }
        let key = zone.owner_key(owner)?;
        let Some(data) = zone.store.get_data(&key)? else {
            continue;
        };
        let types_at: Vec<_> = data.records.iter().map(|r| r.rtype).collect();
        crate::zone::shape::check_owner_shape(owner, &zone.cfg.apex, &types_at)?;
        let ttls: Vec<_> = data.records.iter().map(|r| (r.rtype, r.ttl)).collect();
        crate::zone::shape::check_rrset_ttls(owner, &ttls)?;
        if crate::zone::shape::is_dname_cut(&types_at) && zone.store.has_descendants(&key)? {
            bail!("{owner}: DNAME occludes existing descendants (RFC 6672)");
        }
    }
    Ok(())
}

/// Drop leftover names below an authoritative DNAME (old stores / rebuild).
pub(crate) fn drop_dname_occluded(zone: &mut InlineZone) -> Result<()> {
    let mut drop_keys = Vec::new();
    zone.store.for_each_data(&mut |_k, data| {
        if under_dname_occlusion(zone, &data.owner) {
            drop_keys.push(zone.owner_key(&data.owner)?);
        }
        Ok(true)
    })?;
    for key in drop_keys {
        zone.store.remove_data(&key)?;
    }
    Ok(())
}

pub(crate) fn bump_soa_serial(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    new_serial: u32,
) -> Result<()> {
    let apex_key = zone.apex_key()?;
    let mut data = zone
        .store
        .get_data(&apex_key)?
        .context("apex owner missing from unsigned store")?;
    let apex_owner = data.owner.clone();
    let soa = data
        .records
        .iter_mut()
        .find(|r| r.rtype == types::T_SOA)
        .context("apex SOA missing")?;
    let old = soa.clone();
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
        bail!("truncated SOA RDATA");
    }
    soa.rdata[i..i + 4].copy_from_slice(&new_serial.to_be_bytes());
    diff.push_delete(apex_owner.clone(), types::T_SOA, old.ttl, old.rdata);
    diff.push_add(apex_owner.clone(), types::T_SOA, soa.ttl, soa.rdata.clone());
    // RFC 7477: CSYNC SOA Serial tracks the live SOA. A lag of one serial makes
    // the next apex sync look like a real change and bumps SOA again.
    if let Some(desire) = zone.csync.as_ref() {
        let new_rd = desire.to_rdata(new_serial)?;
        if let Some(csync) = data.records.iter_mut().find(|r| r.rtype == types::T_CSYNC) {
            if csync.rdata != new_rd {
                let old_csync = csync.clone();
                csync.rdata = new_rd.clone();
                diff.push_delete(
                    apex_owner.clone(),
                    types::T_CSYNC,
                    old_csync.ttl,
                    old_csync.rdata,
                );
                diff.push_add(apex_owner.clone(), types::T_CSYNC, csync.ttl, new_rd);
            }
        }
    }
    zone.store.insert_data(apex_key, data)?;
    nsec_incr::resign_owner_data(zone, diff, &apex_owner)?;
    Ok(())
}
