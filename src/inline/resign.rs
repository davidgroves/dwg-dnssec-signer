//! Background signature refresh: expiry-window sweep with a sharded work budget.
//!
//! Each tick examines up to `examine_budget` RRSIG RRsets starting from a
//! per-zone cursor, resigns those whose earliest expiration falls within
//! `window_secs`, and advances the cursor (wrapping at end of index).

use crate::inline::apply::bump_soa_serial;
use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::sign_queue::{self, QueuedRrset};
use crate::inline::state::{InlineZone, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types::{self, RrType};
use crate::sign::rrsig::{rrsig_algorithm, rrsig_expiration, rrsig_key_tag};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;

/// Per-zone resign policy (from TOML `signing.*` / daemon defaults).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResignPolicy {
    pub enabled: bool,
    /// Seconds between resign ticks for this zone.
    pub interval_secs: u64,
    /// Resign when `expiration - now <= window_secs`.
    pub window_secs: u64,
    pub inception_offset_secs: i64,
    pub expiration_offset_secs: i64,
    /// Max RRSIG RRsets to examine per tick.
    pub examine_budget: usize,
    /// Max RRSIG RRsets to resign per tick.
    pub resign_limit: usize,
}

impl Default for ResignPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 60,
            window_secs: 7 * 86400,
            inception_offset_secs: -3600,
            expiration_offset_secs: 14 * 86400,
            examine_budget: 500,
            resign_limit: 50,
        }
    }
}

/// Result of one shard tick.
#[derive(Clone, Debug, Default)]
pub struct ResignTickStats {
    pub examined: usize,
    pub resigned: usize,
    pub wrapped: bool,
}

fn earliest_expiration(sigs: &[StoredRrsig]) -> Result<u32> {
    let mut min = u32::MAX;
    for s in sigs {
        let e = rrsig_expiration(&s.rdata)?;
        min = min.min(e);
    }
    ensure_found(min)
}

fn ensure_found(min: u32) -> Result<u32> {
    if min == u32::MAX {
        bail!("empty RRSIG set");
    }
    Ok(min)
}

fn needs_refresh(sigs: &[StoredRrsig], now: u32, window_secs: u64) -> Result<bool> {
    let exp = earliest_expiration(sigs)?;
    let window = window_secs.min(u32::MAX as u64) as u32;
    Ok(exp.saturating_sub(now) <= window)
}

fn refresh_signing_clock(zone: &mut InlineZone, now: i64, policy: &ResignPolicy) {
    zone.cfg.inception = (now + policy.inception_offset_secs) as u32;
    zone.cfg.expiration = (now + policy.expiration_offset_secs) as u32;
}

/// Run one sharded resign pass. Returns a signed diff when anything was resigned.
///
/// When `bump_serial` is false (periodic publish), RRSIG refreshes accumulate without
/// advancing SOA; the publish tick bumps once.
pub fn resign_shard(
    zone: &mut InlineZone,
    policy: &ResignPolicy,
    cursor: &mut Option<(SortKey, RrType)>,
    now: i64,
    bump_serial: bool,
    serial_policy: crate::serial::SerialPolicy,
) -> Result<(Option<SignedDiff>, ResignTickStats)> {
    if !policy.enabled || policy.examine_budget == 0 {
        return Ok((None, ResignTickStats::default()));
    }
    refresh_signing_clock(zone, now, policy);
    let now_u = u32::try_from(now).unwrap_or(0);

    let mut stats = ResignTickStats::default();
    let mut to_resign: Vec<(SortKey, RrType)> = Vec::new();
    let start_cursor = cursor.clone();
    let mut last_seen: Option<(SortKey, RrType)> = None;

    zone.store
        .for_each_rrsig_from(cursor.as_ref(), &mut |k, sigs| {
            stats.examined += 1;
            last_seen = Some(k.clone());
            if needs_refresh(sigs, now_u, policy.window_secs)? {
                to_resign.push(k.clone());
            }
            Ok(stats.examined < policy.examine_budget && to_resign.len() < policy.resign_limit)
        })?;

    if stats.examined < policy.examine_budget && to_resign.len() < policy.resign_limit {
        // Wrap: continue from the start until the original cursor (exclusive).
        stats.wrapped = true;
        let stop = start_cursor.clone();
        zone.store.for_each_rrsig_from(None, &mut |k, sigs| {
            if let Some(ref s) = stop {
                if k == s {
                    return Ok(false);
                }
            }
            stats.examined += 1;
            last_seen = Some(k.clone());
            if needs_refresh(sigs, now_u, policy.window_secs)? {
                to_resign.push(k.clone());
            }
            Ok(stats.examined < policy.examine_budget && to_resign.len() < policy.resign_limit)
        })?;
    }

    *cursor = last_seen.or_else(|| start_cursor.clone());

    if to_resign.is_empty() {
        return Ok((None, stats));
    }

    let from = zone.soa_serial();
    let to = if bump_serial {
        crate::serial::next_serial(serial_policy, from, now)
    } else {
        from
    };
    let mut diff = SignedDiff {
        from_serial: from,
        to_serial: to,
        changes: Vec::new(),
    };

    zone.begin_write()?;
    match (|| -> Result<()> {
        if bump_serial {
            bump_soa_serial(zone, &mut diff, to)?;
        }
        for (key, rtype) in &to_resign {
            resign_one(zone, &mut diff, key, *rtype)?;
            stats.resigned += 1;
        }
        sign_queue::flush_signatures(zone, &mut diff)?;
        if bump_serial {
            zone.set_soa_serial(to)?;
        }
        Ok(())
    })() {
        Ok(()) => zone.commit_write()?,
        Err(e) => {
            zone.abort_write();
            return Err(e);
        }
    }

    Ok((Some(diff), stats))
}

fn resign_one(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    key: &SortKey,
    rtype: RrType,
) -> Result<()> {
    match rtype {
        types::T_NSEC => nsec_incr::resign_nsec(zone, diff, key),
        types::T_NSEC3 => {
            // NSEC3 RRSIG keys use the hashed owner sort key; recover hash from node owner.
            let sigs = zone
                .store
                .get_rrsigs(key, rtype)?
                .context("NSEC3 RRSIG missing during resign")?;
            let owner = sigs
                .first()
                .map(|s| s.owner.clone())
                .context("empty NSEC3 RRSIG set")?;
            let hash = nsec3_hash_for_owner(zone, &owner)?;
            nsec3_incr::resign_nsec3(zone, diff, &hash)
        }
        _ => resign_data_rrset(zone, diff, key, rtype),
    }
}

fn nsec3_hash_for_owner(zone: &InlineZone, owner: &str) -> Result<[u8; 20]> {
    // `owner` here is the NSEC3 owner name (base32 hash label under apex).
    // Prefer the hash stored on the node when present.
    for (hash, node) in zone.store.iter_nsec3s()? {
        if InlineZone::normalize_owner(&node.owner) == InlineZone::normalize_owner(owner) {
            return Ok(hash);
        }
    }
    let p = zone
        .cfg
        .nsec3
        .as_ref()
        .context("NSEC3 params required to resign NSEC3")?;
    // Fallback: owner may be the original name (unlikely for NSEC3 RRSIG keys).
    crate::denial::nsec3::hash::nsec3_hash_owner(owner, &p.salt, p.iterations)
}

/// Budgeted sweep that resigns RRsets whose RRSIG key tags/algs do not match
/// the current [`SigningPlan`] signer set (rollover key-set handoff).
///
/// Uses the same inception/expiration offsets as [`resign_shard`] so lab zones
/// with short `signing.expiration` keep short RRSIGs during keyset handoff.
pub fn resign_shard_for_keyset(
    zone: &mut InlineZone,
    policy: &ResignPolicy,
    cursor: &mut Option<(SortKey, RrType)>,
    examine_budget: usize,
    resign_limit: usize,
    now: i64,
    bump_serial: bool,
    serial_policy: crate::serial::SerialPolicy,
) -> Result<(Option<SignedDiff>, crate::inline::keys::KeysetSweepStats)> {
    use crate::inline::keys::KeysetSweepStats;
    if examine_budget == 0 {
        return Ok((None, KeysetSweepStats::default()));
    }
    refresh_signing_clock(zone, now, policy);

    let mut stats = KeysetSweepStats::default();
    let mut to_resign: Vec<(SortKey, RrType)> = Vec::new();
    let start_cursor = cursor.clone();
    let mut last_seen: Option<(SortKey, RrType)> = None;

    zone.store
        .for_each_rrsig_from(cursor.as_ref(), &mut |k, sigs| {
            stats.examined += 1;
            last_seen = Some(k.clone());
            if rrset_signer_mismatch(zone, sigs, k.1)? {
                stats.mismatched += 1;
                to_resign.push(k.clone());
            }
            Ok(stats.examined < examine_budget && to_resign.len() < resign_limit)
        })?;

    // Ring wrap: only when we started mid-index. A start of `None` already
    // scanned from the beginning; wrapping would double-count mismatches.
    if start_cursor.is_some() && stats.examined < examine_budget && to_resign.len() < resign_limit {
        let stop = start_cursor.clone();
        zone.store.for_each_rrsig_from(None, &mut |k, sigs| {
            if let Some(ref s) = stop {
                if k == s {
                    return Ok(false);
                }
            }
            stats.examined += 1;
            last_seen = Some(k.clone());
            if rrset_signer_mismatch(zone, sigs, k.1)? {
                stats.mismatched += 1;
                to_resign.push(k.clone());
            }
            Ok(stats.examined < examine_budget && to_resign.len() < resign_limit)
        })?;
    }

    *cursor = last_seen.or_else(|| start_cursor.clone());

    if to_resign.is_empty() {
        return Ok((None, stats));
    }

    let from = zone.soa_serial();
    let to = if bump_serial {
        crate::serial::next_serial(serial_policy, from, now)
    } else {
        from
    };
    let mut diff = SignedDiff {
        from_serial: from,
        to_serial: to,
        changes: Vec::new(),
    };

    zone.begin_write()?;
    match (|| -> Result<()> {
        if bump_serial {
            bump_soa_serial(zone, &mut diff, to)?;
        }
        for (key, rtype) in &to_resign {
            resign_one(zone, &mut diff, key, *rtype)?;
            stats.resigned += 1;
        }
        sign_queue::flush_signatures(zone, &mut diff)?;
        if bump_serial {
            zone.set_soa_serial(to)?;
        }
        Ok(())
    })() {
        Ok(()) => zone.commit_write()?,
        Err(e) => {
            zone.abort_write();
            return Err(e);
        }
    }

    Ok((Some(diff), stats))
}

fn rrset_signer_mismatch(zone: &InlineZone, sigs: &[StoredRrsig], rtype: RrType) -> Result<bool> {
    let expected: BTreeSet<(u8, u16)> = zone
        .plan
        .keys(&zone.keys, rtype)
        .map(|k| (k.algorithm.number(), k.key_tag))
        .collect();
    let mut actual = BTreeSet::new();
    for s in sigs {
        actual.insert((rrsig_algorithm(&s.rdata)?, rrsig_key_tag(&s.rdata)?));
    }
    Ok(actual != expected)
}

fn resign_data_rrset(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    key: &SortKey,
    rtype: RrType,
) -> Result<()> {
    let data = zone
        .store
        .get_data(key)?
        .with_context(|| format!("data missing for resign of type {rtype}"))?;
    let owner = data.owner.clone();
    if let Some(old_sigs) = zone.store.remove_rrsigs(key, rtype)? {
        for s in old_sigs {
            diff.push_delete(s.owner, types::T_RRSIG, s.ttl, s.rdata);
        }
    }
    sign_queue::unqueue(zone, key, rtype);
    let rdatas: Vec<Vec<u8>> = data
        .records
        .iter()
        .filter(|r| r.rtype == rtype)
        .map(|r| r.rdata.clone())
        .collect();
    if rdatas.is_empty() {
        return Ok(());
    }
    let ttl = data
        .records
        .iter()
        .filter(|r| r.rtype == rtype)
        .map(|r| r.ttl)
        .min()
        .unwrap_or(3600);
    sign_queue::queue_rrset(
        zone,
        diff,
        QueuedRrset {
            key: key.clone(),
            owner,
            rtype,
            ttl,
            rdatas,
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::state::{DenialMode, InlineConfig};
    use crate::sign::rrsig::rrsig_expiration;
    use std::fs;
    use tempfile::TempDir;

    fn setup_zone(expiration: u32) -> (TempDir, InlineZone) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let zpath = dir.path().join("zone");
        fs::write(
            &zpath,
            "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
",
        )
        .unwrap();
        // Bootstrap uses zone.cfg times.
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        (dir, zone)
    }

    #[test]
    fn shard_resigns_near_expiry() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // Signatures already almost expired.
        let (_dir, mut zone) = setup_zone((now + 60) as u32);
        let before = zone
            .store
            .iter_rrsigs()
            .unwrap()
            .into_iter()
            .flat_map(|(_, sigs)| sigs)
            .map(|s| rrsig_expiration(&s.rdata).unwrap())
            .min()
            .unwrap();
        assert!(before <= (now + 60) as u32);

        let policy = ResignPolicy {
            enabled: true,
            interval_secs: 1,
            window_secs: 86400, // 1 day window → all near-expiry
            inception_offset_secs: -3600,
            expiration_offset_secs: 14 * 86400,
            examine_budget: 1000,
            resign_limit: 1000,
        };
        let mut cursor = None;
        let (diff, stats) = resign_shard(
            &mut zone,
            &policy,
            &mut cursor,
            now,
            true,
            crate::serial::SerialPolicy::Increment,
        )
        .unwrap();
        assert!(diff.is_some(), "expected resign diff");
        assert!(stats.resigned > 0);
        assert_eq!(zone.soa_serial(), 2);

        let after = zone
            .store
            .iter_rrsigs()
            .unwrap()
            .into_iter()
            .flat_map(|(_, sigs)| sigs)
            .map(|s| rrsig_expiration(&s.rdata).unwrap())
            .min()
            .unwrap();
        assert!(after > before, "expirations should extend");
    }

    #[test]
    fn shard_respects_budget_and_cursor() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let (_dir, mut zone) = setup_zone((now + 60) as u32);
        let policy = ResignPolicy {
            enabled: true,
            window_secs: 86400,
            examine_budget: 1,
            resign_limit: 1,
            ..ResignPolicy::default()
        };
        let mut cursor = None;
        let (_d1, s1) = resign_shard(
            &mut zone,
            &policy,
            &mut cursor,
            now,
            true,
            crate::serial::SerialPolicy::Increment,
        )
        .unwrap();
        assert_eq!(s1.examined, 1);
        assert!(cursor.is_some());
        let cur1 = cursor.clone();
        let (_d2, s2) = resign_shard(
            &mut zone,
            &policy,
            &mut cursor,
            now,
            true,
            crate::serial::SerialPolicy::Increment,
        )
        .unwrap();
        assert_eq!(s2.examined, 1);
        // Cursor should advance (or wrap).
        assert!(cursor != cur1 || s2.wrapped);
    }

    #[test]
    fn keyset_shard_from_none_does_not_double_scan() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let (_dir, mut zone) = setup_zone((now + 3600) as u32);
        let index_len = zone.store.iter_rrsigs().unwrap().len();
        assert!(index_len > 0);
        let policy = ResignPolicy::default();
        let mut cursor = None;
        let (_diff, stats) = resign_shard_for_keyset(
            &mut zone,
            &policy,
            &mut cursor,
            usize::MAX / 4,
            usize::MAX / 4,
            now,
            false,
            crate::serial::SerialPolicy::Increment,
        )
        .unwrap();
        // A start of None must scan the index once, not wrap and double-count.
        assert_eq!(stats.examined, index_len);
        assert_eq!(stats.mismatched, 0);
    }
}
