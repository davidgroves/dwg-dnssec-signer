//! Structural checks on the denial chain.

use crate::inline::classify::{classify_owner, in_nsec3_chain, in_nsec_chain};
use crate::inline::state::{DenialMode, InlineZone};
use anyhow::{bail, ensure, Result};
use std::collections::BTreeSet;

/// Verify NSEC/NSEC3 circularity and that every chain-eligible owner is present.
pub fn verify_denial_chain(zone: &InlineZone) -> Result<()> {
    match zone.cfg.denial {
        DenialMode::Nsec => verify_nsec(zone),
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => verify_nsec3(zone),
    }
}

fn verify_nsec(zone: &InlineZone) -> Result<()> {
    ensure!(!zone.store.nsecs_is_empty()?, "NSEC chain is empty");
    let mut expected = BTreeSet::new();
    for (key, data) in zone.store.iter_data()? {
        let class = classify_owner(zone, &data);
        if in_nsec_chain(class) {
            expected.insert(key);
        }
    }
    let nsec_len = zone.store.nsecs_len()?;
    ensure!(
        nsec_len == expected.len(),
        "NSEC size {nsec_len} != eligible owners {}",
        expected.len()
    );
    for key in &expected {
        ensure!(zone.store.contains_nsec(key)?, "missing NSEC for {key:?}");
    }

    let start_key = zone.store.nsec_first_key()?.unwrap();
    let start_owner = zone.store.get_data(&start_key)?.unwrap().owner;
    let mut cur = start_owner.clone();
    let mut seen = 0usize;
    loop {
        let key = zone.owner_key(&cur)?;
        let node = zone
            .store
            .get_nsec(&key)?
            .ok_or_else(|| anyhow::anyhow!("missing NSEC for {cur}"))?;
        cur = node.next.clone();
        seen += 1;
        ensure!(
            seen <= nsec_len,
            "NSEC next pointer cycle too long / broken"
        );
        if cur == start_owner {
            break;
        }
    }
    ensure!(
        seen == nsec_len,
        "NSEC walk saw {seen} nodes, chain has {nsec_len}"
    );

    let keys: Vec<_> = zone
        .store
        .iter_nsecs()?
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    for (i, key) in keys.iter().enumerate() {
        let expect_next = if i + 1 < keys.len() {
            zone.store.get_data(&keys[i + 1])?.unwrap().owner
        } else {
            zone.store.get_data(&keys[0])?.unwrap().owner
        };
        let got = zone.store.get_nsec(key)?.unwrap().next;
        ensure!(
            got == expect_next,
            "NSEC next mismatch at {:?}: got {got}, expect {expect_next}",
            key
        );
    }
    Ok(())
}

fn verify_nsec3(zone: &InlineZone) -> Result<()> {
    ensure!(!zone.store.nsec3s_is_empty()?, "NSEC3 chain is empty");
    let opt_out = zone.cfg.denial.opt_out();
    let mut required = BTreeSet::new();
    for (_k, data) in zone.store.iter_data()? {
        let class = classify_owner(zone, &data);
        if in_nsec3_chain(class, opt_out) {
            let p = zone.cfg.nsec3.as_ref().unwrap();
            let h =
                crate::denial::nsec3::hash::nsec3_hash_owner(&data.owner, &p.salt, p.iterations)?;
            required.insert(h);
        }
    }
    for h in &required {
        ensure!(
            zone.store.contains_nsec3(h)?,
            "missing NSEC3 for hash {}",
            hex::encode(h)
        );
    }

    let hashes = zone.store.nsec3_keys()?;
    for (i, h) in hashes.iter().enumerate() {
        let expect = hashes[(i + 1) % hashes.len()];
        let got = zone.store.get_nsec3(h)?.unwrap().next_hash;
        ensure!(
            got == expect,
            "NSEC3 next mismatch at {}: got {}, expect {}",
            hex::encode(h),
            hex::encode(got),
            hex::encode(expect)
        );
    }

    let start = hashes[0];
    let mut cur = start;
    let mut seen = 0usize;
    loop {
        let node = zone.store.get_nsec3(&cur)?.unwrap();
        cur = node.next_hash;
        seen += 1;
        ensure!(seen <= hashes.len(), "NSEC3 walk broken");
        if cur == start {
            break;
        }
    }
    ensure!(seen == hashes.len(), "NSEC3 walk incomplete");
    Ok(())
}

/// Snapshot of denial structure for oracle compares (ignores RRSIG bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DenialSnapshot {
    pub nsec: Vec<(String, String, Vec<u8>)>,
    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    pub nsec3: Vec<([u8; 20], [u8; 20], Vec<u8>, bool)>,
}

pub fn denial_snapshot(zone: &InlineZone) -> Result<DenialSnapshot> {
    let mut nsec = Vec::new();
    for (key, node) in zone.store.iter_nsecs()? {
        let owner = zone
            .store
            .get_data(&key)?
            .map(|d| d.owner)
            .unwrap_or_default();
        nsec.push((owner, node.next.clone(), node.bitmap.0.clone()));
    }
    let mut nsec3 = Vec::new();
    for (h, node) in zone.store.iter_nsec3s()? {
        nsec3.push((h, node.next_hash, node.bitmap.0.clone(), node.ent));
    }
    Ok(DenialSnapshot { nsec, nsec3 })
}

/// Rebuild denial from current data and compare structure to the live chain.
pub fn assert_matches_rebuild(zone: &mut InlineZone) -> Result<()> {
    let before = denial_snapshot(zone)?;
    match zone.cfg.denial {
        DenialMode::Nsec => {
            let _ = crate::inline::nsec_incr::nsec_rebuild_all(zone)?;
        }
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            let _ = crate::inline::nsec3_incr::nsec3_rebuild_all(zone)?;
        }
    }
    let after = denial_snapshot(zone)?;
    if before != after {
        bail!("incremental denial state diverged from full rebuild");
    }
    verify_denial_chain(zone)?;
    Ok(())
}
