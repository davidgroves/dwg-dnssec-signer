//! Structural checks on the denial chain.

use crate::inline::classify::{classify_owner, in_nsec3_chain, in_nsec_chain};
use crate::inline::state::{DenialMode, InlineZone};
use anyhow::{bail, ensure, Context, Result};

/// Verify NSEC/NSEC3 circularity and that every chain-eligible owner is present.
pub fn verify_denial_chain(zone: &InlineZone) -> Result<()> {
    match zone.cfg.denial {
        DenialMode::Nsec => verify_nsec(zone),
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => verify_nsec3(zone),
    }
}

fn verify_nsec(zone: &InlineZone) -> Result<()> {
    ensure!(!zone.store.nsecs_is_empty()?, "NSEC chain is empty");
    let mut expected = 0usize;
    zone.store.for_each_data(&mut |key, data| {
        let class = classify_owner(zone, data);
        if in_nsec_chain(class) {
            expected += 1;
            ensure!(zone.store.contains_nsec(key)?, "missing NSEC for {key:?}");
        }
        Ok(true)
    })?;
    let nsec_len = zone.store.nsecs_len()?;
    ensure!(
        nsec_len == expected,
        "NSEC size {nsec_len} != eligible owners {expected}"
    );

    let start_key = zone
        .store
        .nsec_first_key()?
        .context("NSEC chain empty after non-empty check")?;
    let start_owner = zone
        .store
        .get_data(&start_key)?
        .with_context(|| format!("NSEC without owner data {start_key:?}"))?
        .owner;
    let mut prev_next: Option<String> = None;
    let mut seen = 0usize;
    let mut last_next = String::new();
    zone.store.for_each_nsec(&mut |key, node| {
        let owner = zone
            .store
            .get_data(key)?
            .ok_or_else(|| anyhow::anyhow!("NSEC without owner data {key:?}"))?
            .owner;
        if let Some(expect) = prev_next.as_ref() {
            ensure!(
                owner == *expect,
                "NSEC next mismatch: got {owner}, expect {expect}"
            );
        } else {
            ensure!(
                owner == start_owner,
                "NSEC walk start {owner} != first {start_owner}"
            );
        }
        prev_next = Some(node.next.clone());
        last_next = node.next.clone();
        seen += 1;
        Ok(true)
    })?;
    ensure!(
        seen == nsec_len,
        "NSEC walk saw {seen} nodes, chain has {nsec_len}"
    );
    ensure!(
        last_next == start_owner,
        "NSEC chain does not wrap to {start_owner}"
    );
    Ok(())
}

fn verify_nsec3(zone: &InlineZone) -> Result<()> {
    ensure!(!zone.store.nsec3s_is_empty()?, "NSEC3 chain is empty");
    let opt_out = zone.cfg.denial.opt_out();
    zone.store.for_each_data(&mut |_k, data| {
        let class = classify_owner(zone, data);
        if in_nsec3_chain(class, opt_out) {
            let p = zone.cfg.nsec3.as_ref().context("NSEC3 params missing")?;
            let h =
                crate::denial::nsec3::hash::nsec3_hash_owner(&data.owner, &p.salt, p.iterations)?;
            ensure!(
                zone.store.contains_nsec3(&h)?,
                "missing NSEC3 for hash {}",
                hex::encode(h)
            );
        }
        Ok(true)
    })?;

    let nsec3_len = zone.store.nsec3s_len()?;
    let start = zone.store.next_nsec3_hash(None)?.context_empty_nsec3()?;
    let mut prev_next: Option<[u8; 20]> = None;
    let mut seen = 0usize;
    let mut last_next = [0u8; 20];
    zone.store.for_each_nsec3(&mut |h, node| {
        if let Some(expect) = prev_next {
            ensure!(
                *h == expect,
                "NSEC3 next mismatch at {}: got {}, expect {}",
                hex::encode(h),
                hex::encode(*h),
                hex::encode(expect)
            );
        } else {
            ensure!(*h == start, "NSEC3 walk start is not the first hash");
        }
        ensure!(
            node.next_hash != [0u8; 20] || nsec3_len == 1,
            "NSEC3 next hash missing at {}",
            hex::encode(h)
        );
        prev_next = Some(node.next_hash);
        last_next = node.next_hash;
        seen += 1;
        Ok(true)
    })?;
    ensure!(
        seen == nsec3_len,
        "NSEC3 walk saw {seen} nodes, chain has {nsec3_len}"
    );
    ensure!(
        last_next == start,
        "NSEC3 chain does not wrap to {}",
        hex::encode(start)
    );
    Ok(())
}

trait EmptyNsec3 {
    fn context_empty_nsec3(self) -> Result<[u8; 20]>;
}

impl EmptyNsec3 for Option<[u8; 20]> {
    fn context_empty_nsec3(self) -> Result<[u8; 20]> {
        self.ok_or_else(|| anyhow::anyhow!("NSEC3 chain is empty"))
    }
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
    zone.store.for_each_nsec(&mut |key, node| {
        let owner = zone
            .store
            .get_data(key)?
            .map(|d| d.owner)
            .unwrap_or_default();
        nsec.push((owner, node.next.clone(), node.bitmap.0.clone()));
        Ok(true)
    })?;
    let mut nsec3 = Vec::new();
    zone.store.for_each_nsec3(&mut |h, node| {
        nsec3.push((*h, node.next_hash, node.bitmap.0.clone(), node.ent));
        Ok(true)
    })?;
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
