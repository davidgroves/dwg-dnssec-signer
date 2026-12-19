//! Deferred RRSIG batching for algorithms that share one underlying signature
//! across many RRsets (currently MTL-ML-DSA-44).
//!
//! Conventional algorithms use a limit of 1, so each `queue_rrset` flushes
//! immediately and behaviour matches the old sign-as-you-go path.

use crate::inline::diff::SignedDiff;
use crate::inline::state::{InlineZone, StoredRrsig};
use crate::name::SortKey;
use crate::rr::types::RrType;
use crate::sign::rrsig::{sign_rrsets_with_key, RrsetSignRequest};
use anyhow::{bail, ensure, Result};
use std::collections::BTreeMap;

/// Default max RRsets per MTL node set (matches offline `--sign-batch-tasks`).
pub const BATCH_LIMIT: usize = 512;

#[derive(Clone, Debug)]
pub struct QueuedRrset {
    pub key: SortKey,
    pub owner: String,
    pub rtype: RrType,
    pub ttl: u32,
    pub rdatas: Vec<Vec<u8>>,
}

#[derive(Default)]
pub struct SignQueue {
    entries: BTreeMap<(SortKey, RrType), QueuedRrset>,
}

impl SignQueue {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

fn queue_limit(zone: &InlineZone) -> usize {
    if zone.keys.iter().any(|k| k.algorithm.is_batch_signed()) {
        zone.mtl_batch.max(1)
    } else {
        1
    }
}

/// Queue an RRset for signing. Replaces any prior entry for the same owner/type.
/// Flushes automatically when the queue reaches the limit.
pub fn queue_rrset(zone: &mut InlineZone, diff: &mut SignedDiff, entry: QueuedRrset) -> Result<()> {
    let k = (entry.key.clone(), entry.rtype);
    zone.sign_queue.entries.insert(k, entry);
    if zone.sign_queue.len() >= queue_limit(zone) {
        flush_signatures(zone, diff)?;
    }
    Ok(())
}

/// Drop a queued entry (RRset removed before flush).
pub fn unqueue(zone: &mut InlineZone, key: &SortKey, rtype: RrType) {
    zone.sign_queue.entries.remove(&(key.clone(), rtype));
}

/// Drop every queued non-denial entry for `owner_key` (before re-queueing data).
pub fn unqueue_owner_data(zone: &mut InlineZone, owner_key: &SortKey) {
    zone.sign_queue.entries.retain(|(k, t), _| {
        !(k == owner_key && *t != crate::rr::types::T_NSEC && *t != crate::rr::types::T_NSEC3)
    });
}

/// Clear the entire queue (e.g. before a full denial rebuild clears RRSIGs).
pub fn clear(zone: &mut InlineZone) {
    zone.sign_queue.clear();
}

/// Sign every queued RRset and append RRSIGs to `diff` / the store.
pub fn flush_signatures(zone: &mut InlineZone, diff: &mut SignedDiff) -> Result<()> {
    if zone.sign_queue.is_empty() {
        return Ok(());
    }
    let entries: Vec<QueuedRrset> = std::mem::take(&mut zone.sign_queue.entries)
        .into_values()
        .collect();

    // Group by (algorithm, key_tag) so MTL keys share one ladder.
    let mut by_signer: BTreeMap<(u8, u16), Vec<usize>> = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        for key in zone.plan.keys(&zone.keys, e.rtype) {
            by_signer
                .entry((key.algorithm.number(), key.key_tag))
                .or_default()
                .push(i);
        }
    }

    // Per-entry accumulated RRSIGs (may have multiple keys).
    let mut produced: Vec<Vec<StoredRrsig>> = vec![Vec::new(); entries.len()];

    for ((alg, tag), indexes) in by_signer {
        let key = zone
            .keys
            .iter()
            .find(|k| k.algorithm.number() == alg && k.key_tag == tag)
            .ok_or_else(|| anyhow::anyhow!("missing signer alg {alg} tag {tag}"))?;
        // Unique entries for this key (an entry appears once per matching key).
        let mut uniq = indexes;
        uniq.sort_unstable();
        uniq.dedup();

        let rdata_lists: Vec<Vec<&[u8]>> = uniq
            .iter()
            .map(|&i| entries[i].rdatas.iter().map(Vec::as_slice).collect())
            .collect();
        let requests: Vec<RrsetSignRequest<'_>> = uniq
            .iter()
            .zip(&rdata_lists)
            .map(|(&i, rdatas)| RrsetSignRequest {
                owner: &entries[i].owner,
                rtype: entries[i].rtype,
                original_ttl: entries[i].ttl,
                rdata_list: rdatas.as_slice(),
                inception: zone.cfg.inception,
                expiration: zone.cfg.expiration,
            })
            .collect();
        let signed = sign_rrsets_with_key(key, &requests)?;
        for (&i, rdata) in uniq.iter().zip(signed) {
            let e = &entries[i];
            diff.push_add(
                e.owner.clone(),
                crate::rr::types::T_RRSIG,
                e.ttl,
                rdata.clone(),
            );
            produced[i].push(StoredRrsig {
                owner: e.owner.clone(),
                type_covered: e.rtype,
                ttl: e.ttl,
                rdata,
            });
        }
    }

    for (e, sigs) in entries.into_iter().zip(produced) {
        ensure!(!sigs.is_empty(), "no signatures produced for {}", e.owner);
        zone.store.insert_rrsigs(e.key, e.rtype, sigs)?;
    }
    Ok(())
}

/// Guard used by [`InlineZone::commit_write`].
pub fn ensure_empty(zone: &InlineZone) -> Result<()> {
    if !zone.sign_queue.is_empty() {
        bail!(
            "refusing commit_write with {} queued RRsets still unsigned",
            zone.sign_queue.len()
        );
    }
    Ok(())
}
