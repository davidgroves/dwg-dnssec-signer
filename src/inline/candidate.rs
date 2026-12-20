//! Pre-commit roll candidate: propose → AXFR → commit/discard.
//!
//! The candidate is a **point-in-time snapshot** of the working zone plus the
//! next roll step's key timings (applied in memory only). It is not kept in
//! sync with later resign sweeps, UPDATE, or upstream XFR — those bump
//! `working_gen` and invalidate the parked candidate. Re-propose for a fresh
//! preview. Commit refuses a stale fingerprint.
//!
//! Under `memory_limit` the candidate lives in a sidecar redb file and is built
//! with streaming copies. Without a cap it may use an in-RAM [`MemoryStore`].

use crate::crypto::rollover::{
    apply_proposed_timings_to_keys, commit_proposed_advance, propose_advance_rollover,
    ProposedAdvance, RollState,
};
use crate::denial::nsec3::Nsec3Params;
use crate::inline::apply::bump_soa_serial;
use crate::inline::axfr_snap::AxfrSnapshot;
use crate::inline::diff::SignedDiff;
use crate::inline::keys::{
    install_keys, keyset_sweep_shard, policy_for_roll_state, ApexDnssecPolicy,
};
use crate::inline::publish::{refresh_published_store, PublishedView};
use crate::inline::resign::ResignPolicy;
use crate::inline::sign_queue;
use crate::inline::state::{DenialMode, InlineZone};
use crate::inline::store::{
    candidate_redb_path, snapshot_memory, stream_copy_from_shared, stream_copy_zone, MemoryStore,
    RedbStore, SharedRedb, ZoneStore, STREAM_COPY_BATCH,
};
use crate::inline::view::{soa_rr_from_store, WireRr};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Fingerprint that must still match at commit time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateFingerprint {
    pub roll_id: String,
    pub from_phase: String,
    pub base_serial: u32,
    pub working_gen: u64,
}

/// Held roll candidate (AXFR-able until commit/discard/invalidate).
pub struct RollCandidate {
    pub id: String,
    pub proposed: ProposedAdvance,
    pub fingerprint: CandidateFingerprint,
    pub created_at: i64,
    pub serial: u32,
    pub unsigned_soa_serial: u32,
    /// When set, candidate data is in this redb file (capped path).
    pub redb_path: Option<PathBuf>,
    /// Shared handle for AXFR (redb working tables).
    pub redb: Option<SharedRedb>,
    /// In-RAM candidate (uncapped path).
    pub memory: Option<Arc<MemoryStore>>,
    pub denial: DenialMode,
    pub nsec3: Option<Nsec3Params>,
    pub soa: WireRr,
}

impl RollCandidate {
    pub fn axfr_snapshot(&self) -> Result<AxfrSnapshot> {
        if let Some(redb) = &self.redb {
            AxfrSnapshot::from_working(
                redb.clone(),
                self.denial,
                self.nsec3.clone(),
                self.soa.clone(),
            )
        } else if let Some(mem) = &self.memory {
            Ok(AxfrSnapshot::from_memory_arc(
                Arc::clone(mem),
                self.denial,
                self.nsec3.clone(),
                self.soa.clone(),
            ))
        } else {
            bail!("candidate_empty");
        }
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn candidate_id(apex: &str, serial: u32, now: i64) -> String {
    format!(
        "cand-{}-{serial}-{now}",
        apex.trim_end_matches('.').replace('.', "-")
    )
}

fn sweep_keyset_clean(shadow: &mut InlineZone, resign: &ResignPolicy, now: i64) -> Result<()> {
    // One-shot full-index sweeps (cursor always starts at None). The live
    // resign path uses a ring cursor with bounded budgets per tick; the
    // candidate path must run to completion and must not wait for
    // `cursor.is_none()` — after a non-empty index the ring leaves
    // `cursor = Some(last)`.
    const MAX_PASSES: u32 = 64;
    for pass in 1..=MAX_PASSES {
        let mut cursor = None;
        let (_diff, stats) = keyset_sweep_shard(
            shadow,
            resign,
            &mut cursor,
            usize::MAX / 4,
            usize::MAX / 4,
            now,
            false,
            crate::serial::SerialPolicy::Increment,
        )?;
        if stats.mismatched == 0 {
            return Ok(());
        }
        if stats.resigned == 0 {
            bail!(
                "candidate still has {} mismatched RRsets that could not be resigned",
                stats.mismatched
            );
        }
        if pass == MAX_PASSES {
            bail!(
                "candidate still has {} mismatched RRsets after {MAX_PASSES} full sweeps",
                stats.mismatched
            );
        }
    }
    Ok(())
}

/// Build a candidate zone for the next roll advance without mutating live keys.
pub fn build_roll_candidate(
    live: &InlineZone,
    key_dir: &Path,
    data_dir: Option<&Path>,
    memory_limited: bool,
    base_policy: ApexDnssecPolicy,
    working_gen: u64,
    resign: &ResignPolicy,
    now: i64,
    resign_percent: u8,
    jfdi_reason: Option<&str>,
) -> Result<RollCandidate> {
    if memory_limited && data_dir.is_none() {
        bail!("candidate under memory_limit requires data_dir");
    }

    let proposed = propose_advance_rollover(key_dir, now, resign_percent, jfdi_reason)?;
    let base_serial = live.soa_serial();
    let fingerprint = CandidateFingerprint {
        roll_id: proposed.proposed_state.id.clone(),
        from_phase: proposed.from.as_str().to_owned(),
        base_serial,
        working_gen,
    };

    let mut keys = live.keys.clone();
    apply_proposed_timings_to_keys(&mut keys, &proposed)?;
    let policy = policy_for_roll_state(Some(&proposed.proposed_state), base_policy);

    let store: Box<dyn ZoneStore> = if memory_limited {
        let data_dir = data_dir.expect("checked above");
        let path = candidate_redb_path(data_dir, live.cfg.apex.as_str());
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let mut cand =
            RedbStore::open(&path).with_context(|| format!("open candidate {}", path.display()))?;
        stream_copy_zone(live.store.as_ref(), &mut cand, STREAM_COPY_BATCH)?;
        Box::new(cand)
    } else {
        let mut mem = MemoryStore::new();
        stream_copy_zone(live.store.as_ref(), &mut mem, STREAM_COPY_BATCH)?;
        Box::new(mem)
    };

    let mut shadow = InlineZone::with_store(live.cfg.clone(), keys.clone(), now, store)?;
    shadow.mtl_batch = live.mtl_batch;
    shadow.begin_write()?;
    match install_keys(&mut shadow, keys, now, &policy) {
        Ok(_) => shadow.commit_write()?,
        Err(e) => {
            shadow.abort_write();
            return Err(e);
        }
    }

    sweep_keyset_clean(&mut shadow, resign, now)?;

    let unsigned = shadow.unsigned_soa_serial();
    let to_serial =
        crate::serial::next_serial(crate::serial::SerialPolicy::Increment, base_serial, now);
    if to_serial != base_serial {
        let mut bump = SignedDiff {
            from_serial: base_serial,
            to_serial,
            changes: Vec::new(),
        };
        shadow.begin_write()?;
        bump_soa_serial(&mut shadow, &mut bump, to_serial)?;
        sign_queue::flush_signatures(&mut shadow, &mut bump)?;
        // bump_soa_serial patches SOA RDATA only; keep the store metadata in sync
        // so cand.serial matches the AXFR bookend SOA on review_listen.
        shadow.set_soa_serial(to_serial)?;
        shadow.commit_write()?;
    }

    let serial = shadow.soa_serial();
    let apex_key = shadow.apex_key()?;
    let soa = soa_rr_from_store(shadow.store.as_ref(), &apex_key)?;
    debug_assert_eq!(
        serial,
        crate::inline::client::soa_serial_from_rdata(&soa.rdata).unwrap_or(serial),
        "candidate SOA metadata drifted from RR serial"
    );
    let denial = shadow.cfg.denial;
    let nsec3 = shadow.cfg.nsec3.clone();

    let (redb_path, redb, memory) = if memory_limited {
        let path = candidate_redb_path(data_dir.expect("checked above"), live.cfg.apex.as_str());
        let redb = shadow
            .store
            .as_redb()
            .map(|r| r.share())
            .context("candidate redb missing after build")?;
        (Some(path), Some(redb), None)
    } else {
        let mem = snapshot_memory(shadow.store.as_ref())?;
        (None, None, Some(Arc::new(mem)))
    };
    drop(shadow);

    Ok(RollCandidate {
        id: candidate_id(live.cfg.apex.as_str(), serial, now),
        proposed,
        fingerprint,
        created_at: now_unix(),
        serial,
        unsigned_soa_serial: unsigned,
        redb_path,
        redb,
        memory,
        denial,
        nsec3,
        soa,
    })
}

/// Drop candidate storage (file + handles).
pub fn discard_candidate(cand: &mut RollCandidate) {
    cand.redb = None;
    cand.memory = None;
    if let Some(path) = cand.redb_path.take() {
        let _ = std::fs::remove_file(&path);
    }
}

/// Promote candidate into the live zone's working store and published view.
pub fn promote_candidate_into_live(
    live: &mut InlineZone,
    published: &mut Option<PublishedView>,
    cand: &RollCandidate,
) -> Result<()> {
    match (&cand.redb, &cand.memory) {
        (Some(redb), _) => {
            stream_copy_from_shared(
                redb,
                live.store.as_mut(),
                STREAM_COPY_BATCH,
                cand.serial,
                cand.unsigned_soa_serial,
            )?;
        }
        (_, Some(mem)) => {
            stream_copy_zone(mem.as_ref(), live.store.as_mut(), STREAM_COPY_BATCH)?;
        }
        _ => bail!("candidate_empty"),
    }

    if let Some(pub_view) = published.as_mut() {
        refresh_published_store(pub_view, live.store.as_mut())?;
        // Candidate promote is not a journalled signed diff; secondaries must AXFR.
        pub_view.journal.clear();
        live.store.save_journal(&pub_view.journal)?;
    }
    Ok(())
}

/// Commit proposed advance to key files / roll state, then promote zone bytes.
pub fn commit_candidate(
    zone: &mut InlineZone,
    published: &mut Option<PublishedView>,
    key_dir: &Path,
    cand: &mut RollCandidate,
    hooks: Option<&crate::crypto::rollover::HookConfig>,
    base_policy: ApexDnssecPolicy,
    now: i64,
) -> Result<RollState> {
    let _ = base_policy; // apex already matches proposed policy in candidate bytes
    let state = commit_proposed_advance(key_dir, &cand.proposed, hooks)?;
    promote_candidate_into_live(zone, published, cand)?;
    // Do not sync_apex_dnssec — that would re-sign and diverge from reviewed bytes.
    crate::inline::keys::reload_key_ring(zone, key_dir, now)?;

    discard_candidate(cand);
    Ok(state)
}

/// True when the live zone still matches the candidate fingerprint.
pub fn fingerprint_matches(
    cand: &RollCandidate,
    roll: Option<&RollState>,
    base_serial: u32,
    working_gen: u64,
) -> bool {
    let Some(roll) = roll else {
        return false;
    };
    cand.fingerprint.roll_id == roll.id
        && cand.fingerprint.from_phase == roll.phase.as_str()
        && cand.fingerprint.base_serial == base_serial
        && cand.fingerprint.working_gen == working_gen
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rollover::{RolloverMethod, RolloverPhase, TimingPolicy};
    use crate::inline::state::DenialMode;
    use crate::inline::store::MemoryStore;
    use crate::inline::view::WireRr;
    use crate::rr::types::T_SOA;
    use std::sync::Arc;
    use tempfile::tempdir;

    fn dummy_roll(id: &str, phase: RolloverPhase) -> RollState {
        RollState {
            id: id.into(),
            zone: "example.com.".into(),
            method: RolloverMethod::ZskPrePublication,
            phase,
            phase_since: 0,
            old_key_tags: vec![],
            new_key_tags: vec![],
            old_key_bases: vec![],
            new_key_bases: vec![],
            timing: TimingPolicy::default(),
            next_eligible_at: None,
            blocker: None,
            parent_ds_acked: false,
            parent_ds_remove_acked: false,
            trust_anchor_acked: false,
            resign_percent: 100,
            last_error: None,
            created_at: 0,
            updated_at: 0,
            cds_delete_all: false,
            jfdi_used: false,
            jfdi_reason: None,
            jfdi_at: None,
            hook_last_error: None,
            purge_deleted_keys: true,
            undo_stack: vec![],
            parent_ds_rollback_acked: false,
            parent_ds_remove_rollback_acked: false,
            parent_evidence_seen_at: None,
        }
    }

    fn fingerprint(
        roll_id: &str,
        from_phase: &str,
        base_serial: u32,
        working_gen: u64,
    ) -> CandidateFingerprint {
        CandidateFingerprint {
            roll_id: roll_id.into(),
            from_phase: from_phase.into(),
            base_serial,
            working_gen,
        }
    }

    fn dummy_candidate(fp: CandidateFingerprint) -> RollCandidate {
        let roll = dummy_roll(&fp.roll_id, RolloverPhase::Prepublish);
        RollCandidate {
            id: "cand-test".into(),
            proposed: ProposedAdvance {
                from: RolloverPhase::Prepublish,
                next: RolloverPhase::ActivateNew,
                proposed_state: roll,
                timing_updates: vec![],
                destroy_old_keys: false,
                strip_dnssec: false,
                now: 0,
            },
            fingerprint: fp,
            created_at: 0,
            serial: 2,
            unsigned_soa_serial: 1,
            redb_path: None,
            redb: None,
            memory: Some(Arc::new(MemoryStore::new())),
            denial: DenialMode::Nsec,
            nsec3: None,
            soa: WireRr {
                owner: "example.com.".into(),
                rtype: T_SOA,
                ttl: 3600,
                rdata: vec![],
            },
        }
    }

    #[test]
    fn fingerprint_matches_when_all_fields_agree() {
        let fp = fingerprint("roll-1", "prepublish", 10, 3);
        let cand = dummy_candidate(fp);
        let roll = dummy_roll("roll-1", RolloverPhase::Prepublish);
        assert!(fingerprint_matches(&cand, Some(&roll), 10, 3));
    }

    #[test]
    fn fingerprint_rejects_missing_roll() {
        let cand = dummy_candidate(fingerprint("roll-1", "prepublish", 10, 3));
        assert!(!fingerprint_matches(&cand, None, 10, 3));
    }

    #[test]
    fn fingerprint_rejects_working_gen_drift() {
        let cand = dummy_candidate(fingerprint("roll-1", "prepublish", 10, 3));
        let roll = dummy_roll("roll-1", RolloverPhase::Prepublish);
        assert!(!fingerprint_matches(&cand, Some(&roll), 10, 4));
    }

    #[test]
    fn fingerprint_rejects_serial_drift() {
        let cand = dummy_candidate(fingerprint("roll-1", "prepublish", 10, 3));
        let roll = dummy_roll("roll-1", RolloverPhase::Prepublish);
        assert!(!fingerprint_matches(&cand, Some(&roll), 11, 3));
    }

    #[test]
    fn fingerprint_rejects_phase_drift() {
        let cand = dummy_candidate(fingerprint("roll-1", "prepublish", 10, 3));
        let roll = dummy_roll("roll-1", RolloverPhase::ActivateNew);
        assert!(!fingerprint_matches(&cand, Some(&roll), 10, 3));
    }

    #[test]
    fn fingerprint_rejects_roll_id_drift() {
        let cand = dummy_candidate(fingerprint("roll-1", "prepublish", 10, 3));
        let roll = dummy_roll("roll-other", RolloverPhase::Prepublish);
        assert!(!fingerprint_matches(&cand, Some(&roll), 10, 3));
    }

    #[test]
    fn discard_clears_memory_and_sidecar_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("candidate.redb");
        std::fs::write(&path, b"sidecar").unwrap();
        let mut cand = dummy_candidate(fingerprint("roll-1", "prepublish", 1, 0));
        cand.redb_path = Some(path.clone());
        cand.memory = Some(Arc::new(MemoryStore::new()));
        discard_candidate(&mut cand);
        assert!(cand.redb.is_none());
        assert!(cand.memory.is_none());
        assert!(cand.redb_path.is_none());
        assert!(!path.exists(), "sidecar file should be removed");
    }
}
