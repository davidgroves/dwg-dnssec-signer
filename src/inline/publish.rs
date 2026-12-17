//! Periodic vs stream publish policy for the inline daemon.

use crate::inline::config::PublishMode;
use crate::inline::diff::{RrChange, SignedDiff};
use crate::inline::journal::DiffJournal;
use crate::inline::store::{snapshot_memory, MemoryStore, ZoneStore};
use anyhow::{bail, Result};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Resolved publish behaviour for one zone.
#[derive(Debug, Clone)]
pub struct PublishPolicy {
    pub mode: PublishMode,
    /// Coalesce interval when [`PublishMode::Periodic`]; unused for stream.
    pub interval_secs: u64,
}

impl Default for PublishPolicy {
    fn default() -> Self {
        Self {
            mode: PublishMode::Stream,
            interval_secs: 0,
        }
    }
}

impl PublishPolicy {
    pub fn stream() -> Self {
        Self::default()
    }

    pub fn periodic(interval_secs: u64) -> Self {
        Self {
            mode: PublishMode::Periodic,
            interval_secs: interval_secs.max(1),
        }
    }

    pub fn is_periodic(&self) -> bool {
        matches!(self.mode, PublishMode::Periodic)
    }

    pub fn bump_serial_on_mutate(&self) -> bool {
        !self.is_periodic()
    }
}

/// How secondary-visible content is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishedKind {
    /// Full in-RAM clone of the zone (small zones / uncapped).
    Memory,
    /// Published tables inside the zone's redb (memory-capped / large zones).
    Durable,
}

/// Frozen secondary-visible zone content + IXFR journal.
pub struct PublishedView {
    pub kind: PublishedKind,
    /// Present when [`PublishedKind::Memory`]. `Arc` so AXFR can stream without
    /// holding [`crate::inline::serve::ServeState`].
    pub store: Option<Arc<MemoryStore>>,
    pub journal: DiffJournal,
}

impl PublishedView {
    pub fn from_memory(store: &dyn ZoneStore, journal_cap: usize) -> Result<Self> {
        Ok(Self {
            kind: PublishedKind::Memory,
            store: Some(Arc::new(snapshot_memory(store)?)),
            journal: DiffJournal::new(journal_cap),
        })
    }

    /// Durable published generation: content lives in redb `pdata`/… tables.
    pub fn durable(journal_cap: usize) -> Self {
        Self {
            kind: PublishedKind::Durable,
            store: None,
            journal: DiffJournal::new(journal_cap),
        }
    }

    pub fn is_durable(&self) -> bool {
        matches!(self.kind, PublishedKind::Durable)
    }

    pub fn memory_store(&self) -> Option<&MemoryStore> {
        self.store.as_deref()
    }

    pub fn memory_store_arc(&self) -> Option<Arc<MemoryStore>> {
        self.store.clone()
    }

    pub fn soa_serial_memory(&self) -> Option<u32> {
        self.store.as_ref().map(|s| s.soa_serial().unwrap_or(0))
    }
}

/// Outcome of a working-zone mutation, routed through the publish choke point.
pub enum MutationKind {
    /// Signed RR changes (UPDATE / resign).
    Diff(SignedDiff),
    /// Upstream AXFR / full reload — clears outbound IXFR journal (secondaries must AXFR).
    /// Upstream IXFR uses [`Self::Diff`] instead so slightly-behind peers can catch up.
    IngressReplace,
}

/// Accumulated unpublished state for periodic mode.
#[derive(Default)]
pub struct PendingPublish {
    pub changes: Vec<RrChange>,
    pub dirty: bool,
    /// Next publish should clear the secondary journal (AXFR fallback).
    pub journal_reset: bool,
    /// When the current dirty window started (first unpublished mutation).
    pub dirty_since: Option<Instant>,
    pub last_publish: Option<Instant>,
}

impl PendingPublish {
    pub fn note_diff(&mut self, diff: SignedDiff) {
        if !self.dirty {
            self.dirty_since = Some(Instant::now());
        }
        self.changes.extend(diff.changes);
        self.dirty = true;
    }

    pub fn note_ingress_replace(&mut self) {
        if !self.dirty {
            self.dirty_since = Some(Instant::now());
        }
        self.changes.clear();
        self.journal_reset = true;
        self.dirty = true;
    }

    pub fn take_for_publish(&mut self) -> (Vec<RrChange>, bool) {
        let changes = std::mem::take(&mut self.changes);
        let reset = self.journal_reset;
        self.journal_reset = false;
        self.dirty = false;
        self.dirty_since = None;
        self.last_publish = Some(Instant::now());
        (changes, reset)
    }

    pub fn publish_due(&self, interval: Duration) -> bool {
        match self.dirty_since {
            Some(t) => t.elapsed() >= interval,
            None => false,
        }
    }
}

/// Refresh published content from the working store (full snapshot / copy).
///
/// Prefer [`refresh_published_store_with_diff`] on the periodic durable path so
/// cutover stays O(changes). Full copy remains correct for Memory published
/// views, candidate promote, and first-seed.
pub fn refresh_published_store(
    published: &mut PublishedView,
    working: &mut dyn ZoneStore,
) -> Result<()> {
    refresh_published_store_with_diff(published, working, "", &[], true)
}

/// Refresh published content, applying `changes` into durable published tables
/// when possible.
///
/// `force_full` selects a full working→published copy (ingress AXFR replace /
/// journal reset / first publish / empty recovery diff). Memory published views
/// always snapshot.
pub fn refresh_published_store_with_diff(
    published: &mut PublishedView,
    working: &mut dyn ZoneStore,
    apex: &str,
    changes: &[crate::inline::diff::RrChange],
    force_full: bool,
) -> Result<()> {
    match published.kind {
        PublishedKind::Memory => {
            published.store = Some(Arc::new(snapshot_memory(working)?));
            Ok(())
        }
        PublishedKind::Durable => {
            let redb = working
                .as_redb_mut()
                .ok_or_else(|| anyhow::anyhow!("durable publish requires RedbStore"))?;
            redb.apply_changes_to_published(apex, changes, force_full)
        }
    }
}

pub fn published_serial(published: &PublishedView, working: &dyn ZoneStore) -> Result<u32> {
    match published.kind {
        PublishedKind::Memory => Ok(published.soa_serial_memory().unwrap_or(0)),
        PublishedKind::Durable => {
            let redb = working
                .as_redb()
                .ok_or_else(|| anyhow::anyhow!("durable publish requires RedbStore"))?;
            Ok(redb.published_soa_serial()?.unwrap_or_else(|| {
                // Not yet published: fall back to working serial at bootstrap.
                working.soa_serial().unwrap_or(0)
            }))
        }
    }
}

pub fn ensure_durable_seed(working: &mut dyn ZoneStore) -> Result<()> {
    let redb = working
        .as_redb_mut()
        .ok_or_else(|| anyhow::anyhow!("durable publish requires RedbStore"))?;
    if redb.published_soa_serial()?.is_none() {
        redb.copy_working_to_published()?;
    }
    Ok(())
}

pub fn require_redb_for_durable(working: &dyn ZoneStore) -> Result<()> {
    if working.as_redb().is_none() {
        bail!("periodic publish under memory_limit requires redb (data_dir)");
    }
    Ok(())
}
