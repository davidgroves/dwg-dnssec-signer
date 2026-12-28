//! In-place sort with at most one other fragment being written. Each fragment
//! owns its budget charges until the blocks are dropped or handed to merge.

use crate::mem::{MemoryBudget, Reservation};
use crate::rr::{OwnerBlock, RecordRef};
use crate::sort::run::{writer_bytes, SpillRun};
use crate::zonefile::ParsedRecord;
use anyhow::{ensure, Context, Result};
use std::path::PathBuf;
use std::thread::JoinHandle;

#[derive(Debug, Clone)]
pub enum SpillEvent {
    Begin {
        run_id: usize,
        owners: usize,
        bytes: usize,
        path: PathBuf,
    },
    End {
        run_id: usize,
        path: PathBuf,
    },
}

/// Amortise atomic reservations without charging a whole multi-GiB arena
/// for a small zone. Grow only at capacity changes, never per record.
#[derive(Default)]
pub(super) struct Charges {
    pub(super) tokens: Vec<Reservation>,
    held: usize,
}

impl Charges {
    pub(super) fn cover(&mut self, budget: &MemoryBudget, bytes: usize) -> Result<()> {
        if bytes > self.held {
            let need = bytes - self.held;
            let chunk = self.held.clamp(64 * 1024, 1024 * 1024);
            let take = need.max(chunk.min(budget.remaining()));
            self.tokens.push(budget.reserve(take)?);
            self.held += take;
        }
        Ok(())
    }
}

pub struct SortArena {
    blocks: Vec<OwnerBlock>,
    bytes: usize,
    records: usize,
    budget: Option<MemoryBudget>,
    charges: Charges,
    spill_at: usize,
    spill_dir: PathBuf,
    runs: Vec<PathBuf>,
    direct_io: bool,
    spilled_owners: u64,
    pending: Option<JoinHandle<Result<(PathBuf, u64)>>>,
}

impl SortArena {
    pub fn new(budget: &MemoryBudget, spill_dir: PathBuf, direct_io: bool) -> Self {
        let mut capacity = budget.sort_arena_target();
        // Keep the warning-only, tiny-limit path useful for forced spills,
        // even if the budget has a larger minimum working-set floor.
        if budget.hard_limit() <= 32 * 1024 * 1024 {
            capacity = capacity.min(512 * 1024);
        }
        let mut arena = Self::with_capacity(capacity.max(128 * 1024), spill_dir, direct_io);
        arena.budget = Some(budget.clone());
        arena
    }

    /// For parser shards whose caller already reserved the capacity of both
    /// fragments and per-worker writer scratch on the shared budget.
    pub fn with_capacity(capacity: usize, spill_dir: PathBuf, direct_io: bool) -> Self {
        Self {
            blocks: Vec::new(),
            bytes: 0,
            records: 0,
            budget: None,
            charges: Charges::default(),
            spill_at: (capacity / 2).max(1024),
            spill_dir,
            runs: Vec::new(),
            direct_io,
            spilled_owners: 0,
            pending: None,
        }
    }

    pub fn push_record(&mut self, rec: ParsedRecord) -> Result<()> {
        self.push_record_notified(rec, &mut |_| {})
    }

    pub fn push_record_notified(
        &mut self,
        rec: ParsedRecord,
        notify: &mut dyn FnMut(SpillEvent),
    ) -> Result<()> {
        self.poll_pending(notify)?;
        if let Some(last) = self.blocks.last() {
            if last.key == rec.key {
                ensure!(
                    last.owner == rec.owner,
                    "conflicting owners for one sort key"
                );
                let (growth, transient) = growth(&last.records);
                let additional = rec.rdata.capacity() + growth;
                if self.bytes + additional + transient <= self.spill_at {
                    self.charge(additional, transient)?;
                    let last = self.blocks.last_mut().expect("non-empty owner blocks");
                    grow(&mut last.records, growth)?;
                    last.push(rec.rtype, rec.ttl, rec.rdata);
                    self.bytes += additional;
                    self.records += 1;
                    return Ok(());
                }
                self.start_async_spill(notify)?;
            }
        }
        let mut block = OwnerBlock::new(rec.key, rec.owner);
        // Count the first record array before allocating it.
        let bytes = block.key.0.capacity()
            + block.owner.capacity()
            + rec.rdata.capacity()
            + size_of::<RecordRef>();
        self.prepare_block(bytes, notify)?;
        block.records.try_reserve_exact(1)?;
        block.push(rec.rtype, rec.ttl, rec.rdata);
        self.blocks.push(block);
        self.records += 1;
        Ok(())
    }

    pub fn push_block(&mut self, block: OwnerBlock) -> Result<()> {
        self.poll_pending(&mut |_| {})?;
        ensure!(!block.records.is_empty(), "cannot sort empty owner block");
        let bytes = block.key.0.capacity()
            + block.owner.capacity()
            + block.records.capacity() * size_of::<RecordRef>()
            + block
                .records
                .iter()
                .map(|r| r.rdata.capacity())
                .sum::<usize>();
        self.prepare_block(bytes, &mut |_| {})?;
        self.records += block.records.len();
        self.blocks.push(block);
        Ok(())
    }

    fn prepare_block(&mut self, bytes: usize, notify: &mut dyn FnMut(SpillEvent)) -> Result<()> {
        let (mut growth_bytes, mut transient) = growth(&self.blocks);
        if !self.blocks.is_empty() && self.bytes + bytes + growth_bytes + transient > self.spill_at
        {
            self.start_async_spill(notify)?;
            (growth_bytes, transient) = growth(&self.blocks);
        }
        self.charge(bytes + growth_bytes, transient)?;
        grow(&mut self.blocks, growth_bytes)?;
        self.bytes += bytes + growth_bytes;
        Ok(())
    }

    fn charge(&mut self, additional: usize, transient: usize) -> Result<()> {
        if let Some(budget) = &self.budget {
            // During reallocation both the old and new arrays can be live.
            self.charges
                .cover(budget, self.bytes + additional + transient)?;
        }
        Ok(())
    }

    fn poll_pending(&mut self, notify: &mut dyn FnMut(SpillEvent)) -> Result<()> {
        if self.pending.as_ref().is_some_and(JoinHandle::is_finished) {
            self.wait_pending(notify)?;
        }
        Ok(())
    }

    fn wait_pending(&mut self, notify: &mut dyn FnMut(SpillEvent)) -> Result<()> {
        if let Some(worker) = self.pending.take() {
            let run_id = self.runs.len();
            let (path, entries) = worker
                .join()
                .map_err(|_| anyhow::anyhow!("spill worker {run_id} panicked"))??;
            self.spilled_owners += entries;
            self.runs.push(path.clone());
            notify(SpillEvent::End { run_id, path });
        }
        Ok(())
    }

    fn start_async_spill(&mut self, notify: &mut dyn FnMut(SpillEvent)) -> Result<()> {
        self.wait_pending(notify)?;
        if self.blocks.is_empty() {
            return Ok(());
        }
        let direct_io = self.direct_io;
        let scratch = self
            .budget
            .as_ref()
            .map(|b| b.reserve(writer_bytes(direct_io)))
            .transpose()?;
        let run_id = self.runs.len();
        let path = self.spill_dir.join(format!("run-{run_id:06}.bin"));
        notify(SpillEvent::Begin {
            run_id,
            owners: self.blocks.len(),
            bytes: self.bytes,
            path: path.clone(),
        });
        let mut blocks = std::mem::take(&mut self.blocks);
        let charges = std::mem::take(&mut self.charges);
        self.bytes = 0;
        self.pending = Some(
            std::thread::Builder::new()
                .name(format!("spill-{run_id:06}"))
                .spawn(move || {
                    // Parser shards can occupy every Rayon worker waiting
                    // to join their spills. Never queue this sort on Rayon.
                    blocks.sort_unstable_by(|a, b| a.key.cmp(&b.key));
                    let count = SpillRun::write_counted(&path, &blocks, direct_io)
                        .with_context(|| format!("writing spill {}", path.display()));
                    drop(blocks);
                    drop((charges, scratch));
                    Ok((path, count?))
                })
                .context("spawn spill worker")?,
        );
        Ok(())
    }

    pub fn finish(self) -> Result<SortFinish> {
        self.finish_notified(&mut |_| {})
    }

    pub fn finish_notified(mut self, notify: &mut dyn FnMut(SpillEvent)) -> Result<SortFinish> {
        self.wait_pending(notify)?;
        if self.runs.is_empty() {
            use rayon::slice::ParallelSliceMut;
            // As on disk, defer coalescing to the final merge instead of
            // allocating a second owner array or growing record vectors.
            self.blocks.par_sort_unstable_by(|a, b| a.key.cmp(&b.key));
            return Ok(SortFinish::Memory {
                owner_estimate: self.blocks.len() as u64,
                blocks: std::mem::take(&mut self.blocks),
                reservations: std::mem::take(&mut self.charges.tokens),
            });
        }
        let (paths, owner_estimate) = self.finish_runs(notify)?;
        Ok(SortFinish::Runs {
            paths,
            owner_estimate,
        })
    }

    pub fn finish_runs(
        mut self,
        notify: &mut dyn FnMut(SpillEvent),
    ) -> Result<(Vec<PathBuf>, u64)> {
        self.start_async_spill(notify)?;
        self.wait_pending(notify)?;
        Ok((std::mem::take(&mut self.runs), self.spilled_owners))
    }

    pub fn record_count_estimate(&self) -> usize {
        self.records
    }
}

impl Drop for SortArena {
    fn drop(&mut self) {
        // On an earlier parse error, do not race workspace cleanup.
        if let Some(worker) = self.pending.take() {
            let _ = worker.join();
        }
    }
}

/// (Net growth, old capacity potentially still live during reallocation).
fn growth<T>(v: &Vec<T>) -> (usize, usize) {
    if v.len() == v.capacity() {
        (
            v.capacity().max(1) * size_of::<T>(),
            v.capacity() * size_of::<T>(),
        )
    } else {
        (0, 0)
    }
}

fn grow<T>(v: &mut Vec<T>, bytes: usize) -> Result<()> {
    if bytes > 0 {
        v.try_reserve_exact(bytes / size_of::<T>())?;
    }
    Ok(())
}

pub enum SortFinish {
    Memory {
        blocks: Vec<OwnerBlock>,
        owner_estimate: u64,
        reservations: Vec<Reservation>,
    },
    Runs {
        paths: Vec<PathBuf>,
        owner_estimate: u64,
    },
}

impl SortFinish {
    pub fn owner_estimate(&self) -> u64 {
        match self {
            Self::Memory { owner_estimate, .. } | Self::Runs { owner_estimate, .. } => {
                *owner_estimate
            }
        }
    }
}
