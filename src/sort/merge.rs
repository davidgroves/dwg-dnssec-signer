//! K-way merge of sorted spill runs with owner-block coalescing.
//!
//! Each pass has a bounded number of open readers. Intermediate passes copy
//! physical entries intact, so the final count is checked before coalescing.

use crate::mem::{MemoryBudget, Reservation};
use crate::rr::{OwnerBlock, RecordRef};
use crate::sort::arena::{Charges, SortFinish};
use crate::sort::run::{reader_bytes, writer_bytes, RunReader, RunWriter, HEAD_BYTES};
use anyhow::{ensure, Context, Result};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// K-way merge over sorted sources. The heap holds source indices and
/// compares each source's current key in place (no per-pop key copies).
pub struct MergedBlockIter {
    heap: Vec<usize>,
    sources: Vec<Source>,
    declared: u64,
    budget: Option<MemoryBudget>,
    reservations: Vec<Reservation>,
    scratch: Option<TempDir>,
}

struct Source {
    kind: SourceKind,
    cur: Option<OwnerBlock>,
}

enum SourceKind {
    Memory(std::vec::IntoIter<OwnerBlock>),
    Run(RunReader),
}

impl Source {
    fn advance(&mut self) -> Result<()> {
        self.cur = match &mut self.kind {
            SourceKind::Memory(it) => it.next(),
            SourceKind::Run(r) => r.next().transpose()?,
        };
        Ok(())
    }
}

impl MergedBlockIter {
    pub fn from_finish(finish: SortFinish) -> Result<Self> {
        merge_runs(finish)
    }

    pub fn from_memory(blocks: Vec<OwnerBlock>) -> Self {
        let mut blocks = blocks.into_iter();
        let src = Source {
            cur: blocks.next(),
            kind: SourceKind::Memory(blocks),
        };
        Self::with_sources(vec![src])
    }

    pub fn from_runs(paths: Vec<PathBuf>) -> Result<Self> {
        merge_paths(paths, None, &MemoryBudget::new(256 << 20), false)
    }

    fn open_group(paths: &[PathBuf], budget: &MemoryBudget, direct_io: bool) -> Result<Self> {
        // During pop an output block and a second equal-key block may
        // coexist with the new heads. Larger coalescences charge separately.
        let bytes = paths.len() * reader_bytes(direct_io) + 2 * HEAD_BYTES;
        let reservation = budget.reserve(bytes).context("reserving spill readers")?;
        let mut sources = Vec::with_capacity(paths.len());
        let mut declared = 0u64;
        for path in paths {
            let mut reader = RunReader::open(path, direct_io)?;
            declared = declared
                .checked_add(reader.declared)
                .context("spill count overflow")?;
            sources.push(Source {
                cur: reader.next().transpose()?,
                kind: SourceKind::Run(reader),
            });
        }
        let mut it = Self::with_sources(sources);
        it.budget = Some(budget.clone());
        it.reservations.push(reservation);
        it.declared = declared;
        Ok(it)
    }

    fn with_sources(sources: Vec<Source>) -> Self {
        let heap: Vec<usize> = (0..sources.len())
            .filter(|&i| sources[i].cur.is_some())
            .collect();
        let mut it = Self {
            heap,
            sources,
            declared: 0,
            budget: None,
            reservations: Vec::new(),
            scratch: None,
        };
        for pos in (0..it.heap.len() / 2).rev() {
            it.sift_down(pos);
        }
        it
    }

    /// Heap order: (current key, source index) ascending.
    #[inline]
    fn less(&self, a: usize, b: usize) -> bool {
        let ka = self.sources[a]
            .cur
            .as_ref()
            .expect("heap source has block")
            .key
            .as_bytes();
        let kb = self.sources[b]
            .cur
            .as_ref()
            .expect("heap source has block")
            .key
            .as_bytes();
        match ka.cmp(kb) {
            Ordering::Less => true,
            Ordering::Greater => false,
            Ordering::Equal => a < b,
        }
    }

    fn sift_down(&mut self, mut pos: usize) {
        let n = self.heap.len();
        loop {
            let l = 2 * pos + 1;
            if l >= n {
                break;
            }
            let r = l + 1;
            let mut m = l;
            if r < n && self.less(self.heap[r], self.heap[l]) {
                m = r;
            }
            if self.less(self.heap[m], self.heap[pos]) {
                self.heap.swap(m, pos);
                pos = m;
            } else {
                break;
            }
        }
    }

    /// Take the top source's block, advance that source, restore heap order.
    fn pop_top(&mut self) -> Result<OwnerBlock> {
        let top = self.heap[0];
        let block = self.sources[top].cur.take().expect("heap source has block");
        self.sources[top].advance()?;
        if self.sources[top].cur.is_none() {
            self.heap.swap_remove(0);
        }
        if !self.heap.is_empty() {
            self.sift_down(0);
        }
        Ok(block)
    }

    fn next_owner(&mut self) -> Result<OwnerBlock> {
        let mut block = self.pop_top()?;
        let mut extra = Charges::default();
        let mut added_data = 0;
        while let Some(&top) = self.heap.first() {
            let same = self.sources[top]
                .cur
                .as_ref()
                .map(|b| b.key.as_bytes() == block.key.as_bytes())
                .unwrap_or(false);
            if !same {
                break;
            }
            let other = self.pop_top()?;
            ensure!(
                block.owner == other.owner,
                "conflicting owners for one spill key"
            );
            let need = block.records.len() + other.records.len();
            let old = block.records.capacity();
            let new = if need > old { need.max(old * 2) } else { old };
            if let Some(budget) = &self.budget {
                added_data += other
                    .records
                    .iter()
                    .map(|r| r.rdata.capacity())
                    .sum::<usize>();
                let transient = if new > old { old } else { 0 };
                extra.cover(
                    budget,
                    added_data + (new + transient) * size_of::<RecordRef>(),
                )?;
            }
            if new > old {
                block.records.try_reserve_exact(new - block.records.len())?;
            }
            block.records.extend(other.records);
        }
        block.sort_records();
        Ok(block)
    }
}

impl Iterator for MergedBlockIter {
    type Item = Result<OwnerBlock>;

    fn next(&mut self) -> Option<Self::Item> {
        let next = (!self.heap.is_empty()).then(|| self.next_owner());
        if !matches!(next, Some(Ok(_))) {
            // Fail once and fuse. Do not resume with a partially consumed heap.
            self.heap.clear();
            self.sources.clear();
            self.reservations.clear();
            self.scratch = None;
        }
        next
    }
}

pub fn merge_runs(finish: SortFinish) -> Result<MergedBlockIter> {
    merge_runs_bounded(finish, &MemoryBudget::new(256 << 20), false)
}

pub fn merge_runs_bounded(
    finish: SortFinish,
    budget: &MemoryBudget,
    direct_io: bool,
) -> Result<MergedBlockIter> {
    match finish {
        SortFinish::Memory {
            blocks,
            reservations,
            ..
        } => {
            let mut iter = MergedBlockIter::from_memory(blocks);
            iter.budget = Some(budget.clone());
            iter.reservations = reservations;
            Ok(iter)
        }
        SortFinish::Runs {
            paths,
            owner_estimate,
        } => merge_paths(paths, Some(owner_estimate), budget, direct_io),
    }
}

fn descriptor_limit() -> usize {
    use rustix::process::{getrlimit, Resource};
    let limit = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    #[cfg(target_os = "macos")]
    const FD_DIR: &str = "/dev/fd";
    #[cfg(not(target_os = "macos"))]
    const FD_DIR: &str = "/proc/self/fd";
    // A reduced limit can leave inherited descriptors above the limit;
    // those do not occupy any of the slots we can actually use.
    let open = std::fs::read_dir(FD_DIR)
        .map(|dir| {
            let fds = dir
                .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u64>().ok())
                .filter(|&fd| fd < limit);
            // Only count live slots, not every numeric device node.
            #[cfg(target_os = "macos")]
            let fds = fds.filter(|&fd| {
                // SAFETY: F_GETFD takes no pointer and a closed fd yields EBADF.
                unsafe { libc::fcntl(fd as libc::c_int, libc::F_GETFD) != -1 }
            });
            fds.count().saturating_sub(1) // the directory handle itself
        })
        .unwrap_or(8);
    let free = limit.saturating_sub(open as u64);
    // Reserve a pass writer and, where possible, downstream descriptors.
    free.saturating_sub((free / 2).clamp(1, 8)).min(512) as usize
}

fn fan_in(remaining: usize, descriptors: usize, direct_io: bool) -> usize {
    let per_reader = reader_bytes(direct_io);
    let overhead = 2 * HEAD_BYTES + writer_bytes(direct_io);
    // Leave space for the pipeline that consumes the final merge, but
    // permit a two-way pass in tiny budgets if that much is available.
    let share = (remaining / 6)
        .max(overhead + 2 * per_reader)
        .min(remaining);
    descriptors.min(share.saturating_sub(overhead) / per_reader)
}

fn merge_paths(
    mut paths: Vec<PathBuf>,
    expected: Option<u64>,
    budget: &MemoryBudget,
    direct_io: bool,
) -> Result<MergedBlockIter> {
    if paths.is_empty() {
        ensure!(expected.unwrap_or(0) == 0, "missing all spill entries");
        return Ok(MergedBlockIter::from_memory(Vec::new()));
    }
    let width = fan_in(budget.remaining(), descriptor_limit(), direct_io);
    ensure!(
        width >= paths.len().min(2),
        "insufficient memory or file descriptors for spill merge"
    );
    // All passes are siblings, so the previous pass can be removed as
    // soon as its replacement is complete. Never unlink caller-owned runs.
    let root = paths[0]
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_owned();
    let mut scratch = None;
    while paths.len() > width {
        let dir = tempfile::Builder::new()
            .prefix("merge-")
            .tempdir_in(&root)?;
        let mut next = Vec::with_capacity(paths.len().div_ceil(width));
        for (index, group) in paths.chunks(width).enumerate() {
            let path = dir.path().join(format!("run-{index:06}.bin"));
            let _writer = budget.reserve(writer_bytes(direct_io))?;
            let mut iter = MergedBlockIter::open_group(group, budget, direct_io)?;
            let mut writer = RunWriter::create(&path, iter.declared, direct_io)?;
            while !iter.heap.is_empty() {
                let block = iter.pop_top()?;
                writer.push(&block, &block.records)?;
            }
            writer.finish()?;
            next.push(path);
        }
        scratch = Some(dir);
        paths = next;
    }
    let mut iter = MergedBlockIter::open_group(&paths, budget, direct_io)?;
    if let Some(expected) = expected {
        ensure!(
            expected == iter.declared,
            "expected {expected} spill entries, found {}",
            iter.declared
        );
    }
    iter.scratch = scratch;
    Ok(iter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::encode_sort_key;
    use crate::sort::run::SpillRun;
    use crate::sort::SortArena;
    use std::fs;

    fn block(owner: &str, rdata: u8) -> OwnerBlock {
        let key = encode_sort_key(owner, "example.com.").unwrap();
        let mut b = OwnerBlock::new(key, owner.to_string());
        b.push(1, 300, vec![192, 0, 2, rdata]);
        b
    }

    #[test]
    fn rejects_truncation_counts_and_trailing_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("run");
        SpillRun::write(&path, &[block("a.example.com.", 1)], false)?;
        let mut bytes = fs::read(&path)?;
        for end in 0..bytes.len() {
            fs::write(&path, &bytes[..end])?;
            assert!(SpillRun::read_all(&path).is_err(), "truncated at {end}");
        }
        for n in [0u64, 2] {
            bytes[8..16].copy_from_slice(&n.to_le_bytes());
            fs::write(&path, &bytes)?;
            assert!(SpillRun::read_all(&path).is_err());
        }
        bytes[8..16].copy_from_slice(&1u64.to_le_bytes());
        fs::write(&path, &bytes)?;
        assert!(merge_runs(SortFinish::Runs {
            paths: vec![path.clone()],
            owner_estimate: 2
        })
        .is_err());
        bytes.push(0);
        fs::write(&path, bytes)?;
        let mut merged = MergedBlockIter::from_runs(vec![path])?;
        assert!(merged.next().unwrap().is_err());
        assert!(merged.next().is_none());
        Ok(())
    }

    #[test]
    fn rejects_invalid_frame_lengths_and_malformed_entries() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("run");
        SpillRun::write(&path, &[block("a.example.com.", 1)], false)?;
        let good = fs::read(&path)?;
        for offset in [16, 20] {
            let mut bytes = good.clone();
            bytes[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            fs::write(&path, bytes)?;
            assert!(SpillRun::read_all(&path).is_err());
        }
        let frame = lz4_flex::block::decompress_size_prepended(&good[20..])?;
        let check = |bad: &[u8]| -> Result<()> {
            let mut bytes = good[..16].to_vec();
            let compressed = lz4_flex::block::compress_prepend_size(bad);
            bytes.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&compressed);
            fs::write(&path, bytes)?;
            assert!(SpillRun::read_all(&path).is_err());
            Ok(())
        };
        check(&frame[..3])?;
        check(&frame[..frame.len() - 1])?;
        let mut bad = frame.clone();
        bad[4] = 1; // No shared prefix is possible on the first entry.
        check(&bad)?;
        bad = frame.clone();
        bad[7] ^= 1; // Key suffix must match the serialized key.
        check(&bad)?;
        bad = frame.clone();
        bad.push(0);
        check(&bad)?;
        bad[..4].copy_from_slice(&((frame.len() - 3) as u32).to_le_bytes());
        check(&bad)?; // Extra byte *inside* the entry.
        Ok(())
    }

    #[test]
    fn bounded_passes_preserve_entries_until_final_coalescing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let budget = MemoryBudget::new(64 << 20);
        let _busy = budget.reserve(budget.remaining() - (8 << 20))?;
        let baseline = budget.allocated();
        assert_eq!(fan_in(budget.remaining(), 64, false), 2);
        assert_eq!(fan_in(1 << 30, 3, false), 3);
        let mut paths = Vec::new();
        for i in 0..19 {
            let path = dir.path().join(format!("run-{i}"));
            SpillRun::write(
                &path,
                &[
                    block("a.example.com.", i),
                    block(&format!("h{i:02}.example.com."), i),
                ],
                false,
            )?;
            paths.push(path);
        }
        let mut iter = merge_runs_bounded(
            SortFinish::Runs {
                owner_estimate: 38,
                paths: paths.clone(),
            },
            &budget,
            false,
        )?;
        assert!(iter.sources.len() <= 2);
        assert!(iter.scratch.is_some());
        assert!(budget.allocated() > baseline);
        let merged = iter.by_ref().collect::<Result<Vec<_>>>()?;
        assert_eq!(merged.len(), 20);
        assert_eq!(merged[0].records.len(), 19);
        assert!(merged.windows(2).all(|w| w[0].key < w[1].key));
        assert_eq!(budget.allocated(), baseline);
        // A late read error in an intermediate pass must not publish a prefix.
        let mut bytes = fs::read(&paths[17])?;
        bytes.push(0);
        fs::write(&paths[17], bytes)?;
        assert!(merge_runs_bounded(
            SortFinish::Runs {
                paths,
                owner_estimate: 38
            },
            &budget,
            false
        )
        .is_err());
        assert_eq!(budget.allocated(), baseline);
        assert_eq!(fs::read_dir(dir.path())?.count(), 19);
        Ok(())
    }

    #[test]
    fn large_owner_crosses_frames_and_late_errors_reach_merge() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("large");
        let mut owner = block("a.example.com.", 1);
        for n in 0..6 {
            owner.push(16, 300, vec![n; 60_000]);
        }
        SpillRun::write(&path, &[owner], false)?;
        let merged = MergedBlockIter::from_runs(vec![path.clone()])?.collect::<Result<Vec<_>>>()?;
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].records.len(), 7);
        let len = path.metadata()?.len();
        fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_len(len - 1)?;
        let mut iter = MergedBlockIter::from_runs(vec![path])?;
        assert!(iter.next().unwrap().is_err());
        assert!(iter.next().is_none());
        Ok(())
    }

    #[test]
    fn arena_charges_capacity_and_releases_on_handoff_and_failure() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let budget = MemoryBudget::new(64 << 20);
        let mut arena = SortArena::new(&budget, dir.path().to_owned(), false);
        let mut b = block("a.example.com.", 1);
        b.records[0].rdata.reserve_exact(96 << 10);
        arena.push_block(b)?;
        assert!(budget.allocated() >= 96 << 10);
        let it = merge_runs_bounded(arena.finish()?, &budget, false)?;
        assert!(budget.allocated() >= 96 << 10);
        drop(it);
        assert_eq!(budget.allocated(), 0);
        let mut bad = SortArena::new(&budget, dir.path().join("missing"), false);
        bad.push_block(block("a.example.com.", 1))?;
        assert!(bad.finish_runs(&mut |_| {}).is_err());
        assert_eq!(budget.allocated(), 0);
        Ok(())
    }

    #[test]
    fn tiny_budget_spills_fragments_not_individual_records() -> Result<()> {
        use crate::zonefile::ParsedRecord;
        let dir = tempfile::tempdir()?;
        let budget = MemoryBudget::new(8 << 20);
        let mut arena = SortArena::new(&budget, dir.path().to_owned(), false);
        for i in (0..5000).rev() {
            let owner = format!("h{i:04}.example.com.");
            arena.push_record(ParsedRecord {
                key: encode_sort_key(&owner, "example.com.").unwrap(),
                owner,
                rtype: 1,
                ttl: 300,
                rdata: vec![192, 0, 2, 1],
                strip: false,
            })?;
        }
        assert_eq!(arena.record_count_estimate(), 5000);
        let finish = arena.finish()?;
        assert!(
            matches!(&finish, SortFinish::Runs { paths, .. } if (2..32).contains(&paths.len()))
        );
        assert_eq!(budget.allocated(), 0);
        let mut merged = merge_runs_bounded(finish, &budget, false)?;
        for i in 0..5000 {
            assert_eq!(
                merged.next().unwrap()?.owner,
                format!("h{i:04}.example.com.")
            );
        }
        assert!(merged.next().is_none());
        assert_eq!(budget.allocated(), 0);
        Ok(())
    }

    #[test]
    fn merges_runs_in_order_and_coalesces_equal_keys() {
        let dir = tempfile::tempdir().unwrap();
        let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let mut paths = Vec::new();
        // Three runs; "c" and "f" appear in two runs each (must coalesce).
        let layout: [&[&str]; 3] = [&["a", "c", "f", "h"], &["b", "c", "e"], &["d", "f", "g"]];
        for (i, owners) in layout.iter().enumerate() {
            let blocks: Vec<OwnerBlock> = owners
                .iter()
                .map(|n| block(&format!("{n}.example.com."), i as u8 + 1))
                .collect();
            let path = dir.path().join(format!("run-{i}.bin"));
            SpillRun::write(&path, &blocks, false).unwrap();
            paths.push(path);
        }
        let merged = MergedBlockIter::from_runs(paths)
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        let got: Vec<&str> = merged.iter().map(|b| b.owner.as_str()).collect();
        let want: Vec<String> = names.iter().map(|n| format!("{n}.example.com.")).collect();
        assert_eq!(got, want.iter().map(String::as_str).collect::<Vec<_>>());
        for b in &merged {
            let expect = match b.owner.as_str() {
                "c.example.com." | "f.example.com." => 2,
                _ => 1,
            };
            assert_eq!(b.records.len(), expect, "{}", b.owner);
        }
    }
}
