//! Fixed-size NSEC3 tuples and hash-prefix bucket store.

use crate::mem::{SpillReader, SpillWriter, SPILL_BUFFER_BYTES};
use anyhow::{ensure, Context, Result};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::vec::IntoIter;

/// 20-byte hash + u32 bitmap id.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Nsec3Tuple {
    pub hash: [u8; 20],
    pub bitmap_id: u32,
}

impl Nsec3Tuple {
    pub fn to_bytes(self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[..20].copy_from_slice(&self.hash);
        out[20..].copy_from_slice(&self.bitmap_id.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8; 24]) -> Self {
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&b[..20]);
        let bitmap_id = u32::from_le_bytes(
            b[20..]
                .try_into()
                .expect("NSEC3 tuple bitmap id is 4 bytes"),
        );
        Self { hash, bitmap_id }
    }
}

const MAX_FAN_IN: usize = 16;
const BUFFERED_BYTES: usize = 8192;

#[derive(Default)]
struct Bucket {
    count: usize,
    buffer: Vec<Nsec3Tuple>,
}

/// Every initial fragment except the last has exactly `width` tuples.
/// This remains true after each merge pass, so even a maximally skewed
/// bucket needs no in-memory list of paths or per-fragment metadata.
#[derive(Clone, Copy)]
struct Pass {
    bucket: usize,
    level: usize,
    count: usize,
    width: usize,
}

impl Pass {
    fn runs(self) -> usize {
        self.count.div_ceil(self.width)
    }

    fn run_len(self, index: usize) -> usize {
        self.width.min(self.count - index * self.width)
    }
}

struct Fragments {
    dir: PathBuf,
    direct_io: bool,
    fan_in: usize,
    buckets: usize,
}

impl Fragments {
    // Direct I/O already has an aligned buffer in the transport.
    fn buffer_size(&self) -> usize {
        if self.direct_io {
            0
        } else {
            BUFFERED_BYTES
        }
    }

    fn path(&self, pass: Pass, index: usize) -> PathBuf {
        self.dir.join(format!(
            "nsec3-bucket-{:03}-{}-{index}.bin",
            pass.bucket, pass.level
        ))
    }

    fn write(
        &self,
        pass: Pass,
        index: usize,
        tuples: impl Iterator<Item = Result<Nsec3Tuple>>,
    ) -> Result<()> {
        let path = self.path(pass, index);
        let out = SpillWriter::create(&path, self.direct_io)
            .with_context(|| format!("create NSEC3 fragment {}", path.display()))?;
        let mut out = BufWriter::with_capacity(self.buffer_size(), out);
        let expected = pass.run_len(index);
        out.write_all(&(expected as u64).to_le_bytes())?;
        let mut count = 0;
        for tuple in tuples {
            out.write_all(&tuple?.to_bytes())?;
            count += 1;
        }
        ensure!(count == expected, "NSEC3 fragment output count mismatch");
        out.flush().context("finalize NSEC3 fragment")
    }

    fn merge(&self, mut pass: Pass) -> Result<Merge> {
        while pass.runs() > self.fan_in {
            let next = Pass {
                level: pass.level + 1,
                width: pass.width.saturating_mul(self.fan_in),
                ..pass
            };
            for i in 0..next.runs() {
                let start = i * self.fan_in;
                let group = start..(start + self.fan_in).min(pass.runs());
                let inputs = Merge::open(self, pass, group.clone())?;
                self.write(next, i, inputs)?;
                for index in group {
                    std::fs::remove_file(self.path(pass, index))?;
                }
            }
            pass = next;
        }
        Merge::open(self, pass, 0..pass.runs())
    }
}

/// Hash-prefix buckets with bounded, sorted spills. The caller reserves
/// `memory` until the sorted iterator has been consumed or dropped.
pub struct TupleStore {
    buckets: Vec<Bucket>,
    width: usize,
    files: Fragments,
    spilled: bool,
}

impl TupleStore {
    pub fn new(spill_dir: PathBuf, memory: usize) -> Self {
        Self::with_io(spill_dir, memory, false)
    }

    pub fn with_io(spill_dir: PathBuf, memory: usize, direct_io: bool) -> Self {
        // Leave space for paths, metadata and allocator size classes. During
        // ingestion only one writer overlaps the bucket buffers. Before any
        // merge we release ALL bucket buffers, reusing their bytes for I/O.
        let available = memory.saturating_sub(4096 + 4 * spill_dir.capacity());
        let available = available - available / 5;
        let n = (available / (128 * 1024)).clamp(1, 256);
        let available = available.saturating_sub(n * size_of::<Bucket>());
        // One buffer plus reader state, one heap entry and allocation overhead.
        let io_slot = 1024
            + if direct_io {
                SPILL_BUFFER_BYTES
            } else {
                BUFFERED_BYTES
            };
        let fan_in = (available / io_slot).saturating_sub(1).min(MAX_FAN_IN);
        let arena = if fan_in >= 2 {
            available - io_slot
        } else {
            available
        };
        let width = arena / n / size_of::<Nsec3Tuple>();
        let n = if width == 0 { 0 } else { n };
        Self {
            buckets: (0..n).map(|_| Bucket::default()).collect(),
            width,
            files: Fragments {
                dir: spill_dir,
                direct_io,
                fan_in,
                buckets: n,
            },
            spilled: false,
        }
    }

    pub fn push(&mut self, tuple: Nsec3Tuple) -> Result<()> {
        ensure!(self.width > 0, "insufficient memory for NSEC3 tuples");
        let b = usize::from(tuple.hash[0]) * self.files.buckets / 256;
        if self.buckets[b].buffer.len() == self.width {
            self.spill(b)?;
        }
        let bucket = &mut self.buckets[b];
        if bucket.buffer.capacity() == 0 {
            bucket.buffer.try_reserve_exact(self.width)?;
        }
        bucket.buffer.push(tuple);
        bucket.count += 1;
        Ok(())
    }

    fn spill(&mut self, b: usize) -> Result<()> {
        if !self.spilled {
            ensure!(
                self.files.fan_in >= 2,
                "insufficient memory for NSEC3 spill merge"
            );
            // Isolate sessions even when a work directory has been retained.
            // The enclosing work directory owns cleanup (--skip-clean).
            self.files.dir = tempfile::Builder::new()
                .prefix("nsec3-")
                .tempdir_in(&self.files.dir)?
                .keep();
            self.spilled = true;
        }
        let bucket = &mut self.buckets[b];
        let pass = Pass {
            bucket: b,
            level: 0,
            count: bucket.count,
            width: self.width,
        };
        bucket.buffer.sort_unstable();
        self.files
            .write(pass, pass.runs() - 1, bucket.buffer.iter().copied().map(Ok))?;
        bucket.buffer.clear();
        Ok(())
    }

    pub fn into_sorted_iter(mut self) -> Result<TupleIter> {
        for b in 0..self.buckets.len() {
            if self.spilled {
                if !self.buckets[b].buffer.is_empty() {
                    self.spill(b)?;
                }
                self.buckets[b].buffer = Vec::new();
            } else {
                self.buckets[b].buffer.sort_unstable();
            }
        }
        Ok(TupleIter {
            buckets: self.buckets.into_iter().enumerate(),
            files: self.files,
            width: self.width,
            current: None,
            previous: None,
            failed: false,
        })
    }
}

struct Reader {
    input: BufReader<SpillReader>,
    remaining: usize,
}

impl Reader {
    fn read(&mut self) -> Result<Option<Nsec3Tuple>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let mut bytes = [0; 24];
        self.input
            .read_exact(&mut bytes)
            .context("short NSEC3 fragment")?;
        self.remaining -= 1;
        if self.remaining == 0 {
            ensure!(
                self.input.read(&mut [0])? == 0,
                "trailing data in NSEC3 fragment"
            );
        }
        Ok(Some(Nsec3Tuple::from_bytes(&bytes)))
    }
}

struct Merge {
    readers: Vec<Reader>,
    heap: BinaryHeap<Reverse<(Nsec3Tuple, usize)>>,
    bucket: usize,
    buckets: usize,
}

impl Merge {
    fn open(files: &Fragments, pass: Pass, group: std::ops::Range<usize>) -> Result<Self> {
        let mut readers = Vec::with_capacity(group.len());
        let mut heap = BinaryHeap::with_capacity(group.len());
        for index in group {
            let path = files.path(pass, index);
            let input = SpillReader::open(&path, files.direct_io)
                .with_context(|| format!("open NSEC3 fragment {}", path.display()))?;
            let mut input = BufReader::with_capacity(files.buffer_size(), input);
            let mut count = [0; 8];
            input
                .read_exact(&mut count)
                .context("short NSEC3 fragment header")?;
            let remaining = pass.run_len(index);
            ensure!(
                u64::from_le_bytes(count) == remaining as u64,
                "NSEC3 fragment count mismatch"
            );
            let mut reader = Reader { input, remaining };
            let first = reader.read()?.context("empty NSEC3 fragment")?;
            heap.push(Reverse((first, readers.len())));
            readers.push(reader);
        }
        Ok(Self {
            readers,
            heap,
            bucket: pass.bucket,
            buckets: files.buckets,
        })
    }
}

impl Iterator for Merge {
    type Item = Result<Nsec3Tuple>;

    fn next(&mut self) -> Option<Self::Item> {
        let Reverse((tuple, i)) = self.heap.pop()?;
        if usize::from(tuple.hash[0]) * self.buckets / 256 != self.bucket {
            return Some(Err(anyhow::anyhow!("wrong hash prefix in NSEC3 fragment")));
        }
        match self.readers[i].read() {
            Ok(Some(next)) => self.heap.push(Reverse((next, i))),
            Ok(None) => {}
            Err(err) => return Some(Err(err)),
        }
        Some(Ok(tuple))
    }
}

enum Source {
    Memory(IntoIter<Nsec3Tuple>),
    Disk(Merge),
}

pub struct TupleIter {
    buckets: std::iter::Enumerate<IntoIter<Bucket>>,
    files: Fragments,
    width: usize,
    current: Option<Source>,
    previous: Option<[u8; 20]>,
    failed: bool,
}

impl TupleIter {
    fn advance(&mut self) -> Result<Option<Nsec3Tuple>> {
        loop {
            let tuple = match &mut self.current {
                Some(Source::Memory(tuples)) => tuples.next(),
                Some(Source::Disk(merge)) => merge.next().transpose()?,
                None => None,
            };
            if let Some(tuple) = tuple {
                if let Some(prev) = self.previous {
                    ensure!(
                        prev != tuple.hash,
                        "NSEC3 hash collision: {}",
                        hex::encode(prev)
                    );
                    ensure!(prev < tuple.hash, "out-of-order NSEC3 fragment");
                }
                self.previous = Some(tuple.hash);
                return Ok(Some(tuple));
            }
            // Close the previous merge's readers before opening the next.
            self.current = None;
            let Some((b, bucket)) = self.buckets.find(|(_, bucket)| bucket.count > 0) else {
                return Ok(None);
            };
            self.current = Some(if bucket.buffer.is_empty() {
                Source::Disk(self.files.merge(Pass {
                    bucket: b,
                    level: 0,
                    count: bucket.count,
                    width: self.width,
                })?)
            } else {
                Source::Memory(bucket.buffer.into_iter())
            });
        }
    }
}

impl Iterator for TupleIter {
    type Item = Result<Nsec3Tuple>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let result = self.advance();
        self.failed = result.is_err();
        result.transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn tuple(i: usize) -> Nsec3Tuple {
        let mut hash = [0; 20];
        hash[16..].copy_from_slice(&(i as u32).to_be_bytes());
        Nsec3Tuple {
            hash,
            bitmap_id: i as u32,
        }
    }

    #[test]
    fn skewed_bucket_needs_multiple_merge_passes() -> Result<()> {
        assert_eq!(size_of::<Nsec3Tuple>(), 24);
        let dir = tempdir()?;
        let mut store = TupleStore::new(dir.path().into(), 64 * 1024);
        let fan_in = store.files.fan_in;
        assert!((2..=MAX_FAN_IN).contains(&fan_in));
        let count = store.width * fan_in * fan_in + 3;
        for i in (0..count).rev() {
            store.push(tuple(i))?;
            assert!(store.buckets[0].buffer.capacity() <= store.width);
        }
        let mut tuples = store.into_sorted_iter()?;
        for i in 0..count {
            assert_eq!(tuples.next().transpose()?, Some(tuple(i)));
        }
        assert!(tuples.next().is_none());
        assert!(fs::read_dir(&tuples.files.dir)?.count() <= fan_in);
        Ok(())
    }

    #[test]
    fn collision_across_fragments_is_terminal_even_with_distinct_ids() -> Result<()> {
        let dir = tempdir()?;
        let mut store = TupleStore::new(dir.path().into(), 64 * 1024);
        store.width = 2;
        store.push(tuple(2))?;
        store.push(tuple(1))?;
        store.push(Nsec3Tuple {
            bitmap_id: 42,
            ..tuple(2)
        })?;
        let mut tuples = store.into_sorted_iter()?;
        assert_eq!(tuples.next().transpose()?, Some(tuple(1)));
        assert_eq!(tuples.next().transpose()?, Some(tuple(2)));
        assert!(tuples
            .next()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("collision"));
        assert!(tuples.next().is_none());
        Ok(())
    }

    #[test]
    fn corrupt_spills_are_not_clean_eof() -> Result<()> {
        let dir = tempdir()?;
        for case in [
            "missing", "header", "count", "partial", "whole", "trailing", "prefix", "order",
        ] {
            let mut store = TupleStore::new(dir.path().into(), 1024 * 1024);
            store.width = 3;
            for i in 0..4 {
                store.push(tuple(i))?;
            }
            let path = store.files.path(
                Pass {
                    bucket: 0,
                    level: 0,
                    count: 4,
                    width: 3,
                },
                0,
            );
            let mut bytes = fs::read(&path)?;
            assert_eq!(bytes.len(), 8 + 3 * 24);
            match case {
                "missing" => fs::remove_file(&path)?,
                "header" => bytes.truncate(7),
                "count" => bytes[0] = 2,
                "partial" => bytes.truncate(bytes.len() - 1),
                "whole" => bytes.truncate(bytes.len() - 24),
                "trailing" => bytes.push(0),
                "prefix" => bytes[8] = 255,
                "order" => bytes[8..32].copy_from_slice(&tuple(42).to_bytes()),
                _ => unreachable!(),
            }
            if case != "missing" {
                fs::write(path, bytes)?;
            }
            let mut tuples = store.into_sorted_iter()?;
            assert!(tuples.any(|r| r.is_err()), "{case}");
            assert!(tuples.next().is_none(), "{case}");
        }
        Ok(())
    }

    #[test]
    fn reuse_tmp_dir_does_not_duplicate_hashes() -> Result<()> {
        let dir = tempdir()?;
        for id in [1, 2] {
            let mut store = TupleStore::new(dir.path().into(), 64 * 1024);
            store.width = 1;
            let mut t = tuple(0);
            t.bitmap_id = id;
            store.push(t)?;
            store.push(tuple(1))?;
            assert_eq!(
                store.into_sorted_iter()?.collect::<Result<Vec<_>>>()?,
                [t, tuple(1)]
            );
        }
        Ok(())
    }
}
