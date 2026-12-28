//! External NSEC3 join. Sorted fragments are compacted as they are written,
//! so even one very hot bucket needs bounded RAM, descriptors and run metadata.

use crate::mem::{MemoryBudget, Reservation, SpillReader, SpillWriter, SPILL_BUFFER_BYTES};
use anyhow::{bail, ensure, Context, Result};
use aws_lc_rs::digest::{self, SHA256};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::TempPath;

const N_BUCKETS: usize = 16;
const FAN_IN: usize = 4;
const MAX_BITMAP: usize = 256 * 34;
const HEADER: usize = 44;
pub type Hash = [u8; 20];

/// Sort actual records before expectations for the same hash. The last two
/// kinds are for a second join: no omitted ENT may have an included child.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    Actual,
    OptOut,
    Required,
    Insecure,
    Ent,
    Omitted,
    Needed,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rec {
    pub hash: Hash,
    pub kind: Kind,
    /// Successor for actual records, immediate ENT parent for expectations.
    pub link: Option<Hash>,
    // Store variable-length bitmaps directly: no unbounded intern table.
    pub bitmap: Box<[u8]>,
}

impl Rec {
    fn header(&self) -> [u8; HEADER] {
        let mut buf = [0; HEADER];
        buf[..20].copy_from_slice(&self.hash);
        buf[20] = self.kind as u8;
        if let Some(link) = self.link {
            buf[21] = 1;
            buf[22..42].copy_from_slice(&link);
        }
        buf[42..].copy_from_slice(&(self.bitmap.len() as u16).to_le_bytes());
        buf
    }
}

struct Fragment {
    path: TempPath,
    count: u64,
    checksum: digest::Digest,
}

struct Reader {
    input: BufReader<SpillReader>,
    remaining: u64,
    checksum: digest::Context,
    fragment: Fragment,
}

impl Reader {
    fn new(fragment: Fragment, direct: bool) -> Result<Self> {
        Ok(Self {
            input: BufReader::new(SpillReader::open(&fragment.path, direct)?),
            remaining: fragment.count,
            checksum: digest::Context::new(&SHA256),
            fragment,
        })
    }

    fn next(&mut self) -> Result<Option<Rec>> {
        if self.remaining == 0 {
            ensure!(self.input.read(&mut [0])? == 0, "trailing NSEC3 spill data");
            ensure!(
                self.checksum.clone().finish().as_ref() == self.fragment.checksum.as_ref(),
                "NSEC3 spill checksum mismatch"
            );
            return Ok(None);
        }
        let mut buf = [0; HEADER];
        self.input
            .read_exact(&mut buf)
            .context("short NSEC3 spill header")?;
        self.checksum.update(&buf);
        let kind = *[
            Kind::Actual,
            Kind::OptOut,
            Kind::Required,
            Kind::Insecure,
            Kind::Ent,
            Kind::Omitted,
            Kind::Needed,
        ]
        .get(buf[20] as usize)
        .context("bad NSEC3 spill kind")?;
        ensure!(buf[21] <= 1, "bad NSEC3 spill link");
        let len = u16::from_le_bytes([buf[42], buf[43]]) as usize;
        ensure!(len <= MAX_BITMAP, "oversized NSEC3 bitmap in spill");
        let mut bitmap = vec![0; len].into_boxed_slice();
        self.input
            .read_exact(&mut bitmap)
            .context("short NSEC3 spill bitmap")?;
        self.checksum.update(&bitmap);
        // A diagnostic may render the bitmap before reaching the checksum.
        let mut rest = &bitmap[..];
        while !rest.is_empty() {
            let Some(len @ 1..=32) = rest.get(1).copied() else {
                bail!("bad NSEC3 spill bitmap");
            };
            rest = rest
                .get(2 + len as usize..)
                .context("short NSEC3 bitmap window")?;
        }
        self.remaining -= 1;
        Ok(Some(Rec {
            hash: buf[..20].try_into().expect("NSEC3 hash is 20 bytes"),
            kind,
            link: (buf[21] == 1)
                .then(|| buf[22..42].try_into().expect("NSEC3 next hash is 20 bytes")),
            bitmap,
        }))
    }
}

struct Writer {
    output: BufWriter<SpillWriter>,
    path: TempPath,
    count: u64,
    checksum: digest::Context,
}

impl Writer {
    fn new(dir: &Path, direct: bool) -> Result<Self> {
        let path = tempfile::Builder::new()
            .prefix("verify-")
            .tempfile_in(dir)?
            .into_temp_path();
        Ok(Self {
            output: BufWriter::new(SpillWriter::create(&path, direct)?),
            path,
            count: 0,
            checksum: digest::Context::new(&SHA256),
        })
    }

    fn push(&mut self, rec: Rec) -> Result<()> {
        let header = rec.header();
        self.output.write_all(&header)?;
        self.output.write_all(&rec.bitmap)?;
        self.checksum.update(&header);
        self.checksum.update(&rec.bitmap);
        self.count += 1;
        Ok(())
    }

    fn finish(mut self) -> Result<Fragment> {
        self.output.flush()?;
        Ok(Fragment {
            path: self.path,
            count: self.count,
            checksum: self.checksum.finish(),
        })
    }
}

fn merge(
    runs: Vec<Fragment>,
    direct: bool,
    mut consume: impl FnMut(Rec) -> Result<()>,
) -> Result<()> {
    debug_assert!(runs.len() <= FAN_IN);
    let mut readers = Vec::with_capacity(runs.len());
    let mut heads = BinaryHeap::with_capacity(runs.len());
    for run in runs {
        let mut reader = Reader::new(run, direct)?;
        if let Some(rec) = reader.next()? {
            heads.push(Reverse((rec, readers.len())));
        }
        readers.push(reader);
    }
    while let Some(Reverse((rec, i))) = heads.pop() {
        consume(rec)?;
        if let Some(next) = readers[i].next()? {
            heads.push(Reverse((next, i)));
        }
    }
    Ok(())
}

#[derive(Default)]
struct Bucket {
    records: Vec<Rec>,
    bytes: usize,
    levels: Vec<Vec<Fragment>>,
}

pub struct BucketStore {
    buckets: Vec<Bucket>,
    dir: PathBuf,
    direct: bool,
    limit: usize,
    _memory: Reservation,
}

impl BucketStore {
    pub fn new(dir: &Path, budget: &MemoryBudget, bytes: usize, direct: bool) -> Result<Self> {
        // Per stream: BufReader/Writer, optional direct transport buffer,
        // one maximum bitmap, and heap/codec state. One reader per run.
        let scratch =
            (FAN_IN + 1) * (16 * 1024 + MAX_BITMAP + if direct { SPILL_BUFFER_BYTES } else { 0 });
        // Even the smallest bucket must hold a single maximum-size record.
        let bytes = bytes.max(N_BUCKETS * (MAX_BITMAP + 4 * std::mem::size_of::<Rec>() + 32));
        let memory = budget.reserve(bytes + scratch)?;
        Ok(Self {
            buckets: (0..N_BUCKETS).map(|_| Bucket::default()).collect(),
            dir: dir.to_owned(),
            direct,
            limit: bytes / N_BUCKETS,
            _memory: memory,
        })
    }

    pub fn push(&mut self, rec: Rec) -> Result<()> {
        ensure!(rec.bitmap.len() <= MAX_BITMAP, "oversized NSEC3 bitmap");
        let b = rec.hash[0] as usize * N_BUCKETS / 256;
        // Includes geometric Vec capacity and allocator rounding for the bitmap.
        let cost = 2 * std::mem::size_of::<Rec>() + rec.bitmap.len() + 32;
        let bucket = &mut self.buckets[b];
        if bucket.bytes + cost > self.limit && !bucket.records.is_empty() {
            self.spill(b)?;
        }
        let bucket = &mut self.buckets[b];
        bucket.bytes += cost;
        bucket.records.push(rec);
        Ok(())
    }

    fn spill(&mut self, b: usize) -> Result<()> {
        let bucket = &mut self.buckets[b];
        let mut records = std::mem::take(&mut bucket.records);
        bucket.bytes = 0;
        records.sort_unstable();
        let mut writer = Writer::new(&self.dir, self.direct)?;
        for rec in records {
            writer.push(rec)?;
        }
        let mut run = writer.finish()?;
        for level in &mut bucket.levels {
            level.push(run);
            if level.len() < FAN_IN {
                return Ok(());
            }
            let mut output = Writer::new(&self.dir, self.direct)?;
            merge(std::mem::take(level), self.direct, |r| output.push(r))?;
            run = output.finish()?;
        }
        bucket.levels.push(vec![run]);
        Ok(())
    }

    pub fn drain_sorted(mut self, mut consume: impl FnMut(Rec) -> Result<()>) -> Result<()> {
        for b in 0..N_BUCKETS {
            let bucket = &mut self.buckets[b];
            if bucket.levels.is_empty() {
                bucket.records.sort_unstable();
                for rec in std::mem::take(&mut bucket.records) {
                    consume(rec)?;
                }
                continue;
            }
            if !bucket.records.is_empty() {
                self.spill(b)?;
            }
            let mut runs = Vec::new();
            for run in std::mem::take(&mut self.buckets[b].levels)
                .into_iter()
                .flatten()
            {
                if runs.len() == FAN_IN {
                    let mut output = Writer::new(&self.dir, self.direct)?;
                    merge(std::mem::take(&mut runs), self.direct, |r| output.push(r))?;
                    runs.push(output.finish()?);
                }
                runs.push(run);
            }
            merge(runs, self.direct, &mut consume)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(i: u32) -> Rec {
        let mut hash = [7; 20];
        hash[16..].copy_from_slice(&i.to_be_bytes());
        Rec {
            hash,
            kind: Kind::OptOut,
            link: Some([3; 20]),
            bitmap: Box::new([0, 1, 64]),
        }
    }

    #[test]
    fn skewed_bucket_compacts_multiple_levels() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let budget = MemoryBudget::new(8 << 20);
        let mut store = BucketStore::new(dir.path(), &budget, 64 << 10, false)?;
        for i in (0..3000).rev() {
            store.push(rec(i))?;
        }
        assert!(store.buckets[0].levels.len() >= 3);
        let mut count = 0;
        store.drain_sorted(|r| {
            assert_eq!(r, rec(count));
            count += 1;
            Ok(())
        })?;
        assert_eq!(count, 3000);
        assert_eq!(budget.allocated(), 0);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn damaged_fragments_fail_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for change in 0..4 {
            let mut writer = Writer::new(dir.path(), false)?;
            writer.push(rec(0))?;
            let mut run = writer.finish()?;
            let mut data = std::fs::read(&run.path)?;
            match change {
                0 => data.truncate(HEADER + 1),
                1 => data.push(0),
                2 => data[0] ^= 1,
                _ => run.count += 1,
            }
            std::fs::write(&run.path, data)?;
            assert!(merge(vec![run], false, |_| Ok(())).is_err());
        }
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn direct_fragments_round_trip_when_supported() -> Result<()> {
        for dir in [tempfile::tempdir(), tempfile::tempdir_in(".")] {
            let Ok(dir) = dir else { continue };
            match SpillWriter::create(&dir.path().join("probe"), true) {
                Err(e) if e.kind() == std::io::ErrorKind::Unsupported => continue,
                result => drop(result?),
            }
            let budget = MemoryBudget::new(8 << 20);
            let mut store = BucketStore::new(dir.path(), &budget, 256 << 10, true)?;
            for i in (0..1024).rev() {
                store.push(rec(i))?;
            }
            let mut count = 0;
            store.drain_sorted(|r| {
                assert_eq!(r, rec(count));
                count += 1;
                Ok(())
            })?;
            assert_eq!(count, 1024);
            return Ok(());
        }
        eprintln!("skipping direct fragment check: no supported writable filesystem");
        Ok(())
    }
}
