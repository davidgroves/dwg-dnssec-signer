//! Sorted spill runs. One bounded LZ4 frame per reader; no prefetch workers
//! whose premature exit could be mistaken for the end of a run.

use crate::mem::{SpillReader, SpillWriter};
use crate::rr::{OwnerBlock, RecordRef};
use anyhow::{ensure, Context, Result};
use lz4_flex::block::{compress_into, decompress_into, get_maximum_output_size};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"DWGRUN01";
const FRAME: usize = 128 * 1024;
const COMPRESSED: usize = get_maximum_output_size(FRAME);
// Enough for the longest escaped DNS presentation name and its sort key.
const MAX_NAME: usize = 4096;
const RECORD_BYTES: usize = FRAME - 3 * MAX_NAME - 13;

// Include the compressor's 4K u32 hash table, previous key, and bookkeeping.
pub(super) fn writer_bytes(direct_io: bool) -> usize {
    FRAME + COMPRESSED + 32 * 1024 + io_bytes(direct_io)
}

// A decoded entry has at least eight bytes per RecordRef on disk. Account
// for the record array and RDATA separately from the two frame buffers.
pub(super) const HEAD_BYTES: usize = FRAME * size_of::<RecordRef>() / 8;

pub(super) fn reader_bytes(direct_io: bool) -> usize {
    FRAME + COMPRESSED + HEAD_BYTES + 16 * 1024 + io_bytes(direct_io)
}

fn io_bytes(direct_io: bool) -> usize {
    if direct_io {
        crate::mem::SPILL_BUFFER_BYTES
    } else {
        0
    }
}

pub struct SpillRun;

impl SpillRun {
    pub fn write(path: &Path, blocks: &[OwnerBlock], direct_io: bool) -> Result<()> {
        Self::write_counted(path, blocks, direct_io).map(|_| ())
    }

    pub(super) fn write_counted(
        path: &Path,
        blocks: &[OwnerBlock],
        direct_io: bool,
    ) -> Result<u64> {
        // Count physical entries, not coalesced owners. Direct I/O is
        // sequential, so the header cannot be patched after the last frame.
        let mut count = 0u64;
        for b in blocks {
            ensure!(!b.records.is_empty(), "empty owner block in spill");
            count += fragments(&b.records).count() as u64;
        }
        let mut writer = RunWriter::create(path, count, direct_io)?;
        for b in blocks {
            for records in fragments(&b.records) {
                writer.push(b, records)?;
            }
        }
        writer.finish()?;
        Ok(count)
    }

    pub fn reader(path: &Path) -> Result<RunReader> {
        RunReader::open(path, false)
    }

    pub fn read_all(path: &Path) -> Result<Vec<OwnerBlock>> {
        Self::reader(path)?.collect()
    }
}

/// A single owner may exceed a frame or the u16 record count. Adjacent
/// fragments are reunited only by the final merge, never in a merge pass.
fn fragments(mut records: &[RecordRef]) -> impl Iterator<Item = &[RecordRef]> {
    std::iter::from_fn(move || {
        if records.is_empty() {
            return None;
        }
        let mut bytes = 0;
        let mut n = 0;
        for r in records {
            bytes += 8 + r.rdata.len();
            if bytes > RECORD_BYTES {
                break;
            }
            n += 1;
        }
        // Always make progress; push rejects an oversized RDATA.
        let (part, rest) = records.split_at(n.max(1));
        records = rest;
        Some(part)
    })
}

pub(super) struct RunWriter {
    file: SpillWriter,
    remaining: u64,
    frame: Vec<u8>,
    compressed: Vec<u8>,
    prev_key: Vec<u8>,
}

impl RunWriter {
    pub(super) fn create(path: &Path, count: u64, direct_io: bool) -> Result<Self> {
        let mut file = SpillWriter::create(path, direct_io)
            .with_context(|| format!("creating spill {}", path.display()))?;
        file.write_all(MAGIC)?;
        file.write_all(&count.to_le_bytes())?;
        Ok(Self {
            file,
            remaining: count,
            frame: Vec::with_capacity(FRAME),
            compressed: vec![0; COMPRESSED],
            prev_key: Vec::with_capacity(MAX_NAME),
        })
    }

    pub(super) fn push(&mut self, block: &OwnerBlock, records: &[RecordRef]) -> Result<()> {
        let key = block.key.as_bytes();
        ensure!(self.remaining > 0, "more spill entries than declared");
        ensure!(
            key.len() <= MAX_NAME && block.owner.len() <= MAX_NAME,
            "oversized spill name"
        );
        ensure!(
            block.owner.ends_with('.') && !records.is_empty(),
            "invalid spill owner block"
        );
        ensure!(self.prev_key.as_slice() <= key, "out-of-order spill key");
        let shared = self
            .prev_key
            .iter()
            .zip(key)
            .take(255)
            .take_while(|(a, b)| a == b)
            .count();
        let mut len = 3 + key.len() - shared + 6 + key.len() + block.owner.len();
        for r in records {
            ensure!(
                r.rdata.len() <= u16::MAX as usize,
                "spill RDATA exceeds 65535 bytes"
            );
            len += 8 + r.rdata.len();
        }
        ensure!(4 + len <= FRAME, "oversized spill entry");
        if self.frame.len() + 4 + len > FRAME {
            self.flush_frame()?;
        }
        self.frame.extend_from_slice(&(len as u32).to_le_bytes());
        self.frame.push(shared as u8);
        self.frame
            .extend_from_slice(&(key.len() as u16).to_le_bytes());
        self.frame.extend_from_slice(&key[shared..]);
        block.serialize_records_into(records, &mut self.frame);
        self.prev_key.clear();
        self.prev_key.extend_from_slice(key);
        self.remaining -= 1;
        Ok(())
    }

    fn flush_frame(&mut self) -> Result<()> {
        let n = compress_into(&self.frame, &mut self.compressed)?;
        self.file.write_all(&((n + 4) as u32).to_le_bytes())?;
        self.file
            .write_all(&(self.frame.len() as u32).to_le_bytes())?;
        self.file.write_all(&self.compressed[..n])?;
        self.frame.clear();
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<()> {
        ensure!(self.remaining == 0, "fewer spill entries than declared");
        if !self.frame.is_empty() {
            self.flush_frame()?;
        }
        self.file.flush()?;
        Ok(())
    }
}

pub struct RunReader {
    file: SpillReader,
    path: PathBuf,
    pub(super) declared: u64,
    remaining: u64,
    compressed: Vec<u8>,
    frame: Vec<u8>,
    pos: usize,
    prev_key: Vec<u8>,
    done: bool,
}

impl RunReader {
    pub(super) fn open(path: &Path, direct_io: bool) -> Result<Self> {
        let mut file = SpillReader::open(path, direct_io)
            .with_context(|| format!("opening spill {}", path.display()))?;
        let mut header = [0; 16];
        file.read_exact(&mut header)
            .with_context(|| format!("reading spill header {}", path.display()))?;
        ensure!(
            &header[..8] == MAGIC,
            "bad spill magic in {}",
            path.display()
        );
        let declared = u64::from_le_bytes(
            header[8..]
                .try_into()
                .expect("spill header count is 8 bytes"),
        );
        Ok(Self {
            file,
            path: path.to_owned(),
            declared,
            remaining: declared,
            compressed: vec![0; COMPRESSED],
            frame: Vec::with_capacity(FRAME),
            pos: 0,
            prev_key: Vec::with_capacity(MAX_NAME),
            done: false,
        })
    }

    fn read_frame(&mut self) -> Result<()> {
        let mut header = [0; 8];
        self.file
            .read_exact(&mut header)
            .context("missing or short spill frame header")?;
        let clen = u32::from_le_bytes(header[..4].try_into().expect("spill frame clen is 4 bytes"))
            as usize;
        let len = u32::from_le_bytes(header[4..].try_into().expect("spill frame len is 4 bytes"))
            as usize;
        ensure!(
            (5..=COMPRESSED + 4).contains(&clen),
            "invalid compressed spill length {clen}"
        );
        ensure!(
            (1..=FRAME).contains(&len),
            "invalid spill frame length {len}"
        );
        let compressed = &mut self.compressed[..clen - 4];
        self.file
            .read_exact(compressed)
            .context("short compressed spill frame")?;
        self.frame.resize(len, 0);
        let actual = decompress_into(compressed, &mut self.frame).context("LZ4 spill frame")?;
        ensure!(actual == len, "spill frame length mismatch");
        self.pos = 0;
        Ok(())
    }

    fn read_entry(&mut self) -> Result<Option<OwnerBlock>> {
        if self.remaining == 0 {
            ensure!(
                self.pos == self.frame.len(),
                "trailing bytes in spill frame"
            );
            ensure!(
                self.file.read(&mut [0])? == 0,
                "trailing data after declared spill count"
            );
            return Ok(None);
        }
        if self.pos == self.frame.len() {
            self.read_frame()?;
        }
        let frame = &self.frame[self.pos..];
        let len =
            u32::from_le_bytes(frame.get(..4).context("short entry length")?.try_into()?) as usize;
        let entry = frame[4..].get(..len).context("truncated spill entry")?;
        ensure!(entry.len() >= 3, "short spill key header");
        let shared = entry[0] as usize;
        let klen = u16::from_le_bytes([entry[1], entry[2]]) as usize;
        ensure!(
            klen <= MAX_NAME && shared <= klen && shared <= self.prev_key.len(),
            "invalid shared spill key"
        );
        let start = 3 + klen - shared;
        let suffix = entry.get(3..start).context("short spill key suffix")?;
        let body = &entry[start..];
        let (block, used) = OwnerBlock::deserialize(body).context("invalid spill owner block")?;
        ensure!(used == body.len(), "trailing bytes in spill entry");
        let key = block.key.as_bytes();
        ensure!(
            key.len() == klen
                && key[..shared] == self.prev_key[..shared]
                && &key[shared..] == suffix,
            "spill key does not match owner block"
        );
        ensure!(self.prev_key.as_slice() <= key, "out-of-order spill key");
        ensure!(
            block.owner.len() <= MAX_NAME
                && block.owner.ends_with('.')
                && !block.records.is_empty(),
            "invalid spill owner block"
        );
        self.prev_key.clear();
        self.prev_key.extend_from_slice(key);
        self.pos += 4 + len;
        self.remaining -= 1;
        Ok(Some(block))
    }
}

impl Iterator for RunReader {
    type Item = Result<OwnerBlock>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let entry = self.read_entry().with_context(|| {
            format!(
                "reading spill {} ({} of {} entries read)",
                self.path.display(),
                self.declared - self.remaining,
                self.declared
            )
        });
        self.done = !matches!(entry, Ok(Some(_)));
        entry.transpose()
    }
}
