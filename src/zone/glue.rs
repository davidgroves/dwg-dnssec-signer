//! Delayed NSEC glue. A small group stays in memory; a large group gets
//! one sequential scratch file whose lifetime follows its replay iterator.

use super::scan::ScanEvent;
use crate::mem::{SpillReader, SpillWriter};
use crate::name::SortKey;
use crate::rr::{OwnerBlock, RecordRef};
use anyhow::{ensure, Context, Result};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::TempPath;

// Bound both retained allocations and the number of events returned at once.
const INLINE_BYTES: usize = 32 * 1024;
const INLINE_OWNERS: usize = 64;

fn owner_bytes(block: &OwnerBlock) -> usize {
    size_of::<OwnerBlock>()
        + block.owner.capacity()
        + block.key.0.capacity()
        + block.records.capacity() * size_of::<RecordRef>()
        + block
            .records
            .iter()
            .map(|r| r.rdata.capacity())
            .sum::<usize>()
}

#[derive(Default)]
pub(super) struct GlueBuffer {
    dir: Option<PathBuf>,
    direct_io: bool,
    inline: Vec<OwnerBlock>,
    bytes: usize,
    spill: Option<GlueWriter>,
}

impl GlueBuffer {
    pub(super) fn new(dir: &Path, direct_io: bool) -> Self {
        Self {
            dir: Some(dir.to_owned()),
            direct_io,
            ..Self::default()
        }
    }

    pub(super) fn push(&mut self, block: OwnerBlock) -> Result<()> {
        let bytes = owner_bytes(&block);
        if let Some(writer) = &mut self.spill {
            return writer.push(&block, bytes);
        }
        if self.inline.len() < INLINE_OWNERS && bytes <= INLINE_BYTES - self.bytes {
            self.inline.push(block);
            self.bytes += bytes;
            return Ok(());
        }
        let mut writer = GlueWriter::create(self.dir.as_deref(), self.direct_io)?;
        for old in self.inline.drain(..) {
            writer.push(&old, owner_bytes(&old))?;
        }
        self.bytes = 0;
        writer.push(&block, bytes)?;
        self.spill = Some(writer);
        Ok(())
    }

    pub(super) fn flush_into(&mut self, events: &mut Vec<ScanEvent>) -> Result<()> {
        if let Some(writer) = self.spill.take() {
            events.push(ScanEvent::GlueSpill(writer.finish(self.direct_io)?));
        } else {
            events.extend(self.inline.drain(..).map(ScanEvent::glue));
            self.bytes = 0;
        }
        Ok(())
    }
}

struct GlueWriter {
    output: BufWriter<SpillWriter>,
    path: TempPath,
    count: u64,
    largest: usize,
}

impl GlueWriter {
    fn create(dir: Option<&Path>, direct_io: bool) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("nsec-glue-");
        let path = match dir {
            Some(dir) => builder.tempfile_in(dir),
            None => builder.tempfile(),
        }
        .context("creating NSEC glue spill")?
        .into_temp_path();
        Ok(Self {
            output: BufWriter::new(SpillWriter::create(&path, direct_io)?),
            path,
            count: 0,
            largest: 0,
        })
    }

    // Stream records directly. A merged owner can exceed the sort codec's
    // u16 record count, and serializing it to a temporary Vec doubles its size.
    fn push(&mut self, block: &OwnerBlock, bytes: usize) -> Result<()> {
        let out = &mut self.output;
        write_field(out, block.key.as_bytes())?;
        write_field(out, block.owner.as_bytes())?;
        out.write_all(&(block.records.len() as u64).to_le_bytes())?;
        for r in &block.records {
            out.write_all(&r.rtype.to_le_bytes())?;
            out.write_all(&r.ttl.to_le_bytes())?;
            write_field(out, &r.rdata)?;
        }
        self.count += 1;
        self.largest = self.largest.max(bytes);
        Ok(())
    }

    fn finish(mut self, direct_io: bool) -> Result<GlueSpill> {
        self.output.flush().context("flushing NSEC glue spill")?;
        drop(self.output);
        Ok(GlueSpill {
            input: BufReader::new(SpillReader::open(&self.path, direct_io)?),
            _path: self.path,
            remaining: self.count,
            largest: self.largest,
        })
    }
}

fn write_field(out: &mut impl Write, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len()).context("oversized NSEC glue field")?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(data)?;
    Ok(())
}

fn read_array<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0; N];
    input.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_field(input: &mut impl Read, left: &mut usize) -> Result<Vec<u8>> {
    let len = u16::from_le_bytes(read_array(input)?) as usize;
    *left = left.checked_sub(len).context("oversized NSEC glue field")?;
    let mut data = vec![0; len];
    input.read_exact(&mut data)?;
    Ok(data)
}

/// In-order, fallible replay. Dropping even a partially consumed iterator
/// closes and removes the scratch file.
pub struct GlueSpill {
    input: BufReader<SpillReader>,
    _path: TempPath,
    remaining: u64,
    largest: usize,
}

impl GlueSpill {
    fn read_owner(&mut self) -> Result<OwnerBlock> {
        // Bound all allocations by the largest original owner, not by a
        // count read from disk or the size of the entire glue group.
        let mut left = self.largest - size_of::<OwnerBlock>();
        let input = &mut self.input;
        let key = SortKey(read_field(input, &mut left)?);
        let owner = String::from_utf8(read_field(input, &mut left)?)?;
        ensure!(
            owner.ends_with('.') && !key.is_empty(),
            "invalid NSEC glue owner"
        );
        let n = usize::try_from(u64::from_le_bytes(read_array(input)?))?;
        ensure!(
            n > 0 && n <= left / size_of::<RecordRef>(),
            "invalid NSEC glue record count"
        );
        left -= n * size_of::<RecordRef>();
        let mut records = Vec::with_capacity(n);
        for _ in 0..n {
            records.push(RecordRef {
                rtype: u16::from_le_bytes(read_array(input)?),
                ttl: u32::from_le_bytes(read_array(input)?),
                rdata: read_field(input, &mut left)?,
            });
        }
        if self.remaining == 1 {
            ensure!(
                input.read(&mut [0])? == 0,
                "trailing data in NSEC glue spill"
            );
        }
        Ok(OwnerBlock {
            key,
            owner,
            records,
            coalesced: 0,
        })
    }
}

impl Iterator for GlueSpill {
    type Item = Result<OwnerBlock>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let block = self.read_owner().context("reading NSEC glue spill");
        self.remaining = if block.is_ok() { self.remaining - 1 } else { 0 };
        Some(block)
    }
}
