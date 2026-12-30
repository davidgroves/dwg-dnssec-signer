//! Streaming zone reader for external sorting and canonical input.

use crate::mem::MemoryBudget;
use crate::name::SortKey;
use crate::rr::{types::RrType, OwnerBlock, RecordRef};
use crate::sort::{SortArena, SpillEvent};
use crate::zonefile::fastpath;
use crate::zonefile::general::{self, ParseState, Sink};
use anyhow::{anyhow, ensure, Context, Result};
use crossbeam_channel::{bounded, Receiver};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

const READ_BUFFER: usize = 128 * 1024;
const FLAT_LINE: usize = 16 * 1024;
const MIN_SHARD: usize = 4 * 1024 * 1024;
// One bounded logical record, its generated form, decoded data and nested
// include readers. These are alternatives to the flat workers, not additive.
const PARSER_SCRATCH: usize = 4 * 1024 * 1024;
// Per flat worker: input buffer, bounded line, decoder and async run writer.
const SHARD_SCRATCH: usize = 1024 * 1024;

/// Where parsed records landed after [`ZoneReader::parse_to_sort`].
pub enum ParseSortParts {
    Single(SortArena),
    Sharded {
        paths: Vec<PathBuf>,
        owner_estimate: u64,
    },
}

#[derive(Clone, Debug)]
pub struct ParsedRecord {
    pub owner: String,
    pub key: SortKey,
    pub rtype: RrType,
    pub ttl: u32,
    pub rdata: Vec<u8>,
    pub strip: bool,
}

#[derive(Clone, Debug)]
pub struct ZoneReaderConfig {
    pub apex: String,
    pub chunk_size: usize,
    pub threads: usize,
    /// Keep RRSIG / NSEC / NSEC3 / NSEC3PARAM. Sign strips them; `checkzone`
    /// needs the signed records.
    pub keep_dnssec: bool,
}

pub struct ZoneReader {
    config: ZoneReaderConfig,
    cancelled: Option<Arc<AtomicBool>>,
}

impl ZoneReader {
    pub fn new(config: ZoneReaderConfig) -> Self {
        Self {
            config,
            cancelled: None,
        }
    }

    /// Convenience collector for small zones. Large inputs should use `parse_into`.
    pub fn parse_file(&self, path: &Path) -> Result<Vec<ParsedRecord>> {
        let mut out = Vec::new();
        self.parse_into(path, &mut |rec| {
            out.push(rec);
            Ok(())
        })?;
        Ok(out)
    }

    pub fn parse_into(&self, path: &Path, sink: &mut Sink<'_>) -> Result<()> {
        self.parse_into_with_progress(path, sink, &mut |_, _| {})
    }

    /// Keep source order for arbitrary sinks, without a wave of decoded records.
    pub fn parse_into_with_progress(
        &self,
        path: &Path,
        sink: &mut Sink<'_>,
        on_progress: &mut dyn FnMut(u64, u64),
    ) -> Result<()> {
        let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let total = file
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?
            .len();
        let base = path.parent().unwrap_or(Path::new(".")).to_owned();
        let mut state = ParseState::new(&self.config.apex, base);
        state.cancelled = self.cancelled.clone();
        state.keep_dnssec = self.config.keep_dnssec;
        let capacity = self.config.chunk_size.clamp(1, READ_BUFFER);
        let mut input = BufReader::with_capacity(capacity, file);
        let mut done = 0;
        on_progress(0, total);
        general::parse_stream(&mut input, &mut state, sink, 0, &mut |n| {
            done += n as u64;
            on_progress(done, total);
        })?;
        ensure!(
            done == total,
            "zone file size changed while parsing {}",
            path.display()
        );
        Ok(())
    }

    /// Validate the order of expanded, retained records *before* coalescing.
    /// The producer owns just the current owner; the rendezvous channel cannot
    /// queue additional large blocks. EOF is successful only after a clean join.
    pub fn presorted(
        &self,
        path: &Path,
    ) -> Result<impl Iterator<Item = Result<OwnerBlock>> + Send + 'static> {
        self.presorted_counted(path, Arc::new(AtomicU64::new(0)), 16 << 20)
    }

    pub(crate) fn presorted_counted(
        &self,
        path: &Path,
        retained: Arc<AtomicU64>,
        owner_limit: usize,
    ) -> Result<impl Iterator<Item = Result<OwnerBlock>> + Send + 'static> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let reader = Self {
            config: self.config.clone(),
            cancelled: Some(cancelled.clone()),
        };
        let path = path.to_owned();
        let (tx, rx) = bounded(0);
        let worker = thread::Builder::new()
            .name("presorted-reader".into())
            .spawn(move || {
                let mut pending: Option<OwnerBlock> = None;
                let mut bytes = 0;
                let send = |mut b: OwnerBlock| -> Result<()> {
                    retained.fetch_add(b.records.len() as u64, Ordering::Relaxed);
                    b.sort_records();
                    tx.send(b)
                        .map_err(|_| anyhow!("presorted reader cancelled"))
                };
                reader.parse_into(&path, &mut |rec| {
                    if let Some(prev) = &pending {
                        ensure!(
                            prev.key <= rec.key,
                            "--presorted violated: {} follows {}",
                            rec.owner,
                            prev.owner
                        );
                        if prev.key != rec.key {
                            send(pending.take().expect("pending owner block"))?;
                            bytes = 0;
                        }
                    }
                    let block = pending.get_or_insert_with(|| OwnerBlock::new(rec.key, rec.owner));
                    // Bound even a generated sequence with millions of records
                    // for one owner. Count geometric growth of the record vector.
                    bytes += rec.rdata.capacity() + 2 * size_of::<RecordRef>();
                    ensure!(
                        bytes <= owner_limit,
                        "presorted owner {} exceeds {owner_limit} bytes",
                        block.owner
                    );
                    block.push(rec.rtype, rec.ttl, rec.rdata);
                    Ok(())
                })?;
                if let Some(block) = pending {
                    send(block)?;
                }
                Ok(())
            })
            .context("starting presorted reader")?;
        Ok(Presorted {
            rx: Some(rx),
            worker: Some(worker),
            cancelled,
        })
    }

    /// Return the exact retained count submitted to the external sort, before
    /// deduplication. No worker holds a collection of decoded input records.
    pub fn parse_to_sort(
        &self,
        path: &Path,
        budget: &MemoryBudget,
        spill_dir: PathBuf,
        direct_io: bool,
        spill_notify: Arc<dyn Fn(SpillEvent) + Send + Sync>,
        on_progress: &(dyn Fn(u64, u64) + Send + Sync),
    ) -> Result<(u64, ParseSortParts)> {
        let len = std::fs::metadata(path)
            .with_context(|| format!("opening {}", path.display()))?
            .len();
        let target = budget.sort_arena_target();
        let chunk = self.config.chunk_size.max(1);
        let workers = self
            .config
            .threads
            .min(32)
            .min((len / chunk as u64) as usize)
            .min(target / MIN_SHARD)
            .min(budget.remaining().saturating_sub(target) / SHARD_SCRATCH);

        if workers > 1 {
            let _charge = budget.reserve(target + workers * SHARD_SCRATCH)?;
            let width = len.div_ceil(workers as u64);
            // Check *all* physical lines, including range boundaries. A single
            // stateful record anywhere puts the whole file on the serial path.
            let fallback = AtomicBool::new(false);
            let flat = run_workers(workers, |i| {
                let ok = visit_range(path, len, i as u64 * width, width, &mut |line| {
                    Ok(!fallback.load(Ordering::Relaxed) && fastpath::is_independent(line))
                })?;
                if !ok {
                    fallback.store(true, Ordering::Relaxed);
                }
                Ok(ok)
            })?;
            if flat.iter().all(|yes| *yes) {
                let shard_cap = target / workers;
                let done = AtomicU64::new(0);
                on_progress(0, len);
                let results = run_workers(workers, |i| {
                    let dir = spill_dir.join(format!("shard-{i}"));
                    std::fs::create_dir_all(&dir)
                        .with_context(|| format!("creating {}", dir.display()))?;
                    let mut arena = SortArena::with_capacity(shard_cap, dir, direct_io);
                    let mut count = 0;
                    let mut bytes = 0;
                    let mut notify = |e| spill_notify(e);
                    let flat = visit_range(path, len, i as u64 * width, width, &mut |line| {
                        let rec = fastpath::try_parse_line_keep(
                            line,
                            &self.config.apex,
                            self.config.keep_dnssec,
                        )
                        .context("zone changed during parallel parse")??;
                        if !rec.strip {
                            arena.push_record_notified(rec, &mut notify)?;
                            count += 1;
                        }
                        bytes += line.len() as u64;
                        if bytes >= 4 << 20 {
                            crate::mem::check_rss(budget.hard_limit())?;
                            on_progress(done.fetch_add(bytes, Ordering::Relaxed) + bytes, len);
                            bytes = 0;
                        }
                        Ok(true)
                    })?;
                    ensure!(flat, "zone changed during parallel parse");
                    done.fetch_add(bytes, Ordering::Relaxed);
                    let (paths, estimate) = arena.finish_runs(&mut notify)?;
                    Ok((paths, estimate, count))
                })?;
                let end_len = std::fs::metadata(path)
                    .with_context(|| format!("stat {}", path.display()))?
                    .len();
                ensure!(
                    done.into_inner() == len && end_len == len,
                    "zone size changed during parallel parse of {}",
                    path.display()
                );
                let mut paths = Vec::new();
                let mut owner_estimate = 0;
                let mut records = 0;
                for (runs, estimate, count) in results {
                    paths.extend(runs);
                    owner_estimate += estimate;
                    records += count;
                }
                on_progress(len, len);
                return Ok((
                    records,
                    ParseSortParts::Sharded {
                        paths,
                        owner_estimate,
                    },
                ));
            }
        }

        let _charge = budget.reserve(PARSER_SCRATCH + READ_BUFFER)?;
        let mut arena = SortArena::new(budget, spill_dir, direct_io);
        let mut count = 0;
        self.parse_into_with_progress(
            path,
            &mut |rec| {
                arena.push_record_notified(rec, &mut |ev| spill_notify(ev))?;
                count += 1;
                if count & 0xffff == 0 {
                    crate::mem::check_rss(budget.hard_limit())?;
                }
                Ok(())
            },
            &mut |done, total| on_progress(done, total),
        )?;
        Ok((count, ParseSortParts::Single(arena)))
    }
}

/// Parser shards are independent of the signing pool; join every shard
/// before releasing the shared reservation or cleaning the workspace.
fn run_workers<T: Send>(count: usize, job: impl Fn(usize) -> Result<T> + Sync) -> Result<Vec<T>> {
    thread::scope(|scope| {
        let job = &job;
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            handles.push(
                thread::Builder::new()
                    .name(format!("parse-{i}"))
                    .spawn_scoped(scope, move || job(i))
                    .context("starting parse shard")?,
            );
        }
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(anyhow!("parse shard panicked")))
            })
            .collect();
        results.into_iter().collect()
    })
}

/// Own each line whose first byte falls in this worker's interval. Probe from
/// the preceding byte so an exact boundary never drops the next record.
/// Long lines must take the general path, even during alignment.
fn visit_range(
    path: &Path,
    len: u64,
    start: u64,
    width: u64,
    visit: &mut dyn FnMut(&[u8]) -> Result<bool>,
) -> Result<bool> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let end = start.saturating_add(width).min(len);
    let mut pos = start.saturating_sub(1);
    file.seek(SeekFrom::Start(pos))
        .with_context(|| format!("seeking {}", path.display()))?;
    let mut input = BufReader::with_capacity(READ_BUFFER, file);
    let mut line = Vec::with_capacity(256);
    while pos < end {
        line.clear();
        let n = input
            .by_ref()
            .take(FLAT_LINE as u64 + 1)
            .read_until(b'\n', &mut line)?;
        ensure!(n > 0, "unexpected EOF during parallel parse");
        if n > FLAT_LINE || (pos >= start && !visit(&line)?) {
            return Ok(false);
        }
        pos += n as u64;
    }
    Ok(true)
}

struct Presorted {
    rx: Option<Receiver<OwnerBlock>>,
    worker: Option<JoinHandle<Result<()>>>,
    cancelled: Arc<AtomicBool>,
}

impl Iterator for Presorted {
    type Item = Result<OwnerBlock>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Ok(block) = self.rx.as_ref()?.recv() {
            return Some(Ok(block));
        }
        self.rx.take();
        let result = self
            .worker
            .take()?
            .join()
            .unwrap_or_else(|_| Err(anyhow!("presorted reader panicked")));
        result.err().map(Err)
    }
}

impl Drop for Presorted {
    fn drop(&mut self) {
        // Disconnect first so a producer blocked on a slow/failed consumer
        // can always exit before the join.
        self.cancelled.store(true, Ordering::Relaxed);
        self.rx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
