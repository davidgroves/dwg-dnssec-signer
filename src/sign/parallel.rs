//! Bounded parallel RRSIG signing with ordered reassembly.
//!
//! The scan thread prepares `SignJob`s (unsigned RRs + sign tasks) in canonical
//! owner order. Rayon workers compute signatures. Completed jobs are only
//! released to the emit side in `seq` order, so output / ZONEMD order is
//! deterministic regardless of worker completion order.

use crate::crypto::DnssecKey;
use crate::rr::types::{rdata_has_dname, RrType, T_RRSIG, T_TXT};
use crate::sign::rrsig::{rrsig_to_presentation, sign_rrset, sign_rrsets_with_key, RrsetSignRequest};
use anyhow::{ensure, Result};
use crossbeam_channel::{bounded, Receiver, Sender, TryRecvError};
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};
use std::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug)]
pub struct WireRr {
    pub owner: String,
    pub ttl: u32,
    pub rtype: RrType,
    pub rdata: Vec<u8>,
    /// Pre-rendered presentation line (for unsigned RRs; for RRSIGs filled by worker).
    pub line: String,
}

impl WireRr {
    fn heap_bytes(&self) -> usize {
        let held = self.owner.capacity() + self.rdata.capacity() + self.line.capacity();
        if !self.line.is_empty() {
            return held;
        }
        // Allow four characters per escaped octet, TTL/type/formatting,
        // String growth, and the temporary RDATA text. TXT can have one
        // separately allocated (empty) string per wire octet; name labels
        // likewise need a growing vector of strings before joining.
        let n = self.rdata.len();
        let line = self.owner.len() + 64 + 4 * n;
        let fragments = if self.rtype == T_TXT {
            let (mut i, mut count) = (0, 0);
            while i < n {
                i += 1 + usize::from(self.rdata[i]);
                count += 1;
            }
            count
        } else if rdata_has_dname(self.rtype) {
            n / 2
        } else {
            0
        };
        held + 2 * line + 8 * n + fragments * (2 * size_of::<String>() + 16)
    }
}

#[derive(Clone)]
pub struct SignTask {
    pub owner: String,
    pub rtype: RrType,
    pub ttl: u32,
    pub rdatas: Vec<Vec<u8>>,
    pub key: DnssecKey,
    pub inception: u32,
    pub expiration: u32,
}

impl SignTask {
    fn heap_bytes(&self) -> usize {
        // The signer is shared (Arc), but each task owns a clone of the key
        // metadata, the public key, and every RDATA in the RRset.
        let key = &self.key;
        let held = self.owner.capacity()
            + key.name.capacity()
            + key.public_key.capacity()
            + key.key_file.capacity()
            + key.private_file.capacity()
            + self.rdatas.capacity() * size_of::<Vec<u8>>()
            + self.rdatas.iter().map(Vec::capacity).sum::<usize>();
        let prefix = 18 + key.name.len() + 2;
        // Caller refs, canonical-sort copy and sort scratch. The signed
        // message repeats owner + fixed fields for *each* RDATA. Allow for
        // Vec doubling and a previous allocation during growth.
        let refs = 3 * size_of::<&[u8]>() * self.rdatas.len();
        let tbs = self.rdatas.iter().fold(prefix, |bytes, rd| {
            bytes.saturating_add(self.owner.len() + 2 + 10 + rd.len())
        });
        // RSA signatures are modulus-sized; DNSKEY also includes the
        // exponent. MTL signatures are variable; charge the batch max.
        let sig = match key.algorithm.max_signature_len() {
            0 => key.public_key.len(),
            n => n,
        };
        let b64 = 4 * sig.div_ceil(3);
        let line = self.owner.len() + key.name.len() + 128 + b64;
        // Partial Rayon result vectors and their final collection, owner
        // clone, signature + wire RRSIG, signer labels, base64 and line.
        let output = 6 * size_of::<WireRr>()
            + self.owner.len()
            + sig
            + 2 * (prefix + sig)
            + 32 * key.name.len()
            + b64
            + 2 * line;
        (held + refs + output).saturating_add(3usize.saturating_mul(tbs))
    }
}

pub enum PlanItem {
    Unsigned(usize), // index into SignJob::unsigned
    Rrsig(usize),    // index into SignJob::tasks
}

pub struct SignJob {
    pub seq: u64,
    pub unsigned: Vec<WireRr>,
    pub tasks: Vec<SignTask>,
    pub plan: Vec<PlanItem>,
    pub est_bytes: usize,
}

impl SignJob {
    // Job headers, worker closure and one bounded completion slot.
    const BASE: usize = size_of::<Self>() + size_of::<CompletedJob>() + 512;

    pub fn new(seq: u64) -> Self {
        Self {
            seq,
            unsigned: Vec::new(),
            tasks: Vec::new(),
            plan: Vec::new(),
            est_bytes: Self::BASE,
        }
    }

    // Charge spare capacity too. Allow for doubling so merging two batches
    // doesn't exceed their combined admission estimate on a growth boundary.
    fn storage_bytes(&self) -> usize {
        fn slots<T>(v: &Vec<T>) -> usize {
            v.capacity().max(2 * v.len()) * size_of::<T>()
        }
        Self::BASE + slots(&self.unsigned) + slots(&self.tasks) + slots(&self.plan)
    }

    pub fn push_unsigned(&mut self, rr: WireRr) {
        let old = self.storage_bytes();
        self.est_bytes = self.est_bytes.saturating_add(rr.heap_bytes());
        self.plan.push(PlanItem::Unsigned(self.unsigned.len()));
        self.unsigned.push(rr);
        self.est_bytes = self.est_bytes.saturating_add(self.storage_bytes() - old);
    }

    pub fn push_task(&mut self, task: SignTask) {
        let old = self.storage_bytes();
        self.est_bytes = self.est_bytes.saturating_add(task.heap_bytes());
        self.plan.push(PlanItem::Rrsig(self.tasks.len()));
        self.tasks.push(task);
        self.est_bytes = self.est_bytes.saturating_add(self.storage_bytes() - old);
    }

    pub fn is_empty(&self) -> bool {
        self.plan.is_empty()
    }

    /// Append another job's plan/RRs/tasks (for owner batching). `other.seq` is ignored.
    pub fn append(&mut self, other: SignJob) {
        let old = self.storage_bytes();
        let extra = other.est_bytes.saturating_sub(other.storage_bytes());
        let u_base = self.unsigned.len();
        let t_base = self.tasks.len();
        for item in other.plan {
            match item {
                PlanItem::Unsigned(i) => self.plan.push(PlanItem::Unsigned(u_base + i)),
                PlanItem::Rrsig(i) => self.plan.push(PlanItem::Rrsig(t_base + i)),
            }
        }
        self.unsigned.extend(other.unsigned);
        self.tasks.extend(other.tasks);
        self.est_bytes = self
            .est_bytes
            .saturating_add(extra)
            .saturating_add(self.storage_bytes() - old);
    }
}

pub struct CompletedJob {
    pub seq: u64,
    pub unsigned: Vec<WireRr>,
    pub plan: Vec<PlanItem>,
    /// Parallel to tasks: (rrsig wire RR)
    pub rrsigs: Vec<WireRr>,
    pub est_bytes: usize,
}

fn complete(mut job: SignJob, render_presentation: bool) -> Result<CompletedJob> {
    // push_* and append generate consecutive indexes within each kind.
    // Do not let a bad plan silently omit a task or emit one twice.
    let (mut unsigned, mut signatures) = (0, 0);
    for item in &job.plan {
        match *item {
            PlanItem::Unsigned(i) if i == unsigned => unsigned += 1,
            PlanItem::Rrsig(i) if i == signatures => signatures += 1,
            _ => anyhow::bail!("invalid signing plan index"),
        }
    }
    ensure!(
        unsigned == job.unsigned.len() && signatures == job.tasks.len(),
        "incomplete signing plan"
    );

    if render_presentation {
        let render = |rr: &mut WireRr| -> Result<()> {
            if rr.line.is_empty() {
                rr.line =
                    crate::output::write_presentation_rr(&rr.owner, rr.ttl, rr.rtype, &rr.rdata)?;
            }
            Ok(())
        };
        if job.unsigned.len() >= 8 {
            job.unsigned.par_iter_mut().try_for_each(render)?;
        } else {
            job.unsigned.iter_mut().try_for_each(render)?;
        }
    }
    let rrsigs = sign_tasks(&job.tasks, render_presentation)?;
    ensure!(rrsigs.len() == signatures, "missing RRSIGs");
    Ok(CompletedJob {
        seq: job.seq,
        unsigned: job.unsigned,
        plan: job.plan,
        rrsigs,
        est_bytes: job.est_bytes,
    })
}

fn wire_from_task(task: &SignTask, rdata: Vec<u8>, render_presentation: bool) -> Result<WireRr> {
    let prefix = 18 + crate::name::wire::to_wire_name(&task.key.name)?.len();
    let expected = task.key.algorithm.signature_len();
    ensure!(
        rdata.len() > prefix && (expected == 0 || rdata.len() - prefix == expected),
        "missing or incorrect length signature for {} type {}",
        task.owner,
        task.rtype
    );
    let line = if render_presentation {
        rrsig_to_presentation(&task.owner, task.ttl, &rdata)?
    } else {
        String::new()
    };
    Ok(WireRr {
        owner: task.owner.clone(),
        ttl: task.ttl,
        rtype: T_RRSIG,
        rdata,
        line,
    })
}

fn sign_one_task(t: &SignTask, render_presentation: bool) -> Result<WireRr> {
    let refs: Vec<&[u8]> = t.rdatas.iter().map(Vec::as_slice).collect();
    let rdata = sign_rrset(
        &t.owner,
        t.rtype,
        t.ttl,
        &refs,
        &t.key,
        t.inception,
        t.expiration,
    )?;
    wire_from_task(t, rdata, render_presentation)
}

/// Conventional keys sign in parallel per task; batch-signed keys (MTL) group by key.
fn sign_tasks(tasks: &[SignTask], render_presentation: bool) -> Result<Vec<WireRr>> {
    if tasks.is_empty() {
        return Ok(Vec::new());
    }
    if !tasks.iter().any(|t| t.key.algorithm.is_batch_signed()) {
        return if tasks.len() >= 8 {
            tasks
                .par_iter()
                .map(|t| sign_one_task(t, render_presentation))
                .collect()
        } else {
            tasks
                .iter()
                .map(|t| sign_one_task(t, render_presentation))
                .collect()
        };
    }

    // Preserve task order. Batch-signed keys share one ladder per distinct key.
    let mut out: Vec<Option<WireRr>> = vec![None; tasks.len()];
    let mut conventional: Vec<usize> = Vec::new();
    let mut by_key: BTreeMap<(u8, u16), Vec<usize>> = BTreeMap::new();
    for (i, t) in tasks.iter().enumerate() {
        if t.key.algorithm.is_batch_signed() {
            by_key
                .entry((t.key.algorithm.number(), t.key.key_tag))
                .or_default()
                .push(i);
        } else {
            conventional.push(i);
        }
    }
    if conventional.len() >= 8 {
        let signed: Vec<(usize, WireRr)> = conventional
            .par_iter()
            .map(|&i| Ok((i, sign_one_task(&tasks[i], render_presentation)?)))
            .collect::<Result<_>>()?;
        for (i, rr) in signed {
            out[i] = Some(rr);
        }
    } else {
        for i in conventional {
            out[i] = Some(sign_one_task(&tasks[i], render_presentation)?);
        }
    }
    for indexes in by_key.values() {
        let key = &tasks[indexes[0]].key;
        // Hold RDATA slices for the batch lifetime.
        let rdata_lists: Vec<Vec<&[u8]>> = indexes
            .iter()
            .map(|&i| tasks[i].rdatas.iter().map(Vec::as_slice).collect())
            .collect();
        let requests: Vec<RrsetSignRequest<'_>> = indexes
            .iter()
            .zip(&rdata_lists)
            .map(|(&i, rdatas)| RrsetSignRequest {
                owner: &tasks[i].owner,
                rtype: tasks[i].rtype,
                original_ttl: tasks[i].ttl,
                rdata_list: rdatas.as_slice(),
                inception: tasks[i].inception,
                expiration: tasks[i].expiration,
            })
            .collect();
        let signed = sign_rrsets_with_key(key, &requests)?;
        for (&i, rdata) in indexes.iter().zip(signed) {
            out[i] = Some(wire_from_task(&tasks[i], rdata, render_presentation)?);
        }
    }
    out.into_iter()
        .enumerate()
        .map(|(i, rr)| rr.ok_or_else(|| anyhow::anyhow!("missing RRSIG for task {i}")))
        .collect()
}

struct Workers {
    error: OnceLock<String>,
    wake: Sender<()>,
    pending: AtomicU64,
    signed: AtomicU64,
    /// When false, leave presentation `line` empty (wire spill / late render).
    render_presentation: bool,
}

impl Workers {
    fn fail(&self, message: String) {
        if self.error.set(message).is_ok() {
            // A later job may fail while the producer waits on a slow head.
            let _ = self.wake.try_send(());
        }
    }

    fn run(&self, job: SignJob, tx: Sender<CompletedJob>) {
        let seq = job.seq;
        match catch_unwind(AssertUnwindSafe(|| {
            complete(job, self.render_presentation)
        })) {
            Ok(Ok(done)) => {
                self.signed
                    .fetch_add(done.rrsigs.len() as u64, Ordering::Relaxed);
                self.pending.fetch_add(1, Ordering::Relaxed);
                let _ = tx.send(done);
            }
            Ok(Err(err)) => self.fail(format!("job {seq}: {err:#}")),
            Err(_) => self.fail(format!("job {seq}: signing worker panicked")),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct WindowStats {
    pub submitted: u64,
    pub inline_jobs: u64,
    pub max_in_flight: u64,
    pub max_pending: u64,
    pub wait_blocked_secs: f64,
    pub wait_calls: u64,
}

pub struct SignWindow {
    // One slot per admitted job in submission order. Its worker owns the
    // only sender, so a lost worker cannot leave recv waiting on our own tx.
    jobs: VecDeque<Receiver<CompletedJob>>,
    workers: Arc<Workers>,
    failed: Receiver<()>,
    next_submit: u64,
    in_flight_bytes: usize,
    max_jobs: usize,
    max_bytes: usize,
    stats: WindowStats,
}

impl SignWindow {
    pub fn new(threads: usize, max_bytes: usize) -> Self {
        Self::with_render(threads, max_bytes, true)
    }

    /// Like [`new`](Self::new). When `render_presentation` is false, workers
    /// skip building presentation lines (ZONEMD wire-only emit path).
    pub fn with_render(threads: usize, max_bytes: usize, render_presentation: bool) -> Self {
        let (wake, failed) = bounded(1);
        Self {
            jobs: VecDeque::new(),
            workers: Arc::new(Workers {
                error: OnceLock::new(),
                wake,
                pending: AtomicU64::new(0),
                signed: AtomicU64::new(0),
                render_presentation,
            }),
            failed,
            next_submit: 0,
            in_flight_bytes: 0,
            max_jobs: threads.max(1).saturating_mul(4),
            max_bytes,
            stats: WindowStats::default(),
        }
    }

    pub fn window_stats(&self) -> WindowStats {
        self.stats.clone()
    }

    pub fn next_seq(&self) -> u64 {
        self.next_submit
    }

    pub fn in_flight(&self) -> usize {
        self.jobs.len()
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn signed_count(&self) -> u64 {
        self.workers.signed.load(Ordering::Relaxed)
    }

    /// True when submitting another job would exceed caps.
    pub fn at_capacity(&self, extra_bytes: usize) -> bool {
        self.in_flight() >= self.max_jobs || extra_bytes > self.max_bytes - self.in_flight_bytes
    }

    fn reserve(&mut self, job: &SignJob) -> Option<Sender<CompletedJob>> {
        if self.workers.error.get().is_some() {
            return None;
        }
        if job.seq != self.next_submit || self.at_capacity(job.est_bytes) {
            self.workers.fail(format!(
                "cannot submit job {} (expected {}, {} bytes, window {}/{})",
                job.seq, self.next_submit, job.est_bytes, self.in_flight_bytes, self.max_bytes
            ));
            return None;
        }
        let (tx, rx) = bounded(1);
        self.jobs.push_back(rx);
        self.next_submit += 1;
        self.in_flight_bytes += job.est_bytes;
        self.stats.submitted += 1;
        self.stats.max_in_flight = self.stats.max_in_flight.max(self.in_flight() as u64);
        Some(tx)
    }

    pub fn submit(&mut self, job: SignJob) {
        let Some(tx) = self.reserve(&job) else { return };
        let workers = Arc::clone(&self.workers);
        if job.is_empty() || rayon::current_thread_index().is_some() {
            // Never block a Rayon worker on its own pool's queued work.
            self.stats.inline_jobs += 1;
            workers.run(job, tx);
        } else {
            rayon::spawn(move || workers.run(job, tx));
        }
    }

    fn ready(&mut self, block: bool) -> Option<CompletedJob> {
        if self.workers.error.get().is_some() {
            return None;
        }
        let rx = self.jobs.front()?;
        let result = match rx.try_recv() {
            Ok(job) => Some(job),
            Err(TryRecvError::Disconnected) => None,
            Err(TryRecvError::Empty) if !block => return None,
            Err(TryRecvError::Empty) => {
                self.stats.wait_calls += 1;
                let t0 = std::time::Instant::now();
                let result = crossbeam_channel::select! {
                    recv(self.failed) -> _ => None,
                    recv(rx) -> job => job.ok(),
                };
                self.stats.wait_blocked_secs += t0.elapsed().as_secs_f64();
                result
            }
        };
        let Some(job) = result else {
            let seq = self.next_submit - self.in_flight() as u64;
            self.workers
                .fail(format!("job {seq}: signing worker disconnected"));
            return None;
        };
        if self.workers.error.get().is_some() {
            return None;
        }
        // Only the ordered handoff releases a slot and its byte charge.
        // The caller must charge the writer queue separately.
        self.jobs.pop_front();
        self.in_flight_bytes -= job.est_bytes;
        let pending = self.workers.pending.fetch_sub(1, Ordering::Relaxed);
        self.stats.max_pending = self.stats.max_pending.max(pending);
        Some(job)
    }

    /// Pop the next in-order completed job if available (non-blocking).
    pub fn take_ready(&mut self) -> Option<CompletedJob> {
        self.ready(false)
    }

    /// None means drained or failed. Always call check_error before publishing.
    pub fn wait_ready(&mut self) -> Option<CompletedJob> {
        self.ready(true)
    }

    pub fn check_error(&self) -> Result<()> {
        if let Some(e) = self.workers.error.get() {
            anyhow::bail!("signing failed: {e}");
        }
        Ok(())
    }
}

impl Drop for SignWindow {
    fn drop(&mut self) {
        // On upstream or writer failure, finish admitted work before the
        // caller releases the window budget. Each sender has its own slot.
        for rx in &self.jobs {
            let _ = rx.recv();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{Algorithm, Signer};
    use crate::rr::types::T_A;

    enum TestSigner {
        Good,
        Failed,
        Panicked,
        Empty,
    }

    impl Signer for TestSigner {
        fn algorithm(&self) -> u8 {
            15
        }
        fn key_tag(&self) -> u16 {
            1
        }
        fn flags(&self) -> u16 {
            256
        }
        fn public_key_bytes(&self) -> &[u8] {
            &[0; 32]
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
            match self {
                Self::Good => Ok(vec![1; 64]),
                Self::Failed => anyhow::bail!("injected signer error"),
                Self::Panicked => panic!("injected signer panic"),
                Self::Empty => Ok(Vec::new()),
            }
        }
    }

    fn task(signer: TestSigner) -> SignTask {
        SignTask {
            owner: "www.example.".into(),
            rtype: T_A,
            ttl: 60,
            rdatas: vec![vec![192, 0, 2, 1]],
            key: DnssecKey {
                algorithm: Algorithm::Ed25519,
                flags: signer.flags(),
                protocol: 3,
                key_tag: signer.key_tag(),
                name: "example.".into(),
                public_key: signer.public_key_bytes().to_vec(),
                ttl: None,
                signer: Arc::new(signer),
                publish: None,
                activate: None,
                inactive: None,
                delete: None,
                created: None,
                spare: false,
                key_file: "key.key".into(),
                private_file: "key.private".into(),
            },
            inception: 1,
            expiration: 2,
        }
    }

    fn job(seq: u64) -> SignJob {
        let mut job = SignJob::new(seq);
        job.push_unsigned(WireRr {
            owner: "www.example.".into(),
            ttl: 60,
            rtype: T_A,
            rdata: vec![192, 0, 2, 1],
            line: String::new(),
        });
        job
    }

    #[test]
    fn delayed_head_and_slow_writer_hold_every_slot_until_handoff() {
        let bytes = job(0).est_bytes;
        let mut window = SignWindow::new(2, 4 * bytes);
        let head = window.reserve(&job(0)).unwrap();
        let mut later = (1..4)
            .map(|i| {
                let j = job(i);
                let tx = window.reserve(&j).unwrap();
                (j, tx)
            })
            .collect::<Vec<_>>();
        while let Some((j, tx)) = later.pop() {
            window.workers.run(j, tx);
            assert!(window.take_ready().is_none());
            assert_eq!(window.in_flight(), 4);
            assert!(window.at_capacity(1));
        }
        window.workers.run(job(0), head);
        assert!(window.at_capacity(usize::MAX));
        assert!(window.at_capacity(1));
        for seq in 0..4 {
            let done = window.take_ready().unwrap();
            assert_eq!(done.seq, seq);
            assert!(!done.unsigned[0].line.is_empty());
            assert_eq!(window.in_flight_bytes, bytes * (3 - seq as usize));
        }
        assert!(window.wait_ready().is_none());
        assert_eq!(window.window_stats().max_pending, 4);
        window.check_error().unwrap();
    }

    #[test]
    fn later_failure_wakes_waiter_and_is_sticky_only_for_its_window() {
        let mut window = SignWindow::new(1, 1 << 20);
        let head = window.reserve(&job(0)).unwrap();
        let mut later = job(1);
        later.push_task(task(TestSigner::Failed));
        window.submit(later);
        // No sender for the head can run until wait_ready returns.
        assert!(window.wait_ready().is_none());
        window.workers.run(job(0), head);
        let mut other = SignWindow::new(1, 1 << 20);
        other.submit(job(0));
        assert_eq!(other.wait_ready().unwrap().seq, 0);
        other.check_error().unwrap();
        for _ in 0..2 {
            assert!(window
                .check_error()
                .unwrap_err()
                .to_string()
                .contains("injected signer error"));
            assert!(window.take_ready().is_none());
        }
    }

    #[test]
    fn failed_batches_never_return_partial_signatures() {
        for (signer, reason) in [
            (TestSigner::Panicked, "panicked"),
            (TestSigner::Empty, "missing"),
        ] {
            let mut window = SignWindow::new(2, 1 << 20);
            let mut batch = job(0);
            for _ in 0..7 {
                batch.push_task(task(TestSigner::Good));
            }
            batch.push_task(task(signer));
            window.submit(batch);
            assert!(window.wait_ready().is_none());
            assert!(window
                .check_error()
                .unwrap_err()
                .to_string()
                .contains(reason));
            assert_eq!(window.signed_count(), 0);
        }
    }

    #[test]
    fn lost_worker_and_missing_plan_entry_are_errors() {
        let mut window = SignWindow::new(1, 1 << 20);
        drop(window.reserve(&job(0)).unwrap());
        assert!(window.wait_ready().is_none());
        assert!(window
            .check_error()
            .unwrap_err()
            .to_string()
            .contains("disconnected"));

        let mut missing = job(0);
        missing.push_task(task(TestSigner::Good));
        missing.plan.pop();
        assert!(complete(missing, true).is_err());
    }

    #[test]
    fn batch_accounts_for_cloned_capacity_and_respects_exact_cap() {
        let mut batch = job(0);
        let mut second = job(1);
        let mut t = task(TestSigner::Good);
        t.key.public_key.reserve(4096);
        t.key.private_file.reserve(4096);
        t.rdatas[0].reserve(4096);
        let held =
            t.key.public_key.capacity() + t.key.private_file.capacity() + t.rdatas[0].capacity();
        second.push_task(t);
        let sum = batch.est_bytes + second.est_bytes;
        batch.append(second);
        assert!(batch.est_bytes <= sum);
        assert!(batch.est_bytes > batch.storage_bytes() + held);
        let mut small = SignWindow::new(1, job(0).est_bytes - 1);
        assert!(small.at_capacity(job(0).est_bytes));
        small.submit(job(0));
        assert_eq!(small.in_flight(), 0);
        assert!(small.check_error().is_err());

        let mut window = SignWindow::new(1, batch.est_bytes);
        window.submit(batch);
        let done = window.wait_ready().unwrap();
        assert_eq!(done.rrsigs.len(), 1);
        assert_eq!(window.signed_count(), 1);
        assert_eq!(done.est_bytes, window.max_bytes());
        window.check_error().unwrap();
    }
}
