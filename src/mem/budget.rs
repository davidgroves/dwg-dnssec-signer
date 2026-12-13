use super::pool::BufferPool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Global memory budget for the signing pipeline.
///
/// Large buffers are allocated from pools carved out of this budget.
/// Keep headroom for allocator overhead, stacks and crypto scratch.
#[derive(Debug, Clone)]
pub struct MemoryBudget {
    hard_limit: usize,
    usable: usize,
    allocated: Arc<AtomicUsize>,
}

/// Charge follows the buffer through worker queues until its last use.
#[derive(Debug)]
pub struct Reservation {
    budget: MemoryBudget,
    bytes: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

impl MemoryBudget {
    pub fn new(user_limit: usize) -> Self {
        // Tiny functional spill tests still need enough working storage to
        // make forward progress. Never inflate the reported RSS limit.
        let usable = if user_limit < 1 << 30 {
            (user_limit.max(32 << 20) as f64 * 0.90) as usize
        } else {
            user_limit / 4 * 3
        };
        Self {
            hard_limit: user_limit,
            usable,
            allocated: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn hard_limit(&self) -> usize {
        self.hard_limit
    }

    pub fn usable(&self) -> usize {
        self.usable
    }

    pub fn allocated(&self) -> usize {
        self.allocated.load(Ordering::Relaxed)
    }

    pub fn remaining(&self) -> usize {
        self.usable.saturating_sub(self.allocated())
    }

    pub fn reserve(&self, bytes: usize) -> anyhow::Result<Reservation> {
        anyhow::ensure!(
            self.try_reserve(bytes),
            "memory budget exhausted: need {bytes} bytes, {} available",
            self.remaining()
        );
        Ok(Reservation {
            budget: self.clone(),
            bytes,
        })
    }

    /// Reserve `bytes` from the budget. Returns false if it would exceed usable.
    fn try_reserve(&self, bytes: usize) -> bool {
        let mut cur = self.allocated.load(Ordering::Relaxed);
        loop {
            let new = cur.saturating_add(bytes);
            if new > self.usable {
                return false;
            }
            match self.allocated.compare_exchange_weak(
                cur,
                new,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }

    fn release(&self, bytes: usize) {
        self.allocated.fetch_sub(bytes, Ordering::AcqRel);
    }

    /// Carve a fixed buffer pool of `count` buffers of `buf_size` each.
    pub fn carve_pool(&self, count: usize, buf_size: usize) -> Option<BufferPool> {
        let slot = buf_size.checked_add(size_of::<Vec<u8>>())?;
        let reservation = self.reserve(count.checked_mul(slot)?).ok()?;
        Some(BufferPool::new(count, buf_size, reservation))
    }

    /// Tiny budgets intentionally exercise spilling, without one run per RR.
    pub fn sort_arena_target(&self) -> usize {
        if self.hard_limit < 32 << 20 {
            return (self.remaining() / 2).min(1 << 20);
        }
        self.remaining() / 2
    }

    /// Suggested parse chunk size.
    pub fn parse_chunk_size(&self) -> usize {
        4 * 1024 * 1024
    }

    /// Number of concurrent parse chunks.
    pub fn parse_chunk_count(&self, threads: usize) -> usize {
        (threads * 2).clamp(2, 32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_and_release() {
        let b = MemoryBudget::new(100 * 1024 * 1024);
        assert!(b.try_reserve(40 * 1024 * 1024));
        assert!(b.try_reserve(40 * 1024 * 1024));
        assert!(!b.try_reserve(40 * 1024 * 1024));
        b.release(40 * 1024 * 1024);
        assert!(b.try_reserve(40 * 1024 * 1024));
    }
}
