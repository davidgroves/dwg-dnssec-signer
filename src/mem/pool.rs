use super::budget::Reservation;
use std::io::{self, Write};
use std::sync::Mutex;

/// Fixed-size buffer pool charged against the memory budget.
pub struct BufferPool {
    free: Mutex<Vec<Vec<u8>>>,
    buf_size: usize,
    _reservation: Reservation,
}

impl BufferPool {
    pub(super) fn new(count: usize, buf_size: usize, reservation: Reservation) -> Self {
        let mut free = Vec::with_capacity(count);
        for _ in 0..count {
            free.push(vec![0u8; buf_size]);
        }
        Self {
            free: Mutex::new(free),
            buf_size,
            _reservation: reservation,
        }
    }

    pub fn buf_size(&self) -> usize {
        self.buf_size
    }

    pub fn acquire(&self) -> Option<PooledBuffer<'_>> {
        let mut guard = self.free.lock().ok()?;
        let mut buf = guard.pop()?;
        buf.clear();
        // Keep capacity; clear len for appenders. Callers that need fixed
        // length should resize.
        Some(PooledBuffer { pool: self, buf })
    }

    pub fn acquire_sized(&self) -> Option<PooledBuffer<'_>> {
        let mut guard = self.free.lock().ok()?;
        let mut buf = guard.pop()?;
        buf.resize(self.buf_size, 0);
        Some(PooledBuffer { pool: self, buf })
    }

    fn release(&self, buf: Vec<u8>) {
        if let Ok(mut guard) = self.free.lock() {
            guard.push(buf);
        }
    }
}

pub struct PooledBuffer<'a> {
    pool: &'a BufferPool,
    buf: Vec<u8>,
}

impl<'a> PooledBuffer<'a> {
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    pub fn clear(&mut self) {
        self.buf.clear();
    }
}

// Do not expose the growable Vec or allow an uncharged buffer to escape.
impl Write for PooledBuffer<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(self.pool.buf_size - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PooledBuffer<'_> {
    fn drop(&mut self) {
        self.pool.release(std::mem::take(&mut self.buf));
    }
}

impl std::ops::Deref for PooledBuffer<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl std::ops::DerefMut for PooledBuffer<'_> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mem::MemoryBudget;

    #[test]
    fn fixed_capacity_is_charged_until_pool_drop() {
        let budget = MemoryBudget::new(1 << 30);
        assert!(budget.carve_pool(usize::MAX, 0).is_none());
        let pool = budget.carve_pool(1, 4).unwrap();
        let held = budget.allocated();
        assert!(held >= 4);
        let mut buffer = pool.acquire().unwrap();
        assert!(pool.acquire().is_none());
        assert!(buffer.write_all(b"abcde").is_err());
        assert_eq!(buffer.as_slice(), b"abcd");
        drop(buffer);
        assert_eq!(pool.acquire_sized().unwrap().len(), 4);
        assert_eq!(budget.allocated(), held);
        drop(pool);
        assert_eq!(budget.allocated(), 0);
    }
}
