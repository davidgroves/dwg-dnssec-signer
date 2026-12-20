//! Bounded journal of signed diffs for IXFR / DDNS egress.

use crate::inline::diff::SignedDiff;
use std::collections::VecDeque;

/// Keeps the last `capacity` signed serial transitions.
#[derive(Debug, Default)]
pub struct DiffJournal {
    capacity: usize,
    entries: VecDeque<SignedDiff>,
}

impl DiffJournal {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, mut diff: SignedDiff) {
        diff.coalesce();
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(diff);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Collect RR changes from `from_serial` (exclusive) to current tip.
    /// Returns `None` if history does not reach `from_serial` (caller should AXFR).
    pub fn ixfr_from(&self, from_serial: u32) -> Option<Vec<&SignedDiff>> {
        if self.entries.is_empty() {
            return None;
        }
        let start = self
            .entries
            .iter()
            .position(|d| d.from_serial == from_serial)?;
        Some(self.entries.iter().skip(start).collect())
    }

    pub fn latest_serial(&self) -> Option<u32> {
        self.entries.back().map(|d| d.to_serial)
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Update capacity without wiping history; trims oldest entries if over the new cap.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        while self.entries.len() > self.capacity {
            self.entries.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Iterate stored diffs in order (oldest first).
    pub fn iter_diffs(&self) -> impl Iterator<Item = &SignedDiff> {
        self.entries.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::diff::SignedDiff;

    #[test]
    fn drops_old_and_serves_ixfr_window() {
        let mut j = DiffJournal::new(3);
        for s in 1..6 {
            j.push(SignedDiff {
                from_serial: s,
                to_serial: s + 1,
                changes: Vec::new(),
            });
        }
        assert_eq!(j.len(), 3);
        assert!(j.ixfr_from(1).is_none());
        assert!(j.ixfr_from(3).is_some());
        assert_eq!(j.ixfr_from(3).unwrap().len(), 3);
        assert_eq!(j.latest_serial(), Some(6));
    }
}
