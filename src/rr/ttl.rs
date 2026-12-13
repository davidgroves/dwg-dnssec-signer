//! Compact TTL dictionary.

use std::collections::HashMap;

/// Maps TTL values to small integer ids for owner-block storage.
#[derive(Debug, Default)]
pub struct TtlDict {
    to_id: HashMap<u32, u16>,
    by_id: Vec<u32>,
}

impl TtlDict {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn intern(&mut self, ttl: u32) -> u16 {
        if let Some(&id) = self.to_id.get(&ttl) {
            return id;
        }
        let id = self.by_id.len() as u16;
        if self.by_id.len() >= u16::MAX as usize {
            // Extremely unlikely; fall back to id 0
            return 0;
        }
        self.by_id.push(ttl);
        self.to_id.insert(ttl, id);
        id
    }

    pub fn get(&self, id: u16) -> u32 {
        self.by_id.get(id as usize).copied().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}
