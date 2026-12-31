//! Owner block: all records at one owner name, packed for sorting.

use crate::name::SortKey;
use crate::rr::types::RrType;

/// One resource record within an owner block (canonical RDATA).
#[derive(Clone, Debug)]
pub struct RecordRef {
    pub rtype: RrType,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// All records for a single owner, keyed for canonical sort.
#[derive(Clone, Debug)]
pub struct OwnerBlock {
    pub key: SortKey,
    /// Absolute presentation owner (lowercase, trailing dot).
    pub owner: String,
    pub records: Vec<RecordRef>,
    /// Identical RRs dropped by [`Self::sort_records`] (same type, RDATA, TTL).
    pub coalesced: u64,
}

impl OwnerBlock {
    pub fn new(key: SortKey, owner: String) -> Self {
        Self {
            key,
            owner,
            records: Vec::new(),
            coalesced: 0,
        }
    }

    pub fn push(&mut self, rtype: RrType, ttl: u32, rdata: Vec<u8>) {
        self.records.push(RecordRef { rtype, ttl, rdata });
    }

    /// Sort records by (type, rdata, ttl) so RRsets are contiguous and canonical.
    ///
    /// Identical RRs (same type, RDATA and TTL) are coalesced. Same RDATA with a
    /// different TTL is kept so RFC 2181 mixed-TTL checks can see it.
    pub fn sort_records(&mut self) {
        self.records.sort_unstable_by(|a, b| {
            a.rtype
                .cmp(&b.rtype)
                .then_with(|| a.rdata.cmp(&b.rdata))
                .then_with(|| a.ttl.cmp(&b.ttl))
        });
        let before = self.records.len();
        self.records
            .dedup_by(|a, b| a.rtype == b.rtype && a.rdata == b.rdata && a.ttl == b.ttl);
        self.coalesced = self
            .coalesced
            .saturating_add((before - self.records.len()) as u64);
    }

    /// Iterate RRsets as (type, ttl, &[rdata]).
    /// TTL is the minimum among members (with a note that mismatches existed).
    pub fn rrsets(&self) -> Vec<(RrType, u32, Vec<&[u8]>, bool)> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.records.len() {
            let t = self.records[i].rtype;
            let mut j = i + 1;
            while j < self.records.len() && self.records[j].rtype == t {
                j += 1;
            }
            let slice = &self.records[i..j];
            let mut ttl = slice[0].ttl;
            let mut mismatch = false;
            for r in slice.iter().skip(1) {
                if r.ttl != ttl {
                    mismatch = true;
                    ttl = ttl.min(r.ttl);
                }
            }
            let rdatas: Vec<&[u8]> = slice.iter().map(|r| r.rdata.as_slice()).collect();
            out.push((t, ttl, rdatas, mismatch));
            i = j;
        }
        out
    }

    /// Serialize for spill: key_len u16 | key | owner_len u16 | owner |
    /// n_records u16 | for each: type u16 | ttl u32 | rdlen u16 | rdata
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.serialize_records_into(&self.records, &mut out);
        out
    }

    /// The spill writer validates field widths and splits large owners into
    /// bounded record slices before appending them directly to its frame.
    pub(crate) fn serialize_records_into(&self, records: &[RecordRef], out: &mut Vec<u8>) {
        let key = self.key.as_bytes();
        out.extend_from_slice(&(key.len() as u16).to_le_bytes());
        out.extend_from_slice(key);
        let owner = self.owner.as_bytes();
        out.extend_from_slice(&(owner.len() as u16).to_le_bytes());
        out.extend_from_slice(owner);
        out.extend_from_slice(&(records.len() as u16).to_le_bytes());
        for r in records {
            out.extend_from_slice(&r.rtype.to_le_bytes());
            out.extend_from_slice(&r.ttl.to_le_bytes());
            out.extend_from_slice(&(r.rdata.len() as u16).to_le_bytes());
            out.extend_from_slice(&r.rdata);
        }
    }

    pub fn deserialize(buf: &[u8]) -> Option<(Self, usize)> {
        let mut i = 0;
        if buf.len() < 2 {
            return None;
        }
        let key_len = u16::from_le_bytes([buf[i], buf[i + 1]]) as usize;
        i += 2;
        if i + key_len > buf.len() {
            return None;
        }
        let key = SortKey(buf[i..i + key_len].to_vec());
        i += key_len;
        if i + 2 > buf.len() {
            return None;
        }
        let owner_len = u16::from_le_bytes([buf[i], buf[i + 1]]) as usize;
        i += 2;
        if i + owner_len > buf.len() {
            return None;
        }
        let owner = String::from_utf8(buf[i..i + owner_len].to_vec()).ok()?;
        i += owner_len;
        if i + 2 > buf.len() {
            return None;
        }
        let n = u16::from_le_bytes([buf[i], buf[i + 1]]) as usize;
        i += 2;
        // Each record needs at least its type, TTL and RDLENGTH. Never
        // allocate from an unchecked count in a truncated entry.
        if n > (buf.len() - i) / 8 {
            return None;
        }
        let mut records = Vec::with_capacity(n);
        for _ in 0..n {
            if i + 8 > buf.len() {
                return None;
            }
            let rtype = u16::from_le_bytes([buf[i], buf[i + 1]]);
            let ttl = u32::from_le_bytes([buf[i + 2], buf[i + 3], buf[i + 4], buf[i + 5]]);
            let rdlen = u16::from_le_bytes([buf[i + 6], buf[i + 7]]) as usize;
            i += 8;
            if i + rdlen > buf.len() {
                return None;
            }
            let rdata = buf[i..i + rdlen].to_vec();
            i += rdlen;
            records.push(RecordRef { rtype, ttl, rdata });
        }
        Some((
            OwnerBlock {
                key,
                owner,
                records,
                coalesced: 0,
            },
            i,
        ))
    }
}
