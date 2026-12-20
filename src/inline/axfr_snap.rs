//! Lock-free AXFR source: capture under ServeState, emit without holding it.

use crate::denial::nsec3::Nsec3Params;
use crate::inline::dnsmsg::{AxfrBatcher, Question};
use crate::inline::state::DenialMode;
use crate::inline::store::{snapshot_memory, MemoryStore, RedbSnap, SharedRedb, ZoneStore};
use crate::inline::view::{
    for_each_published_signed_rr_snap, for_each_signed_rr, for_each_working_signed_rr_snap, WireRr,
};
use crate::rr::types;
use anyhow::Result;
use std::sync::Arc;

enum AxfrData {
    /// Periodic memory publish (or frozen MemoryStore stream-mode snapshot).
    Memory(Arc<MemoryStore>),
    /// Periodic durable publish — one redb read txn, published tables only.
    Durable(RedbSnap),
    /// Stream mode with redb — one redb read txn over committed working tables.
    Working(RedbSnap),
}

/// Everything needed to emit an AXFR after dropping the serve lock.
pub struct AxfrSnapshot {
    data: AxfrData,
    denial: DenialMode,
    nsec3: Option<Nsec3Params>,
    soa: WireRr,
}

impl AxfrSnapshot {
    pub fn from_memory_arc(
        store: Arc<MemoryStore>,
        denial: DenialMode,
        nsec3: Option<Nsec3Params>,
        soa: WireRr,
    ) -> Self {
        Self {
            data: AxfrData::Memory(store),
            denial,
            nsec3,
            soa,
        }
    }

    pub fn from_durable(
        redb: SharedRedb,
        denial: DenialMode,
        nsec3: Option<Nsec3Params>,
        soa: WireRr,
    ) -> Result<Self> {
        Ok(Self {
            data: AxfrData::Durable(redb.begin_snap()?),
            denial,
            nsec3,
            soa,
        })
    }

    /// Stream-mode AXFR from committed redb working tables (RSS-safe under memory_limit).
    pub fn from_working(
        redb: SharedRedb,
        denial: DenialMode,
        nsec3: Option<Nsec3Params>,
        soa: WireRr,
    ) -> Result<Self> {
        Ok(Self {
            data: AxfrData::Working(redb.begin_snap()?),
            denial,
            nsec3,
            soa,
        })
    }

    /// Freeze working-zone content for stream-mode AXFR on MemoryStore only.
    pub fn freeze_working(
        store: &dyn ZoneStore,
        denial: DenialMode,
        nsec3: Option<Nsec3Params>,
        soa: WireRr,
    ) -> Result<Self> {
        Ok(Self::from_memory_arc(
            Arc::new(snapshot_memory(store)?),
            denial,
            nsec3,
            soa,
        ))
    }

    /// Stream every signed RR in this snapshot (including SOA) without DNS framing.
    pub fn for_each_rr(&self, f: &mut dyn FnMut(WireRr) -> Result<bool>) -> Result<()> {
        match &self.data {
            AxfrData::Durable(snap) => {
                for_each_published_signed_rr_snap(snap, self.denial, self.nsec3.as_ref(), f)
            }
            AxfrData::Working(snap) => {
                for_each_working_signed_rr_snap(snap, self.denial, self.nsec3.as_ref(), f)
            }
            AxfrData::Memory(store) => {
                for_each_signed_rr(store.as_ref(), self.denial, self.nsec3.as_ref(), f)
            }
        }
    }

    pub fn emit(
        &self,
        id: u16,
        q: &Question,
        emit: &mut dyn FnMut(Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        self.emit_tracked(id, q, emit, None)
    }

    pub fn emit_tracked(
        &self,
        id: u16,
        q: &Question,
        emit: &mut dyn FnMut(Vec<u8>) -> Result<()>,
        progress: Option<&crate::inline::xfr_session::XfrHandle>,
    ) -> Result<()> {
        let mut batcher = AxfrBatcher::new(id, q, &self.soa)?;
        let soa_owner = self.soa.owner.clone();
        if let Some(h) = progress {
            h.add_progress(1, 0, 0, Some(&soa_owner));
        }

        let mut on_rr = |rr: WireRr| -> Result<bool> {
            if names_equal(&rr.owner, &soa_owner) && rr.rtype == types::T_SOA {
                return Ok(true);
            }
            if let Some(h) = progress {
                h.add_progress(1, 0, 0, Some(&rr.owner));
            }
            if let Some(msg) = batcher.push(&rr)? {
                emit(msg)?;
            }
            Ok(true)
        };

        self.for_each_rr(&mut on_rr)?;
        for msg in batcher.finish()? {
            emit(msg)?;
        }
        if let Some(h) = progress {
            h.add_progress(1, 0, 0, Some(&soa_owner));
        }
        Ok(())
    }

    pub fn emit_buffered(&self, id: u16, q: &Question) -> Result<Vec<Vec<u8>>> {
        self.emit_buffered_tracked(id, q, None)
    }

    pub fn emit_buffered_tracked(
        &self,
        id: u16,
        q: &Question,
        progress: Option<&crate::inline::xfr_session::XfrHandle>,
    ) -> Result<Vec<Vec<u8>>> {
        let mut msgs = Vec::new();
        self.emit_tracked(
            id,
            q,
            &mut |msg| {
                msgs.push(msg);
                Ok(())
            },
            progress,
        )?;
        Ok(msgs)
    }
}

fn names_equal(a: &str, b: &str) -> bool {
    let mut aa = a.to_ascii_lowercase();
    let mut bb = b.to_ascii_lowercase();
    if !aa.ends_with('.') {
        aa.push('.');
    }
    if !bb.ends_with('.') {
        bb.push('.');
    }
    aa == bb
}
