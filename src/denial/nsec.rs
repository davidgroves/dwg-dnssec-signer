//! NSEC records. The scan hands each owner its successor (one-owner
//! lookahead), so the chain needs no state here.

use crate::rr::types::{self, RrType};
use crate::rr::TypeBitmap;
use crate::name::wire::to_wire_name;
use anyhow::Result;

pub struct NsecRecord {
    pub owner: String,
    pub next: String,
    pub bitmap: TypeBitmap,
}

impl NsecRecord {
    pub fn rdata_wire(&self) -> Result<Vec<u8>> {
        let mut out = to_wire_name(&self.next)?;
        out.extend_from_slice(self.bitmap.as_bytes());
        Ok(out)
    }

    pub fn rtype() -> RrType {
        types::T_NSEC
    }

    pub fn to_presentation(&self, ttl: u32) -> String {
        let types = self.bitmap.to_presentation_list().join(" ");
        format!("{} {ttl} IN NSEC {} {types}", self.owner, self.next)
    }
}
