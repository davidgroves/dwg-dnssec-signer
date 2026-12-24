//! Resource record types, owner blocks, TTL dictionary, type bitmaps.

pub mod apl;
mod bitmap;
pub mod deleg;
mod owner_block;
mod ttl;
pub mod types;

pub use bitmap::{TypeBitmap, TypeBitmapInterner};
pub use owner_block::{OwnerBlock, RecordRef};
pub use ttl::TtlDict;
pub use types::{rr_type_from_str, rr_type_to_str, RrType};
