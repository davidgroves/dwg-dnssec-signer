//! Zone scan: classification, apex handling, streaming emit.

mod glue;
pub mod scan;

pub use glue::GlueSpill;
pub use scan::{
    bitmap_for_block, sign_types_for, OwnerClass, ScanEvent, ZoneScan, ZoneScanConfig,
};
