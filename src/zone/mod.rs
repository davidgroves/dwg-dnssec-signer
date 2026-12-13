//! Zone scan: classification, apex handling, streaming emit.

mod glue;
pub mod scan;

pub use glue::GlueSpill;
pub use scan::{OwnerClass, ScanEvent, ZoneScan, ZoneScanConfig};
