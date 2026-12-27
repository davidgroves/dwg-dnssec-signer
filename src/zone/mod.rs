//! Zone scan: classification, apex handling, streaming emit.

mod glue;
pub mod scan;
pub mod shape;

pub use glue::GlueSpill;
pub use scan::{bitmap_for_block, sign_types_for, OwnerClass, ScanEvent, ZoneScan, ZoneScanConfig};
pub use shape::{check_owner_shape, check_rrset_ttls, dname_occludes, is_dname_cut};
