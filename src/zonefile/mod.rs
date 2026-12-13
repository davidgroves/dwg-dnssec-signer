//! Zone file reader: SIMD structural scan, fast path, general path.

pub mod fastpath;
pub mod general;
mod reader;
mod structural;

pub use reader::{ParseSortParts, ParsedRecord, ZoneReader, ZoneReaderConfig};
pub use structural::scan_line_starts;
