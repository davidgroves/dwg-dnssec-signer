//! Memory-bounded DNSSEC zone signer for very large zones.
//!
//! Pipeline: SIMD parse → external canonical sort → streaming NSEC/NSEC3
//! chain construction → parallel signing → ordered output.

#![allow(clippy::too_many_arguments)]

pub mod apex_txt;
pub mod backend_version;
pub mod checkzone;
pub mod cli;
pub mod crypto;
pub mod denial;
pub mod inline;
pub mod mem;
pub mod name;
pub mod output;
pub mod progress;
pub mod review;
pub mod rr;
pub mod serial;
pub mod sign;
pub mod simd;
pub mod sort;
#[doc(hidden)]
pub mod test_support;
pub mod tune;
pub mod verify;
pub mod zone;
pub mod zonefile;

pub use cli::Cli;
