//! SIMD kernels with runtime CPU feature dispatch.

pub mod classify;
mod cpu;
pub mod genzone;
pub mod name;
#[cfg(target_arch = "aarch64")]
mod neon;
pub mod sha1;

pub use classify::{classify_bytes, ClassMasks};
pub use cpu::{CpuFeatures, CPU};
pub use genzone::{emit_com_like_zone, ApexNs, GenZoneOpts};
pub use name::{find_dots, lowercase_ascii, validate_label_lengths};
pub use sha1::{sha1_hash, sha1_nsec3, Sha1Digest};
