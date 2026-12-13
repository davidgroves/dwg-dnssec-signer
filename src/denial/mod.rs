//! NSEC and NSEC3 denial-of-existence chains.

pub mod nsec;
pub mod nsec3;

pub use nsec::NsecRecord;
pub use nsec3::{Nsec3ChainBuilder, Nsec3Params, Nsec3Tuple};
