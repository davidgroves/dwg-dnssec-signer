//! DNSSEC algorithms, BIND / PKCS#8 key files, signing and verification.

pub mod algorithm;
pub mod awslc;
pub mod ds;
pub mod ed448;
pub mod hsm;
pub mod keyfile;
pub mod keygen;
pub mod mtl;
pub mod multi_alg;
pub mod offline_ksk;
pub mod peer_dnskey;
pub mod pkcs8;
pub mod rollover;
pub mod settime;
pub mod store;
pub mod traits;

// Re-export common rollover types for the control plane.
pub use rollover::{
    AckKind, HookConfig, HookEvent, HookPayload, RollState, RolloverMethod, RolloverPhase,
    StartRolloverOpts, TimingPolicy, ZoneKeyStatus,
};

pub use algorithm::Algorithm;
pub use keyfile::{load_key_pair, load_keys_from_dir, DnssecKey};
pub use multi_alg::{SignAlgOpts, SignCoverage};
pub use settime::{set_key_timing, KeyTimingUpdate};
pub use traits::{Signer, Verifier};
