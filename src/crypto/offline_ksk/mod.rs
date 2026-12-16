//! Opt-in air-gapped KSK ceremony (KSR out / SKR in).
//!
//! Default signing is unchanged. Offline-KSK mode activates only when the
//! operator places `Engine: offline` SEP stubs in the key directory **and**
//! supplies an SKR (`sign --skr` or `[zones.offline_ksk] enabled = true`).

mod ksr;
mod policy;
mod signer;
mod skr;
mod store;

pub use ksr::{build_ksr, parse_ksr, Ksr, KsrBundle, KsrZsk};
pub use policy::{CeremonyPolicy, DEFAULT_SLOT_SECS, DEFAULT_VALIDITY_SECS};
pub use signer::OfflineSigner;
pub use skr::{
    match_bundle, parse_skr, sign_ksr, verify_skr_against_keys, zsk_from_key, ApexRrset, Skr,
    SkrBundle, SkrRr, SkrRrsig,
};
pub use store::{
    coverage_remaining, export_public_stub, load_skr_store, save_skr_store, skr_store_path,
    SkrStore, SKR_STORE_FILE,
};

use crate::crypto::keyfile::DnssecKey;

/// True when any loaded key is an offline SEP stub.
pub fn has_offline_ksk(keys: &[DnssecKey]) -> bool {
    keys.iter().any(|k| k.signer.is_offline())
}

/// Opt-in offline-KSK mode for a key ring: at least one offline SEP, and no
/// mix of online SEP with offline SEP.
pub fn require_offline_ksk_mode(keys: &[DnssecKey]) -> anyhow::Result<bool> {
    let offline_sep: Vec<_> = keys
        .iter()
        .filter(|k| k.signer.is_offline())
        .collect();
    if offline_sep.is_empty() {
        return Ok(false);
    }
    for k in &offline_sep {
        anyhow::ensure!(
            k.signer.is_sep(),
            "Engine: offline key {} is not SEP",
            k.key_file.display()
        );
    }
    let online_sep = keys
        .iter()
        .any(|k| k.signer.is_sep() && !k.signer.is_offline());
    anyhow::ensure!(
        !online_sep,
        "cannot mix online SEP keys with Engine: offline KSKs; \
         use only offline stubs on the online host (see docs/guides/offline-ksk.md)"
    );
    Ok(true)
}
