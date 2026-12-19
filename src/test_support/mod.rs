//! Shared helpers for integration tests.
//!
//! Public so unused helpers in one test binary are not treated as dead code.

pub mod inline_common;
pub mod rollover_common;

use std::path::PathBuf;

/// Resolve a Cargo-built binary for integration tests (`CARGO_BIN_EXE_*`).
pub fn cargo_bin(name: &str) -> PathBuf {
    let key = format!("CARGO_BIN_EXE_{name}");
    std::env::var_os(&key)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{key} is not set; run this helper from cargo test"))
}
