//! Embed a git-derived version string for `--version`.
//!
//! Mirrors uv-dynamic-versioning intent: a tagged build shows the release tag
//! (`v0.1.0`); any other checkout shows a short commit hash (with `-dirty` if
//! the worktree is dirty). Override with `DWG_DNSSEC_SIGNER_VERSION` (used by
//! release CI and Docker builds without a full `.git` tree).

use std::process::Command;

fn main() {
    // Re-run when git state changes. Declaring any rerun-if-* disables Cargo's
    // default "any file changed" rule, so also watch sources that affect the
    // binary identity.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs");
    println!("cargo:rerun-if-env-changed=DWG_DNSSEC_SIGNER_VERSION");

    let version = std::env::var("DWG_DNSSEC_SIGNER_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(git_version)
        .unwrap_or_else(|| format!("{}+unknown", env!("CARGO_PKG_VERSION")));

    println!("cargo:rustc-env=DWG_DNSSEC_SIGNER_VERSION={version}");
}

fn git_version() -> Option<String> {
    // Exact release tag (e.g. v0.1.0).
    if let Some(tag) = git_ok(&["describe", "--tags", "--exact-match", "--match", "v*"]) {
        return Some(tag);
    }

    // Otherwise a short commit id (uv-style fallback when not on a tag).
    let mut version = git_ok(&["rev-parse", "--short=12", "HEAD"])?;
    if worktree_dirty() {
        version.push_str("-dirty");
    }
    Some(version)
}

fn git_ok(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn worktree_dirty() -> bool {
    Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .map(|o| o.status.success() && !o.stdout.is_empty())
        .unwrap_or(false)
}
