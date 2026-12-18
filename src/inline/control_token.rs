//! Break-glass control Bearer token: mint, resolve, and ctl discovery.
//!
//! Mirrors the BIND `rndc-confgen -a` ergonomics for the HTTP control plane:
//! auto-create a file-backed secret on first listen (loopback by default),
//! plus an explicit `control-keygen` helper and shared discovery paths for
//! `ctl` / UI hints.

use anyhow::{bail, Context, Result};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Default relative path for auto-minted / keygen tokens.
pub const DEFAULT_TOKEN_REL: &str = "control/break-glass.token";

/// Env var pointing at a token file (serve + ctl).
pub const TOKEN_FILE_ENV: &str = "DWG_CONTROL_TOKEN_FILE";

/// Env var with the raw Bearer token.
pub const TOKEN_ENV: &str = "DWG_CONTROL_TOKEN";

/// Result of resolving (and possibly minting) a control token.
#[derive(Debug, Clone)]
pub struct ResolvedControlToken {
    pub token: String,
    /// On-disk path when the token came from / was written to a file.
    pub path: Option<PathBuf>,
    /// True when this process created the file.
    pub auto_minted: bool,
}

/// Generate a 32-byte hex Bearer token (64 chars).
pub fn generate_token() -> Result<String> {
    let mut raw = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| anyhow::anyhow!("CSPRNG failure generating control token"))?;
    Ok(hex::encode(raw))
}

/// Write `token` to `path` (create parent dirs). Fails if the file exists unless `force`.
/// Mode `0600` on Unix.
pub fn write_token_file(path: &Path, token: &str, force: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(path)
        .with_context(|| format!("writing control token {}", path.display()))?;
    writeln!(f, "{token}").with_context(|| format!("writing control token {}", path.display()))?;
    f.sync_all()
        .with_context(|| format!("syncing control token {}", path.display()))?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Mint a new token into `path` (or overwrite when `force`). Returns the token.
pub fn mint_token_file(path: &Path, force: bool) -> Result<String> {
    let token = generate_token()?;
    write_token_file(path, &token, force)?;
    Ok(token)
}

/// True when `listen` is clearly loopback (`127.0.0.1`, `::1`, `localhost`).
pub fn is_loopback_listen(listen: &str) -> bool {
    let s = listen.trim();
    if s.is_empty() {
        return false;
    }
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return addr.ip().is_loopback();
    }
    // host:port (including [ipv6]:port without parseable SocketAddr forms we missed)
    let host = if let Some(rest) = s.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h).unwrap_or(s)
    } else {
        s.rsplit_once(':').map(|(h, _)| h).unwrap_or(s)
    };
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1"
        || host.eq_ignore_ascii_case("ip6-localhost")
}

/// Default on-disk path for break-glass tokens.
///
/// Prefer `{data_root}/control/break-glass.token`, else `{base}/control/break-glass.token`.
pub fn default_token_path(data_root: Option<&Path>, base: &Path) -> PathBuf {
    match data_root {
        Some(root) => root.join(DEFAULT_TOKEN_REL),
        None => base.join(DEFAULT_TOKEN_REL),
    }
}

/// Whether auto-mint is allowed for this listen + config flag.
///
/// - `control_token_auto = Some(true)` → always allow
/// - `Some(false)` → never
/// - `None` → allow only when `control_listen` is loopback
pub fn auto_mint_allowed(control_listen: &str, control_token_auto: Option<bool>) -> bool {
    match control_token_auto {
        Some(v) => v,
        None => is_loopback_listen(control_listen),
    }
}

fn read_token_file(path: &Path) -> Result<String> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading control token {}", path.display()))?;
    let token = text.trim().to_string();
    if token.is_empty() {
        bail!("control token file {} is empty", path.display());
    }
    Ok(token)
}

/// Resolve token from explicit sources (file → inline → env), without minting.
pub fn resolve_explicit_token(
    inline: &str,
    file: Option<&Path>,
    env_token: Option<&str>,
) -> Result<ResolvedControlToken> {
    if let Some(path) = file {
        if path.is_file() {
            return Ok(ResolvedControlToken {
                token: read_token_file(path)?,
                path: Some(path.to_path_buf()),
                auto_minted: false,
            });
        }
        // Missing file: caller may mint; treat as empty with known path.
        return Ok(ResolvedControlToken {
            token: String::new(),
            path: Some(path.to_path_buf()),
            auto_minted: false,
        });
    }
    let from_cfg = inline.trim().to_string();
    if !from_cfg.is_empty() {
        return Ok(ResolvedControlToken {
            token: from_cfg,
            path: None,
            auto_minted: false,
        });
    }
    if let Some(t) = env_token.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ResolvedControlToken {
            token: t.to_string(),
            path: None,
            auto_minted: false,
        });
    }
    // DWG_CONTROL_TOKEN_FILE without going through `file` arg
    if let Ok(p) = std::env::var(TOKEN_FILE_ENV) {
        let p = p.trim();
        if !p.is_empty() {
            let path = PathBuf::from(p);
            if path.is_file() {
                return Ok(ResolvedControlToken {
                    token: read_token_file(&path)?,
                    path: Some(path),
                    auto_minted: false,
                });
            }
            return Ok(ResolvedControlToken {
                token: String::new(),
                path: Some(path),
                auto_minted: false,
            });
        }
    }
    if let Ok(t) = std::env::var(TOKEN_ENV) {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Ok(ResolvedControlToken {
                token: t,
                path: None,
                auto_minted: false,
            });
        }
    }
    Ok(ResolvedControlToken {
        token: String::new(),
        path: None,
        auto_minted: false,
    })
}

/// Ensure a non-empty token when `control_listen` is set: mint to disk when allowed.
///
/// `mint_path` is used when no file path is already known (default break-glass path).
pub fn ensure_control_token(
    control_listen: &str,
    control_token_auto: Option<bool>,
    current: ResolvedControlToken,
    mint_path: &Path,
) -> Result<ResolvedControlToken> {
    if control_listen.trim().is_empty() {
        return Ok(current);
    }
    if !current.token.is_empty() {
        return Ok(current);
    }

    if !auto_mint_allowed(control_listen, control_token_auto) {
        bail!(
            "control_listen is set but control token is empty \
             (set control_token / control_token_file / {TOKEN_ENV}, run \
             `dwg-dnssec-signer-inline control-keygen`, or bind loopback for auto-mint; \
             non-loopback auto-mint requires control_token_auto = true)"
        );
    }

    let path = current.path.unwrap_or_else(|| mint_path.to_path_buf());
    if path.is_file() {
        // Race / previously missing: load existing rather than overwrite.
        return Ok(ResolvedControlToken {
            token: read_token_file(&path)?,
            path: Some(path),
            auto_minted: false,
        });
    }

    let token = mint_token_file(&path, false)?;
    eprintln!(
        "dwg-dnssec-signer-inline: wrote control token to {} (mode 0600)",
        path.display()
    );
    Ok(ResolvedControlToken {
        token,
        path: Some(path),
        auto_minted: true,
    })
}

/// Paths `ctl` probes when no explicit token was given (cwd-relative).
pub fn ctl_discovery_paths() -> Vec<PathBuf> {
    let mut out = vec![
        PathBuf::from(DEFAULT_TOKEN_REL),
        // Common `paths.data_root = "data"` layout from tutorials / demos.
        PathBuf::from("data").join(DEFAULT_TOKEN_REL),
    ];
    if let Ok(p) = std::env::var(TOKEN_FILE_ENV) {
        let p = p.trim();
        if !p.is_empty() {
            out.insert(0, PathBuf::from(p));
        }
    }
    out
}

/// Load a token for `ctl`: explicit args/env/ctl.toml, then discovery paths.
pub fn resolve_ctl_token(
    token_flag: Option<&str>,
    token_file_flag: Option<&Path>,
    ctl_toml_token: Option<&str>,
    ctl_toml_token_file: Option<&Path>,
) -> Result<String> {
    if let Some(path) = token_file_flag {
        return read_token_file(path);
    }
    if let Ok(p) = std::env::var(TOKEN_FILE_ENV) {
        let p = p.trim();
        if !p.is_empty() {
            let path = PathBuf::from(p);
            if path.is_file() {
                return read_token_file(&path);
            }
        }
    }
    if let Some(t) = token_flag.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(t.to_string());
    }
    if let Some(path) = ctl_toml_token_file {
        if path.is_file() {
            return read_token_file(path);
        }
    }
    if let Some(t) = ctl_toml_token.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(t.to_string());
    }
    for path in ctl_discovery_paths() {
        if path.is_file() {
            return read_token_file(&path);
        }
    }
    bail!(
        "control token required (--token-file, --token, {TOKEN_ENV}, {TOKEN_FILE_ENV}, \
         ~/.config/dwg-dnssec-signer/ctl.toml, or {DEFAULT_TOKEN_REL})"
    )
}

/// Print a `[daemon]` TOML snippet for an existing token file (control-keygen -a).
pub fn print_toml_snippet(listen: &str, token_file: &Path) {
    println!();
    println!("# Add to your inline TOML (or merge into [daemon]):");
    println!("[daemon]");
    println!("control_listen = \"{listen}\"");
    println!("control_token_file = \"{}\"", token_file.display());
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_listen("127.0.0.1:9101"));
        assert!(is_loopback_listen("[::1]:9101"));
        assert!(is_loopback_listen("localhost:9101"));
        assert!(!is_loopback_listen("0.0.0.0:9101"));
        assert!(!is_loopback_listen("192.0.2.1:9101"));
    }

    #[test]
    fn auto_mint_policy() {
        assert!(auto_mint_allowed("127.0.0.1:9101", None));
        assert!(!auto_mint_allowed("0.0.0.0:9101", None));
        assert!(auto_mint_allowed("0.0.0.0:9101", Some(true)));
        assert!(!auto_mint_allowed("127.0.0.1:9101", Some(false)));
    }

    #[test]
    fn mint_and_read_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("control/break-glass.token");
        let token = mint_token_file(&path, false).unwrap();
        assert_eq!(token.len(), 64);
        assert_eq!(read_token_file(&path).unwrap(), token);
        assert!(mint_token_file(&path, false).is_err());
        let token2 = mint_token_file(&path, true).unwrap();
        assert_ne!(token, token2);
    }

    #[test]
    fn ensure_mints_on_loopback() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(DEFAULT_TOKEN_REL);
        let got = ensure_control_token(
            "127.0.0.1:9101",
            None,
            ResolvedControlToken {
                token: String::new(),
                path: None,
                auto_minted: false,
            },
            &path,
        )
        .unwrap();
        assert!(got.auto_minted);
        assert_eq!(got.path.as_deref(), Some(path.as_path()));
        assert!(path.is_file());
    }

    #[test]
    fn ensure_refuses_non_loopback_without_opt_in() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(DEFAULT_TOKEN_REL);
        let err = ensure_control_token(
            "0.0.0.0:9101",
            None,
            ResolvedControlToken {
                token: String::new(),
                path: None,
                auto_minted: false,
            },
            &path,
        )
        .unwrap_err();
        assert!(err.to_string().contains("control token is empty"));
        assert!(!path.exists());
    }

    #[test]
    fn ensure_mints_missing_explicit_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("secrets/control.token");
        let got = ensure_control_token(
            "127.0.0.1:9101",
            None,
            ResolvedControlToken {
                token: String::new(),
                path: Some(path.clone()),
                auto_minted: false,
            },
            &dir.path().join(DEFAULT_TOKEN_REL),
        )
        .unwrap();
        assert!(got.auto_minted);
        assert_eq!(got.path.as_deref(), Some(path.as_path()));
    }
}
