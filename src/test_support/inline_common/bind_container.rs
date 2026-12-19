//! Independent BIND verification via the ISC `bind9` container.
//!
//! Default image: `internetsystemsconsortium/bind9:9.21` (currently 9.21.28+,
//! which includes ML-DSA / alg 18). Override with `DWG_BIND_IMAGE`.
//!
//! Skip with `DWG_SKIP_BIND_CONTAINER=1`. Fail hard if missing when
//! `DWG_REQUIRE_BIND_CONTAINER=1`.

use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

/// Minimum BIND version for ML-DSA-44 (alg 18) verification.
pub const BIND_ALG18_MIN: (u32, u32, u32) = (9, 21, 28);

const DEFAULT_IMAGE: &str = "internetsystemsconsortium/bind9:9.21";

#[derive(Clone, Debug)]
pub struct BindTools {
    pub runtime: String, // "docker" | "podman"
    pub image: String,
    pub version: (u32, u32, u32),
}

fn skip_requested() -> bool {
    matches!(
        std::env::var("DWG_SKIP_BIND_CONTAINER").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

fn require_requested() -> bool {
    matches!(
        std::env::var("DWG_REQUIRE_BIND_CONTAINER").as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

fn image_name() -> String {
    std::env::var("DWG_BIND_IMAGE").unwrap_or_else(|_| DEFAULT_IMAGE.to_string())
}

fn find_runtime() -> Option<&'static str> {
    ["docker", "podman"]
        .into_iter()
        .find(|&bin| {
            Command::new(bin)
                .arg("version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        })
        .map(|v| v as _)
}

fn parse_bind_version(s: &str) -> Option<(u32, u32, u32)> {
    // "dnssec-verify 9.21.28" or "BIND 9.21.28"
    let re = regex_lite_version(s)?;
    Some(re)
}

fn regex_lite_version(s: &str) -> Option<(u32, u32, u32)> {
    for tok in s.split_whitespace() {
        let mut parts = tok.split('.');
        let Some(major) = parts.next().and_then(|p| p.parse().ok()) else {
            continue;
        };
        let Some(minor) = parts.next().and_then(|p| p.parse().ok()) else {
            continue;
        };
        let Some(patch_s) = parts.next() else {
            continue;
        };
        let Ok(patch) = patch_s
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u32>()
        else {
            continue;
        };
        if major >= 9 {
            return Some((major, minor, patch));
        }
    }
    None
}

fn version_ge(v: (u32, u32, u32), min: (u32, u32, u32)) -> bool {
    v >= min
}

fn probe() -> Result<BindTools, String> {
    if skip_requested() {
        return Err("DWG_SKIP_BIND_CONTAINER set".into());
    }
    let runtime = find_runtime().ok_or_else(|| "neither docker nor podman found".to_string())?;
    let image = image_name();
    // Ensure image is present (pull if needed).
    let pull = Command::new(runtime)
        .args(["pull", &image])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .status()
        .map_err(|e| format!("{runtime} pull failed: {e}"))?;
    if !pull.success() {
        return Err(format!("{runtime} pull {image} failed"));
    }
    let out = Command::new(runtime)
        .args(["run", "--rm", "--entrypoint", "dnssec-verify", &image, "-V"])
        .output()
        .map_err(|e| format!("dnssec-verify -V: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{text}{err}");
    let version = parse_bind_version(&combined)
        .ok_or_else(|| format!("could not parse BIND version from: {combined}"))?;
    Ok(BindTools {
        runtime: runtime.to_string(),
        image,
        version,
    })
}

static BIND: OnceLock<Result<BindTools, String>> = OnceLock::new();

/// Probe once per process. Returns `None` when the container is unavailable
/// (unless `DWG_REQUIRE_BIND_CONTAINER` is set, which panics).
pub fn bind_tools() -> Option<&'static BindTools> {
    let res = BIND.get_or_init(probe);
    match res {
        Ok(t) => Some(t),
        Err(reason) => {
            if require_requested() {
                panic!("BIND container required but unavailable: {reason}");
            }
            eprintln!("skipping BIND container verify: {reason}");
            None
        }
    }
}

pub fn bind_supports_alg18(tools: &BindTools) -> bool {
    version_ge(tools.version, BIND_ALG18_MIN)
}

/// Run `named-checkzone` and `dnssec-verify -z` (CSK-friendly) in the container.
pub fn bind_verify_zonefile(tools: &BindTools, zone: &str, zonefile: &Path) {
    let zone = zone.trim_end_matches('.');
    let dir = zonefile
        .parent()
        .expect("zonefile parent")
        .canonicalize()
        .expect("canonicalize zone dir");
    let file_name = zonefile
        .file_name()
        .expect("zonefile name")
        .to_string_lossy();
    let mount = format!("{}:/data:ro", dir.display());

    // named-checkzone: syntax + load integrity
    let check = Command::new(&tools.runtime)
        .args([
            "run",
            "--rm",
            "--entrypoint",
            "named-checkzone",
            "-v",
            &mount,
            &tools.image,
            "-q",
            zone,
            &format!("/data/{file_name}"),
        ])
        .output()
        .expect("spawn named-checkzone");
    if !check.status.success() {
        panic!(
            "named-checkzone failed for {zone}:\n{}{}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );
    }

    // dnssec-verify -z: accept CSK (KSK+ZSK in one key), verify sigs + denial
    let verify = Command::new(&tools.runtime)
        .args([
            "run",
            "--rm",
            "--entrypoint",
            "dnssec-verify",
            "-v",
            &mount,
            &tools.image,
            "-o",
            zone,
            "-z",
            "-q",
            &format!("/data/{file_name}"),
        ])
        .output()
        .expect("spawn dnssec-verify");
    if !verify.status.success() {
        panic!(
            "dnssec-verify failed for {zone} (BIND {}.{}.{}):\n{}{}",
            tools.version.0,
            tools.version.1,
            tools.version.2,
            String::from_utf8_lossy(&verify.stdout),
            String::from_utf8_lossy(&verify.stderr)
        );
    }
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn parses_version_strings() {
        assert_eq!(
            parse_bind_version("dnssec-verify 9.21.28"),
            Some((9, 21, 28))
        );
        assert!(version_ge((9, 21, 28), BIND_ALG18_MIN));
        assert!(!version_ge((9, 21, 27), BIND_ALG18_MIN));
    }
}
