//! CLI tests for offline `ctl config-fmt` (no daemon / token required).

use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin("dwg-dnssec-signer-inline")
}

const SAMPLE: &str = r##"
# lab config
version = 1

[daemon]
listen = "127.0.0.1:5353"

[[zones]]
name = "example.com."
[zones.denial]
mode = "nsec"
"##;

#[test]
fn config_fmt_stdout_default_no_token() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("inline.toml");
    fs::write(&path, SAMPLE).unwrap();

    let out = Command::new(bin())
        .env_remove("DWG_CONTROL_TOKEN")
        .env_remove("DWG_CONTROL_TOKEN_FILE")
        .args(["ctl", "config-fmt", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("# lab config"), "{stdout}");
    assert!(
        stdout.contains("[daemon]\n  listen = \"127.0.0.1:5353\""),
        "{stdout}"
    );
    assert!(
        stdout.contains("  [zones.denial]\n    mode = \"nsec\""),
        "{stdout}"
    );
}

#[test]
fn config_fmt_outfile_and_inplace() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("inline.toml");
    let outfile = dir.path().join("out.toml");
    fs::write(&path, SAMPLE).unwrap();

    let out = Command::new(bin())
        .args([
            "ctl",
            "--quiet",
            "config-fmt",
            path.to_str().unwrap(),
            "--outfile",
            outfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stdout.is_empty(),
        "outfile mode should not write stdout"
    );
    let written = fs::read_to_string(&outfile).unwrap();
    assert!(written.contains("  [zones.denial]"), "{written}");
    assert_eq!(fs::read_to_string(&path).unwrap(), SAMPLE);

    let out = Command::new(bin())
        .args([
            "ctl",
            "--quiet",
            "config-fmt",
            path.to_str().unwrap(),
            "--inplace",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inplace = fs::read_to_string(&path).unwrap();
    assert_eq!(inplace, written);
}

#[test]
fn config_fmt_unparsable_stderr_nonzero() {
    let dir = TempDir::new().unwrap();
    let bad = dir.path().join("bad.toml");
    fs::write(&bad, "version = \n").unwrap();

    let out = Command::new(bin())
        .args(["ctl", "config-fmt", bad.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid TOML") || stderr.contains("TOML"),
        "{stderr}"
    );

    let schema = dir.path().join("schema.toml");
    fs::write(&schema, "version = \"nope\"\n").unwrap();
    let out = Command::new(bin())
        .args(["ctl", "config-fmt", schema.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("schema") || stderr.contains("invalid type"),
        "{stderr}"
    );
}
