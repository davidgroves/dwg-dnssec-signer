//! Install bash or zsh completions for the current shell.

use crate::cli::Cli;
use anyhow::{bail, Context, Result};
use clap::CommandFactory;
use clap_complete::{generate, Shell};
use std::fs;
use std::path::{Path, PathBuf};

const BIN: &str = "dwg-dnssec-signer";
const MARKER: &str = "# dwg-dnssec-signer autocomplete";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Bash,
    Zsh,
}

pub fn setup() -> Result<()> {
    let kind = detect_shell()?;
    let home = home_dir()?;
    let script = completion_script(kind);
    let dest = completion_path(kind, &home);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    fs::write(&dest, &script).with_context(|| format!("writing {}", dest.display()))?;

    let rc = rc_path(kind, &home);
    let snippet = rc_snippet(kind, &home);
    let updated = ensure_rc(&rc, &snippet)?;
    let shell = match kind {
        Kind::Bash => "bash",
        Kind::Zsh => "zsh",
    };
    println!("Installed {shell} completions: {}", dest.display());
    if updated {
        println!("Updated {}", rc.display());
    } else {
        println!("{} already loads them", rc.display());
    }
    println!("Open a new shell, or run: source {}", rc.display());
    Ok(())
}

fn detect_shell() -> Result<Kind> {
    let shell = std::env::var("SHELL").context("SHELL is not set")?;
    match Path::new(&shell).file_name().and_then(|s| s.to_str()) {
        Some("bash") => Ok(Kind::Bash),
        Some("zsh") => Ok(Kind::Zsh),
        Some(other) => bail!("autocomplete setup supports bash and zsh, not {other}"),
        None => bail!("could not read the shell name from SHELL={shell}"),
    }
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .context("HOME is not set")
}

fn completion_script(kind: Kind) -> String {
    let mut cmd = Cli::command();
    let mut buf = Vec::new();
    let shell = match kind {
        Kind::Bash => Shell::Bash,
        Kind::Zsh => Shell::Zsh,
    };
    generate(shell, &mut cmd, BIN, &mut buf);
    let mut script = String::from_utf8(buf).expect("clap completion is UTF-8");
    if kind == Kind::Bash {
        // clap_complete turns every '-' in the bin name into a subcommand
        // separator in the option cases, so `sign` never matches and bash
        // falls through to filenames (`-o default`). The state machine uses
        // '__' for those hyphens; make the cases agree.
        let broken = BIN.replace('-', "__subcmd__");
        let fixed = BIN.replace('-', "__");
        script = script.replace(&broken, &fixed);
    }
    script
}

fn completion_path(kind: Kind, home: &Path) -> PathBuf {
    match kind {
        Kind::Bash => home
            .join(".local/share/bash-completion/completions")
            .join(BIN),
        Kind::Zsh => home
            .join(".local/share/zsh/site-functions")
            .join(format!("_{BIN}")),
    }
}

fn rc_path(kind: Kind, home: &Path) -> PathBuf {
    match kind {
        Kind::Bash => home.join(".bashrc"),
        Kind::Zsh => home.join(".zshrc"),
    }
}

fn rc_snippet(kind: Kind, home: &Path) -> String {
    match kind {
        Kind::Bash => {
            let path = completion_path(kind, home);
            format!("{MARKER}\nsource \"{}\"\n", path.display())
        }
        Kind::Zsh => {
            let dir = completion_path(kind, home)
                .parent()
                .expect("zsh completion path has a parent")
                .display()
                .to_string();
            format!("{MARKER}\nfpath=(\"{dir}\" $fpath)\nautoload -Uz compinit && compinit\n")
        }
    }
}

/// Append the snippet when the marker is absent.
///
/// For zsh, place the snippet before an existing `compinit` so the new
/// `fpath` entry is visible. Skip a second `compinit` when one is already there.
fn ensure_rc(path: &Path, snippet: &str) -> Result<bool> {
    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    if existing.contains(MARKER) {
        return Ok(false);
    }
    let snippet = zsh_snippet_for(&existing, snippet);
    let mut next = existing;
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    if let Some(at) = insert_before_compinit(&next) {
        next.insert_str(at, &snippet);
    } else {
        next.push_str(&snippet);
    }
    fs::write(path, next).with_context(|| format!("updating {}", path.display()))?;
    Ok(true)
}

fn zsh_snippet_for(existing: &str, snippet: &str) -> String {
    if existing.contains("compinit") {
        snippet
            .lines()
            .filter(|line| !line.contains("compinit"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
    } else {
        snippet.to_string()
    }
}

fn insert_before_compinit(text: &str) -> Option<usize> {
    let byte = text.find("compinit")?;
    Some(text[..byte].rfind('\n').map(|i| i + 1).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_script_registers_the_command() {
        let script = completion_script(Kind::Bash);
        assert!(script.contains(BIN), "{script}");
        assert!(script.contains("complete"), "{script}");
        assert!(
            script.contains("dwg__dnssec__signer__subcmd__sign)"),
            "sign options must use the same command id as the state machine"
        );
        assert!(
            !script.contains("dwg__subcmd__dnssec"),
            "hyphens in the bin name must not become subcommands:\n{script}"
        );
    }

    #[test]
    fn zsh_script_is_a_compdef() {
        let script = completion_script(Kind::Zsh);
        assert!(script.contains("#compdef"), "{script}");
        assert!(script.contains(BIN), "{script}");
    }

    #[test]
    fn rc_update_is_idempotent_and_zsh_precedes_compinit() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let rc = rc_path(Kind::Zsh, home);
        fs::write(&rc, "autoload -Uz compinit\ncompinit\n").unwrap();
        let snippet = rc_snippet(Kind::Zsh, home);
        assert!(ensure_rc(&rc, &snippet).unwrap());
        assert!(!ensure_rc(&rc, &snippet).unwrap());
        let text = fs::read_to_string(&rc).unwrap();
        let marker = text.find(MARKER).unwrap();
        let compinit = text.find("compinit").unwrap();
        assert!(marker < compinit, "{text}");
        assert_eq!(text.matches("compinit").count(), 2, "{text}");
    }
}
