//! Install bash or zsh completions for all shipped programs.
//!
//! `dwg-dnssec-signer --setup-autocomplete` writes clap completions for:
//! - `dwg-dnssec-signer` (offline)
//! - `dwg-dnssec-signer-inline`
//! - `dwg-dnssec-parent-agent`
//!
//! Detects bash vs zsh from `$SHELL`, installs scripts under
//! `~/.local/share/…`, and ensures `~/.bashrc` / `~/.zshrc` loads them.

use crate::cli::inline::Cli as InlineCli;
use crate::cli::parent_agent::Cli as ParentAgentCli;
use crate::cli::Cli as OfflineCli;
use anyhow::{bail, Context, Result};
use clap::CommandFactory;
use clap_complete::{generate, Shell};
use std::fs;
use std::path::{Path, PathBuf};

const MARKER: &str = "# dwg-dnssec-signer autocomplete";

/// Programs that receive completion scripts (same set as release install).
const PROGRAMS: &[&str] = &[
    "dwg-dnssec-signer",
    "dwg-dnssec-signer-inline",
    "dwg-dnssec-parent-agent",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Bash,
    Zsh,
}

pub fn setup() -> Result<()> {
    let kind = detect_shell()?;
    let home = home_dir()?;
    let mut installed = Vec::new();
    for name in PROGRAMS {
        let script = completion_script(kind, name);
        let dest = completion_path(kind, &home, name);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::write(&dest, &script).with_context(|| format!("writing {}", dest.display()))?;
        installed.push(dest);
    }

    let rc = rc_path(kind, &home);
    let snippet = rc_snippet(kind, &home);
    let updated = ensure_rc(&rc, &snippet)?;
    let shell = match kind {
        Kind::Bash => "bash",
        Kind::Zsh => "zsh",
    };
    println!("Installed {shell} completions for {}:", PROGRAMS.join(", "));
    for dest in &installed {
        println!("  {}", dest.display());
    }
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

fn command_for(name: &str) -> clap::Command {
    match name {
        "dwg-dnssec-signer" => OfflineCli::command(),
        "dwg-dnssec-signer-inline" => InlineCli::command(),
        "dwg-dnssec-parent-agent" => ParentAgentCli::command(),
        other => panic!("unknown completion program: {other}"),
    }
}

fn completion_script(kind: Kind, name: &str) -> String {
    let mut cmd = command_for(name);
    let mut buf = Vec::new();
    let shell = match kind {
        Kind::Bash => Shell::Bash,
        Kind::Zsh => Shell::Zsh,
    };
    generate(shell, &mut cmd, name, &mut buf);
    let mut script = String::from_utf8(buf).expect("clap completion is UTF-8");
    if kind == Kind::Bash {
        // clap_complete turns every '-' in the bin name into a subcommand
        // separator in the option cases, so `sign` never matches and bash
        // falls through to filenames (`-o default`). The state machine uses
        // '__' for those hyphens; make the cases agree.
        let broken = name.replace('-', "__subcmd__");
        let fixed = name.replace('-', "__");
        script = script.replace(&broken, &fixed);
    }
    script
}

fn completion_path(kind: Kind, home: &Path, name: &str) -> PathBuf {
    match kind {
        Kind::Bash => home
            .join(".local/share/bash-completion/completions")
            .join(name),
        Kind::Zsh => home
            .join(".local/share/zsh/site-functions")
            .join(format!("_{name}")),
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
            let mut lines = vec![MARKER.to_string()];
            for name in PROGRAMS {
                let path = completion_path(kind, home, name);
                lines.push(format!("source \"{}\"", path.display()));
            }
            lines.push(String::new());
            lines.join("\n")
        }
        Kind::Zsh => {
            // All zsh functions share one site-functions dir.
            let dir = completion_path(kind, home, PROGRAMS[0])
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
///
/// When the marker is already present (older single-binary install), refresh
/// the bash `source` lines so new programs are loaded.
fn ensure_rc(path: &Path, snippet: &str) -> Result<bool> {
    let existing = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    if existing.contains(MARKER) {
        if refresh_marked_block(&existing, path, snippet)? {
            return Ok(true);
        }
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

/// Replace a legacy bash marked block that does not yet source every program.
///
/// Zsh uses one `fpath` directory for all `_*` functions, so an older install
/// already covers new binaries once their completion files are written.
fn refresh_marked_block(existing: &str, path: &Path, snippet: &str) -> Result<bool> {
    if !snippet.contains("source ") {
        return Ok(false);
    }
    let missing = PROGRAMS.iter().any(|name| {
        !existing.contains(&format!("bash-completion/completions/{name}"))
            && !existing.contains(&format!("completions/{name}\""))
    });
    if !missing {
        return Ok(false);
    }
    let Some(start) = existing.find(MARKER) else {
        return Ok(false);
    };
    let rest = &existing[start..];
    let end_rel = rest.find("\n\n").map(|i| i + 1).unwrap_or(rest.len());
    let snippet = if snippet.ends_with('\n') {
        snippet.to_string()
    } else {
        format!("{snippet}\n")
    };
    let after = existing[start + end_rel..]
        .strip_prefix('\n')
        .unwrap_or(&existing[start + end_rel..]);
    let next = format!("{}{}{}", &existing[..start], snippet, after);
    if next == existing {
        return Ok(false);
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
    fn programs_list_matches_shipped_bins() {
        assert_eq!(
            PROGRAMS,
            &[
                "dwg-dnssec-signer",
                "dwg-dnssec-signer-inline",
                "dwg-dnssec-parent-agent",
            ]
        );
    }

    #[test]
    fn bash_scripts_register_every_command() {
        for name in PROGRAMS {
            let script = completion_script(Kind::Bash, name);
            assert!(script.contains(name), "{name}: {script}");
            assert!(script.contains("complete"), "{name}: {script}");
            let broken = name.replace('-', "__subcmd__");
            assert!(
                !script.contains(&broken),
                "hyphens in {name} must not become subcommands:\n{script}"
            );
            let fixed_prefix = name.replace('-', "__");
            // Offline binary has a `sign` subcommand; others still need fixed ids.
            if *name == "dwg-dnssec-signer" {
                assert!(
                    script.contains(&format!("{fixed_prefix}__subcmd__sign)")),
                    "sign options must use the same command id as the state machine"
                );
            }
        }
    }

    #[test]
    fn zsh_scripts_are_compdefs() {
        for name in PROGRAMS {
            let script = completion_script(Kind::Zsh, name);
            assert!(script.contains("#compdef"), "{name}: {script}");
            assert!(script.contains(name), "{name}: {script}");
        }
    }

    #[test]
    fn bash_rc_sources_all_programs() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let snippet = rc_snippet(Kind::Bash, home);
        for name in PROGRAMS {
            assert!(
                snippet.contains(name),
                "rc snippet must source {name}:\n{snippet}"
            );
        }
        let rc = rc_path(Kind::Bash, home);
        assert!(ensure_rc(&rc, &snippet).unwrap());
        assert!(!ensure_rc(&rc, &snippet).unwrap());
        let text = fs::read_to_string(&rc).unwrap();
        for name in PROGRAMS {
            assert!(text.contains(name), "{text}");
        }
    }

    #[test]
    fn bash_rc_upgrades_legacy_single_source() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let rc = rc_path(Kind::Bash, home);
        let legacy = format!(
            "{MARKER}\nsource \"{}/.local/share/bash-completion/completions/dwg-dnssec-signer\"\n",
            home.display()
        );
        fs::write(&rc, &legacy).unwrap();
        let snippet = rc_snippet(Kind::Bash, home);
        assert!(ensure_rc(&rc, &snippet).unwrap());
        let text = fs::read_to_string(&rc).unwrap();
        for name in PROGRAMS {
            assert!(
                text.contains(&format!("completions/{name}")),
                "upgraded rc must source {name}:\n{text}"
            );
        }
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
