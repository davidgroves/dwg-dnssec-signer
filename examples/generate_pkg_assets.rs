//! Generate man pages and shell completions for OS packages.
//!
//! Man pages are one file per binary with every subcommand's synopsis and
//! options inlined (no separate `binary-subcommand(1)` pages).
//!
//! ```bash
//! cargo run --locked --example generate_pkg_assets -- target/pkg-assets
//! ```

use anyhow::{bail, Context, Result};
use clap::CommandFactory;
use clap_complete::{generate, Shell};
use clap_mangen::Man;
use dwg_dnssec_signer::cli::inline::Cli as InlineCli;
use dwg_dnssec_signer::cli::parent_agent::Cli as ParentAgentCli;
use dwg_dnssec_signer::cli::Cli as OfflineCli;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[allow(clippy::type_complexity)] // small static table of command builders
const PROGRAMS: &[(&str, fn() -> clap::Command)] = &[
    ("dwg-dnssec-signer", || OfflineCli::command()),
    ("dwg-dnssec-signer-inline", || InlineCli::command()),
    ("dwg-dnssec-parent-agent", || ParentAgentCli::command()),
];

fn main() -> Result<()> {
    let out = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target/pkg-assets"));
    let man_dir = out.join("man");
    let bash_dir = out.join("bash-completion");
    let zsh_dir = out.join("zsh-completion");
    fs::create_dir_all(&man_dir).with_context(|| format!("mkdir {}", man_dir.display()))?;
    fs::create_dir_all(&bash_dir).with_context(|| format!("mkdir {}", bash_dir.display()))?;
    fs::create_dir_all(&zsh_dir).with_context(|| format!("mkdir {}", zsh_dir.display()))?;

    for (name, make_cmd) in PROGRAMS {
        let cmd = make_cmd();
        write_man(&man_dir, name, &cmd)?;
        write_completion(&bash_dir, name, Shell::Bash, &mut make_cmd())?;
        write_completion(&zsh_dir, name, Shell::Zsh, &mut make_cmd())?;
    }
    println!("Wrote man pages and completions under {}", out.display());
    Ok(())
}

/// One combined man page: root metadata + every subcommand's options inlined.
fn write_man(dir: &Path, name: &str, cmd: &clap::Command) -> Result<()> {
    let path = dir.join(format!("{name}.1"));
    // Build so nested commands get display names like `dwg-dnssec-signer sign`
    // (needed for useful SYNOPSIS lines). Drop the auto help subcommand.
    let mut cmd = cmd.clone().disable_help_subcommand(true);
    cmd.build();

    // Short .TH source: long "binary vX.Y.Z" collided with the page name in
    // 80-column footers (especially for *-inline).
    let man = Man::new(cmd.clone())
        .title(name.to_string())
        .source("DWG".to_string());

    let mut buf = Vec::new();
    man.render_title(&mut buf)
        .with_context(|| format!("title for {name}"))?;
    // Subsequent Man::*section calls each re-emit the roff Aq preamble; strip it.
    append_raw_section(&man, &mut buf, Man::render_name_section)?;
    append_raw_section(&man, &mut buf, Man::render_synopsis_section)?;
    append_raw_section(&man, &mut buf, Man::render_description_section)?;
    if has_visible_args(&cmd) {
        append_raw_section(&man, &mut buf, Man::render_options_section)?;
    }

    // Do not call render_subcommands_section: it only emits foo-bar(1) links
    // for pages we deliberately do not ship. Inline the trees instead.
    append_subcommand_tree(&mut buf, &cmd, &[])?;

    if let Some(after) = cmd.get_after_long_help().or_else(|| cmd.get_after_help()) {
        writeln!(buf, ".SH EXTRA")?;
        for line in after.to_string().lines() {
            writeln!(buf, "{}", roff_escape_plain(line))?;
        }
    }

    // clap_mangen prefixes VERSION with an extra "v"; our tag already has one.
    if let Some(version) = cmd.get_long_version().or_else(|| cmd.get_version()) {
        writeln!(buf, ".SH VERSION")?;
        writeln!(buf, "{version}")?;
    }

    fs::write(&path, buf).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn append_subcommand_tree(buf: &mut Vec<u8>, parent: &clap::Command, path: &[&str]) -> Result<()> {
    let mut subs: Vec<_> = parent
        .get_subcommands()
        .filter(|s| !s.is_hide_set())
        .filter(|s| s.get_name() != "help")
        .cloned()
        .collect();
    subs.sort_by_key(|c| c.get_name().to_owned());

    for sub in subs {
        let mut path_owned: Vec<&str> = path.to_vec();
        path_owned.push(sub.get_name());
        let heading = path_owned
            .iter()
            .map(|p| p.to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(" ");

        writeln!(buf, ".SH {heading}")?;

        let man = Man::new(sub.clone());
        if sub.get_about().is_some() || sub.get_long_about().is_some() {
            append_demoted_section(&man, buf, Man::render_description_section, "DESCRIPTION")?;
        }
        append_demoted_section(&man, buf, Man::render_synopsis_section, "SYNOPSIS")?;
        if has_visible_args(&sub) {
            append_demoted_options(&man, buf)?;
        }

        append_subcommand_tree(buf, &sub, &path_owned)?;
    }
    Ok(())
}

fn append_raw_section(
    man: &Man,
    buf: &mut Vec<u8>,
    render: fn(&Man, &mut dyn Write) -> std::io::Result<()>,
) -> Result<()> {
    let mut tmp = Vec::new();
    render(man, &mut tmp)?;
    let text = strip_roff_preamble(&String::from_utf8(tmp).context("roff UTF-8")?);
    buf.extend(text.into_bytes());
    Ok(())
}

fn append_demoted_section(
    man: &Man,
    buf: &mut Vec<u8>,
    render: fn(&Man, &mut dyn Write) -> std::io::Result<()>,
    sh_name: &str,
) -> Result<()> {
    let mut tmp = Vec::new();
    render(man, &mut tmp).with_context(|| format!("rendering {sh_name}"))?;
    let text = strip_roff_preamble(&String::from_utf8(tmp).context("roff UTF-8")?);
    // Demote .SH FOO → .SS Foo so nested content stays under the command .SH.
    let needle = format!(".SH {sh_name}");
    let title = title_case_words(sh_name);
    let demoted = text.replacen(&needle, &format!(".SS {title}"), 1);
    buf.extend(demoted.into_bytes());
    Ok(())
}

fn append_demoted_options(man: &Man, buf: &mut Vec<u8>) -> Result<()> {
    let mut tmp = Vec::new();
    man.render_options_section(&mut tmp)
        .context("rendering OPTIONS")?;
    let text = strip_roff_preamble(&String::from_utf8(tmp).context("roff UTF-8")?);
    // Options (and any help-heading groups) all use .SH; demote every one.
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(".SH ") {
            out.push_str(".SS ");
            out.push_str(&title_case_words(rest));
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    buf.extend(out.into_bytes());
    Ok(())
}

/// `roff` emits an Aq string definition at the start of every `to_writer` call.
/// Keep the first (from `render_title`); drop the rest when concatenating.
fn strip_roff_preamble(text: &str) -> String {
    const PREAMBLE: &str = ".ie \\n(.g .ds Aq \\(aq\n.el .ds Aq '\n";
    text.strip_prefix(PREAMBLE).unwrap_or(text).to_owned()
}

fn has_visible_args(cmd: &clap::Command) -> bool {
    cmd.get_arguments().any(|a| !a.is_hide_set())
}

fn title_case_words(s: &str) -> String {
    s.split_whitespace()
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = first.to_uppercase().collect::<String>();
                    out.push_str(&chars.as_str().to_lowercase());
                    out
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Escape bare text lines we write ourselves (after-help). Section renderers
/// from clap_mangen already emit escaped roff.
fn roff_escape_plain(s: &str) -> String {
    s.replace('\\', "\\\\")
}

fn write_completion(dir: &Path, name: &str, shell: Shell, cmd: &mut clap::Command) -> Result<()> {
    let filename = match shell {
        Shell::Bash => name.to_string(),
        Shell::Zsh => format!("_{name}"),
        _ => bail!("unsupported shell for packaging: {shell:?}"),
    };
    let path = dir.join(filename);
    let mut buf = Vec::new();
    generate(shell, cmd, name, &mut buf);
    let mut script = String::from_utf8(buf).context("completion UTF-8")?;
    if shell == Shell::Bash {
        let broken = name.replace('-', "__subcmd__");
        let fixed = name.replace('-', "__");
        script = script.replace(&broken, &fixed);
    }
    fs::write(&path, script).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}
