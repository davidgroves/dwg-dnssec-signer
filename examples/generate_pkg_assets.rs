//! Generate man pages and shell completions for OS packages.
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

fn write_man(dir: &Path, name: &str, cmd: &clap::Command) -> Result<()> {
    let path = dir.join(format!("{name}.1"));
    let man = Man::new(cmd.clone());
    let mut buf = Vec::new();
    man.render(&mut buf)
        .with_context(|| format!("rendering man page for {name}"))?;
    fs::write(&path, buf).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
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
