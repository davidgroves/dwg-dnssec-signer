//! Generate clap option inventories for the operator book.
//!
//! Clap `///` / `help` stays short for `--help`. Optional longer prose lives in
//! `docs/src/reference/fragments/<cmd-id>/<flag>.md` and is merged into the
//! generated inventory (never printed by clap).
//!
//! ```bash
//! cargo run --locked --example docs_gen_cli -- write
//! cargo run --locked --example docs_gen_cli -- check
//! ```

use anyhow::{bail, Context, Result};
use clap::{Arg, ArgAction, Command, CommandFactory};
use dwg_dnssec_signer::cli::inline::Cli as InlineCli;
use dwg_dnssec_signer::cli::parent_agent::Cli as ParentAgentCli;
use dwg_dnssec_signer::cli::Cli as OfflineCli;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const GENERATED_REL: &str = "docs/src/reference/generated/cli";
const FRAGMENTS_REL: &str = "docs/src/reference/fragments";

/// Pages that must `{{#include …/generated/cli/<id>.md}}` an inventory (or
/// aggregate). Every clap inventory must appear here or under an aggregate.
const INCLUDE_MAP: &[(&str, &str)] = &[
    ("offline-sign", "docs/src/reference/offline/sign.md"),
    ("offline-verify", "docs/src/reference/offline/verify.md"),
    (
        "offline-checkzone",
        "docs/src/reference/offline/checkzone.md",
    ),
    ("offline-keygen", "docs/src/reference/offline/keygen.md"),
    ("offline-ds", "docs/src/reference/offline/ds.md"),
    ("offline-settime", "docs/src/reference/offline/settime.md"),
    ("offline-revoke", "docs/src/reference/offline/revoke.md"),
    (
        "offline-nsec3-hash",
        "docs/src/reference/offline/nsec3-hash.md",
    ),
    (
        "offline-tsig-keygen",
        "docs/src/reference/offline/tsig-keygen.md",
    ),
    ("offline-genzone", "docs/src/reference/offline/genzone.md"),
    (
        "offline-completion",
        "docs/src/reference/offline/completion.md",
    ),
    ("offline-rollover", "docs/src/reference/offline/rollover.md"),
    (
        "offline-rollover-status",
        "docs/src/reference/offline/rollover.md",
    ),
    (
        "offline-rollover-show",
        "docs/src/reference/offline/rollover.md",
    ),
    (
        "offline-rollover-start",
        "docs/src/reference/offline/rollover.md",
    ),
    (
        "offline-rollover-advance",
        "docs/src/reference/offline/rollover.md",
    ),
    (
        "offline-rollover-ack",
        "docs/src/reference/offline/rollover.md",
    ),
    (
        "offline-rollover-abort",
        "docs/src/reference/offline/rollover.md",
    ),
    (
        "offline-rollover-ds",
        "docs/src/reference/offline/rollover.md",
    ),
    (
        "offline-ksk-export-public",
        "docs/src/reference/offline/ksk.md",
    ),
    ("offline-ksk-request", "docs/src/reference/offline/ksk.md"),
    ("offline-ksk-sign", "docs/src/reference/offline/ksk.md"),
    ("offline-ksk-import", "docs/src/reference/offline/ksk.md"),
    ("offline-ksk-show", "docs/src/reference/offline/ksk.md"),
    ("offline-keys", "docs/src/reference/offline/keys.md"),
    ("offline-keys-list", "docs/src/reference/offline/keys.md"),
    ("offline-keys-import", "docs/src/reference/offline/keys.md"),
    ("offline-keys-export", "docs/src/reference/offline/keys.md"),
    ("offline-keys-migrate", "docs/src/reference/offline/keys.md"),
    ("offline-keys-backup", "docs/src/reference/offline/keys.md"),
    ("offline-keys-restore", "docs/src/reference/offline/keys.md"),
    (
        "offline-keys-gen-transport-key",
        "docs/src/reference/offline/keys.md",
    ),
    ("inline-smoke", "docs/src/reference/inline-daemon-cli.md"),
    ("inline-load", "docs/src/reference/inline-daemon-cli.md"),
    ("inline-serve", "docs/src/reference/inline-daemon-cli.md"),
    (
        "inline-control-keygen",
        "docs/src/reference/inline-daemon-cli.md",
    ),
    ("inline-ctl", "docs/src/reference/ctl.md"),
    ("inline-ctl-subcommands", "docs/src/reference/ctl.md"),
    ("parent-agent", "docs/src/reference/generated/cli/README.md"),
];

/// Aggregates: output id → clap inventory id prefix (children only).
const AGGREGATES: &[(&str, &str)] = &[("inline-ctl-subcommands", "inline-ctl-")];

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "write".into());
    let root = repo_root()?;
    match cmd.as_str() {
        "write" => {
            let written = write_all(&root)?;
            println!(
                "Wrote {} inventory file(s) under {}",
                written, GENERATED_REL
            );
            Ok(())
        }
        "check" => check_all(&root),
        "list" => {
            for inv in collect_inventories()? {
                println!("{} ({} args)", inv.id, inv.args.len());
            }
            Ok(())
        }
        other => bail!("unknown subcommand {other:?}; use write | check | list"),
    }
}

fn repo_root() -> Result<PathBuf> {
    let mut dir = env::current_dir().context("cwd")?;
    loop {
        if dir.join("Cargo.toml").is_file() && dir.join("docs/src").is_dir() {
            return Ok(dir);
        }
        dir = dir
            .parent()
            .map(Path::to_path_buf)
            .context("could not find repo root (Cargo.toml + docs/src)")?;
    }
}

struct ArgRow {
    option: String,
    value: String,
    default: String,
    required: bool,
    help: String,
    /// Long flag without `--`, or positional id.
    fragment_key: String,
}

struct Inventory {
    id: String,
    title: String,
    args: Vec<ArgRow>,
}

fn collect_inventories() -> Result<Vec<Inventory>> {
    let mut out = Vec::new();
    walk_command(
        &OfflineCli::command(),
        "offline",
        "dwg-dnssec-signer",
        &mut out,
    );
    walk_command(
        &InlineCli::command(),
        "inline",
        "dwg-dnssec-signer-inline",
        &mut out,
    );
    // Inline root only has subcommands; emit leaf inventories. Also emit ctl
    // globals under inline-ctl by walking the ctl subcommand explicitly.
    walk_command(
        &ParentAgentCli::command(),
        "parent-agent",
        "dwg-dnssec-parent-agent",
        &mut out,
    );
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

fn walk_command(cmd: &Command, id: &str, title: &str, out: &mut Vec<Inventory>) {
    let args = collect_args(cmd);
    // Skip empty roots that only exist to hold subcommands (no user args).
    let has_subs = cmd.get_subcommands().next().is_some();
    if !args.is_empty() || !has_subs {
        out.push(Inventory {
            id: id.to_string(),
            title: title.to_string(),
            args,
        });
    }
    let mut subs: Vec<_> = cmd.get_subcommands().collect();
    subs.sort_by_key(|c| c.get_name().to_string());
    for sub in subs {
        if sub.is_hide_set() {
            continue;
        }
        let sub_name = sub.get_name();
        if sub_name == "help" {
            continue;
        }
        let sub_id = format!("{id}-{sub_name}");
        let sub_title = format!("{title} {sub_name}");
        walk_command(sub, &sub_id, &sub_title, out);
    }
}

fn collect_args(cmd: &Command) -> Vec<ArgRow> {
    let mut rows = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            continue;
        }
        let id = arg.get_id().as_str();
        if id == "help" || id == "version" {
            continue;
        }
        rows.push(arg_row(arg));
    }
    rows
}

fn arg_row(arg: &Arg) -> ArgRow {
    let fragment_key = if let Some(long) = arg.get_long() {
        long.to_string()
    } else {
        arg.get_id().as_str().replace('_', "-")
    };

    let option = format_option(arg);
    let value = format_value(arg);
    let default = format_default(arg);
    let required = arg.is_required_set();
    let help = arg
        .get_help()
        .map(|h| h.to_string())
        .unwrap_or_default()
        .replace('\n', " ");

    ArgRow {
        option,
        value,
        default,
        required,
        help,
        fragment_key,
    }
}

fn format_option(arg: &Arg) -> String {
    if arg.is_positional() {
        let name = arg
            .get_value_names()
            .and_then(|v| v.first())
            .map(|s| s.to_string())
            .unwrap_or_else(|| arg.get_id().as_str().to_uppercase());
        return format!("`<{name}>`");
    }
    let mut parts = Vec::new();
    if let Some(s) = arg.get_short() {
        parts.push(format!("`-{s}`"));
    }
    if let Some(long) = arg.get_long() {
        parts.push(format!("`--{long}`"));
    }
    if let Some(aliases) = arg.get_visible_aliases() {
        for alias in aliases {
            parts.push(format!("`--{alias}`"));
        }
    }
    if let Some(aliases) = arg.get_visible_short_aliases() {
        for alias in aliases {
            parts.push(format!("`-{alias}`"));
        }
    }
    if parts.is_empty() {
        format!("`{}`", arg.get_id())
    } else {
        parts.join(", ")
    }
}

fn format_value(arg: &Arg) -> String {
    if arg.is_positional() {
        return arg
            .get_value_names()
            .and_then(|v| v.first())
            .map(|s| format!("`<{s}>`"))
            .unwrap_or_else(|| format!("`{}`", arg.get_id()));
    }
    match arg.get_action() {
        ArgAction::SetTrue
        | ArgAction::SetFalse
        | ArgAction::Count
        | ArgAction::Help
        | ArgAction::Version => return "flag".into(),
        _ => {}
    }
    let possibles: Vec<String> = arg
        .get_possible_values()
        .iter()
        .filter(|p| !p.is_hide_set())
        .map(|p| format!("`{}`", p.get_name()))
        .collect();
    if !possibles.is_empty() {
        return possibles.join(" \\| ");
    }
    if let Some(names) = arg.get_value_names() {
        let joined = names
            .iter()
            .map(|n| format!("`<{n}>`"))
            .collect::<Vec<_>>()
            .join(" ");
        if !joined.is_empty() {
            return joined;
        }
    }
    "value".into()
}

fn format_default(arg: &Arg) -> String {
    match arg.get_action() {
        ArgAction::SetTrue => return "`off`".into(),
        ArgAction::SetFalse => return "`on`".into(),
        ArgAction::Count => return "`0`".into(),
        _ => {}
    }
    let defaults = arg.get_default_values();
    if defaults.is_empty() {
        return "—".into();
    }
    defaults
        .iter()
        .map(|d| {
            let s = d.to_string_lossy();
            if s.is_empty() {
                "`\"\"`".into()
            } else {
                format!("`{s}`")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_inventory(inv: &Inventory, fragments_dir: &Path) -> String {
    let mut out = String::new();
    out.push_str("<!-- Generated by examples/docs_gen_cli.rs — do not hand-edit. -->\n");
    out.push_str(&format!("<!-- Command: {} ({}) -->\n\n", inv.title, inv.id));

    if inv.args.is_empty() {
        out.push_str("_No options or arguments._\n");
        return out;
    }

    out.push_str("| Option | Value | Default | Required | Description |\n");
    out.push_str("|--------|-------|---------|----------|-------------|\n");
    for arg in &inv.args {
        let req = if arg.required { "yes" } else { "—" };
        let help = escape_table_cell(&arg.help);
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            arg.option, arg.value, arg.default, req, help
        ));
    }

    let frag_root = fragments_dir.join(&inv.id);
    let mut extended = Vec::new();
    for arg in &inv.args {
        let path = frag_root.join(format!("{}.md", arg.fragment_key));
        if path.is_file() {
            let body = fs::read_to_string(&path).unwrap_or_default();
            extended.push((arg.option.clone(), body));
        }
    }
    if !extended.is_empty() {
        out.push('\n');
        for (opt, body) in extended {
            out.push_str("<details>\n");
            out.push_str(&format!("<summary>Extended: {opt}</summary>\n\n"));
            out.push_str(body.trim());
            out.push_str("\n\n</details>\n\n");
        }
    }
    out
}

fn escape_table_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn render_aggregate(prefix: &str, inventories: &[Inventory], frag_dir: &Path) -> String {
    let mut out =
        String::from("<!-- Generated by examples/docs_gen_cli.rs — do not hand-edit. -->\n\n");
    let mut kids: Vec<_> = inventories
        .iter()
        .filter(|i| i.id.starts_with(prefix))
        .collect();
    kids.sort_by_key(|i| i.id.as_str());
    for inv in kids {
        let short = inv.id.trim_start_matches(prefix);
        out.push_str(&format!("### `{short}`\n\n"));
        // Strip the aggregate header from the per-command body.
        let body = render_inventory(inv, frag_dir);
        for line in body.lines() {
            if line.starts_with("<!--") {
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

fn write_all(root: &Path) -> Result<usize> {
    let out_dir = root.join(GENERATED_REL);
    let frag_dir = root.join(FRAGMENTS_REL);
    fs::create_dir_all(&out_dir).with_context(|| format!("mkdir {}", out_dir.display()))?;

    let inventories = collect_inventories()?;
    let mut keep = BTreeSet::new();
    for inv in &inventories {
        keep.insert(format!("{}.md", inv.id));
        let path = out_dir.join(format!("{}.md", inv.id));
        let body = render_inventory(inv, &frag_dir);
        fs::write(&path, body).with_context(|| format!("write {}", path.display()))?;
    }

    for (agg_id, prefix) in AGGREGATES {
        keep.insert(format!("{agg_id}.md"));
        let path = out_dir.join(format!("{agg_id}.md"));
        let body = render_aggregate(prefix, &inventories, &frag_dir);
        fs::write(&path, body).with_context(|| format!("write {}", path.display()))?;
    }

    keep.insert("README.md".into());
    keep.insert("manifest.json".into());

    // Drop stale inventories from older CLI shapes.
    for entry in fs::read_dir(&out_dir).with_context(|| format!("read {}", out_dir.display()))? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !keep.contains(name.as_ref()) {
            fs::remove_file(entry.path())
                .with_context(|| format!("remove stale {}", entry.path().display()))?;
        }
    }

    write_cli_readme(&out_dir, &inventories)?;
    write_manifest(&out_dir, &inventories)?;
    Ok(inventories.len() + AGGREGATES.len())
}

fn write_cli_readme(out_dir: &Path, inventories: &[Inventory]) -> Result<()> {
    let mut body = String::from(
        "<!-- Generated by examples/docs_gen_cli.rs — do not hand-edit. -->\n\n\
         # Clap option inventories\n\n\
         Short clap help for each command, regenerated by \
         `cargo run --locked --example docs_gen_cli -- write` \
         (or `./scripts/docs_generate_reference.sh`).\n\n\
         Longer narrative lives in the ARM pages and optional fragments under \
         `docs/src/reference/fragments/<cmd-id>/<flag>.md`.\n\n\
         | Id | Command | Args |\n\
         |----|---------|------|\n",
    );
    for inv in inventories {
        body.push_str(&format!(
            "| [`{id}`]({id}.md) | `{title}` | {n} |\n",
            id = inv.id,
            title = inv.title,
            n = inv.args.len()
        ));
    }
    fs::write(out_dir.join("README.md"), body)?;
    Ok(())
}

fn write_manifest(out_dir: &Path, inventories: &[Inventory]) -> Result<()> {
    let mut map = BTreeMap::new();
    for inv in inventories {
        let flags: Vec<String> = inv.args.iter().map(|a| a.fragment_key.clone()).collect();
        map.insert(inv.id.clone(), flags);
    }
    let json = serde_json::to_string_pretty(&map)?;
    fs::write(out_dir.join("manifest.json"), format!("{json}\n"))?;
    Ok(())
}

fn check_all(root: &Path) -> Result<()> {
    let out_dir = root.join(GENERATED_REL);
    let frag_dir = root.join(FRAGMENTS_REL);
    let inventories = collect_inventories()?;
    let mut errors = Vec::new();

    for inv in &inventories {
        let path = out_dir.join(format!("{}.md", inv.id));
        let expected = render_inventory(inv, &frag_dir);
        match fs::read_to_string(&path) {
            Ok(actual) => {
                if actual != expected {
                    errors.push(format!(
                        "stale inventory {}; re-run ./scripts/docs_generate_reference.sh",
                        path.display()
                    ));
                }
            }
            Err(_) => errors.push(format!("missing inventory {}", path.display())),
        }
    }

    for (agg_id, prefix) in AGGREGATES {
        let path = out_dir.join(format!("{agg_id}.md"));
        let expected = render_aggregate(prefix, &inventories, &frag_dir);
        match fs::read_to_string(&path) {
            Ok(actual) => {
                if actual != expected {
                    errors.push(format!(
                        "stale aggregate {}; re-run ./scripts/docs_generate_reference.sh",
                        path.display()
                    ));
                }
            }
            Err(_) => errors.push(format!("missing aggregate {}", path.display())),
        }
    }

    // Include coverage for mapped pages.
    let agg_ids: BTreeSet<_> = AGGREGATES.iter().map(|(id, _)| *id).collect();
    let known: BTreeSet<_> = inventories.iter().map(|i| i.id.as_str()).collect();
    let mut by_page: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, page) in INCLUDE_MAP {
        by_page.entry(*page).or_default().push(*id);
    }
    for (page, ids) in by_page {
        let path = root.join(page);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => {
                errors.push(format!("missing page {page} for include check"));
                continue;
            }
        };
        for id in ids {
            let needle = format!("generated/cli/{id}.md");
            if id == "parent-agent" {
                if !text.contains("parent-agent.md") {
                    errors.push(format!(
                        "{page}: expected to reference generated inventory parent-agent.md"
                    ));
                }
                continue;
            }
            if !known.contains(id) && !agg_ids.contains(id) {
                errors.push(format!(
                    "INCLUDE_MAP id {id} has no clap inventory or aggregate"
                ));
                continue;
            }
            if !text.contains(&needle) {
                errors.push(format!("{page}: missing mdbook include for {needle}"));
            }
        }
    }

    // Every clap inventory must be pulled into a mapped page (directly or via aggregate).
    for inv in &inventories {
        let direct = INCLUDE_MAP.iter().any(|(id, _)| *id == inv.id);
        let via_agg = AGGREGATES.iter().any(|(agg_id, prefix)| {
            inv.id.starts_with(prefix) && INCLUDE_MAP.iter().any(|(id, _)| id == agg_id)
        });
        if !direct && !via_agg {
            errors.push(format!(
                "inventory {} is not included by any ARM page (add to INCLUDE_MAP or AGGREGATES)",
                inv.id
            ));
        }
    }

    // Unknown fragments (typos).
    let frag_root = root.join(FRAGMENTS_REL);
    if frag_root.is_dir() {
        for inv in &inventories {
            let dir = frag_root.join(&inv.id);
            if !dir.is_dir() {
                continue;
            }
            let keys: BTreeSet<_> = inv.args.iter().map(|a| a.fragment_key.as_str()).collect();
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !name.ends_with(".md") {
                    continue;
                }
                let key = name.trim_end_matches(".md");
                if !keys.contains(key) {
                    errors.push(format!(
                        "orphan fragment {} (no clap flag `{key}` on {})",
                        entry.path().display(),
                        inv.id
                    ));
                }
            }
        }
    }

    if errors.is_empty() {
        println!(
            "OK: {} inventories match clap; include map satisfied",
            inventories.len()
        );
        Ok(())
    } else {
        for e in &errors {
            eprintln!("error: {e}");
        }
        bail!("{} docs/cli inventory check failure(s)", errors.len());
    }
}
