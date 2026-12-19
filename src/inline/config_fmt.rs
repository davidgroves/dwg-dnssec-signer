//! Pretty-print inline signer TOML while preserving comments and key order.
//!
//! Nested tables are indented so block membership is visible. Indentation is
//! insignificant TOML whitespace; `serve --config` accepts both styles.

use crate::inline::config::FileConfig;
use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, InlineTable, Item, Key, Table, Value};

const INDENT: &str = "  ";

/// Parse, validate as inline signer config, and pretty-print `text`.
pub fn format_config_text(text: &str) -> Result<String> {
    let doc: DocumentMut = text
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid TOML: {e}"))?;
    toml::from_str::<FileConfig>(text).context("config does not match the inline signer schema")?;
    let formatted = format_document(&doc);
    // Safety: formatter output must remain parseable as TOML and as FileConfig.
    let _: DocumentMut = formatted
        .parse()
        .map_err(|e| anyhow::anyhow!("formatter produced invalid TOML: {e}"))?;
    toml::from_str::<FileConfig>(&formatted)
        .context("formatter produced TOML that no longer matches the inline signer schema")?;
    Ok(formatted)
}

/// Read `path`, format it, and return the pretty-printed text.
pub fn format_config_file(path: &Path) -> Result<String> {
    let text =
        fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
    format_config_text(&text).with_context(|| format!("formatting config {}", path.display()))
}

/// Write `contents` to `path` via a same-directory temp file and rename.
pub fn write_atomic(path: &Path, contents: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let tmp = tmp_path(path);
    {
        let mut f =
            fs::File::create(&tmp).with_context(|| format!("creating temp {}", tmp.display()))?;
        f.write_all(contents.as_bytes())
            .with_context(|| format!("writing temp {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("syncing temp {}", tmp.display()))?;
    }
    fs::rename(&tmp, path).with_context(|| {
        let _ = fs::remove_file(&tmp);
        format!("replacing {}", path.display())
    })?;
    Ok(())
}

fn tmp_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.toml".into());
    let tmp_name = format!(".{file_name}.fmt.{}.tmp", std::process::id());
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn format_document(doc: &DocumentMut) -> String {
    let mut out = String::new();
    let mut tables = Vec::new();
    let mut path: Vec<&Key> = Vec::new();
    let mut last_position = 0isize;
    collect_tables(
        doc.as_table(),
        &mut path,
        false,
        true,
        &mut last_position,
        &mut tables,
    );
    tables.sort_by_key(|t| (!t.path.is_empty(), t.pos));

    let mut first = true;
    for entry in tables {
        emit_table(&mut out, &entry, &mut first);
    }

    if let Some(trailing) = raw_str(doc.trailing()) {
        let comments = comment_block(trailing, 0);
        if !comments.is_empty() {
            if !out.ends_with('\n') && !out.is_empty() {
                out.push('\n');
            }
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str(&comments);
        }
    }

    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

struct TableEmit<'a> {
    pos: isize,
    table: &'a Table,
    path: Vec<&'a Key>,
    is_array: bool,
    header_indent: usize,
}

fn collect_tables<'a>(
    table: &'a Table,
    path: &mut Vec<&'a Key>,
    is_array: bool,
    parent_ns: bool,
    last_position: &mut isize,
    out: &mut Vec<TableEmit<'a>>,
) {
    if !table.is_dotted() {
        if let Some(pos) = table.position() {
            *last_position = pos;
        }
        // `[[tsig.keys]]` is a top-level list even though the dotted path has
        // two components; only indent arrays that sit under an explicit parent.
        let header_indent = if path.is_empty() || (is_array && parent_ns) {
            0
        } else {
            path.len().saturating_sub(1)
        };
        out.push(TableEmit {
            pos: *last_position,
            table,
            path: path.clone(),
            is_array,
            header_indent,
        });
    }
    let child_ns = path.is_empty() || table.is_implicit();
    for (key, item) in table.iter() {
        match item {
            Item::Table(child) => {
                let key_ref = table
                    .get_key_value(key)
                    .map(|(k, _)| k)
                    .expect("iter key exists");
                path.push(key_ref);
                collect_tables(child, path, false, child_ns, last_position, out);
                path.pop();
            }
            Item::ArrayOfTables(arr) => {
                let key_ref = table
                    .get_key_value(key)
                    .map(|(k, _)| k)
                    .expect("iter key exists");
                for child in arr.iter() {
                    path.push(key_ref);
                    collect_tables(child, path, true, child_ns, last_position, out);
                    path.pop();
                }
            }
            _ => {}
        }
    }
}

fn emit_table(out: &mut String, entry: &TableEmit<'_>, first: &mut bool) {
    let table = entry.table;
    let path = &entry.path;
    let is_array = entry.is_array;
    let children = table.get_values();
    let visible = !(table.is_implicit() && children.is_empty());
    let header_indent = entry.header_indent;
    let key_indent = if path.is_empty() {
        0
    } else {
        header_indent + 1
    };

    if !path.is_empty() && visible {
        if !*first {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.ends_with("\n\n") {
                out.push('\n');
            }
        }
        *first = false;
        emit_header_comments(out, table, path, header_indent);
        indent(out, header_indent);
        if is_array {
            out.push_str("[[");
        } else {
            out.push('[');
        }
        out.push_str(&header_path(path));
        if is_array {
            out.push_str("]]");
        } else {
            out.push(']');
        }
        if let Some(suffix) = table.decor().suffix().and_then(raw_str) {
            let trimmed = suffix.trim();
            if !trimmed.is_empty() {
                out.push(' ');
                out.push_str(trimmed);
            }
        }
        out.push('\n');
    } else if path.is_empty() && !children.is_empty() {
        *first = false;
        if let Some(prefix) = table.decor().prefix().and_then(raw_str) {
            let comments = comment_block(prefix, 0);
            if !comments.is_empty() {
                out.push_str(&comments);
            }
        }
    }

    for (key_path, value) in children {
        emit_value_comments(out, &key_path, key_indent);
        indent(out, key_indent);
        out.push_str(&key_path_repr(&key_path));
        out.push_str(" = ");
        emit_value(out, value, key_indent);
        if let Some(suffix) = value.decor().suffix().and_then(raw_str) {
            let trimmed = suffix.trim();
            if trimmed.starts_with('#') {
                out.push(' ');
                out.push_str(trimmed);
            }
        }
        out.push('\n');
    }
}

fn emit_header_comments(out: &mut String, table: &Table, path: &[&Key], header_indent: usize) {
    let mut buf = String::new();
    if let Some(prefix) = table.decor().prefix().and_then(raw_str) {
        buf.push_str(prefix);
    }
    if let Some(last) = path.last() {
        if let Some(prefix) = last.leaf_decor().prefix().and_then(raw_str) {
            if prefix.contains('\n') || prefix.contains('#') {
                buf.push_str(prefix);
            }
        }
    }
    let comments = comment_block(&buf, header_indent);
    if !comments.is_empty() {
        out.push_str(&comments);
    }
}

fn emit_value_comments(out: &mut String, key_path: &[&Key], key_indent: usize) {
    let Some(last) = key_path.last() else {
        return;
    };
    if let Some(prefix) = last.leaf_decor().prefix().and_then(raw_str) {
        let comments = comment_block(prefix, key_indent);
        if !comments.is_empty() {
            out.push_str(&comments);
        }
    }
}

fn emit_value(out: &mut String, value: &Value, indent_level: usize) {
    match value {
        Value::Array(arr) if array_is_multiline(arr) => {
            emit_multiline_array(out, arr, indent_level)
        }
        Value::InlineTable(t) => out.push_str(&inline_table_repr(t)),
        _ => out.push_str(value_repr(value).trim()),
    }
}

fn array_is_multiline(arr: &Array) -> bool {
    arr.to_string().contains('\n')
}

fn emit_multiline_array(out: &mut String, arr: &Array, indent_level: usize) {
    out.push_str("[\n");
    for value in arr.iter() {
        if let Some(prefix) = value.decor().prefix().and_then(raw_str) {
            let comments = comment_block(prefix, indent_level + 1);
            if !comments.is_empty() {
                out.push_str(&comments);
            }
        }
        indent(out, indent_level + 1);
        emit_value(out, value, indent_level + 1);
        out.push(',');
        if let Some(suffix) = value.decor().suffix().and_then(raw_str) {
            let trimmed = suffix.trim();
            if trimmed.starts_with('#') {
                out.push(' ');
                out.push_str(trimmed);
            }
        }
        out.push('\n');
    }
    if let Some(trailing) = raw_str(arr.trailing()) {
        let comments = comment_block(trailing, indent_level + 1);
        if !comments.is_empty() {
            out.push_str(&comments);
        }
    }
    indent(out, indent_level);
    out.push(']');
}

fn inline_table_repr(table: &InlineTable) -> String {
    table.to_string().trim().to_string()
}

fn value_repr(value: &Value) -> String {
    match value {
        Value::String(v) => v.display_repr().into_owned(),
        Value::Integer(v) => v.display_repr().into_owned(),
        Value::Float(v) => v.display_repr().into_owned(),
        Value::Boolean(v) => v.display_repr().into_owned(),
        Value::Datetime(v) => v.display_repr().into_owned(),
        Value::Array(_) | Value::InlineTable(_) => value.to_string(),
    }
}

fn header_path(path: &[&Key]) -> String {
    path.iter()
        .map(|k| k.display_repr().into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

fn key_path_repr(path: &[&Key]) -> String {
    path.iter()
        .map(|k| k.display_repr().into_owned())
        .collect::<Vec<_>>()
        .join(".")
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str(INDENT);
    }
}

fn raw_str(raw: &toml_edit::RawString) -> Option<&str> {
    raw.as_str()
}

/// Keep comment lines from a decor prefix, re-indented to `level`.
fn comment_block(raw: &str, level: usize) -> String {
    let mut out = String::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            indent(&mut out, level);
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const SAMPLE: &str = r##"
# Demo signer
version = 1

[daemon]
listen = "127.0.0.1:5353"
# keep this
listen_udp = true

[daemon.tls]
listen = "0.0.0.0:853"

[[tsig.keys]]
name = "xfer.example."
secret_file = "secrets/xfer.b64"

[[zones]]
name = "demo.example."
[zones.denial]
mode = "nsec3optout"
[zones.signing]
journal = 64
publish_mode = "periodic"
[zones.listen]
tsig = ["xfer.example."]
allow_update = ["10.66.0.0/24", "127.0.0.1"]
[[zones.apex_txt]]
match = "^#Unsigned_Serial:"
template = "#Unsigned_Serial: {serial}"
[zones.rollover]
strategy = "manual"
[zones.rollover.timing]
ttl_dnskey = 10

# trailing note
"##;

    #[test]
    fn indents_nested_tables_and_keeps_comments() {
        let formatted = format_config_text(SAMPLE).unwrap();
        assert!(formatted.contains("# Demo signer"), "{formatted}");
        assert!(formatted.contains("# keep this"), "{formatted}");
        assert!(formatted.contains("# trailing note"), "{formatted}");
        assert!(
            formatted.contains("[daemon]\n  listen = \"127.0.0.1:5353\""),
            "{formatted}"
        );
        assert!(
            formatted.contains("  [daemon.tls]\n    listen = \"0.0.0.0:853\""),
            "{formatted}"
        );
        assert!(
            formatted.contains("[[zones]]\n  name = \"demo.example.\""),
            "{formatted}"
        );
        assert!(
            formatted.contains("  [zones.denial]\n    mode = \"nsec3optout\""),
            "{formatted}"
        );
        assert!(
            formatted.contains("    [zones.rollover.timing]\n      ttl_dnskey = 10"),
            "{formatted}"
        );
        assert!(
            formatted.contains("[[tsig.keys]]\n  name = \"xfer.example.\""),
            "{formatted}"
        );
        // Schema still accepts the pretty-printed file, including omitted defaults.
        toml::from_str::<FileConfig>(&formatted).unwrap();
        // Idempotent.
        let again = format_config_text(&formatted).unwrap();
        assert_eq!(again, formatted);
    }

    #[test]
    fn rejects_invalid_toml() {
        let err = format_config_text("version = ").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("invalid TOML") || msg.contains("TOML"),
            "{msg}"
        );
    }

    #[test]
    fn rejects_schema_mismatch() {
        let err = format_config_text("version = \"nope\"\n").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("schema") || msg.contains("invalid type") || msg.contains("version"),
            "{msg}"
        );
    }

    #[test]
    fn keeps_unknown_keys() {
        let text = "version = 1\nextra_lab_note = \"keep-me\"\n";
        let formatted = format_config_text(text).unwrap();
        assert!(
            formatted.contains("extra_lab_note = \"keep-me\""),
            "{formatted}"
        );
    }

    #[test]
    fn write_atomic_replaces_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("inline.toml");
        fs::write(&path, "version = 1\n").unwrap();
        let formatted = format_config_file(&path).unwrap();
        write_atomic(&path, &formatted).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), formatted);
    }
}
