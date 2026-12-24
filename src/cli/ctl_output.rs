//! Human-readable rendering of `ctl` JSON responses.

use crate::cli::inline::CtlOutputFormat;
use serde_json::Value;

/// Format a control API body. Non-JSON text is returned unchanged.
pub fn format_ctl_body(body: &str, format: CtlOutputFormat) -> String {
    match format {
        CtlOutputFormat::Json => body.to_string(),
        CtlOutputFormat::Text => match serde_json::from_str::<Value>(body) {
            Ok(value) => {
                let mut out = String::new();
                write_value(&mut out, &value, 0);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                out
            }
            Err(_) => body.to_string(),
        },
    }
}

fn write_value(out: &mut String, value: &Value, indent: usize) {
    match value {
        Value::Null => out.push_str("null\n"),
        Value::Bool(b) => {
            out.push_str(if *b { "true\n" } else { "false\n" });
        }
        Value::Number(n) => {
            out.push_str(&n.to_string());
            out.push('\n');
        }
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(items) => write_array(out, items, indent),
        Value::Object(map) => write_object(out, map, indent),
    }
}

fn write_object(out: &mut String, map: &serde_json::Map<String, Value>, indent: usize) {
    if map.is_empty() {
        pad(out, indent);
        out.push_str("(empty)\n");
        return;
    }
    let mut nested = Vec::new();
    let key_width = map
        .iter()
        .filter(|(_, v)| is_scalar(v) || is_scalar_array(v))
        .map(|(k, _)| k.len())
        .max()
        .unwrap_or(0);
    for (key, value) in map {
        if is_scalar(value) || is_scalar_array(value) {
            pad(out, indent);
            out.push_str(key);
            for _ in key.len()..key_width {
                out.push(' ');
            }
            out.push_str("  ");
            out.push_str(&cell(value));
            out.push('\n');
        } else {
            nested.push((key.as_str(), value));
        }
    }
    for (key, value) in nested {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        pad(out, indent);
        out.push_str(key);
        out.push('\n');
        write_value(out, value, indent + 2);
    }
}

fn write_array(out: &mut String, items: &[Value], indent: usize) {
    if items.is_empty() {
        pad(out, indent);
        out.push_str("(none)\n");
        return;
    }
    if items.iter().all(|v| v.is_object()) {
        write_table(out, items, indent);
        return;
    }
    for item in items {
        if is_scalar(item) {
            pad(out, indent);
            out.push_str(&cell(item));
            out.push('\n');
        } else {
            write_value(out, item, indent);
        }
    }
}

fn write_table(out: &mut String, rows: &[Value], indent: usize) {
    let mut columns: Vec<String> = Vec::new();
    for row in rows {
        if let Some(map) = row.as_object() {
            for key in map.keys() {
                if !columns.iter().any(|c| c == key) {
                    columns.push(key.clone());
                }
            }
        }
    }
    if columns.is_empty() {
        pad(out, indent);
        out.push_str("(none)\n");
        return;
    }
    let mut widths: Vec<usize> = columns.iter().map(|c| c.len()).collect();
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .enumerate()
                .map(|(i, col)| {
                    let text = row
                        .as_object()
                        .and_then(|m| m.get(col))
                        .map(cell)
                        .unwrap_or_default();
                    widths[i] = widths[i].max(text.len());
                    text
                })
                .collect()
        })
        .collect();
    pad(out, indent);
    write_row(out, &columns, &widths);
    for row in cells {
        pad(out, indent);
        write_row(out, &row, &widths);
    }
}

fn write_row(out: &mut String, cells: &[String], widths: &[usize]) {
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(cell);
        if i + 1 < cells.len() {
            for _ in cell.len()..widths[i] {
                out.push(' ');
            }
        }
    }
    out.push('\n');
}

fn is_scalar(value: &Value) -> bool {
    matches!(
        value,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
    )
}

fn is_scalar_array(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| !items.is_empty() && items.iter().all(is_scalar))
}

fn cell(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) if items.iter().all(is_scalar) => {
            items.iter().map(cell).collect::<Vec<_>>().join(", ")
        }
        other => other.to_string(),
    }
}

fn pad(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_passthrough() {
        let body = r#"{"ok":true}"#;
        assert_eq!(format_ctl_body(body, CtlOutputFormat::Json), body);
    }

    #[test]
    fn object_text_is_key_values() {
        let body = r#"{"listen":"127.0.0.1:5353","zones":2,"log_level":"info"}"#;
        let text = format_ctl_body(body, CtlOutputFormat::Text);
        assert!(text.contains("listen     127.0.0.1:5353"), "{text}");
        assert!(text.contains("zones      2"), "{text}");
        assert!(text.contains("log_level  info"), "{text}");
        assert!(!text.contains('{'), "{text}");
    }

    #[test]
    fn transfer_list_text_is_a_table() {
        let body = r#"{
            "live_in":0,
            "live_out":1,
            "stalled":0,
            "transfers":[
                {"id":"out-1","direction":"out","zone":"example.com.","kind":"axfr","live":true}
            ],
            "zones":[]
        }"#;
        let text = format_ctl_body(body, CtlOutputFormat::Text);
        assert!(text.contains("live_out  1"), "{text}");
        assert!(text.contains("transfers"), "{text}");
        assert!(text.contains("out-1"), "{text}");
        assert!(text.contains("example.com."), "{text}");
        assert!(text.contains("zones"), "{text}");
        assert!(text.contains("(none)"), "{text}");
    }

    #[test]
    fn non_json_is_unchanged() {
        let body = "example.com. 3600 IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600\n";
        assert_eq!(format_ctl_body(body, CtlOutputFormat::Text), body);
    }
}
