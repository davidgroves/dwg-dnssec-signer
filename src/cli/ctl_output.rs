//! Human-readable rendering of `ctl` JSON responses.

use crate::cli::inline::CtlOutputFormat;
use comfy_table::{presets::UTF8_FULL, ContentArrangement, Table};
use serde_json::Value;
use std::io::IsTerminal;

const PREFERRED_COLUMNS: &[&str] = &[
    "id",
    "apex",
    "zone",
    "name",
    "direction",
    "kind",
    "live",
    "stalled",
    "phase",
    "outcome",
    "peer",
    "transport",
    "records",
    "bytes",
    "percent",
    "serial",
    "serial_from",
    "serial_to",
    "published_serial",
    "working_serial",
    "unsigned_serial",
    "dirty",
    "role",
    "publish_mode",
    "blocked",
    "frozen",
    "roll_phase",
    "roll_method",
];

const TRANSFER_COLUMNS: &[&str] = &[
    "id",
    "direction",
    "zone",
    "kind",
    "state",
    "peer",
    "records",
    "bytes",
    "serial",
    "transport",
];

const ZONE_LIST_COLUMNS: &[&str] = &[
    "apex",
    "role",
    "published_serial",
    "working_serial",
    "dirty",
    "publish_mode",
    "blocked",
    "frozen",
    "roll_phase",
];

const ZONE_FACT_COLUMNS: &[&str] = &[
    "zone",
    "last_in_kind",
    "last_in_outcome",
    "last_out_peer",
    "last_out_serial",
    "journal_depth",
    "peers",
    "live",
];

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
    if is_transfer_list(map) {
        write_transfer_list(out, map, indent);
        return;
    }
    if is_zone_list(map) {
        write_curated_table(
            out,
            map.get("zones")
                .and_then(Value::as_array)
                .expect("zone list has zones array"),
            ZONE_LIST_COLUMNS,
            indent,
        );
        return;
    }

    let mut nested = Vec::new();
    let mut rows = Vec::new();
    for key in ordered_keys(map) {
        let value = &map[&key];
        if is_scalar(value) || is_scalar_array(value) {
            rows.push(vec![key, cell(value)]);
        } else {
            nested.push((key, value));
        }
    }
    if !rows.is_empty() {
        write_table(out, &["field", "value"], &rows, indent);
    }
    for (key, value) in nested {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        pad(out, indent);
        out.push_str(&key);
        out.push('\n');
        write_value(out, value, indent + 2);
    }
}

fn write_transfer_list(out: &mut String, map: &serde_json::Map<String, Value>, indent: usize) {
    let summary_keys = [
        "live_in",
        "live_out",
        "stalled",
        "connections",
        "axfr_inflight",
    ];
    let summary: Vec<Vec<String>> = summary_keys
        .iter()
        .filter_map(|key| {
            map.get(*key)
                .map(|value| vec![(*key).to_string(), cell(value)])
        })
        .collect();
    if !summary.is_empty() {
        write_table(out, &["field", "value"], &summary, indent);
    }

    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    pad(out, indent);
    out.push_str("transfers\n");
    match map.get("transfers").and_then(Value::as_array) {
        Some(rows) if !rows.is_empty() => {
            let table_rows: Vec<Vec<String>> = rows.iter().map(transfer_row).collect();
            write_table(out, TRANSFER_COLUMNS, &table_rows, indent);
        }
        _ => {
            pad(out, indent);
            out.push_str("(none)\n");
        }
    }

    if let Some(zones) = map.get("zones").and_then(Value::as_array) {
        let live_zones: Vec<&Value> = zones
            .iter()
            .filter(|zone| {
                zone.get("live")
                    .and_then(Value::as_array)
                    .is_some_and(|rows| !rows.is_empty())
            })
            .collect();
        if !live_zones.is_empty() {
            out.push('\n');
            pad(out, indent);
            out.push_str("zones\n");
            let table_rows: Vec<Vec<String>> =
                live_zones.iter().map(|zone| zone_fact_row(zone)).collect();
            write_table(out, ZONE_FACT_COLUMNS, &table_rows, indent);
        }
    }
}

fn write_array(out: &mut String, items: &[Value], indent: usize) {
    if items.is_empty() {
        pad(out, indent);
        out.push_str("(none)\n");
        return;
    }
    if items.iter().all(Value::is_object) {
        write_generic_object_table(out, items, indent);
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

fn write_generic_object_table(out: &mut String, rows: &[Value], indent: usize) {
    let mut columns: Vec<String> = Vec::new();
    for row in rows {
        if let Some(map) = row.as_object() {
            for key in ordered_keys(map) {
                if table_column(map.get(&key).unwrap_or(&Value::Null))
                    && !columns.iter().any(|c| c == &key)
                {
                    columns.push(key);
                }
            }
        }
    }
    columns = order_columns(columns);
    if columns.is_empty() {
        pad(out, indent);
        out.push_str("(none)\n");
        return;
    }
    let table_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .map(|col| {
                    row.as_object()
                        .and_then(|map| map.get(col))
                        .map(table_cell)
                        .unwrap_or_default()
                })
                .collect()
        })
        .collect();
    let headers: Vec<&str> = columns.iter().map(String::as_str).collect();
    write_table(out, &headers, &table_rows, indent);
}

fn write_curated_table(out: &mut String, rows: &[Value], columns: &[&str], indent: usize) {
    if rows.is_empty() {
        pad(out, indent);
        out.push_str("(none)\n");
        return;
    }
    let table_rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .map(|col| {
                    row.as_object()
                        .and_then(|map| map.get(*col))
                        .map(table_cell)
                        .unwrap_or_default()
                })
                .collect()
        })
        .collect();
    write_table(out, columns, &table_rows, indent);
}

fn write_table(out: &mut String, headers: &[&str], rows: &[Vec<String>], indent: usize) {
    let mut table = Table::new();
    table.load_style(UTF8_FULL);
    table.set_header(headers.to_vec());
    if std::io::stdout().is_terminal() {
        table.set_content_arrangement(ContentArrangement::Dynamic);
    } else {
        table.force_no_tty();
        table.set_content_arrangement(ContentArrangement::Disabled);
    }
    for row in rows {
        table.add_row(row.clone());
    }
    for line in table.lines() {
        pad(out, indent);
        out.push_str(&line);
        out.push('\n');
    }
}

fn transfer_row(value: &Value) -> Vec<String> {
    let map = value.as_object();
    let get = |key: &str| map.and_then(|m| m.get(key));
    let state = if get("stalled") == Some(&Value::Bool(true)) {
        "stalled".to_string()
    } else if get("live") == Some(&Value::Bool(true)) {
        "live".to_string()
    } else {
        get("outcome")
            .map(cell)
            .unwrap_or_else(|| "done".to_string())
    };
    vec![
        get("id").map(cell).unwrap_or_default(),
        get("direction").map(cell).unwrap_or_default(),
        get("zone").map(cell).unwrap_or_default(),
        get("kind").map(cell).unwrap_or_default(),
        state,
        get("peer").map(cell).unwrap_or_default(),
        get("records").map(cell).unwrap_or_default(),
        get("bytes").map(cell).unwrap_or_default(),
        serial_cell(get("serial_from"), get("serial_to")),
        get("transport").map(cell).unwrap_or_default(),
    ]
}

fn zone_fact_row(value: &Value) -> Vec<String> {
    let map = value.as_object();
    let get = |key: &str| map.and_then(|m| m.get(key));
    vec![
        get("zone").map(cell).unwrap_or_default(),
        get("last_in_kind").map(cell).unwrap_or_default(),
        get("last_in_outcome").map(cell).unwrap_or_default(),
        get("last_out_peer").map(cell).unwrap_or_default(),
        get("last_out_serial").map(cell).unwrap_or_default(),
        get("journal_depth").map(cell).unwrap_or_default(),
        nested_count(get("peers")),
        nested_count(get("live")),
    ]
}

fn serial_cell(from: Option<&Value>, to: Option<&Value>) -> String {
    match (
        from.map(cell).filter(|s| !s.is_empty()),
        to.map(cell).filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) => format!("{a}->{b}"),
        (None, Some(b)) => b,
        (Some(a), None) => a,
        (None, None) => String::new(),
    }
}

fn nested_count(value: Option<&Value>) -> String {
    match value {
        Some(Value::Array(items)) => items.len().to_string(),
        Some(other) => table_cell(other),
        None => "0".to_string(),
    }
}

fn is_transfer_list(map: &serde_json::Map<String, Value>) -> bool {
    map.contains_key("transfers") && map.contains_key("live_in")
}

fn is_zone_list(map: &serde_json::Map<String, Value>) -> bool {
    map.len() == 1
        && map
            .get("zones")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().all(|row| row.get("apex").is_some()))
}

fn table_column(value: &Value) -> bool {
    is_scalar(value) || is_scalar_array(value) || value.is_array()
}

fn table_cell(value: &Value) -> String {
    match value {
        Value::Array(items) if items.iter().all(is_scalar) => cell(value),
        Value::Array(items) => items.len().to_string(),
        Value::Object(_) => String::new(),
        other => cell(other),
    }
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
        Value::Array(items) => items.len().to_string(),
        Value::Object(_) => String::new(),
    }
}

fn ordered_keys(map: &serde_json::Map<String, Value>) -> Vec<String> {
    order_columns(map.keys().cloned().collect())
}

fn order_columns(mut columns: Vec<String>) -> Vec<String> {
    columns.sort_by(|a, b| {
        let ai = PREFERRED_COLUMNS.iter().position(|k| *k == a);
        let bi = PREFERRED_COLUMNS.iter().position(|k| *k == b);
        match (ai, bi) {
            (Some(i), Some(j)) => i.cmp(&j),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.cmp(b),
        }
    });
    columns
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
        assert!(text.contains("listen"), "{text}");
        assert!(text.contains("127.0.0.1:5353"), "{text}");
        assert!(text.contains("zones"), "{text}");
        assert!(text.contains("log_level"), "{text}");
        assert!(!text.contains('{'), "{text}");
    }

    #[test]
    fn transfer_list_text_is_a_compact_table() {
        let body = r#"{
            "live_in":0,
            "live_out":1,
            "stalled":0,
            "transfers":[
                {"id":"out-1","direction":"out","zone":"example.com.","kind":"axfr","live":true,"peer":"10.0.0.2:53","records":12,"bytes":340,"transport":"tcp"}
            ],
            "zones":[
                {"zone":"example.com.","journal_depth":0,"live":[{"id":"out-1"}],"peers":[{"peer":"10.0.0.2:53","serial":1,"published_serial":1}]}
            ]
        }"#;
        let text = format_ctl_body(body, CtlOutputFormat::Text);
        assert!(text.contains("live_out"), "{text}");
        assert!(text.contains("out-1"), "{text}");
        assert!(text.contains("example.com."), "{text}");
        assert!(text.contains("10.0.0.2:53"), "{text}");
        assert!(!text.contains("published_serial"), "{text}");
        assert!(!text.contains('{'), "{text}");
        assert!(text.contains("peers"), "{text}");
    }

    #[test]
    fn nested_peer_arrays_are_counts_not_json() {
        let body = r#"{
            "live_in":0,
            "transfers":[],
            "zones":[
                {"zone":"demo.","journal_depth":0,"live":[{"id":"in-1"}],"peers":[{"peer":"10.66.0.70:1","serial":1,"published_serial":1},{"peer":"10.66.0.70:2","serial":1,"published_serial":1}]}
            ]
        }"#;
        let text = format_ctl_body(body, CtlOutputFormat::Text);
        assert!(text.contains("demo."), "{text}");
        assert!(!text.contains("10.66.0.70:1"), "{text}");
        assert!(!text.contains('{'), "{text}");
    }

    #[test]
    fn idle_zone_facts_are_omitted_from_transfer_text() {
        let body = r#"{
            "live_in":0,
            "live_out":0,
            "transfers":[],
            "zones":[
                {"zone":"demo.","journal_depth":0,"live":[],"peers":[{"peer":"10.66.0.70:1","serial":1,"published_serial":1}]}
            ]
        }"#;
        let text = format_ctl_body(body, CtlOutputFormat::Text);
        assert!(text.contains("(none)"), "{text}");
        assert!(!text.contains("demo."), "{text}");
        assert!(!text.contains("10.66.0.70:1"), "{text}");
    }

    #[test]
    fn non_json_is_unchanged() {
        let body = "example.com. 3600 IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600\n";
        assert_eq!(format_ctl_body(body, CtlOutputFormat::Text), body);
    }
}
