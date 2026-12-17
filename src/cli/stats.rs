//! `--stats` output: a small TOML document written to stderr.
//!
//! Hand-rolled (no `toml` dependency): the shape is flat tables of scalars, so
//! all we need is quoting and `=` alignment within each table.

use crate::mem::format_bytes;
use crate::sign::pipeline::SignStats;
use std::fmt::Write;

/// One `[table]` or `[[array-of-tables]]` section.
struct Table {
    header: String,
    array: bool,
    rows: Vec<(&'static str, String)>,
}

impl Table {
    fn new(header: &str) -> Self {
        Self {
            header: header.to_string(),
            array: false,
            rows: Vec::new(),
        }
    }

    fn array(header: &str) -> Self {
        Self {
            array: true,
            ..Self::new(header)
        }
    }

    fn int(mut self, key: &'static str, v: impl std::fmt::Display) -> Self {
        self.rows.push((key, v.to_string()));
        self
    }

    fn float(mut self, key: &'static str, v: f64) -> Self {
        self.rows.push((key, format!("{v:.2}")));
        self
    }

    fn str(mut self, key: &'static str, v: &str) -> Self {
        self.rows.push((key, quote(v)));
        self
    }

    fn render(&self, out: &mut String) {
        let (open, close) = if self.array { ("[[", "]]") } else { ("[", "]") };
        let _ = writeln!(out, "{open}{}{close}", self.header);
        let width = self.rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        for (k, v) in &self.rows {
            let _ = writeln!(out, "{k:<width$} = {v}");
        }
    }
}

/// TOML basic string.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render(tables: &[Table]) -> String {
    let mut out = String::new();
    for (i, t) in tables.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        t.render(&mut out);
    }
    out
}

/// Stats for `verify`: wall time and peak RSS only.
pub fn verify_toml(wall_secs: f64, peak_rss: usize) -> String {
    render(&[Table::new("stats")
        .float("wall_secs", wall_secs)
        .int("peak_rss_bytes", peak_rss)
        .str("peak_rss", &format_bytes(peak_rss))])
}

/// Stats for `sign`: totals, per-phase timing, and sign-window behaviour.
pub fn sign_toml(wall_secs: f64, peak_rss: usize, threads: usize, stats: &SignStats) -> String {
    let denom = threads.max(1) as f64;
    let mut tables = vec![
        Table::new("stats")
            .float("wall_secs", wall_secs)
            .int("peak_rss_bytes", peak_rss)
            .str("peak_rss", &format_bytes(peak_rss))
            .int("threads", threads),
        Table::new("stats.files")
            .str("input", &stats.input.to_string_lossy())
            .int("input_bytes", stats.input_bytes)
            .str("output", &stats.output.to_string_lossy())
            .int("output_bytes", stats.output_bytes),
        {
            let mut records = Table::new("stats.records")
                .int("parsed", stats.records_parsed)
                .int("sorted", stats.records_sorted)
                .int("merged", stats.records_merged)
                .int("owners", stats.owners)
                .int("rrsets_signed", stats.rrsets_signed)
                .str("denial", stats.denial_label);
            if stats.denial_label != "nsec" {
                records = records.int("nsec3", stats.nsec3_records);
            }
            records
        },
    ];
    for k in &stats.keys {
        tables.push(
            Table::array("stats.key")
                .str("key_file", &k.key_file.to_string_lossy())
                .str("private_file", &k.private_file.to_string_lossy())
                .int("key_tag", k.key_tag)
                .int("algorithm", k.algorithm)
                .int("flags", k.flags),
        );
    }
    for p in &stats.phases {
        let eff = if p.wall_secs > 0.0 {
            p.cpu_secs / (p.wall_secs * denom) * 100.0
        } else {
            0.0
        };
        tables.push(
            Table::array("stats.phase")
                .str("name", p.name)
                .float("wall_secs", p.wall_secs)
                .float("cpu_secs", p.cpu_secs)
                .int("cpu_efficiency_pct", format!("{eff:.0}")),
        );
    }
    tables.push(
        Table::new("stats.sign_window")
            .int("submitted", stats.window_submitted)
            .int("inline", stats.window_inline)
            .int("max_in_flight", stats.window_max_in_flight)
            .int("max_pending", stats.window_max_pending)
            .float("wait_blocked_secs", stats.window_wait_secs),
    );
    render(&tables)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::pipeline::{KeyFileInfo, PhaseMetric};

    #[test]
    fn quotes_specials() {
        assert_eq!(quote("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
    }

    #[test]
    fn sign_toml_shape() {
        let mut s = SignStats {
            records_parsed: 10,
            ..Default::default()
        };
        s.phases.push(PhaseMetric {
            name: "parse",
            wall_secs: 2.0,
            cpu_secs: 8.0,
        });
        s.phases.push(PhaseMetric {
            name: "nsec3 chain",
            wall_secs: 0.0,
            cpu_secs: 0.0,
        });
        s.input = "/z/com.txt".into();
        s.output = "/z/com.signed".into();
        s.output_bytes = 99;
        s.keys.push(KeyFileInfo {
            key_file: "/k/Kcom.+013+00001.key".into(),
            private_file: "/k/Kcom.+013+00001.private".into(),
            key_tag: 1,
            algorithm: 13,
            flags: 257,
        });
        let out = sign_toml(3.5, 2048, 4, &s);
        assert!(
            out.contains("[stats.files]\ninput        = \"/z/com.txt\"\n"),
            "{out}"
        );
        assert!(out.contains("output       = \"/z/com.signed\""), "{out}");
        assert!(out.contains("output_bytes = 99"), "{out}");
        assert_eq!(out.matches("[[stats.key]]").count(), 1);
        assert!(
            out.contains("key_file     = \"/k/Kcom.+013+00001.key\""),
            "{out}"
        );
        assert!(out.starts_with("[stats]\nwall_secs      = 3.50\n"), "{out}");
        assert!(out.contains("peak_rss       = \"2.00KiB\""), "{out}");
        assert_eq!(out.matches("[[stats.phase]]").count(), 2);
        assert!(out.contains("cpu_efficiency_pct = 100"), "{out}");
        assert!(
            out.contains("name               = \"nsec3 chain\""),
            "{out}"
        );
        assert!(out.contains("[stats.sign_window]"), "{out}");
    }
}
