//! `--stats` output: a small TOML document written to stderr.
//!
//! Hand-rolled (no `toml` dependency): the shape is flat tables of scalars, so
//! all we need is quoting and `=` alignment within each table.

use crate::checkzone::CheckzoneResult;
use crate::mem::format_bytes;
use crate::rr::types::rr_type_to_str;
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

/// Stats for `checkzone`: zone census, delegations, and signature lifetimes.
pub fn checkzone_toml(
    wall_secs: f64,
    peak_rss: usize,
    threads: usize,
    result: &CheckzoneResult,
) -> String {
    let s = &result.stats;
    let mut tables = vec![
        Table::new("stats")
            .float("wall_secs", wall_secs)
            .int("peak_rss_bytes", peak_rss)
            .str("peak_rss", &format_bytes(peak_rss))
            .int("threads", threads)
            .int("errors", result.errors)
            .int("warnings", result.warnings),
        Table::new("stats.zone")
            .str("mode", s.mode)
            .int("records", s.records)
            .int("owners", s.owners)
            .int("rrsets", s.rrsets)
            .int("wildcards", s.wildcards)
            .int("cname", s.cname)
            .int("dname", s.dname)
            .int("glue_owners", s.glue_owners)
            .str("denial", &s.denial),
        Table::new("stats.delegations")
            .int("delegations", s.delegations)
            .int("secure_delegations", s.secure_delegations)
            .int("insecure_delegations", s.insecure_delegations)
            .float("signed_delegations_pct", s.signed_delegations_pct()),
    ];
    let mut soa = Table::new("stats.soa");
    if let Some(v) = s.soa_serial {
        soa = soa.int("serial", v);
    }
    if let Some(v) = s.soa_ttl {
        soa = soa.int("ttl", v);
    }
    if let Some(v) = s.soa_minimum {
        soa = soa.int("minimum", v);
    }
    tables.push(soa);
    if s.mode == "signed" {
        let algs = s
            .dnskey_algs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(",");
        tables.push(
            Table::new("stats.dnssec")
                .int("dnskeys", s.dnskeys)
                .str("algorithms", &algs)
                .int("ksks", s.ksks)
                .int("zsks", s.zsks)
                .int("rrsigs", s.rrsigs)
                .int("nsec", s.nsec)
                .int("nsec3", s.nsec3)
                .int("zonemd", u8::from(s.zonemd))
                .int("cds", u8::from(s.cds))
                .int("cdnskey", u8::from(s.cdnskey)),
        );
        if let Some(iter) = s.nsec3_iterations {
            tables.push(
                Table::new("stats.nsec3")
                    .int("iterations", iter)
                    .int("salt", u8::from(s.nsec3_salt)),
            );
        }
        if let Some(v) = &s.verify {
            tables.push(
                Table::new("stats.signatures")
                    .int("rrsigs_ok", v.rrsigs_ok)
                    .int("zonemd_checked", v.zonemd_checked)
                    .int("zonemd_ok", u8::from(v.zonemd_ok)),
            );
            if let Some(exp) = v.expiry.soonest_expiration {
                let mut soon = Table::new("stats.soonest_expiration")
                    .int("expiration", exp)
                    .int("remaining_secs", v.expiry.soonest_remaining.unwrap_or(0));
                if let Some(owner) = &v.expiry.soonest_owner {
                    soon = soon.str("owner", owner);
                }
                if let Some(t) = v.expiry.soonest_type {
                    soon = soon.str("type", &rr_type_to_str(t));
                }
                if let Some(tag) = v.expiry.soonest_key_tag {
                    soon = soon.int("key_tag", tag);
                }
                tables.push(soon);
            }
            tables.push(
                Table::new("stats.expiry_histogram")
                    .int("lt_1d", v.expiry.hist_lt_1d)
                    .int("d1_7", v.expiry.hist_1_7d)
                    .int("d7_14", v.expiry.hist_7_14d)
                    .int("d14_30", v.expiry.hist_14_30d)
                    .int("d30_90", v.expiry.hist_30_90d)
                    .int("ge_90d", v.expiry.hist_ge_90d),
            );
            let mut life = Table::new("stats.signature_lifetime");
            if let Some(v) = v.expiry.lifetime_min {
                life = life.int("min_secs", v);
            }
            if let Some(v) = v.expiry.lifetime_max {
                life = life.int("max_secs", v);
            }
            tables.push(life);
        }
    }
    render(&tables)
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
