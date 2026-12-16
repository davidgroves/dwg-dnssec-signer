//! Signer-owned apex TXT annotations (match + template with `{serial}`).
//!
//! Used by the offline signer and the inline daemon. Each rule owns one
//! separate apex TXT RR (single character-string RDATA).

use anyhow::{bail, ensure, Context, Result};
use regex::Regex;

/// One configured apex TXT annotation rule.
#[derive(Debug, Clone)]
pub struct ApexTxtRule {
    /// Identifies RRs this rule owns (full decoded TXT text).
    pub match_re: Regex,
    /// Rendered with `{serial}` replaced by the unsigned SOA serial.
    pub template: String,
    /// Explicit TTL; `None` = use SOA TTL at inject time.
    pub ttl: Option<u32>,
}

impl ApexTxtRule {
    pub fn new(match_pat: &str, template: &str, ttl: Option<u32>) -> Result<Self> {
        validate_template(template)?;
        let match_re =
            Regex::new(match_pat).with_context(|| format!("apex_txt match `{match_pat}`"))?;
        Ok(Self {
            match_re,
            template: template.to_string(),
            ttl,
        })
    }

    pub fn render(&self, serial: u32) -> String {
        self.template.replace("{serial}", &serial.to_string())
    }

    pub fn owns(&self, text: &str) -> bool {
        self.match_re.is_match(text)
    }
}

fn validate_template(template: &str) -> Result<()> {
    ensure!(
        template.contains("{serial}"),
        "apex_txt template must contain `{{serial}}`"
    );
    // Reject other `{…}` placeholders so typos fail at config time.
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            bail!("apex_txt template has unclosed `{{`");
        };
        let name = &after[..end];
        ensure!(
            name == "serial",
            "apex_txt template unknown placeholder `{{{name}}}` (only `{{serial}}` is supported)"
        );
        rest = &after[end + 1..];
    }
    Ok(())
}

/// Decode TXT RDATA (concatenated character-strings) to a UTF-8 string.
pub fn decode_txt(rdata: &[u8]) -> Result<String> {
    let mut out = String::new();
    let mut i = 0;
    while i < rdata.len() {
        let len = rdata[i] as usize;
        i += 1;
        ensure!(i + len <= rdata.len(), "truncated TXT rdata");
        out.push_str(std::str::from_utf8(&rdata[i..i + len]).context("TXT rdata is not UTF-8")?);
        i += len;
    }
    Ok(out)
}

/// Encode a single-string TXT RDATA.
pub fn encode_txt(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    ensure!(b.len() <= 255, "TXT string too long ({} bytes)", b.len());
    let mut out = Vec::with_capacity(1 + b.len());
    out.push(b.len() as u8);
    out.extend_from_slice(b);
    Ok(out)
}

/// True when decoded TXT text matches any rule.
pub fn any_rule_owns(rules: &[ApexTxtRule], rdata: &[u8]) -> bool {
    let Ok(text) = decode_txt(rdata) else {
        return false;
    };
    rules.iter().any(|r| r.owns(&text))
}

/// Drop apex TXT records owned by `rules`. Returns removed `(ttl, rdata)` pairs.
pub fn strip_owned_txt(
    records: &mut Vec<(u16, u32, Vec<u8>)>,
    rules: &[ApexTxtRule],
) -> Vec<(u32, Vec<u8>)> {
    if rules.is_empty() {
        return Vec::new();
    }
    let mut removed = Vec::new();
    records.retain(|(rtype, ttl, rdata)| {
        if *rtype != crate::rr::types::T_TXT {
            return true;
        }
        if any_rule_owns(rules, rdata) {
            removed.push((*ttl, rdata.clone()));
            false
        } else {
            true
        }
    });
    removed
}

/// Render all rules to `(ttl, rdata)` using `default_ttl` when a rule omits TTL.
pub fn render_owned_txt(
    rules: &[ApexTxtRule],
    serial: u32,
    default_ttl: u32,
) -> Result<Vec<(u32, Vec<u8>)>> {
    let mut out = Vec::with_capacity(rules.len());
    for rule in rules {
        let text = rule.render(serial);
        let rdata = encode_txt(&text)?;
        out.push((rule.ttl.unwrap_or(default_ttl), rdata));
    }
    Ok(out)
}

/// Parse offline `--apex-txt` specs: `match=REGEX;template=TEXT` or
/// `match=REGEX;template=TEXT;ttl=N` (`;` separators; `template` may contain `=`).
pub fn parse_cli_spec(spec: &str) -> Result<ApexTxtRule> {
    let mut match_pat: Option<String> = None;
    let mut template: Option<String> = None;
    let mut ttl: Option<u32> = None;
    for part in spec.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            bail!("--apex-txt expected key=value segments, got `{part}`");
        };
        match k.trim() {
            "match" => match_pat = Some(v.trim().to_string()),
            "template" => template = Some(v.trim().to_string()),
            "ttl" => {
                ttl = Some(
                    v.trim()
                        .parse()
                        .with_context(|| format!("--apex-txt ttl `{v}`"))?,
                );
            }
            other => bail!("--apex-txt unknown key `{other}` (want match|template|ttl)"),
        }
    }
    let match_pat = match_pat.context("--apex-txt missing match=")?;
    let template = template.context("--apex-txt missing template=")?;
    ApexTxtRule::new(&match_pat, &template, ttl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_substitutes_serial() {
        let r = ApexTxtRule::new("^#Unsigned_Serial:", "#Unsigned_Serial: {serial}", None).unwrap();
        assert_eq!(r.render(42), "#Unsigned_Serial: 42");
        assert!(r.owns("#Unsigned_Serial: 99"));
        assert!(!r.owns("#Timestamp: 1"));
    }

    #[test]
    fn template_requires_serial_placeholder() {
        assert!(ApexTxtRule::new("^x", "hello", None).is_err());
        assert!(ApexTxtRule::new("^x", "hello {other}", None).is_err());
    }

    #[test]
    fn encode_decode_roundtrip() {
        let w = encode_txt("#Unsigned_Serial: 7").unwrap();
        assert_eq!(decode_txt(&w).unwrap(), "#Unsigned_Serial: 7");
    }

    #[test]
    fn parse_cli_spec_ok() {
        let r =
            parse_cli_spec("match=^#Unsigned_Serial:;template=#Unsigned_Serial: {serial};ttl=3600")
                .unwrap();
        assert_eq!(r.ttl, Some(3600));
        assert_eq!(r.render(3), "#Unsigned_Serial: 3");
    }

    #[test]
    fn strip_owned_only() {
        let rules =
            vec![
                ApexTxtRule::new("^#Unsigned_Serial:", "#Unsigned_Serial: {serial}", None).unwrap(),
            ];
        let keep = encode_txt("#Timestamp: 1").unwrap();
        let drop = encode_txt("#Unsigned_Serial: 9").unwrap();
        let mut recs = vec![
            (crate::rr::types::T_TXT, 3600, keep.clone()),
            (crate::rr::types::T_TXT, 3600, drop.clone()),
            (crate::rr::types::T_A, 300, vec![1, 2, 3, 4]),
        ];
        let removed = strip_owned_txt(&mut recs, &rules);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].1, drop);
        assert_eq!(recs.len(), 2);
        assert!(recs.iter().any(|r| r.2 == keep));
    }
}
