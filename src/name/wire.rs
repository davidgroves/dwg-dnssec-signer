//! Presentation ↔ wire-format name conversion.

use anyhow::{bail, Result};

/// Convert an absolute presentation name to uncompressed wire format
/// (length-prefixed labels, terminating root label 0). Lowercases.
pub fn to_wire_name(name: &str) -> Result<Vec<u8>> {
    let mut n = name.trim().to_ascii_lowercase();
    if n.is_empty() {
        bail!("empty name");
    }
    if !n.ends_with('.') {
        n.push('.');
    }
    if n == "." {
        return Ok(vec![0]);
    }
    let body = &n[..n.len() - 1];
    let mut out = Vec::with_capacity(n.len() + 1);
    for label in body.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            bail!("invalid label length in {name}");
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(out)
}

pub fn wire_name_from_presentation(name: &str) -> Result<Vec<u8>> {
    to_wire_name(name)
}

/// Decode an uncompressed wire name to lowercase presentation form.
/// Returns the name and bytes consumed.
pub fn from_wire_name(buf: &[u8]) -> Result<(String, usize)> {
    let mut i = 0;
    let mut out = String::new();
    loop {
        if i >= buf.len() {
            bail!("truncated wire name");
        }
        let len = buf[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            bail!("invalid label length / compression in wire name");
        }
        if i + len > buf.len() {
            bail!("truncated wire name label");
        }
        let label = &buf[i..i + len];
        i += len;
        for &b in label {
            out.push((b as char).to_ascii_lowercase());
        }
        out.push('.');
    }
    if out.is_empty() {
        out.push('.');
    }
    Ok((out, i))
}

/// Split an absolute presentation name into labels (without the root).
pub fn labels_of(name: &str) -> Vec<String> {
    let mut n = name.trim().to_ascii_lowercase();
    if n.ends_with('.') {
        n.pop();
    }
    if n.is_empty() {
        return Vec::new();
    }
    n.split('.').map(|s| s.to_string()).collect()
}

/// Number of labels below `apex` in `name`.
pub fn depth_below_apex(name: &str, apex: &str) -> Option<usize> {
    let name_l = labels_of(name);
    let apex_l = labels_of(apex);
    if name_l.len() < apex_l.len() {
        return None;
    }
    if name_l[name_l.len() - apex_l.len()..] != apex_l[..] {
        return None;
    }
    Some(name_l.len() - apex_l.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_basic() {
        assert_eq!(
            to_wire_name("example.com.").unwrap(),
            b"\x07example\x03com\x00"
        );
        assert_eq!(to_wire_name(".").unwrap(), vec![0]);
    }
}
