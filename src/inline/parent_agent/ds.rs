//! DS record specs parsed from hook payloads / CDS RDATA.

use crate::inline::parent_ds::ObservedDs;
use anyhow::{bail, ensure, Context, Result};

/// One DS (or CDS) record body: `key_tag algorithm digest_type digest`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DsSpec {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Vec<u8>,
}

impl DsSpec {
    /// Parse a presentation line, e.g. `example.com. 3600 IN DS 12345 13 2 ABCD…`.
    ///
    /// Also accepts a bare `12345 13 2 ABCD…` body. The `DS` / `CDS` keyword is
    /// located by token so owner / TTL / class prefixes are optional. Digest
    /// text may be split across whitespace-separated chunks.
    pub fn parse_line(line: &str) -> Result<Self> {
        let toks: Vec<&str> = line.split_whitespace().collect();
        ensure!(!toks.is_empty(), "empty DS line");
        let start = toks
            .iter()
            .position(|t| t.eq_ignore_ascii_case("DS") || t.eq_ignore_ascii_case("CDS"))
            .map(|i| i + 1)
            .unwrap_or(0);
        let f = &toks[start..];
        ensure!(
            f.len() >= 4,
            "DS line needs tag alg digest-type digest: {line:?}"
        );
        let key_tag: u16 = f[0]
            .parse()
            .with_context(|| format!("DS key tag in {line:?}"))?;
        let algorithm: u8 = f[1]
            .parse()
            .with_context(|| format!("DS algorithm in {line:?}"))?;
        let digest_type: u8 = f[2]
            .parse()
            .with_context(|| format!("DS digest type in {line:?}"))?;
        let hex_txt: String = f[3..].concat();
        let digest = hex::decode(&hex_txt).with_context(|| format!("DS digest hex in {line:?}"))?;
        ensure!(!digest.is_empty(), "empty DS digest in {line:?}");
        Ok(Self {
            key_tag,
            algorithm,
            digest_type,
            digest,
        })
    }

    pub fn from_rdata(rdata: &[u8]) -> Result<Self> {
        if rdata.len() < 4 {
            bail!("DS/CDS RDATA too short ({} bytes)", rdata.len());
        }
        Ok(Self {
            key_tag: u16::from_be_bytes([rdata[0], rdata[1]]),
            algorithm: rdata[2],
            digest_type: rdata[3],
            digest: rdata[4..].to_vec(),
        })
    }

    pub fn rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.digest.len());
        out.extend_from_slice(&self.key_tag.to_be_bytes());
        out.push(self.algorithm);
        out.push(self.digest_type);
        out.extend_from_slice(&self.digest);
        out
    }

    pub fn digest_hex(&self) -> String {
        hex::encode_upper(&self.digest)
    }

    /// RFC 8078 §4 delete sentinel (`0 0 0 0`, optionally with a single `00` digest).
    pub fn is_delete_sentinel(&self) -> bool {
        self.key_tag == 0
            && self.algorithm == 0
            && self.digest_type == 0
            && self.digest.iter().all(|b| *b == 0)
    }

    pub fn matches_observed(&self, o: &ObservedDs) -> bool {
        self.key_tag == o.key_tag
            && self.algorithm == o.algorithm
            && self.digest_type == o.digest_type
            && self.digest_hex().eq_ignore_ascii_case(&o.digest_hex)
    }

    pub fn presentation(&self, owner: &str) -> String {
        format!(
            "{owner} IN DS {} {} {} {}",
            self.key_tag,
            self.algorithm,
            self.digest_type,
            self.digest_hex()
        )
    }
}

impl From<&ObservedDs> for DsSpec {
    fn from(o: &ObservedDs) -> Self {
        Self {
            key_tag: o.key_tag,
            algorithm: o.algorithm,
            digest_type: o.digest_type,
            digest: hex::decode(&o.digest_hex).unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_and_bare() {
        let a = DsSpec::parse_line("example.com. 3600 IN DS 12345 13 2 AABBccdd").unwrap();
        assert_eq!(a.key_tag, 12345);
        assert_eq!(a.algorithm, 13);
        assert_eq!(a.digest_type, 2);
        assert_eq!(a.digest, vec![0xaa, 0xbb, 0xcc, 0xdd]);
        let b = DsSpec::parse_line("12345 13 2 AABB ccdd").unwrap();
        assert_eq!(a, b);
        let c = DsSpec::parse_line("example.com. IN CDS 12345 13 2 AABBCCDD").unwrap();
        assert_eq!(a, c);
        assert_eq!(DsSpec::from_rdata(&a.rdata()).unwrap(), a);
    }

    #[test]
    fn delete_sentinel() {
        // Signer emits 4-byte `0 0 0 0`; RFC 8078 also allows a trailing `00` digest.
        assert!(DsSpec::from_rdata(&[0, 0, 0, 0])
            .unwrap()
            .is_delete_sentinel());
        assert!(DsSpec::from_rdata(&[0, 0, 0, 0, 0])
            .unwrap()
            .is_delete_sentinel());
        assert!(!DsSpec::from_rdata(&[0, 1, 13, 2, 0xaa])
            .unwrap()
            .is_delete_sentinel());
    }
}
