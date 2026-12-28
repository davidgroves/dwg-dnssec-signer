//! Key Signing Request (online → air gap). ZSK DNSKEYs only.

use super::policy::CeremonyPolicy;
use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::Path;

pub const KSR_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KsrZsk {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
    pub key_tag: u16,
    /// Optional proof-of-possession: signature over the bundle id + key tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pop: Option<Vec<u8>>,
}

impl KsrZsk {
    pub fn dnskey_rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.public_key.len());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.push(self.protocol);
        out.push(self.algorithm);
        out.extend_from_slice(&self.public_key);
        out
    }

    pub fn presentation(&self, owner: &str, ttl: u32) -> String {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&self.public_key);
        format!(
            "{owner} {ttl} IN DNSKEY {} {} {} {b64}",
            self.flags, self.protocol, self.algorithm
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KsrBundle {
    pub inception: i64,
    pub expiration: i64,
    pub zsks: Vec<KsrZsk>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ksr {
    pub version: u32,
    pub zone: String,
    pub id: String,
    /// SHA-256 hex of the previous SKR body (empty for first ceremony).
    #[serde(default)]
    pub previous_skr_hash: String,
    pub policy: CeremonyPolicy,
    pub bundles: Vec<KsrBundle>,
}

impl Ksr {
    pub fn to_text(&self) -> Result<String> {
        self.policy.validate()?;
        let mut out = String::new();
        writeln!(out, "; DWG-KSR-VERSION: {}", self.version)?;
        writeln!(out, "; Zone: {}", self.zone)?;
        writeln!(out, "; Id: {}", self.id)?;
        if !self.previous_skr_hash.is_empty() {
            writeln!(out, "; Previous-SKR-Hash: {}", self.previous_skr_hash)?;
        }
        writeln!(out, "; Dnskey-Ttl: {}", self.policy.dnskey_ttl)?;
        writeln!(out, "; Slot-Secs: {}", self.policy.slot_secs)?;
        writeln!(out, "; Validity-Secs: {}", self.policy.validity_secs)?;
        if !self.policy.algorithms.is_empty() {
            let algs: Vec<String> = self
                .policy
                .algorithms
                .iter()
                .map(|a| a.to_string())
                .collect();
            writeln!(out, "; Algorithms: {}", algs.join(","))?;
        }
        writeln!(out)?;
        for (i, b) in self.bundles.iter().enumerate() {
            writeln!(out, "; Bundle: {}", i + 1)?;
            writeln!(out, "; Inception: {}", b.inception)?;
            writeln!(out, "; Expiration: {}", b.expiration)?;
            for z in &b.zsks {
                ensure!(z.flags & 0x0001 == 0, "KSR must not contain SEP keys");
                writeln!(
                    out,
                    "{}",
                    z.presentation(&self.zone, self.policy.dnskey_ttl)
                )?;
                if let Some(pop) = &z.pop {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(pop);
                    writeln!(out, "; Pop-Tag-{}: {b64}", z.key_tag)?;
                }
            }
            writeln!(out)?;
        }
        Ok(out)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let txt = self.to_text()?;
        std::fs::write(path, txt).with_context(|| format!("writing KSR {}", path.display()))
    }
}

pub fn parse_ksr(txt: &str) -> Result<Ksr> {
    let mut version = None;
    let mut zone = None;
    let mut id = None;
    let mut previous_skr_hash = String::new();
    let mut dnskey_ttl = 3600u32;
    let mut slot_secs = super::policy::DEFAULT_SLOT_SECS;
    let mut validity_secs = super::policy::DEFAULT_VALIDITY_SECS;
    let mut algorithms = Vec::new();
    let mut bundles = Vec::new();
    let mut cur: Option<KsrBundle> = None;
    let mut pops: Vec<(u16, Vec<u8>)> = Vec::new();

    let flush = |cur: &mut Option<KsrBundle>,
                 bundles: &mut Vec<KsrBundle>,
                 pops: &mut Vec<(u16, Vec<u8>)>| {
        if let Some(mut b) = cur.take() {
            for (tag, pop) in pops.drain(..) {
                if let Some(z) = b.zsks.iter_mut().find(|z| z.key_tag == tag) {
                    z.pop = Some(pop);
                }
            }
            bundles.push(b);
        }
    };

    for raw in txt.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(';') {
            let rest = rest.trim();
            if let Some(v) = rest.strip_prefix("DWG-KSR-VERSION:") {
                version = Some(v.trim().parse::<u32>().context("KSR version")?);
            } else if let Some(v) = rest.strip_prefix("Zone:") {
                let mut z = v.trim().to_ascii_lowercase();
                if !z.ends_with('.') {
                    z.push('.');
                }
                zone = Some(z);
            } else if let Some(v) = rest.strip_prefix("Id:") {
                id = Some(v.trim().to_string());
            } else if let Some(v) = rest.strip_prefix("Previous-SKR-Hash:") {
                previous_skr_hash = v.trim().to_string();
            } else if let Some(v) = rest.strip_prefix("Dnskey-Ttl:") {
                dnskey_ttl = v.trim().parse().context("Dnskey-Ttl")?;
            } else if let Some(v) = rest.strip_prefix("Slot-Secs:") {
                slot_secs = v.trim().parse().context("Slot-Secs")?;
            } else if let Some(v) = rest.strip_prefix("Validity-Secs:") {
                validity_secs = v.trim().parse().context("Validity-Secs")?;
            } else if let Some(v) = rest.strip_prefix("Algorithms:") {
                algorithms = v
                    .split(',')
                    .map(|s| s.trim().parse::<u8>())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .context("Algorithms")?;
            } else if let Some(v) = rest.strip_prefix("Bundle:") {
                let _ = v;
                flush(&mut cur, &mut bundles, &mut pops);
                cur = Some(KsrBundle {
                    inception: 0,
                    expiration: 0,
                    zsks: Vec::new(),
                });
            } else if let Some(v) = rest.strip_prefix("Inception:") {
                let b = cur.as_mut().context("Inception before Bundle")?;
                b.inception = v.trim().parse().context("Inception")?;
            } else if let Some(v) = rest.strip_prefix("Expiration:") {
                let b = cur.as_mut().context("Expiration before Bundle")?;
                b.expiration = v.trim().parse().context("Expiration")?;
            } else if let Some(v) = rest.strip_prefix("Pop-Tag-") {
                let (tag_s, b64) = v.split_once(':').context("Pop-Tag needs Tag: base64")?;
                let tag: u16 = tag_s.trim().parse().context("Pop-Tag key tag")?;
                let pop = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .context("Pop-Tag base64")?;
                pops.push((tag, pop));
            }
            continue;
        }
        // DNSKEY RR
        let parts: Vec<&str> = line.split_whitespace().collect();
        ensure!(parts.len() >= 7, "KSR DNSKEY line too short: {line}");
        let mut i = 0;
        i += 1; // owner
        if parts[i].parse::<u32>().is_ok() {
            i += 1;
        }
        if parts[i].eq_ignore_ascii_case("IN") {
            i += 1;
        }
        ensure!(
            parts[i].eq_ignore_ascii_case("DNSKEY"),
            "KSR data lines must be DNSKEY (got {})",
            parts[i]
        );
        i += 1;
        let flags: u16 = parts[i].parse().context("flags")?;
        let protocol: u8 = parts[i + 1].parse().context("protocol")?;
        let algorithm: u8 = parts[i + 2].parse().context("algorithm")?;
        let b64 = parts[i + 3..].join("");
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .context("DNSKEY base64")?;
        ensure!(
            flags & 0x0001 == 0,
            "KSR must not contain SEP keys (flags {flags})"
        );
        ensure!(protocol == 3, "DNSKEY protocol must be 3");
        let key_tag =
            crate::crypto::keyfile::compute_key_tag(flags, protocol, algorithm, &public_key);
        let b = cur.as_mut().context("DNSKEY before Bundle")?;
        b.zsks.push(KsrZsk {
            flags,
            protocol,
            algorithm,
            public_key,
            key_tag,
            pop: None,
        });
    }
    flush(&mut cur, &mut bundles, &mut pops);

    let version = version.context("missing DWG-KSR-VERSION")?;
    ensure!(version == KSR_VERSION, "unsupported KSR version {version}");
    let zone = zone.context("missing Zone")?;
    let id = id.context("missing Id")?;
    ensure!(!bundles.is_empty(), "KSR has no bundles");
    for (i, b) in bundles.iter().enumerate() {
        ensure!(b.inception < b.expiration, "bundle {} bad interval", i + 1);
        ensure!(!b.zsks.is_empty(), "bundle {} has no ZSKs", i + 1);
    }
    let policy = CeremonyPolicy {
        dnskey_ttl,
        slot_secs,
        validity_secs,
        algorithms,
    };
    policy.validate()?;
    Ok(Ksr {
        version,
        zone,
        id,
        previous_skr_hash,
        policy,
        bundles,
    })
}

pub fn build_ksr(
    zone: &str,
    id: &str,
    previous_skr_hash: &str,
    policy: CeremonyPolicy,
    from: i64,
    to: i64,
    zsks: &[KsrZsk],
) -> Result<Ksr> {
    policy.validate()?;
    ensure!(from < to, "--from must be before --to");
    ensure!(!zsks.is_empty(), "KSR needs at least one ZSK");
    for z in zsks {
        ensure!(z.flags & 0x0001 == 0, "KSR ZSK has SEP flag");
        if !policy.algorithms.is_empty() {
            ensure!(
                policy.algorithms.contains(&z.algorithm),
                "ZSK algorithm {} not in policy",
                z.algorithm
            );
        }
    }
    let mut zone = zone.to_ascii_lowercase();
    if !zone.ends_with('.') {
        zone.push('.');
    }
    let mut bundles = Vec::new();
    let mut t = from;
    while t < to {
        let exp = t.saturating_add(policy.validity_secs);
        bundles.push(KsrBundle {
            inception: t,
            expiration: exp,
            zsks: zsks.to_vec(),
        });
        t = t.saturating_add(policy.slot_secs);
        if t <= bundles.last().expect("KSR bundle just pushed").inception {
            bail!("slot_secs overflow");
        }
    }
    ensure!(
        !bundles.is_empty(),
        "no bundles generated for the requested window"
    );
    Ok(Ksr {
        version: KSR_VERSION,
        zone,
        id: id.to_string(),
        previous_skr_hash: previous_skr_hash.to_string(),
        policy,
        bundles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ksr_roundtrip_text() {
        let zsk = KsrZsk {
            flags: 256,
            protocol: 3,
            algorithm: 13,
            public_key: vec![1, 2, 3, 4],
            key_tag: crate::crypto::keyfile::compute_key_tag(256, 3, 13, &[1, 2, 3, 4]),
            pop: None,
        };
        let ksr = build_ksr(
            "example.com.",
            "test-1",
            "",
            CeremonyPolicy::default(),
            1_700_000_000,
            1_700_000_000 + 30 * 86400,
            &[zsk],
        )
        .unwrap();
        let txt = ksr.to_text().unwrap();
        let parsed = parse_ksr(&txt).unwrap();
        assert_eq!(parsed.zone, "example.com.");
        assert_eq!(parsed.bundles.len(), ksr.bundles.len());
        assert_eq!(parsed.bundles[0].zsks[0].public_key, vec![1, 2, 3, 4]);
    }

    #[test]
    fn ksr_rejects_sep() {
        let txt = "\
; DWG-KSR-VERSION: 1
; Zone: example.com.
; Id: x
; Bundle: 1
; Inception: 1
; Expiration: 2
example.com. 3600 IN DNSKEY 257 3 13 AQAB
";
        assert!(parse_ksr(txt).is_err());
    }
}
