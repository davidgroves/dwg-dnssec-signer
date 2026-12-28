//! Public-only peer DNSKEYs for RFC 8901 Model 2 multi-signer.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keyfile::{compute_key_tag, DnssecKey};
use crate::crypto::multi_alg::{SignAlgOpts, SignCoverage};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Where a peer DNSKEY came from (for UI / ctl / merge rules).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerDnskeyOrigin {
    /// Declared in TOML `[zones.multi_signer.peer_dnskeys]`.
    Toml,
    /// Added via control API / ctl (sidecar).
    Api,
}

/// Public DNSKEY imported from another multi-signer peer (no private key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Vec<u8>,
    pub key_tag: u16,
    /// Optional operator label (provider name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Path the key was loaded from, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PathBuf>,
    #[serde(default = "default_origin_api")]
    pub origin: PeerDnskeyOrigin,
    /// When false, keep the peer SEP in the DNSKEY union but omit its CDS/CDNSKEY.
    /// Used while the peer has withdrawn CDS for a KSK that is still published.
    #[serde(default = "default_publish_cds")]
    pub publish_cds: bool,
}

fn default_origin_api() -> PeerDnskeyOrigin {
    PeerDnskeyOrigin::Api
}

fn default_publish_cds() -> bool {
    true
}

impl PeerDnskey {
    pub fn dnskey_rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.public_key.len());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.push(self.protocol);
        out.push(self.algorithm);
        out.extend_from_slice(&self.public_key);
        out
    }

    pub fn from_parts(
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
        provider: Option<String>,
        source: Option<PathBuf>,
        origin: PeerDnskeyOrigin,
    ) -> Result<Self> {
        ensure!(protocol == 3, "DNSKEY protocol must be 3");
        ensure!(!public_key.is_empty(), "DNSKEY public key is empty");
        let _ = Algorithm::from_number(algorithm)
            .with_context(|| format!("unsupported peer DNSKEY algorithm {algorithm}"))?;
        let key_tag = compute_key_tag(flags, protocol, algorithm, &public_key);
        Ok(Self {
            flags,
            protocol,
            algorithm,
            public_key,
            key_tag,
            provider,
            source,
            origin,
            publish_cds: true,
        })
    }

    /// Zone-signing key (flag 256) — published in apex DNSKEY.
    pub fn is_zsk(&self) -> bool {
        self.flags & 0x0001 == 0
    }

    /// Secure entry point (flag 257) — CDS/CDNSKEY only (not zone data signer).
    pub fn is_sep(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    /// Load a BIND `.key` file (public DNSKEY RR only; `.private` not required).
    pub fn from_key_file(
        path: &Path,
        provider: Option<String>,
        origin: PeerDnskeyOrigin,
    ) -> Result<Self> {
        let txt = std::fs::read_to_string(path)
            .with_context(|| format!("reading peer DNSKEY {}", path.display()))?;
        let (flags, protocol, algorithm, public_key) = parse_dnskey_rr(&txt)
            .with_context(|| format!("parsing peer DNSKEY {}", path.display()))?;
        Self::from_parts(
            flags,
            protocol,
            algorithm,
            public_key,
            provider,
            Some(path.to_path_buf()),
            origin,
        )
    }

    /// Parse `flags protocol algorithm base64…` (no owner/class).
    pub fn from_rdata_presentation(
        text: &str,
        provider: Option<String>,
        origin: PeerDnskeyOrigin,
    ) -> Result<Self> {
        let parts: Vec<&str> = text.split_whitespace().collect();
        ensure!(
            parts.len() >= 4,
            "peer DNSKEY presentation needs: flags protocol algorithm base64"
        );
        let flags: u16 = parts[0].parse().context("peer DNSKEY flags")?;
        let protocol: u8 = parts[1].parse().context("peer DNSKEY protocol")?;
        let algorithm: u8 = parts[2].parse().context("peer DNSKEY algorithm")?;
        let b64 = parts[3..].join("");
        use base64::Engine;
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .context("peer DNSKEY base64")?;
        Self::from_parts(
            flags, protocol, algorithm, public_key, provider, None, origin,
        )
    }
}

fn parse_dnskey_rr(txt: &str) -> Result<(u16, u8, u8, Vec<u8>)> {
    for line in txt.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = line
            .split(';')
            .next()
            .expect("split always yields at least one item")
            .split_whitespace()
            .collect();
        if parts.len() < 6 {
            continue;
        }
        let mut i = 0;
        // name
        i += 1;
        if parts[i].parse::<u32>().is_ok() {
            i += 1;
        }
        if parts[i].eq_ignore_ascii_case("IN") {
            i += 1;
        }
        if !parts[i].eq_ignore_ascii_case("DNSKEY") {
            continue;
        }
        i += 1;
        ensure!(parts.len() >= i + 4, "incomplete DNSKEY record");
        let flags: u16 = parts[i].parse()?;
        let protocol: u8 = parts[i + 1].parse()?;
        let alg: u8 = parts[i + 2].parse()?;
        let b64 = parts[i + 3..].join("");
        use base64::Engine;
        let public_key = base64::engine::general_purpose::STANDARD.decode(b64)?;
        return Ok((flags, protocol, alg, public_key));
    }
    bail!("no DNSKEY record found");
}

/// Sidecar filename under `key_dir` for API-managed peer DNSKEYs.
pub const PEER_DNSKEYS_SIDECAR: &str = ".dwg-peer-dnskeys.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PeerDnskeySidecar {
    #[serde(default)]
    pub peers: Vec<PeerDnskey>,
}

pub fn load_peer_dnskeys_sidecar(key_dir: &Path) -> Result<Vec<PeerDnskey>> {
    let path = key_dir.join(PEER_DNSKEYS_SIDECAR);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let txt =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let file: PeerDnskeySidecar =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    Ok(file.peers)
}

pub fn save_peer_dnskeys_sidecar(key_dir: &Path, peers: &[PeerDnskey]) -> Result<()> {
    let path = key_dir.join(PEER_DNSKEYS_SIDECAR);
    if peers.is_empty() {
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
        return Ok(());
    }
    let api_only: Vec<PeerDnskey> = peers
        .iter()
        .filter(|p| p.origin == PeerDnskeyOrigin::Api)
        .cloned()
        .collect();
    if api_only.is_empty() {
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
        return Ok(());
    }
    let file = PeerDnskeySidecar { peers: api_only };
    let txt = serde_json::to_string_pretty(&file)?;
    std::fs::write(&path, txt).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Merge TOML peers with API sidecar; TOML wins on keytag collision.
pub fn merge_peer_dnskeys(toml_peers: &[PeerDnskey], api_peers: &[PeerDnskey]) -> Vec<PeerDnskey> {
    let mut by_tag: std::collections::BTreeMap<u16, PeerDnskey> = std::collections::BTreeMap::new();
    for p in api_peers {
        by_tag.insert(p.key_tag, p.clone());
    }
    for p in toml_peers {
        by_tag.insert(p.key_tag, p.clone());
    }
    by_tag.into_values().collect()
}

/// Validate peer set against local signing keys (algorithm + keytag uniqueness).
///
/// Under [`SignCoverage::All`] (default), every peer algorithm must match a
/// published local algorithm (classic Model 2 same-algorithm coupling).
///
/// Under [`SignCoverage::MultiAlgRules`], peers may use a **different**
/// algorithm even when the local published set is NEVER-UNIVERSAL (alg 14/15/16).
/// Local still signs only its own keys; peer public keys are apex/CDS ballast
/// for the multi-signer union. Disjoint peers require explicit `multi-alg-rules`
/// — they are rejected under `all`.
///
/// Selective RRSIG coverage is a separate signing-plan check. Tying peer import
/// to [`selective_signing_allowed`] strands a coordinated algorithm roll: after
/// the UNIVERSAL algorithm is retired, leftover peer keys of that algorithm
/// fail reload and the successor DNSKEY never publishes.
pub fn validate_peers_against_local(
    local: &[DnssecKey],
    peers: &[PeerDnskey],
    now: i64,
    opts: &SignAlgOpts,
) -> Result<()> {
    let mut tags: BTreeSet<u16> = BTreeSet::new();
    let mut local_algs: BTreeSet<u8> = BTreeSet::new();
    for k in local {
        if k.is_published(now) {
            ensure!(
                tags.insert(k.key_tag),
                "local keytag collision {}",
                k.key_tag
            );
            local_algs.insert(k.algorithm.number());
        }
    }
    let allow_disjoint = opts.coverage == SignCoverage::MultiAlgRules;

    for p in peers {
        ensure!(
            tags.insert(p.key_tag),
            "peer DNSKEY keytag {} collides with another local or peer key",
            p.key_tag
        );
        if allow_disjoint {
            // Peer algorithm need not match local. Supported algorithm numbers
            // are already checked in PeerDnskey::from_parts.
            continue;
        }
        ensure!(
            local_algs.contains(&p.algorithm),
            "peer DNSKEY algorithm {} has no published local key of the same algorithm \
             (multi-signer requires a common algorithm under --multi-alg-policy=all; \
             use multi-alg-rules for disjoint UNIVERSAL algorithms)",
            p.algorithm
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen;
    use tempfile::tempdir;

    #[test]
    fn load_zsk_and_sep_key_files() {
        let dir = tempdir().unwrap();
        let zsk_base = keygen::generate_key(
            "example.com.",
            Algorithm::Ecdsap256sha256,
            false,
            0,
            dir.path(),
        )
        .unwrap();
        let key_path = PathBuf::from(format!("{}.key", zsk_base.display()));
        let peer =
            PeerDnskey::from_key_file(&key_path, Some("other".into()), PeerDnskeyOrigin::Toml)
                .unwrap();
        assert_eq!(peer.flags, 256);
        assert_eq!(peer.algorithm, 13);
        assert_eq!(peer.provider.as_deref(), Some("other"));

        let ksk_base = keygen::generate_key(
            "example.com.",
            Algorithm::Ecdsap256sha256,
            true,
            0,
            dir.path(),
        )
        .unwrap();
        let ksk_path = PathBuf::from(format!("{}.key", ksk_base.display()));
        let sep = PeerDnskey::from_key_file(&ksk_path, None, PeerDnskeyOrigin::Api).unwrap();
        assert!(sep.is_sep());
        assert!(!sep.is_zsk());
    }

    #[test]
    fn merge_toml_wins_on_tag() {
        let a = PeerDnskey::from_parts(
            256,
            3,
            13,
            vec![1, 2, 3],
            Some("api".into()),
            None,
            PeerDnskeyOrigin::Api,
        )
        .unwrap();
        let mut b = a.clone();
        b.origin = PeerDnskeyOrigin::Toml;
        b.provider = Some("toml".into());
        let merged = merge_peer_dnskeys(std::slice::from_ref(&b), std::slice::from_ref(&a));
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].provider.as_deref(), Some("toml"));
        assert_eq!(merged[0].origin, PeerDnskeyOrigin::Toml);
    }

    #[test]
    fn disjoint_peer_alg_requires_multi_alg_rules() {
        let dir = tempdir().unwrap();
        let base = keygen::generate_key(
            "example.com.",
            Algorithm::Ecdsap256sha256,
            true,
            0,
            dir.path(),
        )
        .unwrap();
        let local = crate::crypto::load_key_pair(&base).unwrap();
        let peer = PeerDnskey::from_parts(
            256,
            3,
            8, // RSASHA256 — UNIVERSAL, different from local 13
            vec![0u8; 256],
            Some("peer".into()),
            None,
            PeerDnskeyOrigin::Api,
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(validate_peers_against_local(
            std::slice::from_ref(&local),
            std::slice::from_ref(&peer),
            now,
            &SignAlgOpts::all(),
        )
        .is_err());
        validate_peers_against_local(
            std::slice::from_ref(&local),
            std::slice::from_ref(&peer),
            now,
            &SignAlgOpts::multi_alg_rules(),
        )
        .unwrap();
    }

    #[test]
    fn multi_alg_rules_allows_universal_peer_when_local_is_not_universal() {
        let dir = tempdir().unwrap();
        let base =
            keygen::generate_key("example.com.", Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        let local = crate::crypto::load_key_pair(&base).unwrap();
        let peer = PeerDnskey::from_parts(
            256,
            3,
            13,
            vec![0u8; 64],
            Some("peer".into()),
            None,
            PeerDnskeyOrigin::Api,
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(validate_peers_against_local(
            std::slice::from_ref(&local),
            std::slice::from_ref(&peer),
            now,
            &SignAlgOpts::all(),
        )
        .is_err());
        validate_peers_against_local(
            std::slice::from_ref(&local),
            std::slice::from_ref(&peer),
            now,
            &SignAlgOpts::multi_alg_rules(),
        )
        .unwrap();
    }
}
