//! RRSIG construction and to-be-signed encoding.

use crate::crypto::traits::Signer;
use crate::crypto::DnssecKey;
use crate::name::wire::to_wire_name;
use crate::rr::types::{RrType, T_CDNSKEY, T_CDS, T_DNSKEY};
use crate::rr::OwnerBlock;
use anyhow::{ensure, Context, Result};
use base64::Engine;
use std::collections::{BTreeMap, BTreeSet};

/// Resolved once at the signing clock; indexes refer to the original key slice.
#[derive(Debug, Clone)]
pub struct SigningPlan {
    zone: Vec<u8>,
    dnskey: Vec<usize>,
    data: Vec<usize>,
    algorithms: BTreeSet<u8>,
    signer_rdata: BTreeSet<Vec<u8>>,
}

impl SigningPlan {
    pub fn new(
        keys: &[DnssecKey],
        zone: &str,
        now: i64,
        inception: u32,
        expiration: u32,
        jitter: u32,
    ) -> Result<Self> {
        let clock = u32::try_from(now).context("--now is outside the DNSSEC time range")?;
        ensure!(
            inception <= clock && clock < expiration,
            "signature interval must satisfy --inception <= --now < --expiration"
        );
        // expiration_for adds a value in 0..jitter. Even the longest
        // signature must have an unambiguous RFC 1982 serial-time interval.
        let latest = expiration
            .checked_add(jitter.saturating_sub(1))
            .context("--jitter overflows the RRSIG expiration")?;
        ensure!(
            latest - inception < 1 << 31,
            "signature interval including --jitter must be shorter than 2^31 seconds"
        );

        let zone_wire = to_wire_name(zone)?;
        let mut published = BTreeMap::<u8, Vec<usize>>::new();
        for (idx, key) in keys.iter().enumerate() {
            ensure!(
                to_wire_name(&key.name)? == zone_wire,
                "key {} belongs to {}, not zone {zone}",
                key.key_file.display(),
                key.name
            );
            key.validate_lifecycle()
                .with_context(|| format!("invalid key timing in {}", key.private_file.display()))?;
            if key.is_published(now) {
                published
                    .entry(key.algorithm.number())
                    .or_default()
                    .push(idx);
            }
        }
        ensure!(!published.is_empty(), "no published DNSKEYs at --now {now}");
        let mut plan = Self {
            zone: zone_wire,
            dnskey: Vec::new(),
            data: Vec::new(),
            algorithms: published.keys().copied().collect(),
            signer_rdata: BTreeSet::new(),
        };
        for (alg, indexes) in published {
            // BIND flags cannot distinguish a CSK from a KSK. A single
            // published role covers both; with both roles published, never
            // silently promote a KSK or ZSK when the other role is inactive.
            let has_sep = indexes.iter().any(|&i| keys[i].signer.is_sep());
            let has_zsk = indexes.iter().any(|&i| !keys[i].signer.is_sep());
            let before = (plan.dnskey.len(), plan.data.len());
            for i in indexes {
                let key = &keys[i];
                if !key.is_active(now) {
                    continue;
                }
                plan.signer_rdata.insert(key.dnskey_rdata());
                if !has_sep || key.signer.is_sep() {
                    plan.dnskey.push(i);
                }
                if !has_zsk || !key.signer.is_sep() {
                    plan.data.push(i);
                }
            }
            ensure!(
                plan.dnskey.len() > before.0,
                "no active DNSKEY signer for published algorithm {alg} at --now {now}"
            );
            ensure!(
                plan.data.len() > before.1,
                "no active data signer for published algorithm {alg} at --now {now}"
            );
        }
        Ok(plan)
    }

    /// Pass the same key slice, in the same order, as supplied to `new`.
    pub fn keys<'a>(
        &'a self,
        keys: &'a [DnssecKey],
        rtype: RrType,
    ) -> impl ExactSizeIterator<Item = &'a DnssecKey> + 'a {
        let indexes = match rtype {
            T_DNSKEY | T_CDS | T_CDNSKEY => &self.dnskey,
            _ => &self.data,
        };
        indexes.iter().map(|&i| &keys[i])
    }

    /// Check the actual apex after applying --dnskey keep/drop-foreign.
    pub fn check_apex(&self, block: &OwnerBlock) -> Result<()> {
        ensure!(
            to_wire_name(&block.owner)? == self.zone,
            "expected zone apex, got {}",
            block.owner
        );
        let mut present = BTreeSet::new();
        for record in block.records.iter().filter(|r| r.rtype == T_DNSKEY) {
            let rd = &record.rdata;
            ensure!(rd.len() > 4 && rd[2] == 3, "invalid apex DNSKEY");
            ensure!(
                self.algorithms.contains(&rd[3]),
                "no active signer for retained DNSKEY algorithm {}",
                rd[3]
            );
            present.insert(rd.as_slice());
        }
        for rd in &self.signer_rdata {
            ensure!(
                present.contains(rd.as_slice()),
                "apex DNSKEY RRset lacks a signing key for algorithm {}",
                rd[3]
            );
        }
        Ok(())
    }
}

pub struct RrsigMeta {
    pub type_covered: RrType,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer_name: String,
}

pub fn count_labels(name: &str) -> u8 {
    let mut n = name.trim_end_matches('.').to_string();
    if n.is_empty() {
        return 0;
    }
    // wildcard: exclude the * label from count per RFC 4034
    if n.starts_with("*.") {
        n = n[2..].to_string();
    }
    n.split('.').filter(|l| !l.is_empty()).count() as u8
}

/// Build the RRSIG RDATA (without signature) + signature bytes wire form.
pub fn sign_rrset(
    owner: &str,
    rtype: RrType,
    original_ttl: u32,
    rdata_list: &[&[u8]],
    key: &DnssecKey,
    inception: u32,
    expiration: u32,
) -> Result<Vec<u8>> {
    let meta = rrsig_meta(owner, rtype, original_ttl, key, inception, expiration);
    let tbs = build_tbs(&meta, owner, rdata_list)?;
    let sig = key.signer.sign(&tbs)?;
    let mut rdata = encode_rrsig_prefix(&meta)?;
    rdata.extend_from_slice(&sig);
    Ok(rdata)
}

fn rrsig_meta(
    owner: &str,
    rtype: RrType,
    original_ttl: u32,
    key: &DnssecKey,
    inception: u32,
    expiration: u32,
) -> RrsigMeta {
    RrsigMeta {
        type_covered: rtype,
        algorithm: key.algorithm.number(),
        labels: count_labels(owner),
        original_ttl,
        expiration,
        inception,
        key_tag: key.key_tag,
        signer_name: key.name.clone(),
    }
}

/// One RRset to sign under a shared key (used by offline batches and the inline queue).
pub struct RrsetSignRequest<'a> {
    pub owner: &'a str,
    pub rtype: RrType,
    pub original_ttl: u32,
    pub rdata_list: &'a [&'a [u8]],
    pub inception: u32,
    pub expiration: u32,
}

/// Sign many RRsets with one key. MTL keys share one ladder across the batch.
pub fn sign_rrsets_with_key(
    key: &DnssecKey,
    requests: &[RrsetSignRequest<'_>],
) -> Result<Vec<Vec<u8>>> {
    ensure!(!requests.is_empty(), "sign_rrsets_with_key requires requests");
    let metas: Vec<RrsigMeta> = requests
        .iter()
        .map(|r| rrsig_meta(r.owner, r.rtype, r.original_ttl, key, r.inception, r.expiration))
        .collect();
    let tbs: Vec<Vec<u8>> = requests
        .iter()
        .zip(&metas)
        .map(|(r, meta)| build_tbs(meta, r.owner, r.rdata_list))
        .collect::<Result<_>>()?;
    let refs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let sigs = Signer::sign_batch(key.signer.as_ref(), &refs)?;
    ensure!(sigs.len() == requests.len(), "signer returned wrong batch size");
    metas
        .iter()
        .zip(sigs)
        .map(|(meta, sig)| {
            let mut rdata = encode_rrsig_prefix(meta)?;
            rdata.extend_from_slice(&sig);
            Ok(rdata)
        })
        .collect()
}

pub fn encode_rrsig_prefix(meta: &RrsigMeta) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&meta.type_covered.to_be_bytes());
    out.push(meta.algorithm);
    out.push(meta.labels);
    out.extend_from_slice(&meta.original_ttl.to_be_bytes());
    out.extend_from_slice(&meta.expiration.to_be_bytes());
    out.extend_from_slice(&meta.inception.to_be_bytes());
    out.extend_from_slice(&meta.key_tag.to_be_bytes());
    out.extend(to_wire_name(&meta.signer_name)?);
    Ok(out)
}

pub fn build_tbs(meta: &RrsigMeta, owner: &str, rdata_list: &[&[u8]]) -> Result<Vec<u8>> {
    let mut tbs = encode_rrsig_prefix(meta)?;
    // Canonical owner (lowercase wire)
    let owner_wire = to_wire_name(owner)?;
    // RRset in canonical order (caller should already sort rdata)
    let mut records: Vec<&[u8]> = rdata_list.to_vec();
    records.sort();
    records.dedup();
    for rd in records {
        tbs.extend_from_slice(&owner_wire);
        tbs.extend_from_slice(&meta.type_covered.to_be_bytes());
        tbs.extend_from_slice(&1u16.to_be_bytes()); // class IN
        tbs.extend_from_slice(&meta.original_ttl.to_be_bytes());
        tbs.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        tbs.extend_from_slice(rd);
    }
    Ok(tbs)
}

/// Signature Expiration field (RFC 4034 §3.1.5) from RRSIG RDATA.
pub fn rrsig_expiration(rdata: &[u8]) -> Result<u32> {
    ensure!(rdata.len() >= 12, "RRSIG rdata too short for expiration");
    Ok(u32::from_be_bytes([rdata[8], rdata[9], rdata[10], rdata[11]]))
}

/// Signature Inception field (RFC 4034 §3.1.5) from RRSIG RDATA.
pub fn rrsig_inception(rdata: &[u8]) -> Result<u32> {
    ensure!(rdata.len() >= 16, "RRSIG rdata too short for inception");
    Ok(u32::from_be_bytes([rdata[12], rdata[13], rdata[14], rdata[15]]))
}

/// Algorithm field from RRSIG RDATA.
pub fn rrsig_algorithm(rdata: &[u8]) -> Result<u8> {
    ensure!(rdata.len() >= 3, "RRSIG rdata too short for algorithm");
    Ok(rdata[2])
}

/// Key Tag field from RRSIG RDATA.
pub fn rrsig_key_tag(rdata: &[u8]) -> Result<u16> {
    ensure!(rdata.len() >= 18, "RRSIG rdata too short for key tag");
    Ok(u16::from_be_bytes([rdata[16], rdata[17]]))
}

pub fn rrsig_to_presentation(owner: &str, ttl: u32, rdata: &[u8]) -> Result<String> {
    if rdata.len() < 18 {
        anyhow::bail!("RRSIG too short");
    }
    let type_covered = u16::from_be_bytes([rdata[0], rdata[1]]);
    let alg = rdata[2];
    let labels = rdata[3];
    let orig_ttl = u32::from_be_bytes(rdata[4..8].try_into().unwrap());
    let exp = u32::from_be_bytes(rdata[8..12].try_into().unwrap());
    let inc = u32::from_be_bytes(rdata[12..16].try_into().unwrap());
    let tag = u16::from_be_bytes([rdata[16], rdata[17]]);
    // signer name wire → presentation
    let (signer, sig_start) = wire_to_presentation(&rdata[18..])?;
    let sig = base64::engine::general_purpose::STANDARD.encode(&rdata[18 + sig_start..]);
    let type_str = crate::rr::types::rr_type_to_str(type_covered);
    let _ = (labels, orig_ttl);
    Ok(format!(
        "{owner} {ttl} IN RRSIG {type_str} {alg} {labels} {orig_ttl} {} {} {tag} {signer} {sig}",
        format_time(exp),
        format_time(inc),
    ))
}

fn format_time(t: u32) -> String {
    let dt = time::OffsetDateTime::from_unix_timestamp(t as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

fn wire_to_presentation(wire: &[u8]) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut i = 0;
    while i < wire.len() {
        let len = wire[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if i + len > wire.len() {
            anyhow::bail!("bad wire name");
        }
        labels.push(
            std::str::from_utf8(&wire[i..i + len])
                .context("utf8 label")?
                .to_string(),
        );
        i += len;
    }
    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };
    Ok((name, i))
}
