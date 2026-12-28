//! RRSIG construction and to-be-signed encoding.

use crate::crypto::multi_alg::{resolve_sign_algorithms, SignAlgOpts, SignCoverage};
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
    /// All published local DNSKEY algorithms (may exceed the signing set).
    algorithms: BTreeSet<u8>,
    /// Algorithms that produce RRSIGs under the active coverage policy.
    sign_algorithms: BTreeSet<u8>,
    coverage: SignCoverage,
    signer_rdata: BTreeSet<Vec<u8>>,
    /// When true, DNSKEY/CDS/CDNSKEY RRSIGs come from an imported SKR
    /// (opt-in offline KSK); `dnskey` indexes stay empty.
    dnskey_offline: bool,
}

impl SigningPlan {
    /// Empty plan for unsigned / go-insecure zones (no local DNSKEYs).
    pub fn empty_unsigned(zone: &str) -> Result<Self> {
        Ok(Self {
            zone: to_wire_name(zone)?,
            dnskey: Vec::new(),
            data: Vec::new(),
            algorithms: BTreeSet::new(),
            sign_algorithms: BTreeSet::new(),
            coverage: SignCoverage::All,
            signer_rdata: BTreeSet::new(),
            dnskey_offline: false,
        })
    }

    /// RFC 4035 complete coverage (every published algorithm signs).
    pub fn new(
        keys: &[DnssecKey],
        zone: &str,
        now: i64,
        inception: u32,
        expiration: u32,
        jitter: u32,
    ) -> Result<Self> {
        Self::with_opts(
            keys,
            zone,
            now,
            inception,
            expiration,
            jitter,
            &SignAlgOpts::default(),
        )
    }

    /// Build a plan with explicit multi-algorithm coverage options.
    ///
    /// See [`crate::crypto::multi_alg`] for what selective coverage is (and is not).
    pub fn with_opts(
        keys: &[DnssecKey],
        zone: &str,
        now: i64,
        inception: u32,
        expiration: u32,
        jitter: u32,
        opts: &SignAlgOpts,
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

        let offline_mode = crate::crypto::offline_ksk::require_offline_ksk_mode(keys)?;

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
            if key.signer.is_offline() {
                ensure!(
                    key.signer.is_sep(),
                    "Engine: offline key {} must be SEP (KSK)",
                    key.key_file.display()
                );
            }
            if key.is_published(now) {
                published
                    .entry(key.algorithm.number())
                    .or_default()
                    .push(idx);
            }
        }
        ensure!(!published.is_empty(), "no published DNSKEYs at --now {now}");

        let published_algs: BTreeSet<u8> = published.keys().copied().collect();
        let active_algs: BTreeSet<u8> = published
            .iter()
            .filter(|(_, indexes)| indexes.iter().any(|&i| keys[i].is_active(now)))
            .map(|(&alg, _)| alg)
            .collect();
        let sign_algorithms = resolve_sign_algorithms(&published_algs, &active_algs, opts)?;

        let mut plan = Self {
            zone: zone_wire,
            dnskey: Vec::new(),
            data: Vec::new(),
            algorithms: published_algs,
            sign_algorithms: sign_algorithms.clone(),
            coverage: opts.coverage,
            signer_rdata: BTreeSet::new(),
            dnskey_offline: offline_mode,
        };
        for (alg, indexes) in published {
            if !sign_algorithms.contains(&alg) {
                // Published but not in the RRSIG set (multi-alg-rules / explicit
                // --rrsig-algorithms). DNSKEY may still appear at the apex.
                continue;
            }
            // BIND flags cannot distinguish a CSK from a KSK. A single
            // published role covers both; with both roles published, never
            // silently promote a KSK or ZSK when the other role is inactive.
            let has_sep = indexes.iter().any(|&i| keys[i].signer.is_sep());
            let has_zsk = indexes.iter().any(|&i| !keys[i].signer.is_sep());
            let before = (plan.dnskey.len(), plan.data.len());
            let mut offline_dnskey_ok = false;
            for i in indexes {
                let key = &keys[i];
                if !key.is_active(now) {
                    continue;
                }
                plan.signer_rdata.insert(key.dnskey_rdata());
                if !has_sep || key.signer.is_sep() {
                    if key.signer.is_offline() {
                        // Opt-in offline KSK: count as DNSKEY role without
                        // placing a local signer in plan.dnskey.
                        offline_dnskey_ok = true;
                    } else {
                        plan.dnskey.push(i);
                    }
                }
                if !has_zsk || !key.signer.is_sep() {
                    ensure!(
                        !key.signer.is_offline(),
                        "data signer {} cannot be Engine: offline",
                        key.key_file.display()
                    );
                    plan.data.push(i);
                }
            }
            ensure!(
                plan.dnskey.len() > before.0 || offline_dnskey_ok,
                "no active DNSKEY signer for signing algorithm {alg} at --now {now}"
            );
            ensure!(
                plan.data.len() > before.1,
                "no active data signer for signing algorithm {alg} at --now {now}"
            );
        }
        if offline_mode {
            ensure!(
                plan.dnskey.is_empty(),
                "internal: offline KSK mode left local DNSKEY signers in the plan"
            );
        }
        Ok(plan)
    }

    pub fn coverage(&self) -> SignCoverage {
        self.coverage
    }

    pub fn sign_algorithms(&self) -> &BTreeSet<u8> {
        &self.sign_algorithms
    }

    /// DNSKEY/CDS/CDNSKEY RRSIGs must be spliced from an SKR.
    pub fn dnskey_is_offline(&self) -> bool {
        self.dnskey_offline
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
    ///
    /// Under [`SignCoverage::MultiAlgRules`], apex DNSKEYs may include peer
    /// algorithms with no local signer (Model 2 disjoint UNIVERSAL peers).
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
            if !self.algorithms.contains(&rd[3]) {
                ensure!(
                    self.coverage == SignCoverage::MultiAlgRules,
                    "no active signer for retained DNSKEY algorithm {}",
                    rd[3]
                );
            }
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
    ensure!(
        !key.signer.is_offline(),
        "refusing to sign with Engine: offline key tag {}",
        key.key_tag
    );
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
    ensure!(
        !requests.is_empty(),
        "sign_rrsets_with_key requires requests"
    );
    ensure!(
        !key.signer.is_offline(),
        "refusing to sign with Engine: offline key tag {}",
        key.key_tag
    );
    let metas: Vec<RrsigMeta> = requests
        .iter()
        .map(|r| {
            rrsig_meta(
                r.owner,
                r.rtype,
                r.original_ttl,
                key,
                r.inception,
                r.expiration,
            )
        })
        .collect();
    let tbs: Vec<Vec<u8>> = requests
        .iter()
        .zip(&metas)
        .map(|(r, meta)| build_tbs(meta, r.owner, r.rdata_list))
        .collect::<Result<_>>()?;
    let refs: Vec<&[u8]> = tbs.iter().map(Vec::as_slice).collect();
    let sigs = Signer::sign_batch(key.signer.as_ref(), &refs)?;
    ensure!(
        sigs.len() == requests.len(),
        "signer returned wrong batch size"
    );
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
    Ok(u32::from_be_bytes([
        rdata[8], rdata[9], rdata[10], rdata[11],
    ]))
}

/// Signature Inception field (RFC 4034 §3.1.5) from RRSIG RDATA.
pub fn rrsig_inception(rdata: &[u8]) -> Result<u32> {
    ensure!(rdata.len() >= 16, "RRSIG rdata too short for inception");
    Ok(u32::from_be_bytes([
        rdata[12], rdata[13], rdata[14], rdata[15],
    ]))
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
    let orig_ttl = u32::from_be_bytes(
        rdata[4..8]
            .try_into()
            .expect("RRSIG original TTL is 4 bytes"),
    );
    let exp = u32::from_be_bytes(
        rdata[8..12]
            .try_into()
            .expect("RRSIG expiration is 4 bytes"),
    );
    let inc = u32::from_be_bytes(
        rdata[12..16]
            .try_into()
            .expect("RRSIG inception is 4 bytes"),
    );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keygen::generate_key;
    use crate::crypto::{load_key_pair, Algorithm};
    use crate::rr::types::{T_A, T_NS};
    use crate::verify::{verify_sig, DnskeyInfo};

    fn ed25519_key() -> (tempfile::TempDir, DnssecKey) {
        let dir = tempfile::tempdir().unwrap();
        let base = generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        let key = load_key_pair(&base).unwrap();
        (dir, key)
    }

    fn dnskey_info(key: &DnssecKey) -> DnskeyInfo {
        DnskeyInfo::from_rdata(&key.dnskey_rdata()).unwrap()
    }

    /// Split RRSIG RDATA into (prefix incl. signer, signature).
    fn split_sig(rdata: &[u8]) -> (&[u8], &[u8]) {
        let (_, off) = wire_to_presentation(&rdata[18..]).unwrap();
        rdata.split_at(18 + off)
    }

    #[test]
    fn count_labels_cases() {
        assert_eq!(count_labels("."), 0);
        assert_eq!(count_labels(""), 0);
        assert_eq!(count_labels("com."), 1);
        assert_eq!(count_labels("www.example.com."), 3);
        assert_eq!(count_labels("www.example.com"), 3);
        // RFC 4034 §3.1.3: a leading `*` label is not counted.
        assert_eq!(count_labels("*.example.com."), 2);
        // Only a *leading* wildcard is special.
        assert_eq!(count_labels("a.*.example.com."), 4);
    }

    #[test]
    fn ed25519_sign_verify_roundtrip() {
        let (_dir, key) = ed25519_key();
        let a1: &[u8] = &[192, 0, 2, 1];
        let a2: &[u8] = &[192, 0, 2, 2];
        let rdata = sign_rrset(
            "www.example.com.",
            T_A,
            300,
            &[a2, a1],
            &key,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();

        assert_eq!(rrsig_inception(&rdata).unwrap(), 1_700_000_000);
        assert_eq!(rrsig_expiration(&rdata).unwrap(), 1_700_086_400);
        assert_eq!(rrsig_algorithm(&rdata).unwrap(), 15);
        assert_eq!(rrsig_key_tag(&rdata).unwrap(), key.key_tag);
        assert_eq!(rdata[3], 3, "labels field");

        let (prefix, sig) = split_sig(&rdata);
        assert_eq!(sig.len(), 64);
        // RDATA order must not matter: TBS sorts canonically.
        let meta = RrsigMeta {
            type_covered: T_A,
            algorithm: 15,
            labels: 3,
            original_ttl: 300,
            expiration: 1_700_086_400,
            inception: 1_700_000_000,
            key_tag: key.key_tag,
            signer_name: key.name.clone(),
        };
        assert_eq!(encode_rrsig_prefix(&meta).unwrap(), prefix);
        let tbs = build_tbs(&meta, "www.example.com.", &[a1, a2]).unwrap();
        let info = dnskey_info(&key);
        verify_sig(&info, &tbs, sig).unwrap();

        // Any change to the signed data must fail verification.
        let tbs_other = build_tbs(&meta, "ftp.example.com.", &[a1, a2]).unwrap();
        assert!(verify_sig(&info, &tbs_other, sig).is_err());
        let tbs_missing = build_tbs(&meta, "www.example.com.", &[a1]).unwrap();
        assert!(verify_sig(&info, &tbs_missing, sig).is_err());
        let mut bad = sig.to_vec();
        bad[0] ^= 1;
        assert!(verify_sig(&info, &tbs, &bad).is_err());
    }

    #[test]
    fn tbs_is_case_insensitive_deduped_and_sorted() {
        let (_dir, key) = ed25519_key();
        let a1: &[u8] = &[1, 1, 1, 1];
        let a2: &[u8] = &[2, 2, 2, 2];
        let meta = rrsig_meta("a.example.com.", T_A, 60, &key, 10, 20);
        let t1 = build_tbs(&meta, "A.Example.COM.", &[a2, a1, a1]).unwrap();
        let t2 = build_tbs(&meta, "a.example.com.", &[a1, a2]).unwrap();
        assert_eq!(t1, t2);
    }

    #[test]
    fn wildcard_owner_label_count_in_rrsig() {
        let (_dir, key) = ed25519_key();
        let rd: &[u8] = &[10, 0, 0, 1];
        let rdata = sign_rrset("*.example.com.", T_A, 60, &[rd], &key, 1, 2).unwrap();
        assert_eq!(rdata[3], 2);
        let rdata = sign_rrset("example.com.", T_NS, 60, &[&[0]], &key, 1, 2).unwrap();
        assert_eq!(rdata[3], 2);
    }

    #[test]
    fn batch_signing_matches_individual_for_deterministic_alg() {
        let (_dir, key) = ed25519_key();
        let r1: &[u8] = &[1, 2, 3, 4];
        let r2: &[u8] = &[5, 6, 7, 8];
        let l1 = [r1];
        let l2 = [r2];
        let reqs = [
            RrsetSignRequest {
                owner: "a.example.com.",
                rtype: T_A,
                original_ttl: 60,
                rdata_list: &l1,
                inception: 100,
                expiration: 200,
            },
            RrsetSignRequest {
                owner: "b.example.com.",
                rtype: T_A,
                original_ttl: 120,
                rdata_list: &l2,
                inception: 100,
                expiration: 300,
            },
        ];
        let batch = sign_rrsets_with_key(&key, &reqs).unwrap();
        assert_eq!(batch.len(), 2);
        for (req, got) in reqs.iter().zip(&batch) {
            let one = sign_rrset(
                req.owner,
                req.rtype,
                req.original_ttl,
                req.rdata_list,
                &key,
                req.inception,
                req.expiration,
            )
            .unwrap();
            assert_eq!(&one, got);
        }
        assert!(sign_rrsets_with_key(&key, &[]).is_err());
    }

    #[test]
    fn presentation_roundtrip_times_and_fields() {
        let (_dir, key) = ed25519_key();
        // 2023-11-14 22:13:20 UTC .. 2023-11-15 22:13:20 UTC
        let rdata = sign_rrset(
            "www.example.com.",
            T_A,
            300,
            &[&[192, 0, 2, 1]],
            &key,
            1_700_000_000,
            1_700_086_400,
        )
        .unwrap();
        let line = rrsig_to_presentation("www.example.com.", 300, &rdata).unwrap();
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(&f[..4], ["www.example.com.", "300", "IN", "RRSIG"]);
        assert_eq!(f[4], "A");
        assert_eq!(f[5], "15");
        assert_eq!(f[6], "3");
        assert_eq!(f[7], "300");
        assert_eq!(f[8], "20231115221320");
        assert_eq!(f[9], "20231114221320");
        assert_eq!(f[10], key.key_tag.to_string());
        assert_eq!(f[11], "example.com.");
        let sig = base64::engine::general_purpose::STANDARD
            .decode(f[12])
            .unwrap();
        assert_eq!(sig, split_sig(&rdata).1);
    }

    #[test]
    fn presentation_time_edges() {
        assert_eq!(format_time(0), "19700101000000");
        assert_eq!(format_time(u32::MAX), "21060207062815");
        // 2038 rollover is representable (u32 serial arithmetic domain).
        assert_eq!(format_time(2_147_483_648), "20380119031408");
    }

    #[test]
    fn short_rdata_is_rejected() {
        assert!(rrsig_expiration(&[0; 11]).is_err());
        assert!(rrsig_inception(&[0; 15]).is_err());
        assert!(rrsig_algorithm(&[0; 2]).is_err());
        assert!(rrsig_key_tag(&[0; 17]).is_err());
        assert!(rrsig_to_presentation("a.", 1, &[0; 17]).is_err());
        // Signer name label overruns the buffer.
        let mut bad = vec![0u8; 18];
        bad.extend_from_slice(&[9, b'x']);
        assert!(rrsig_to_presentation("a.", 1, &bad).is_err());
    }

    #[test]
    fn root_signer_name_presents_as_dot() {
        let meta = RrsigMeta {
            type_covered: T_NS,
            algorithm: 13,
            labels: 0,
            original_ttl: 1,
            expiration: 2,
            inception: 1,
            key_tag: 7,
            signer_name: ".".into(),
        };
        let mut rd = encode_rrsig_prefix(&meta).unwrap();
        rd.extend_from_slice(&[0xAA; 4]);
        let line = rrsig_to_presentation(".", 1, &rd).unwrap();
        assert!(line.contains(" NS 13 0 1 "), "{line}");
        assert!(line.contains(" 7 . qqqqqg=="), "{line}");
    }
}
