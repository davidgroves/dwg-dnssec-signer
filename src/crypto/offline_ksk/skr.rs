//! Signed Key Response (air gap → online).

use super::ksr::{Ksr, KsrZsk};
use super::policy::CeremonyPolicy;
use crate::crypto::ds::{cds_rdata_from_dnskey, DigestType};
use crate::crypto::keyfile::DnssecKey;
use crate::rr::types::{RrType, T_CDNSKEY, T_CDS, T_DNSKEY, T_RRSIG};
use crate::sign::rrsig::{
    build_tbs, encode_rrsig_prefix, rrsig_algorithm, rrsig_expiration, rrsig_inception,
    rrsig_key_tag, rrsig_to_presentation, sign_rrsets_with_key, RrsetSignRequest, RrsigMeta,
};
use crate::verify::{verify_sig, DnskeyInfo};
use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

pub const SKR_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkrRr {
    pub rtype: RrType,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkrRrsig {
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkrBundle {
    pub inception: i64,
    pub expiration: i64,
    pub dnskeys: Vec<SkrRr>,
    pub cds: Vec<SkrRr>,
    pub cdnskey: Vec<SkrRr>,
    pub rrsigs: Vec<SkrRrsig>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Skr {
    pub version: u32,
    pub zone: String,
    pub id: String,
    pub ksr_id: String,
    pub policy: CeremonyPolicy,
    pub bundles: Vec<SkrBundle>,
}

/// Canonical apex RRset content for matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApexRrset {
    pub dnskey: Vec<Vec<u8>>,
    pub cds: Vec<Vec<u8>>,
    pub cdnskey: Vec<Vec<u8>>,
    pub dnskey_ttl: u32,
    pub cds_ttl: u32,
}

impl ApexRrset {
    pub fn from_bundle(b: &SkrBundle) -> Self {
        let dnskey_ttl = b.dnskeys.first().map(|r| r.ttl).unwrap_or(0);
        let cds_ttl = b
            .cds
            .first()
            .or(b.cdnskey.first())
            .map(|r| r.ttl)
            .unwrap_or(dnskey_ttl);
        Self {
            dnskey: sorted_rdata(&b.dnskeys),
            cds: sorted_rdata(&b.cds),
            cdnskey: sorted_rdata(&b.cdnskey),
            dnskey_ttl,
            cds_ttl,
        }
    }

    pub fn matches_content(&self, other: &Self) -> bool {
        self.dnskey == other.dnskey
            && self.cds == other.cds
            && self.cdnskey == other.cdnskey
            && self.dnskey_ttl == other.dnskey_ttl
            && (self.cds.is_empty() && other.cds.is_empty() || self.cds_ttl == other.cds_ttl)
            && (self.cdnskey.is_empty() && other.cdnskey.is_empty()
                || self.cds_ttl == other.cds_ttl)
    }
}

fn sorted_rdata(rrs: &[SkrRr]) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = rrs.iter().map(|r| r.rdata.clone()).collect();
    v.sort();
    v.dedup();
    v
}

impl Skr {
    pub fn body_hash(&self) -> Result<String> {
        let txt = self.to_text()?;
        use aws_lc_rs::digest::{digest, SHA256};
        Ok(hex::encode(digest(&SHA256, txt.as_bytes()).as_ref()))
    }

    pub fn to_text(&self) -> Result<String> {
        let mut out = String::new();
        writeln!(out, "; DWG-SKR-VERSION: {}", self.version)?;
        writeln!(out, "; Zone: {}", self.zone)?;
        writeln!(out, "; Id: {}", self.id)?;
        writeln!(out, "; Ksr-Id: {}", self.ksr_id)?;
        writeln!(out, "; Dnskey-Ttl: {}", self.policy.dnskey_ttl)?;
        writeln!(out, "; Slot-Secs: {}", self.policy.slot_secs)?;
        writeln!(out, "; Validity-Secs: {}", self.policy.validity_secs)?;
        writeln!(out)?;
        for (i, b) in self.bundles.iter().enumerate() {
            writeln!(out, "; Bundle: {}", i + 1)?;
            writeln!(out, "; Inception: {}", b.inception)?;
            writeln!(out, "; Expiration: {}", b.expiration)?;
            for rr in &b.dnskeys {
                writeln!(
                    out,
                    "{}",
                    presentation_rr(&self.zone, rr.ttl, T_DNSKEY, &rr.rdata)?
                )?;
            }
            for rr in &b.cds {
                writeln!(
                    out,
                    "{}",
                    presentation_rr(&self.zone, rr.ttl, T_CDS, &rr.rdata)?
                )?;
            }
            for rr in &b.cdnskey {
                writeln!(
                    out,
                    "{}",
                    presentation_rr(&self.zone, rr.ttl, T_CDNSKEY, &rr.rdata)?
                )?;
            }
            for sig in &b.rrsigs {
                writeln!(
                    out,
                    "{}",
                    rrsig_to_presentation(&self.zone, sig.ttl, &sig.rdata)?
                )?;
            }
            writeln!(out)?;
        }
        Ok(out)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let txt = self.to_text()?;
        std::fs::write(path, txt).with_context(|| format!("writing SKR {}", path.display()))
    }
}

fn presentation_rr(owner: &str, ttl: u32, rtype: RrType, rdata: &[u8]) -> Result<String> {
    match rtype {
        T_DNSKEY | T_CDNSKEY => {
            ensure!(rdata.len() > 4, "DNSKEY/CDNSKEY rdata too short");
            let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
            let proto = rdata[2];
            let alg = rdata[3];
            let b64 = base64::engine::general_purpose::STANDARD.encode(&rdata[4..]);
            let ty = if rtype == T_DNSKEY {
                "DNSKEY"
            } else {
                "CDNSKEY"
            };
            Ok(format!("{owner} {ttl} IN {ty} {flags} {proto} {alg} {b64}"))
        }
        T_CDS => {
            ensure!(rdata.len() >= 4, "CDS rdata too short");
            let tag = u16::from_be_bytes([rdata[0], rdata[1]]);
            let alg = rdata[2];
            let dig_t = rdata[3];
            let dig = hex::encode_upper(&rdata[4..]);
            Ok(format!("{owner} {ttl} IN CDS {tag} {alg} {dig_t} {dig}"))
        }
        _ => bail!("unsupported SKR rtype {rtype}"),
    }
}

/// Parse an SKR presentation file.
pub fn parse_skr(txt: &str) -> Result<Skr> {
    let mut version = None;
    let mut zone = None;
    let mut id = None;
    let mut ksr_id = None;
    let mut dnskey_ttl = 3600u32;
    let mut slot_secs = super::policy::DEFAULT_SLOT_SECS;
    let mut validity_secs = super::policy::DEFAULT_VALIDITY_SECS;
    let mut bundles = Vec::new();
    let mut cur: Option<SkrBundle> = None;

    let flush = |cur: &mut Option<SkrBundle>, bundles: &mut Vec<SkrBundle>| {
        if let Some(b) = cur.take() {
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
            if let Some(v) = rest.strip_prefix("DWG-SKR-VERSION:") {
                version = Some(v.trim().parse::<u32>().context("SKR version")?);
            } else if let Some(v) = rest.strip_prefix("Zone:") {
                let mut z = v.trim().to_ascii_lowercase();
                if !z.ends_with('.') {
                    z.push('.');
                }
                zone = Some(z);
            } else if let Some(v) = rest.strip_prefix("Id:") {
                id = Some(v.trim().to_string());
            } else if let Some(v) = rest.strip_prefix("Ksr-Id:") {
                ksr_id = Some(v.trim().to_string());
            } else if let Some(v) = rest.strip_prefix("Dnskey-Ttl:") {
                dnskey_ttl = v.trim().parse().context("Dnskey-Ttl")?;
            } else if let Some(v) = rest.strip_prefix("Slot-Secs:") {
                slot_secs = v.trim().parse().context("Slot-Secs")?;
            } else if let Some(v) = rest.strip_prefix("Validity-Secs:") {
                validity_secs = v.trim().parse().context("Validity-Secs")?;
            } else if rest.starts_with("Bundle:") {
                flush(&mut cur, &mut bundles);
                cur = Some(SkrBundle {
                    inception: 0,
                    expiration: 0,
                    dnskeys: Vec::new(),
                    cds: Vec::new(),
                    cdnskey: Vec::new(),
                    rrsigs: Vec::new(),
                });
            } else if let Some(v) = rest.strip_prefix("Inception:") {
                cur.as_mut().context("Inception before Bundle")?.inception =
                    v.trim().parse().context("Inception")?;
            } else if let Some(v) = rest.strip_prefix("Expiration:") {
                cur.as_mut().context("Expiration before Bundle")?.expiration =
                    v.trim().parse().context("Expiration")?;
            }
            continue;
        }
        let b = cur.as_mut().context("RR before Bundle")?;
        let (rtype, ttl, rdata) = parse_apex_rr(line, zone.as_deref().unwrap_or(""))?;
        match rtype {
            T_DNSKEY => b.dnskeys.push(SkrRr { rtype, ttl, rdata }),
            T_CDS => b.cds.push(SkrRr { rtype, ttl, rdata }),
            T_CDNSKEY => b.cdnskey.push(SkrRr { rtype, ttl, rdata }),
            T_RRSIG => b.rrsigs.push(SkrRrsig { ttl, rdata }),
            other => bail!("unexpected type {other} in SKR"),
        }
    }
    flush(&mut cur, &mut bundles);

    let version = version.context("missing DWG-SKR-VERSION")?;
    ensure!(version == SKR_VERSION, "unsupported SKR version {version}");
    let zone = zone.context("missing Zone")?;
    let id = id.context("missing Id")?;
    let ksr_id = ksr_id.unwrap_or_default();
    ensure!(!bundles.is_empty(), "SKR has no bundles");
    for (i, b) in bundles.iter().enumerate() {
        ensure!(b.inception < b.expiration, "bundle {} bad interval", i + 1);
        ensure!(!b.dnskeys.is_empty(), "bundle {} has no DNSKEY", i + 1);
        ensure!(!b.rrsigs.is_empty(), "bundle {} has no RRSIG", i + 1);
    }
    Ok(Skr {
        version,
        zone,
        id,
        ksr_id,
        policy: CeremonyPolicy {
            dnskey_ttl,
            slot_secs,
            validity_secs,
            algorithms: Vec::new(),
        },
        bundles,
    })
}

fn parse_apex_rr(line: &str, zone_hint: &str) -> Result<(RrType, u32, Vec<u8>)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    ensure!(parts.len() >= 5, "SKR RR too short: {line}");
    let mut i = 0;
    let _owner = parts[i];
    i += 1;
    let ttl: u32 = if let Ok(t) = parts[i].parse() {
        i += 1;
        t
    } else {
        3600
    };
    if parts[i].eq_ignore_ascii_case("IN") {
        i += 1;
    }
    let ty = parts[i];
    i += 1;
    let rest = parts[i..].join(" ");
    if ty.eq_ignore_ascii_case("DNSKEY") || ty.eq_ignore_ascii_case("CDNSKEY") {
        let p: Vec<&str> = rest.split_whitespace().collect();
        ensure!(p.len() >= 4, "incomplete {ty}");
        let flags: u16 = p[0].parse()?;
        let proto: u8 = p[1].parse()?;
        let alg: u8 = p[2].parse()?;
        let pk = base64::engine::general_purpose::STANDARD.decode(p[3..].join(""))?;
        let mut rdata = Vec::with_capacity(4 + pk.len());
        rdata.extend_from_slice(&flags.to_be_bytes());
        rdata.push(proto);
        rdata.push(alg);
        rdata.extend_from_slice(&pk);
        let rtype = if ty.eq_ignore_ascii_case("DNSKEY") {
            T_DNSKEY
        } else {
            T_CDNSKEY
        };
        return Ok((rtype, ttl, rdata));
    }
    if ty.eq_ignore_ascii_case("CDS") {
        let p: Vec<&str> = rest.split_whitespace().collect();
        ensure!(p.len() >= 4, "incomplete CDS");
        let tag: u16 = p[0].parse()?;
        let alg: u8 = p[1].parse()?;
        let dig_t: u8 = p[2].parse()?;
        let dig = hex::decode(p[3..].join(""))?;
        let mut rdata = Vec::with_capacity(4 + dig.len());
        rdata.extend_from_slice(&tag.to_be_bytes());
        rdata.push(alg);
        rdata.push(dig_t);
        rdata.extend_from_slice(&dig);
        return Ok((T_CDS, ttl, rdata));
    }
    if ty.eq_ignore_ascii_case("RRSIG") {
        let rdata = parse_rrsig_presentation(&rest, zone_hint)?;
        return Ok((T_RRSIG, ttl, rdata));
    }
    bail!("unsupported SKR type {ty}");
}

fn parse_rrsig_presentation(rest: &str, _zone: &str) -> Result<Vec<u8>> {
    // Reuse verify text parser logic inline (same presentation form).
    let mut parts = rest.split_whitespace();
    let covered = parts
        .next()
        .and_then(crate::rr::types::rr_type_from_str)
        .context("RRSIG type covered")?;
    let alg: u8 = parts.next().context("RRSIG algorithm")?.parse()?;
    let labels: u8 = parts.next().context("RRSIG labels")?.parse()?;
    let ottl: u32 = parts.next().context("RRSIG original TTL")?.parse()?;
    let exp = parse_yyyymmddhhmmss(parts.next().context("RRSIG expiration")?)?;
    let inc = parse_yyyymmddhhmmss(parts.next().context("RRSIG inception")?)?;
    let tag: u16 = parts.next().context("RRSIG key tag")?.parse()?;
    let signer = parts.next().context("RRSIG signer")?;
    let signer_wire = crate::name::wire::to_wire_name(signer)?;
    let sig = base64::engine::general_purpose::STANDARD.decode(parts.collect::<String>())?;
    ensure!(!sig.is_empty(), "missing RRSIG signature");
    let meta = RrsigMeta {
        type_covered: covered,
        algorithm: alg,
        labels,
        original_ttl: ottl,
        expiration: exp,
        inception: inc,
        key_tag: tag,
        signer_name: signer.to_string(),
    };
    let mut out = encode_rrsig_prefix(&meta)?;
    // encode_rrsig_prefix already includes signer wire from meta — but we built
    // meta with presentation name. Prefer the wire we parsed:
    let _ = signer_wire;
    out.extend_from_slice(&sig);
    // encode_rrsig_prefix already appended signer; we appended sig after that. OK.
    let _ = (labels, ottl);
    Ok(out)
}

fn parse_yyyymmddhhmmss(s: &str) -> Result<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid RRSIG time");
    }
    if s.len() == 14 {
        let y: i32 = s[0..4].parse()?;
        let mo: u8 = s[4..6].parse()?;
        let d: u8 = s[6..8].parse()?;
        let h: u8 = s[8..10].parse()?;
        let mi: u8 = s[10..12].parse()?;
        let se: u8 = s[12..14].parse()?;
        let date = time::Date::from_calendar_date(y, time::Month::try_from(mo)?, d)?;
        let tod = time::Time::from_hms(h, mi, se)?;
        return Ok(date.with_time(tod).assume_utc().unix_timestamp() as u32);
    }
    Ok(s.parse()?)
}

/// Sign a KSR on the air gap using local KSK material.
pub fn sign_ksr(
    ksr: &Ksr,
    ksks: &[DnssecKey],
    now: i64,
    emit_cds: bool,
    emit_cdnskey: bool,
    skr_id: &str,
) -> Result<Skr> {
    ensure!(!ksks.is_empty(), "air gap needs at least one KSK");
    for k in ksks {
        ensure!(
            k.signer.is_sep(),
            "air-gap key {} is not SEP",
            k.key_file.display()
        );
        ensure!(
            !k.signer.is_offline(),
            "air-gap key {} is Engine: offline; use the real private key here",
            k.key_file.display()
        );
    }
    let ttl = ksr.policy.dnskey_ttl;
    let mut bundles = Vec::with_capacity(ksr.bundles.len());
    for kb in &ksr.bundles {
        let mut dnskeys = Vec::new();
        // Published KSKs at this bundle's inception.
        for k in ksks {
            if k.is_published(kb.inception.max(now.min(kb.inception)))
                || k.is_published(kb.inception)
            {
                dnskeys.push(SkrRr {
                    rtype: T_DNSKEY,
                    ttl,
                    rdata: k.dnskey_rdata(),
                });
            }
        }
        // Requested ZSKs
        for z in &kb.zsks {
            dnskeys.push(SkrRr {
                rtype: T_DNSKEY,
                ttl,
                rdata: z.dnskey_rdata(),
            });
        }
        ensure!(!dnskeys.is_empty(), "bundle produced empty DNSKEY set");

        let active_ksks: Vec<&DnssecKey> =
            ksks.iter().filter(|k| k.is_active(kb.inception)).collect();
        ensure!(
            !active_ksks.is_empty(),
            "no active KSK at bundle inception {}",
            kb.inception
        );

        let mut cds = Vec::new();
        let mut cdnskey = Vec::new();
        if emit_cds || emit_cdnskey {
            for k in &active_ksks {
                if emit_cds {
                    let rd = cds_rdata_from_dnskey(
                        &k.name,
                        k.key_tag,
                        k.algorithm.number(),
                        &k.dnskey_rdata(),
                        DigestType::Sha256,
                    )?;
                    cds.push(SkrRr {
                        rtype: T_CDS,
                        ttl,
                        rdata: rd,
                    });
                }
                if emit_cdnskey {
                    cdnskey.push(SkrRr {
                        rtype: T_CDNSKEY,
                        ttl,
                        rdata: k.dnskey_rdata(),
                    });
                }
            }
        }

        let inception = u32::try_from(kb.inception).context("bundle inception")?;
        let expiration = u32::try_from(kb.expiration).context("bundle expiration")?;
        let mut rrsigs = Vec::new();
        rrsigs.extend(sign_apex_rrset(
            &ksr.zone,
            T_DNSKEY,
            ttl,
            &dnskeys,
            &active_ksks,
            inception,
            expiration,
        )?);
        if !cds.is_empty() {
            rrsigs.extend(sign_apex_rrset(
                &ksr.zone,
                T_CDS,
                ttl,
                &cds,
                &active_ksks,
                inception,
                expiration,
            )?);
        }
        if !cdnskey.is_empty() {
            rrsigs.extend(sign_apex_rrset(
                &ksr.zone,
                T_CDNSKEY,
                ttl,
                &cdnskey,
                &active_ksks,
                inception,
                expiration,
            )?);
        }

        bundles.push(SkrBundle {
            inception: kb.inception,
            expiration: kb.expiration,
            dnskeys,
            cds,
            cdnskey,
            rrsigs,
        });
    }

    Ok(Skr {
        version: SKR_VERSION,
        zone: ksr.zone.clone(),
        id: skr_id.to_string(),
        ksr_id: ksr.id.clone(),
        policy: ksr.policy.clone(),
        bundles,
    })
}

fn sign_apex_rrset(
    zone: &str,
    rtype: RrType,
    ttl: u32,
    records: &[SkrRr],
    keys: &[&DnssecKey],
    inception: u32,
    expiration: u32,
) -> Result<Vec<SkrRrsig>> {
    let rdata_owned: Vec<&[u8]> = records.iter().map(|r| r.rdata.as_slice()).collect();
    let mut out = Vec::new();
    for key in keys {
        let req = RrsetSignRequest {
            owner: zone,
            rtype,
            original_ttl: ttl,
            rdata_list: &rdata_owned,
            inception,
            expiration,
        };
        let signed = sign_rrsets_with_key(key, &[req])?;
        out.push(SkrRrsig {
            ttl,
            rdata: signed
                .into_iter()
                .next()
                .expect("sign_rrsets_with_key returned one RRSIG"),
        });
    }
    Ok(out)
}

/// Verify SKR signatures against locally pinned offline (or real) KSK public keys.
pub fn verify_skr_against_keys(skr: &Skr, pinned: &[DnssecKey]) -> Result<()> {
    ensure!(!pinned.is_empty(), "no pinned KSK public keys");
    let pin_by_tag: BTreeSet<u16> = pinned.iter().map(|k| k.key_tag).collect();
    for (i, b) in skr.bundles.iter().enumerate() {
        let dnskey_rd: Vec<&[u8]> = b.dnskeys.iter().map(|r| r.rdata.as_slice()).collect();
        let cds_rd: Vec<&[u8]> = b.cds.iter().map(|r| r.rdata.as_slice()).collect();
        let cdnskey_rd: Vec<&[u8]> = b.cdnskey.iter().map(|r| r.rdata.as_slice()).collect();
        for sig in &b.rrsigs {
            let tag = rrsig_key_tag(&sig.rdata)?;
            ensure!(
                pin_by_tag.contains(&tag),
                "bundle {}: RRSIG key tag {tag} is not a locally pinned KSK",
                i + 1
            );
            let key = pinned
                .iter()
                .find(|k| k.key_tag == tag)
                .expect("tag in set");
            let covered = u16::from_be_bytes([sig.rdata[0], sig.rdata[1]]);
            let rdatas: &[&[u8]] = match covered {
                T_DNSKEY => &dnskey_rd,
                T_CDS => &cds_rd,
                T_CDNSKEY => &cdnskey_rd,
                other => bail!("bundle {}: unexpected RRSIG type {other}", i + 1),
            };
            ensure!(
                !rdatas.is_empty(),
                "bundle {}: RRSIG covers empty set",
                i + 1
            );
            let ottl = u32::from_be_bytes(
                sig.rdata[4..8]
                    .try_into()
                    .expect("RRSIG original TTL is 4 bytes"),
            );
            let meta = RrsigMeta {
                type_covered: covered,
                algorithm: rrsig_algorithm(&sig.rdata)?,
                labels: sig.rdata[3],
                original_ttl: ottl,
                expiration: rrsig_expiration(&sig.rdata)?,
                inception: rrsig_inception(&sig.rdata)?,
                key_tag: tag,
                signer_name: key.name.clone(),
            };
            let tbs = build_tbs(&meta, &skr.zone, rdatas)?;
            let (prefix_len, _) = split_rrsig(&sig.rdata)?;
            let info = DnskeyInfo {
                algorithm: key.algorithm.number(),
                key_tag: key.key_tag,
                flags: key.flags,
                public_key: key.public_key.clone(),
                approved: true,
            };
            verify_sig(&info, &tbs, &sig.rdata[prefix_len..])
                .with_context(|| format!("bundle {}: RRSIG verify failed for tag {tag}", i + 1))?;
        }
        // Every active pinned SEP that should sign DNSKEY: at least one DNSKEY RRSIG from a pin.
        let has_dnskey_sig = b.rrsigs.iter().any(|s| {
            s.rdata.len() >= 2 && u16::from_be_bytes([s.rdata[0], s.rdata[1]]) == T_DNSKEY
        });
        ensure!(has_dnskey_sig, "bundle {}: missing DNSKEY RRSIG", i + 1);
    }
    Ok(())
}

fn split_rrsig(rdata: &[u8]) -> Result<(usize, &[u8])> {
    ensure!(rdata.len() >= 18, "RRSIG too short");
    let mut i = 18;
    while i < rdata.len() {
        let len = rdata[i] as usize;
        i += 1;
        if len == 0 {
            return Ok((i, &rdata[i..]));
        }
        i += len;
    }
    bail!("truncated RRSIG signer name")
}

/// Pick the best covering bundle for `now` whose apex content matches `want`.
pub fn match_bundle<'a>(
    skr: &'a Skr,
    want: &ApexRrset,
    now: i64,
    min_remaining: i64,
) -> Result<&'a SkrBundle> {
    let mut best: Option<&SkrBundle> = None;
    for b in &skr.bundles {
        if b.inception > now || b.expiration <= now {
            continue;
        }
        if b.expiration - now < min_remaining {
            continue;
        }
        let got = ApexRrset::from_bundle(b);
        if !got.matches_content(want) {
            continue;
        }
        best = Some(match best {
            None => b,
            Some(prev) if b.inception >= prev.inception => b,
            Some(prev) => prev,
        });
    }
    best.with_context(|| {
        format!(
            "no SKR bundle covers now={now} with matching apex DNSKEY/CDS/CDNSKEY \
             (and {min_remaining}s remaining); run `ksk request` / `ksk sign` / `ksk import`"
        )
    })
}

/// Helper: build a KsrZsk from a local ZSK DnssecKey.
pub fn zsk_from_key(key: &DnssecKey) -> Result<KsrZsk> {
    ensure!(
        !key.signer.is_sep(),
        "expected ZSK, got SEP key tag {}",
        key.key_tag
    );
    Ok(KsrZsk {
        flags: key.flags,
        protocol: key.protocol,
        algorithm: key.algorithm.number(),
        public_key: key.public_key.clone(),
        key_tag: key.key_tag,
        pop: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keyfile::load_key_pair;
    use crate::crypto::keygen::generate_key;
    use crate::crypto::offline_ksk::ksr::build_ksr;
    use crate::crypto::Algorithm;
    use tempfile::tempdir;

    #[test]
    fn sign_and_verify_skr_roundtrip() {
        let dir = tempdir().unwrap();
        let ksk_base =
            generate_key("example.com.", Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        let zsk_base =
            generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        let ksk = load_key_pair(&ksk_base).unwrap();
        let zsk = load_key_pair(&zsk_base).unwrap();
        // Keygen stamps Activate=Created=wall clock; use that as ceremony now.
        let now = ksk.activate.or(ksk.created).unwrap_or(1_700_000_000);
        let ksr = build_ksr(
            "example.com.",
            "ksr-1",
            "",
            CeremonyPolicy {
                dnskey_ttl: 3600,
                slot_secs: 86400,
                validity_secs: 2 * 86400,
                algorithms: vec![],
            },
            now,
            now + 3 * 86400,
            &[zsk_from_key(&zsk).unwrap()],
        )
        .unwrap();
        let skr = sign_ksr(&ksr, std::slice::from_ref(&ksk), now, true, true, "skr-1").unwrap();
        let txt = skr.to_text().unwrap();
        let parsed = parse_skr(&txt).unwrap();
        verify_skr_against_keys(&parsed, &[ksk]).unwrap();
        assert!(parsed.bundles.len() >= 2);
    }
}
