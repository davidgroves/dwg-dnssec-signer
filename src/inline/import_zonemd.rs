//! Verify an upstream ZONEMD on inbound XFR before DNSSEC/ZONEMD is stripped.
//!
//! RFC 8976 hashes the transferred zone, including DNSSEC RRs, excluding apex
//! ZONEMD and RRSIGs that cover ZONEMD. Verification runs only when a ZONEMD
//! record is present. A mismatch, malformed record, or serial disagreement
//! rejects the transfer unless the operator set `--ignore-bad-import-zonemd`.

use crate::cli::ZonemdHash;
use crate::inline::view::WireRr;
use crate::inline::xfr_spool::{for_each_spool_rr, AxfrSpool};
use crate::name::{encode_sort_key, to_wire_name, SortKey};
use crate::output::merkle3::{feed_owner_rrsets_to_digests, Merkle3Acc, SCHEME_MERKLE3};
use crate::output::ZonemdHasher;
use crate::rr::types::{self, RrType};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeSet;

const TYPE_OPT: RrType = 41;

/// True when any RR in `rrs` is ZONEMD.
pub fn rrs_have_zonemd(rrs: &[WireRr]) -> bool {
    rrs.iter().any(|r| r.rtype == types::T_ZONEMD)
}

/// True when the spool contains at least one ZONEMD RR.
pub fn spool_has_zonemd(spool: &AxfrSpool) -> Result<bool> {
    let mut found = false;
    for_each_spool_rr(spool.path(), |rr| {
        if rr.rtype == types::T_ZONEMD {
            found = true;
        }
        Ok(())
    })?;
    Ok(found)
}

/// Verify ZONEMD on an in-memory AXFR image. No-op when ZONEMD is absent or
/// `ignore_bad` is set.
pub fn verify_import_rrs(apex: &str, rrs: &[WireRr], ignore_bad: bool) -> Result<()> {
    if ignore_bad || !rrs_have_zonemd(rrs) {
        return Ok(());
    }
    verify_present(apex, rrs)
}

/// Verify ZONEMD on a spooled AXFR. No-op when ZONEMD is absent or `ignore_bad`.
pub fn verify_import_spool(apex: &str, spool: &AxfrSpool, ignore_bad: bool) -> Result<()> {
    if ignore_bad {
        return Ok(());
    }
    if !spool_has_zonemd(spool)? {
        return Ok(());
    }
    let mut rrs = Vec::new();
    for_each_spool_rr(spool.path(), |rr| {
        rrs.push(rr);
        Ok(())
    })?;
    verify_present(apex, &rrs)
}

fn verify_present(apex: &str, rrs: &[WireRr]) -> Result<()> {
    let apex = apex.trim().to_ascii_lowercase();
    let image = hash_image(apex.as_str(), rrs)?;
    let soa_serial = image
        .soa_serial
        .context("inbound XFR with ZONEMD is missing SOA")?;
    ensure!(
        !image.zonemd.is_empty(),
        "inbound XFR ZONEMD is not at the zone apex"
    );

    let mut seen_schemes = BTreeSet::new();
    for z in &image.zonemd {
        if z.rdata.len() < 6 {
            bail!("malformed inbound ZONEMD");
        }
        let serial =
            u32::from_be_bytes(z.rdata[0..4].try_into().expect("ZONEMD serial is 4 bytes"));
        let scheme = z.rdata[4];
        let alg = z.rdata[5];
        let digest = z.rdata[6..].to_vec();
        if serial != soa_serial {
            bail!("inbound ZONEMD serial {serial} does not match SOA serial {soa_serial}");
        }
        if !seen_schemes.insert(scheme) {
            bail!("duplicate inbound ZONEMD scheme {scheme}");
        }
        let hash = match alg {
            1 => ZonemdHash::Sha384,
            2 => ZonemdHash::Sha512,
            _ => continue, // unsupported algorithm: ignorable per RFC 8976
        };
        let expect_len = match hash {
            ZonemdHash::Sha384 => 48,
            ZonemdHash::Sha512 => 64,
        };
        if digest.len() != expect_len {
            bail!(
                "malformed inbound ZONEMD digest length {} for algorithm {alg}",
                digest.len()
            );
        }
        let computed = match scheme {
            1 => simple_digest(apex.as_str(), hash, &image.records)?,
            SCHEME_MERKLE3 => merkle3_digest(apex.as_str(), hash, &image.records)?,
            _ => continue, // unsupported scheme: ignorable per RFC 8976
        };
        if computed != digest {
            bail!(
                "inbound ZONEMD digest mismatch (scheme {scheme} alg {alg}): zone has {}, computed {}",
                hex::encode(&digest),
                hex::encode(&computed)
            );
        }
    }
    Ok(())
}

struct HashImage {
    soa_serial: Option<u32>,
    zonemd: Vec<WireRr>,
    records: Vec<CanonRr>,
}

struct CanonRr {
    owner: String,
    key: SortKey,
    rtype: RrType,
    ttl: u32,
    rdata: Vec<u8>,
}

fn hash_image(apex: &str, rrs: &[WireRr]) -> Result<HashImage> {
    let mut soa_serial = None;
    let mut saw_soa = false;
    let mut zonemd = Vec::new();
    let mut records = Vec::new();
    for rr in rrs {
        if rr.rtype == TYPE_OPT {
            continue;
        }
        if rr.rtype == types::T_SOA {
            if saw_soa {
                // AXFR bookend SOA.
                continue;
            }
            saw_soa = true;
            soa_serial = Some(crate::inline::client::soa_serial_from_rdata(&rr.rdata)?);
        }
        let owner = rr.owner.trim().to_ascii_lowercase();
        if rr.rtype == types::T_ZONEMD && owner.eq_ignore_ascii_case(apex) {
            zonemd.push(rr.clone());
        }
        let rdata = canonical_rdata(rr.rtype, &rr.rdata)?;
        let key = encode_sort_key(&owner, apex)
            .with_context(|| format!("inbound name {owner} outside apex {apex}"))?;
        records.push(CanonRr {
            owner,
            key,
            rtype: rr.rtype,
            ttl: rr.ttl,
            rdata,
        });
    }
    records.sort_unstable_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then_with(|| a.rtype.cmp(&b.rtype))
            .then_with(|| a.rdata.cmp(&b.rdata))
    });
    Ok(HashImage {
        soa_serial,
        zonemd,
        records,
    })
}

fn simple_digest(apex: &str, hash: ZonemdHash, records: &[CanonRr]) -> Result<Vec<u8>> {
    let mut hasher = ZonemdHasher::new(hash, apex);
    for rr in records {
        hasher.feed_rr(&rr.owner, rr.ttl, rr.rtype, &rr.rdata)?;
    }
    Ok(hasher.finish().3)
}

fn merkle3_digest(apex: &str, hash: ZonemdHash, records: &[CanonRr]) -> Result<Vec<u8>> {
    let mut acc = Merkle3Acc::new(hash);
    let mut i = 0;
    while i < records.len() {
        let owner = records[i].owner.as_str();
        let mut j = i + 1;
        while j < records.len() && records[j].owner == owner {
            j += 1;
        }
        let mut group: Vec<(u16, u32, Vec<u8>)> = records[i..j]
            .iter()
            .map(|r| (r.rtype, r.ttl, r.rdata.clone()))
            .collect();
        feed_owner_rrsets_to_digests(hash, apex, owner, &mut group, &mut |d| acc.insert(&d))?;
        i = j;
    }
    acc.root()
}

/// RFC 4034 canonical RDATA for types whose names may still be mixed-case
/// after transfer parse (RRSIG signer, NAPTR replacement).
fn canonical_rdata(rtype: RrType, rdata: &[u8]) -> Result<Vec<u8>> {
    match rtype {
        types::T_RRSIG => downcase_rrsig_signer(rdata),
        types::T_NAPTR => downcase_naptr_replacement(rdata),
        types::T_SVCB | types::T_HTTPS => crate::rr::svcb::downcase_target(rdata),
        _ => Ok(rdata.to_vec()),
    }
}

fn downcase_rrsig_signer(rdata: &[u8]) -> Result<Vec<u8>> {
    ensure!(rdata.len() >= 18, "short RRSIG");
    let (name, consumed) = crate::name::wire::from_wire_name(&rdata[18..])?;
    let mut out = rdata[..18].to_vec();
    out.extend(to_wire_name(&name)?);
    out.extend_from_slice(&rdata[18 + consumed..]);
    Ok(out)
}

fn downcase_naptr_replacement(rdata: &[u8]) -> Result<Vec<u8>> {
    ensure!(rdata.len() >= 7, "short NAPTR");
    let mut i = 4; // order + preference
    for _ in 0..3 {
        ensure!(i < rdata.len(), "truncated NAPTR character-string");
        let n = rdata[i] as usize;
        i += 1;
        ensure!(i + n <= rdata.len(), "truncated NAPTR character-string");
        i += n;
    }
    let (name, consumed) = crate::name::wire::from_wire_name(&rdata[i..])?;
    ensure!(
        i + consumed == rdata.len(),
        "NAPTR replacement is not the final field"
    );
    let mut out = rdata[..i].to_vec();
    out.extend(to_wire_name(&name)?);
    Ok(out)
}

/// Build ZONEMD rdata for tests and fixtures.
#[cfg(test)]
pub fn zonemd_rdata(serial: u32, scheme: u8, alg: u8, digest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + digest.len());
    out.extend_from_slice(&serial.to_be_bytes());
    out.push(scheme);
    out.push(alg);
    out.extend_from_slice(digest);
    out
}

/// Compute the SIMPLE digest of `rrs` the same way import verification does.
#[cfg(test)]
pub fn simple_digest_for_test(apex: &str, hash: ZonemdHash, rrs: &[WireRr]) -> Result<Vec<u8>> {
    let image = hash_image(&apex.trim().to_ascii_lowercase(), rrs)?;
    simple_digest(apex, hash, &image.records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::xfr_spool::AxfrSpoolWriter;
    use crate::name::wire::to_wire_name;

    fn soa(serial: u32) -> WireRr {
        let mut rdata = to_wire_name("ns.example.com.").unwrap();
        rdata.extend(to_wire_name("a.example.com.").unwrap());
        rdata.extend_from_slice(&serial.to_be_bytes());
        rdata.extend_from_slice(&7200u32.to_be_bytes());
        rdata.extend_from_slice(&3600u32.to_be_bytes());
        rdata.extend_from_slice(&1_209_600u32.to_be_bytes());
        rdata.extend_from_slice(&3600u32.to_be_bytes());
        WireRr {
            owner: "example.com.".into(),
            rtype: types::T_SOA,
            ttl: 3600,
            rdata,
        }
    }

    fn unsigned_zone(serial: u32) -> Vec<WireRr> {
        vec![
            soa(serial),
            WireRr {
                owner: "example.com.".into(),
                rtype: types::T_NS,
                ttl: 3600,
                rdata: to_wire_name("ns.example.com.").unwrap(),
            },
            WireRr {
                owner: "www.example.com.".into(),
                rtype: types::T_A,
                ttl: 300,
                rdata: vec![192, 0, 2, 80],
            },
            soa(serial),
        ]
    }

    fn with_good_zonemd(serial: u32) -> Vec<WireRr> {
        let mut rrs = unsigned_zone(serial);
        let digest = simple_digest_for_test("example.com.", ZonemdHash::Sha384, &rrs).unwrap();
        rrs.insert(
            rrs.len() - 1,
            WireRr {
                owner: "example.com.".into(),
                rtype: types::T_ZONEMD,
                ttl: 3600,
                rdata: zonemd_rdata(serial, 1, 1, &digest),
            },
        );
        rrs
    }

    #[test]
    fn absent_zonemd_is_accepted() {
        verify_import_rrs("example.com.", &unsigned_zone(1), false).unwrap();
    }

    #[test]
    fn matching_zonemd_is_accepted() {
        verify_import_rrs("example.com.", &with_good_zonemd(7), false).unwrap();
    }

    #[test]
    fn bad_digest_is_rejected() {
        let mut rrs = with_good_zonemd(7);
        let z = rrs.iter_mut().find(|r| r.rtype == types::T_ZONEMD).unwrap();
        z.rdata[6] ^= 0xff;
        let err = verify_import_rrs("example.com.", &rrs, false).unwrap_err();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
    }

    #[test]
    fn ignore_flag_accepts_bad_digest() {
        let mut rrs = with_good_zonemd(7);
        let z = rrs.iter_mut().find(|r| r.rtype == types::T_ZONEMD).unwrap();
        z.rdata[6] ^= 0xff;
        verify_import_rrs("example.com.", &rrs, true).unwrap();
    }

    #[test]
    fn serial_mismatch_is_rejected() {
        let mut rrs = with_good_zonemd(7);
        let z = rrs.iter_mut().find(|r| r.rtype == types::T_ZONEMD).unwrap();
        z.rdata[3] = 9;
        let err = verify_import_rrs("example.com.", &rrs, false).unwrap_err();
        assert!(format!("{err:#}").contains("does not match SOA"), "{err:#}");
    }

    #[test]
    fn spool_roundtrip_verifies() {
        let rrs = with_good_zonemd(3);
        let dir = tempfile::TempDir::new().unwrap();
        let mut w = AxfrSpoolWriter::create(Some(dir.path())).unwrap();
        for rr in &rrs {
            w.push(rr).unwrap();
        }
        let spool = w.finish().unwrap();
        verify_import_spool("example.com.", &spool, false).unwrap();
    }

    #[test]
    fn apex_rrsig_covering_zonemd_is_excluded() {
        let mut rrs = unsigned_zone(1);
        let digest = simple_digest_for_test("example.com.", ZonemdHash::Sha384, &rrs).unwrap();
        let mut sig = Vec::new();
        sig.extend_from_slice(&types::T_ZONEMD.to_be_bytes());
        sig.extend_from_slice(&[0u8; 16]);
        sig.extend(to_wire_name("example.com.").unwrap());
        sig.extend_from_slice(&[0u8; 8]);
        rrs.insert(
            1,
            WireRr {
                owner: "example.com.".into(),
                rtype: types::T_RRSIG,
                ttl: 3600,
                rdata: sig,
            },
        );
        rrs.insert(
            rrs.len() - 1,
            WireRr {
                owner: "example.com.".into(),
                rtype: types::T_ZONEMD,
                ttl: 3600,
                rdata: zonemd_rdata(1, 1, 1, &digest),
            },
        );
        verify_import_rrs("example.com.", &rrs, false).unwrap();
    }
}
