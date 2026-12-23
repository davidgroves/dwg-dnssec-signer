//! DNSSEC validation of child RRsets for the parental agent (RFC 4034 / 4035).
//!
//! Trust starts at DS records the parent already holds (steady state) or at
//! the child's own CDS/CDNSKEY (bootstrap). No recursion: callers fetch the
//! apex DNSKEY RRset and the RRsets to check from the child's nameservers.

use super::ds::DsSpec;
use crate::rr::types::T_DNSKEY;
use crate::sign::rrsig::{build_tbs, count_labels, RrsigMeta};
use crate::verify::{check_time, parse_rrsig_rdata, verify_sig, DnskeyInfo};
use anyhow::{bail, ensure, Result};
use aws_lc_rs::digest;

/// One RRset with the RRSIGs that cover it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rrset {
    pub owner: String,
    pub rtype: u16,
    pub ttl: u32,
    pub rdatas: Vec<Vec<u8>>,
    pub sigs: Vec<Vec<u8>>,
}

impl Rrset {
    pub fn new(owner: &str, rtype: u16) -> Self {
        Self {
            owner: normalize(owner),
            rtype,
            ..Default::default()
        }
    }

    pub fn push(&mut self, ttl: u32, rdata: Vec<u8>) {
        if self.rdatas.is_empty() || ttl < self.ttl {
            self.ttl = ttl;
        }
        if !self.rdatas.contains(&rdata) {
            self.rdatas.push(rdata);
        }
    }

    pub fn push_sig(&mut self, rdata: Vec<u8>) {
        if !self.sigs.contains(&rdata) {
            self.sigs.push(rdata);
        }
    }

    /// RDATA in canonical (sorted, de-duplicated) order.
    pub fn canonical(&self) -> Vec<Vec<u8>> {
        let mut v = self.rdatas.clone();
        v.sort();
        v.dedup();
        v
    }

    pub fn is_empty(&self) -> bool {
        self.rdatas.is_empty()
    }
}

/// A DNSKEY from the apex RRset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneKey {
    pub rdata: Vec<u8>,
    pub flags: u16,
    pub algorithm: u8,
    pub key_tag: u16,
}

impl ZoneKey {
    pub fn from_rdata(rdata: &[u8]) -> Option<Self> {
        let info = DnskeyInfo::from_rdata(rdata)?;
        Some(Self {
            rdata: rdata.to_vec(),
            flags: info.flags,
            algorithm: info.algorithm,
            key_tag: info.key_tag,
        })
    }

    fn info(&self) -> DnskeyInfo {
        DnskeyInfo::from_rdata(&self.rdata).expect("parsed once")
    }

    /// ZONE bit set and REVOKE clear.
    pub fn is_zone_key(&self) -> bool {
        self.flags & 0x0100 != 0 && self.flags & 0x0080 == 0
    }
}

/// Seconds since the epoch as an RFC 4034 §3.1.5 serial-arithmetic value.
pub fn now_u32() -> u32 {
    time::OffsetDateTime::now_utc().unix_timestamp() as u32
}

/// Keys (by index into `keys`) that produced a valid RRSIG over `rrset`.
///
/// Every RRSIG must name `zone` as signer, match the owner label count, and
/// be inside its validity window. Errors only when no RRSIG validates.
pub fn verify_rrset(rrset: &Rrset, zone: &str, keys: &[ZoneKey], now: u32) -> Result<Vec<usize>> {
    ensure!(
        !rrset.is_empty(),
        "{}/{}: empty RRset",
        rrset.owner,
        rrset.rtype
    );
    let zone = normalize(zone);
    let rdatas: Vec<&[u8]> = rrset.rdatas.iter().map(Vec::as_slice).collect();
    let mut signers = Vec::new();
    let mut last = format!("{}/{}: no RRSIG", rrset.owner, rrset.rtype);
    for raw in &rrset.sigs {
        let sig = match parse_rrsig_rdata(raw) {
            Ok(s) => s,
            Err(e) => {
                last = format!("{}/{}: {e:#}", rrset.owner, rrset.rtype);
                continue;
            }
        };
        if sig.type_covered != rrset.rtype {
            continue;
        }
        if normalize(&sig.signer_name) != zone {
            last = format!(
                "{}/{}: RRSIG signer {} is not {zone}",
                rrset.owner, rrset.rtype, sig.signer_name
            );
            continue;
        }
        if sig.labels != count_labels(&rrset.owner) {
            last = format!("{}/{}: RRSIG labels mismatch", rrset.owner, rrset.rtype);
            continue;
        }
        if let Err(e) = check_time(now, sig.inception, sig.expiration) {
            last = format!("{}/{}: {e}", rrset.owner, rrset.rtype);
            continue;
        }
        let meta = RrsigMeta {
            type_covered: sig.type_covered,
            algorithm: sig.algorithm,
            labels: sig.labels,
            original_ttl: sig.original_ttl,
            expiration: sig.expiration,
            inception: sig.inception,
            key_tag: sig.key_tag,
            signer_name: sig.signer_name.clone(),
        };
        let tbs = build_tbs(&meta, &rrset.owner, &rdatas)?;
        let mut matched = false;
        for (i, k) in keys.iter().enumerate() {
            if !k.is_zone_key() || k.algorithm != sig.algorithm || k.key_tag != sig.key_tag {
                continue;
            }
            if verify_sig(&k.info(), &tbs, &sig.signature).is_ok() {
                matched = true;
                if !signers.contains(&i) {
                    signers.push(i);
                }
            }
        }
        if !matched {
            last = format!(
                "{}/{}: bad RRSIG (alg {} tag {})",
                rrset.owner, rrset.rtype, sig.algorithm, sig.key_tag
            );
        }
    }
    if signers.is_empty() {
        bail!("{last}");
    }
    Ok(signers)
}

/// DS digest for `owner` + DNSKEY RDATA. Digest type 1 is computed only so
/// existing parent DS can be matched; policy decides what may be published.
pub fn ds_digest(owner: &str, dnskey_rdata: &[u8], digest_type: u8) -> Option<Vec<u8>> {
    let alg = match digest_type {
        1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        2 => &digest::SHA256,
        4 => &digest::SHA384,
        _ => return None,
    };
    let owner_wire = crate::name::wire::to_wire_name(&normalize(owner)).ok()?;
    let mut ctx = digest::Context::new(alg);
    ctx.update(&owner_wire);
    ctx.update(dnskey_rdata);
    Some(ctx.finish().as_ref().to_vec())
}

/// Build a DS for `key` with `digest_type` (2 or 4).
pub fn ds_for_key(owner: &str, key: &ZoneKey, digest_type: u8) -> Result<DsSpec> {
    let Some(digest) = ds_digest(owner, &key.rdata, digest_type) else {
        bail!("unsupported DS digest type {digest_type}");
    };
    Ok(DsSpec {
        key_tag: key.key_tag,
        algorithm: key.algorithm,
        digest_type,
        digest,
    })
}

/// True when `ds` is the digest of `key` at `owner`.
pub fn ds_matches_key(ds: &DsSpec, owner: &str, key: &ZoneKey) -> bool {
    ds.key_tag == key.key_tag
        && ds.algorithm == key.algorithm
        && ds_digest(owner, &key.rdata, ds.digest_type).is_some_and(|d| d == ds.digest)
}

/// Apex DNSKEY RRset validated from a set of DS trust anchors.
#[derive(Clone, Debug)]
pub struct ValidatedKeys {
    pub keys: Vec<ZoneKey>,
    /// Indices of keys that match an anchor DS **and** sign the DNSKEY RRset.
    pub trusted: Vec<usize>,
    /// Indices of every key with a valid RRSIG over the DNSKEY RRset.
    pub dnskey_signers: Vec<usize>,
}

impl ValidatedKeys {
    /// Zone keys trusted for ordinary RRsets (any key in a validated DNSKEY set).
    pub fn zone_keys(&self) -> Vec<ZoneKey> {
        self.keys
            .iter()
            .filter(|k| k.is_zone_key())
            .cloned()
            .collect()
    }

    /// Only the anchor-matched keys that sign the DNSKEY RRset.
    pub fn trusted_keys(&self) -> Vec<ZoneKey> {
        self.trusted.iter().map(|&i| self.keys[i].clone()).collect()
    }

    /// RFC 7344 §4.1: `rrset` must carry a valid RRSIG from a key that is
    /// both in the DNSKEY RRset and represented by an anchor DS.
    pub fn verify_by_trusted(&self, rrset: &Rrset, zone: &str, now: u32) -> Result<()> {
        verify_rrset(rrset, zone, &self.trusted_keys(), now).map(|_| ())
    }

    /// Any validated zone key may sign ordinary RRsets (NS, glue, CSYNC).
    pub fn verify_by_zone(&self, rrset: &Rrset, zone: &str, now: u32) -> Result<()> {
        verify_rrset(rrset, zone, &self.zone_keys(), now).map(|_| ())
    }
}

/// Validate the apex DNSKEY RRset: some key matching an `anchors` DS must
/// validly sign it.
pub fn validate_dnskeys(
    zone: &str,
    dnskey: &Rrset,
    anchors: &[DsSpec],
    now: u32,
) -> Result<ValidatedKeys> {
    let zone = normalize(zone);
    ensure!(
        dnskey.rtype == T_DNSKEY && normalize(&dnskey.owner) == zone,
        "not the apex DNSKEY RRset"
    );
    ensure!(!dnskey.is_empty(), "{zone}: no DNSKEY RRset");
    let keys: Vec<ZoneKey> = dnskey
        .rdatas
        .iter()
        .filter_map(|rd| ZoneKey::from_rdata(rd))
        .collect();
    ensure!(
        !keys.is_empty(),
        "{zone}: DNSKEY RRset has no parsable keys"
    );
    let dnskey_signers = verify_rrset(dnskey, &zone, &keys, now)?;
    let trusted: Vec<usize> = dnskey_signers
        .iter()
        .copied()
        .filter(|&i| anchors.iter().any(|ds| ds_matches_key(ds, &zone, &keys[i])))
        .collect();
    if trusted.is_empty() {
        bail!("{zone}: no DNSKEY matching a trusted DS signs the DNSKEY RRset");
    }
    Ok(ValidatedKeys {
        keys,
        trusted,
        dnskey_signers,
    })
}

fn normalize(name: &str) -> String {
    let mut n = name.trim().to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

#[cfg(test)]
pub(crate) mod testkit {
    //! Sign small apex RRsets in-process for validator / policy tests.

    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keyfile::DnssecKey;

    pub struct TestZone {
        pub zone: String,
        pub ksk: DnssecKey,
        pub zsk: DnssecKey,
    }

    pub fn key_in(dir: &std::path::Path, zone: &str, ksk: bool) -> DnssecKey {
        let base =
            crate::crypto::keygen::generate_key(zone, Algorithm::Ecdsap256sha256, ksk, 0, dir)
                .unwrap();
        crate::crypto::keyfile::load_key_pair(&base).unwrap()
    }

    impl TestZone {
        pub fn new(zone: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let z = Self {
                zone: normalize(zone),
                ksk: key_in(dir.path(), zone, true),
                zsk: key_in(dir.path(), zone, false),
            };
            drop(dir);
            z
        }

        /// Another SEP key for the same zone (KSK roll successor).
        pub fn new_ksk(&self) -> DnssecKey {
            let dir = tempfile::tempdir().unwrap();
            loop {
                let k = key_in(dir.path(), &self.zone, true);
                if k.key_tag != self.ksk.key_tag && k.key_tag != self.zsk.key_tag {
                    return k;
                }
            }
        }

        pub fn zone_key(k: &DnssecKey) -> ZoneKey {
            ZoneKey::from_rdata(&k.dnskey_rdata()).unwrap()
        }

        pub fn ds(&self, k: &DnssecKey) -> DsSpec {
            ds_for_key(&self.zone, &Self::zone_key(k), 2).unwrap()
        }

        /// Sign `rrset` with `key`, valid from one hour ago for one day.
        pub fn sign(&self, rrset: &mut Rrset, key: &DnssecKey) {
            let now = now_u32();
            self.sign_window(rrset, key, now - 3600, now + 86_400);
        }

        pub fn sign_window(&self, rrset: &mut Rrset, key: &DnssecKey, inc: u32, exp: u32) {
            let meta = RrsigMeta {
                type_covered: rrset.rtype,
                algorithm: key.algorithm.number(),
                labels: count_labels(&rrset.owner),
                original_ttl: rrset.ttl,
                expiration: exp,
                inception: inc,
                key_tag: key.key_tag,
                signer_name: self.zone.clone(),
            };
            let rds: Vec<&[u8]> = rrset.rdatas.iter().map(Vec::as_slice).collect();
            let tbs = build_tbs(&meta, &rrset.owner, &rds).unwrap();
            let sig = key.signer.sign(&tbs).unwrap();
            let mut rd = crate::sign::rrsig::encode_rrsig_prefix(&meta).unwrap();
            rd.extend_from_slice(&sig);
            rrset.push_sig(rd);
        }

        /// Apex DNSKEY RRset (KSK + ZSK) signed by the KSK.
        pub fn dnskey_rrset(&self) -> Rrset {
            let mut r = Rrset::new(&self.zone, T_DNSKEY);
            r.push(3600, self.ksk.dnskey_rdata());
            r.push(3600, self.zsk.dnskey_rdata());
            self.sign(&mut r, &self.ksk);
            r
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::TestZone;
    use super::*;
    use crate::rr::types::{T_CDS, T_NS};

    #[test]
    fn dnskey_validates_from_parent_ds() {
        let z = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let v = validate_dnskeys(&z.zone, &dnskey, &[z.ds(&z.ksk)], now_u32()).unwrap();
        assert_eq!(v.trusted.len(), 1);
        assert_eq!(v.keys[v.trusted[0]].key_tag, z.ksk.key_tag);
    }

    #[test]
    fn dnskey_rejects_unknown_anchor() {
        let z = TestZone::new("child.test.");
        let other = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let err = validate_dnskeys(&z.zone, &dnskey, &[other.ds(&other.ksk)], now_u32())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no DNSKEY matching"), "{err}");
    }

    #[test]
    fn expired_and_unsigned_rrsets_fail() {
        let z = TestZone::new("child.test.");
        let keys = vec![TestZone::zone_key(&z.zsk)];
        let mut ns = Rrset::new(&z.zone, T_NS);
        ns.push(
            3600,
            crate::name::wire::to_wire_name("ns1.child.test.").unwrap(),
        );
        assert!(verify_rrset(&ns, &z.zone, &keys, now_u32()).is_err());
        let now = now_u32();
        z.sign_window(&mut ns, &z.zsk, now - 7200, now - 3600);
        let err = verify_rrset(&ns, &z.zone, &keys, now)
            .unwrap_err()
            .to_string();
        assert!(err.contains("expired"), "{err}");
        z.sign(&mut ns, &z.zsk);
        assert_eq!(verify_rrset(&ns, &z.zone, &keys, now).unwrap(), vec![0]);
    }

    #[test]
    fn wrong_key_fails_and_trusted_scope_enforced() {
        let z = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let v = validate_dnskeys(&z.zone, &dnskey, &[z.ds(&z.ksk)], now_u32()).unwrap();
        let mut cds = Rrset::new(&z.zone, T_CDS);
        cds.push(3600, z.ds(&z.ksk).rdata());
        // ZSK-signed CDS validates as zone data but not under RFC 7344 §4.1.
        z.sign(&mut cds, &z.zsk);
        assert!(v.verify_by_zone(&cds, &z.zone, now_u32()).is_ok());
        assert!(v.verify_by_trusted(&cds, &z.zone, now_u32()).is_err());
        z.sign(&mut cds, &z.ksk);
        assert!(v.verify_by_trusted(&cds, &z.zone, now_u32()).is_ok());
        // Tampered RDATA breaks every signature.
        cds.rdatas[0][5] ^= 0xff;
        assert!(v.verify_by_zone(&cds, &z.zone, now_u32()).is_err());
    }

    #[test]
    fn ds_digest_types() {
        let z = TestZone::new("child.test.");
        let k = TestZone::zone_key(&z.ksk);
        for t in [1u8, 2, 4] {
            let d = ds_digest(&z.zone, &k.rdata, t).unwrap();
            let ds = DsSpec {
                key_tag: k.key_tag,
                algorithm: k.algorithm,
                digest_type: t,
                digest: d,
            };
            assert!(ds_matches_key(&ds, &z.zone, &k));
        }
        assert!(ds_digest(&z.zone, &k.rdata, 3).is_none());
    }
}
