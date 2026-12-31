//! Structural and cryptographic checks over canonically ordered owner blocks.
//!
//! This is deliberately independent of the signer's scan/denial code: zone
//! cuts, glue, empty non-terminals and expected NSEC/NSEC3 bitmaps are
//! re-derived here from the RFCs (4034/4035/5155/8976), so a bug shared with
//! the signer cannot hide.
//!
//! Memory: owner blocks stream through in batches. NSEC stays O(1) (one
//! pending link). NSEC3 compares bucketed, spillable hash sets
//! (expected-from-zone vs actual-in-zone) plus the successor links.

use super::sigs::{approve_keys, parse_rrsig_rdata, verify_sig, wire_name_to_string, DnskeyInfo};
use super::store::{BucketStore, Hash, Kind, Rec};
use super::text::{base32hex_decode, Census};
use super::VerifyPolicy;
use crate::cli::ZonemdHash;
use crate::denial::nsec3::base32hex_encode;
use crate::mem::{MemoryBudget, Reservation};
use crate::name::{encode_sort_key, labels_of, to_wire_name, SortKey};
use crate::output::merkle3::{exclude_apex_rr, hash_rrset_owned, Merkle3Acc, SCHEME_MERKLE3};
use crate::output::ZonemdHasher;
use crate::rr::types::{self, rr_type_to_str, RrType};
use crate::rr::{OwnerBlock, TypeBitmap};
use crate::sign::rrsig::{build_tbs, RrsigMeta};
use crate::simd::sha1::sha1_nsec3_batch;
use crate::sort::MergedBlockIter;
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use std::path::Path;

fn max_shown() -> u64 {
    crate::tune::verify_max_errors()
}
const BATCH_BLOCKS: usize = 4096;
const BATCH_BYTES: usize = 16 << 20;

/// Error sink: prints the first `verify_max_errors` problems, counts the rest.
pub struct Report {
    pub count: u64,
    pub warnings: u64,
    shown: u64,
    prefix: &'static str,
}

impl Default for Report {
    fn default() -> Self {
        Self::with_prefix("verify")
    }
}

impl Report {
    pub fn with_prefix(prefix: &'static str) -> Self {
        Self {
            count: 0,
            warnings: 0,
            shown: 0,
            prefix,
        }
    }

    pub fn error(&mut self, msg: impl std::fmt::Display) {
        self.count += 1;
        if self.shown < max_shown() {
            eprintln!("{}: {msg}", self.prefix);
            self.shown += 1;
        } else if self.shown == max_shown() {
            eprintln!(
                "{}: (further problems suppressed; see the count at the end)",
                self.prefix
            );
            self.shown += 1;
        }
    }

    pub fn warn(&mut self, msg: impl std::fmt::Display) {
        self.warnings += 1;
        eprintln!("{}: warning: {msg}", self.prefix);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// No NSEC/NSEC3 at all.
    None,
    Nsec,
    Nsec3,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    Apex,
    /// Authoritative name (including a DNAME owner and wildcard owners).
    Auth,
    /// NS + DS at a non-apex name.
    SecureDeleg,
    /// NS without DS at a non-apex name.
    InsecureDeleg,
    /// Strictly below a zone cut (glue, nested delegations, DNAME-occluded).
    Below,
    /// `<hash>.<apex>` node carrying an NSEC3 record.
    DenialOwner,
}

impl Class {
    fn is_delegation(self) -> bool {
        matches!(self, Class::SecureDeleg | Class::InsecureDeleg)
    }
}

#[derive(Default)]
struct SigInfo {
    verified: Vec<(RrType, u8)>,
    authenticated_dnskey: bool,
    /// Types any RRSIG claims to cover (valid or not).
    covered: Vec<RrType>,
    errors: Vec<String>,
    ok: u64,
    expiries: Vec<SigExpiry>,
}

/// One currently valid RRSIG, used for remaining-lifetime stats.
#[derive(Clone, Debug)]
pub struct SigExpiry {
    pub owner: String,
    pub type_covered: RrType,
    pub key_tag: u16,
    pub expiration: u32,
    pub remaining: u32,
    pub lifetime: u32,
}

/// Running remaining-lifetime census. O(1) memory.
#[derive(Clone, Debug, Default)]
pub struct ExpiryStats {
    pub count: u64,
    pub soonest_expiration: Option<u32>,
    pub soonest_remaining: Option<u32>,
    pub soonest_owner: Option<String>,
    pub soonest_type: Option<RrType>,
    pub soonest_key_tag: Option<u16>,
    pub lifetime_min: Option<u32>,
    pub lifetime_max: Option<u32>,
    pub hist_lt_1d: u64,
    pub hist_1_7d: u64,
    pub hist_7_14d: u64,
    pub hist_14_30d: u64,
    pub hist_30_90d: u64,
    pub hist_ge_90d: u64,
}

impl ExpiryStats {
    pub fn observe(&mut self, sample: &SigExpiry) {
        self.count += 1;
        match self.lifetime_min {
            Some(v) => self.lifetime_min = Some(v.min(sample.lifetime)),
            None => self.lifetime_min = Some(sample.lifetime),
        }
        match self.lifetime_max {
            Some(v) => self.lifetime_max = Some(v.max(sample.lifetime)),
            None => self.lifetime_max = Some(sample.lifetime),
        }
        let sooner = self
            .soonest_remaining
            .map(|r| sample.remaining < r)
            .unwrap_or(true);
        if sooner {
            self.soonest_remaining = Some(sample.remaining);
            self.soonest_expiration = Some(sample.expiration);
            self.soonest_owner = Some(sample.owner.clone());
            self.soonest_type = Some(sample.type_covered);
            self.soonest_key_tag = Some(sample.key_tag);
        }
        const DAY: u32 = 86400;
        match sample.remaining {
            r if r < DAY => self.hist_lt_1d += 1,
            r if r < 7 * DAY => self.hist_1_7d += 1,
            r if r < 14 * DAY => self.hist_7_14d += 1,
            r if r < 30 * DAY => self.hist_14_30d += 1,
            r if r < 90 * DAY => self.hist_30_90d += 1,
            _ => self.hist_ge_90d += 1,
        }
    }
}

enum ZonemdCheck {
    Simple {
        hasher: ZonemdHasher,
        expected: Vec<u8>,
        label: String,
    },
    Merkle3 {
        acc: Merkle3Acc,
        apex: String,
        hash: ZonemdHash,
        expected: Vec<u8>,
        label: String,
    },
}

struct Nsec3Ctx {
    iterations: u16,
    salt: Vec<u8>,
    store: BucketStore,
    q_wires: Vec<Vec<u8>>,
    queued: Vec<(usize, Kind, TypeBitmap)>,
    queue_bytes: usize,
    // At most one entry per label depth. Some(hash) means an ENT.
    ancestors: Vec<Option<[u8; 20]>>,
    _queue_memory: Reservation,
}

#[derive(Clone, Debug, Default)]
pub struct CheckStats {
    pub blocks: u64,
    pub members: u64,
    pub rrsigs_ok: u64,
    pub dnskeys: u64,
    pub nsec3_actual: u64,
    pub zonemd_checked: u64,
    pub zonemd_ok: bool,
    pub expiry: ExpiryStats,
}

pub struct Checker<'a> {
    policy: VerifyPolicy<'a>,
    budget: MemoryBudget,
    workers: usize,
    batch_bytes: usize,
    _batch_memory: Reservation,
    apex_memory: Option<Reservation>,
    algorithms: Vec<u8>,
    /// When true, any one algorithm in `algorithms` satisfies coverage
    /// (multi-alg-rules selective); when false, every listed algorithm must cover.
    coverage_any_of: bool,
    zone: String,
    apex_key: SortKey,
    apex_labels: usize,
    pub report: Report,
    pub stats: CheckStats,
    mode: Mode,
    opt_out: bool,
    keys: Vec<DnskeyInfo>,
    n3: Option<Nsec3Ctx>,
    cut: Option<SortKey>,
    /// True when `cut` is an authoritative DNAME rather than an NS/DELEG cut.
    cut_dname: bool,
    prev_member: Option<SortKey>,
    /// NSEC mode: (owner, its NSEC `next`) awaiting the following member.
    nsec_pending: Option<(String, String)>,
    zonemd: Vec<ZonemdCheck>,
    /// `min(SOA TTL, SOA MINIMUM)`: the RFC 9077 TTL for NSEC/NSEC3.
    soa_limit: Option<u32>,
    ttl_mismatch: u64,
    ttl_first: Option<String>,
    tmp_dir: std::path::PathBuf,
    store_mem: usize,
    saw_deleg: bool,
    saw_adt: bool,
    pending: Vec<OwnerBlock>,
    pending_bytes: usize,
}

fn present_types(b: &OwnerBlock) -> Vec<RrType> {
    let mut v: Vec<RrType> = Vec::new();
    for r in &b.records {
        if v.last() != Some(&r.rtype) {
            v.push(r.rtype);
        }
    }
    v
}

/// Owner, signatures/results and scratch for canonical signed data; the
/// latter repeats the owner for each RDATA, not just once per block.
fn batch_cost(b: &OwnerBlock) -> usize {
    512 + b.owner.capacity()
        + b.key.0.capacity()
        + b.records.capacity() * std::mem::size_of::<crate::rr::RecordRef>()
        + b.records
            .iter()
            .map(|r| 256 + 3 * b.owner.len() + 4 * r.rdata.capacity())
            .sum::<usize>()
}

fn rdatas_of(b: &OwnerBlock, t: RrType) -> Vec<&[u8]> {
    b.records
        .iter()
        .filter(|r| r.rtype == t)
        .map(|r| r.rdata.as_slice())
        .collect()
}

fn type_list(bm: &[u8]) -> String {
    TypeBitmap(bm.to_vec()).to_presentation_list().join(" ")
}

struct Nsec3Wire<'a> {
    alg: u8,
    flags: u8,
    iterations: u16,
    salt: &'a [u8],
    next: &'a [u8],
    bitmap: &'a [u8],
}

fn parse_nsec3_wire(rd: &[u8]) -> Option<Nsec3Wire<'_>> {
    let salt_len = *rd.get(4)? as usize;
    let salt = rd.get(5..5 + salt_len)?;
    let nlen_at = 5 + salt_len;
    let next_len = *rd.get(nlen_at)? as usize;
    let next = rd.get(nlen_at + 1..nlen_at + 1 + next_len)?;
    Some(Nsec3Wire {
        alg: rd[0],
        flags: rd[1],
        iterations: u16::from_be_bytes([rd[2], rd[3]]),
        salt,
        next,
        bitmap: &rd[nlen_at + 1 + next_len..],
    })
}

/// RFC 4034 §3.1.5 / RFC 1982. The endpoints are inclusive and a
/// half-range (or longer) interval has no unambiguous serial ordering.
pub(crate) fn check_time(now: u32, inception: u32, expiration: u32) -> Result<()> {
    let span = expiration.wrapping_sub(inception);
    if span >= 1 << 31 {
        bail!("invalid RRSIG validity interval");
    }
    let elapsed = now.wrapping_sub(inception);
    if elapsed > span {
        if elapsed >= 1 << 31 {
            bail!("RRSIG not yet valid (inception {inception}, now {now})");
        }
        bail!("RRSIG expired (expiration {expiration}, now {now})");
    }
    Ok(())
}

/// Per-block signature checks; pure so batches can run in parallel.
fn sig_check(
    b: &OwnerBlock,
    keys: &[DnskeyInfo],
    zone: &str,
    now: u32,
    expire_in: Option<u32>,
) -> SigInfo {
    let mut info = SigInfo::default();
    let rrsets = b.rrsets();
    for record in b.records.iter().filter(|r| r.rtype == types::T_RRSIG) {
        if info.errors.len() >= max_shown() as usize {
            break;
        }
        let sig = match parse_rrsig_rdata(&record.rdata) {
            Ok(s) => s,
            Err(e) => {
                info.errors.push(format!("{}: {e:#}", b.owner));
                continue;
            }
        };
        info.covered.push(sig.type_covered);
        let tname = rr_type_to_str(sig.type_covered);
        if let Err(e) = check_time(now, sig.inception, sig.expiration) {
            info.errors.push(format!("{}/{tname}: {e}", b.owner));
            continue;
        }
        if let Some(min_remain) = expire_in {
            let remain = sig.expiration.wrapping_sub(now);
            if remain < min_remain {
                info.errors.push(format!(
                    "{}/{tname}: RRSIG expires in {remain}s, --expire-in requires {min_remain}s",
                    b.owner
                ));
                continue;
            }
        }
        if sig.labels != crate::sign::rrsig::count_labels(&b.owner) {
            info.errors
                .push(format!("{}/{tname}: invalid RRSIG Labels", b.owner));
            continue;
        }
        let Some((_, rr_ttl, rdatas, mixed_ttl)) = rrsets.iter().find(|r| r.0 == sig.type_covered)
        else {
            info.errors.push(format!(
                "{}: RRSIG covers {tname}, which is not present",
                b.owner
            ));
            continue;
        };
        if *mixed_ttl {
            info.errors.push(format!(
                "{}/{tname}: RRset has differing TTLs (RFC 2181 §5.2)",
                b.owner
            ));
        }
        if *rr_ttl > sig.original_ttl {
            info.errors.push(format!(
                "{}/{tname}: TTL {rr_ttl} exceeds the RRSIG original TTL {} (RFC 4034 §3.1.4)",
                b.owner, sig.original_ttl
            ));
        }
        if matches!(sig.type_covered, types::T_NSEC | types::T_NSEC3)
            && (*rr_ttl != sig.original_ttl || *rr_ttl != record.ttl)
        {
            info.errors.push(format!(
                "{}/{tname}: TTL {rr_ttl}, RRSIG TTL {} and Original TTL {} must match",
                b.owner, record.ttl, sig.original_ttl
            ));
        }
        if sig.signer_name != zone {
            info.errors.push(format!(
                "{}/{tname}: RRSIG signer {} is not the zone apex {zone}",
                b.owner, sig.signer_name
            ));
            continue;
        }
        let mut cands = keys
            .iter()
            .filter(|k| k.zone_key() && k.algorithm == sig.algorithm && k.key_tag == sig.key_tag)
            .peekable();
        if cands.peek().is_none() {
            info.errors.push(format!(
                "{}/{tname}: no DNSKEY for RRSIG alg {} tag {}",
                b.owner, sig.algorithm, sig.key_tag
            ));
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
        let tbs = match build_tbs(&meta, &b.owner, rdatas) {
            Ok(t) => t,
            Err(e) => {
                info.errors.push(format!("{}/{tname}: {e:#}", b.owner));
                continue;
            }
        };
        let mut valid = false;
        for key in cands {
            if verify_sig(key, &tbs, &sig.signature).is_ok() {
                valid = true;
                if sig.type_covered == types::T_DNSKEY && key.approved {
                    info.authenticated_dnskey = true;
                }
            }
        }
        if valid {
            info.verified.push((sig.type_covered, sig.algorithm));
            info.ok += 1;
            info.expiries.push(SigExpiry {
                owner: b.owner.clone(),
                type_covered: sig.type_covered,
                key_tag: sig.key_tag,
                expiration: sig.expiration,
                remaining: sig.expiration.wrapping_sub(now),
                lifetime: sig.expiration.wrapping_sub(sig.inception),
            });
        } else {
            info.errors.push(format!(
                "{}/{tname}: bad RRSIG (alg {} tag {})",
                b.owner, sig.algorithm, sig.key_tag
            ));
        }
    }
    info
}

impl<'a> Checker<'a> {
    pub fn new(
        zone: &str,
        census: &Census,
        budget: &MemoryBudget,
        tmp_dir: &Path,
        workers: usize,
        policy: VerifyPolicy<'a>,
    ) -> Result<Self> {
        let apex_key = encode_sort_key(zone, zone).context("invalid zone name")?;
        let mut report = Report::default();
        let mode = match (census.nsec > 0, census.nsec3 > 0) {
            (true, true) => {
                report.error("zone has both NSEC and NSEC3 records");
                Mode::Nsec3
            }
            (true, false) => Mode::Nsec,
            (false, true) => Mode::Nsec3,
            (false, false) => {
                report.error("no NSEC or NSEC3 records: zone has no denial of existence");
                Mode::None
            }
        };
        let batch_bytes = (budget.remaining() / 6).min(BATCH_BYTES);
        let batch_memory = budget.reserve(batch_bytes)?;
        Ok(Self {
            policy,
            workers,
            budget: budget.clone(),
            batch_bytes,
            _batch_memory: batch_memory,
            apex_memory: None,
            algorithms: Vec::new(),
            coverage_any_of: false,
            zone: zone.to_string(),
            apex_key,
            apex_labels: labels_of(zone).len(),
            report,
            stats: CheckStats::default(),
            mode,
            opt_out: census.has_opt_out,
            keys: Vec::new(),
            n3: None,
            cut: None,
            cut_dname: false,
            prev_member: None,
            nsec_pending: None,
            zonemd: Vec::new(),
            soa_limit: None,
            ttl_mismatch: 0,
            ttl_first: None,
            tmp_dir: tmp_dir.to_path_buf(),
            store_mem: (budget.remaining() / 4).min(512 << 20),
            saw_deleg: false,
            saw_adt: false,
            pending: Vec::new(),
            pending_bytes: 0,
        })
    }

    /// Drive the whole check over the merged, canonically ordered stream.
    pub fn run(&mut self, mut merged: MergedBlockIter) -> Result<()> {
        let Some(first) = merged.next().transpose()? else {
            bail!("verify failed: no records in input");
        };
        if first.key != self.apex_key {
            self.report
                .error(format!("no records at the zone apex {}", self.zone));
            bail!("verify failed: {} problem(s)", self.report.count);
        }
        self.apex_memory = Some(self.budget.reserve(batch_cost(&first))?);
        self.begin(&first)?;
        self.process(vec![first])?;

        let mut batch: Vec<OwnerBlock> = Vec::new();
        let mut bytes = 0usize;
        for b in merged {
            let b = b?;
            let cost = batch_cost(&b);
            if !batch.is_empty() && (batch.len() >= BATCH_BLOCKS || bytes + cost > self.batch_bytes)
            {
                self.process(std::mem::take(&mut batch))?;
                crate::mem::check_rss(self.budget.hard_limit())?;
                bytes = 0;
            }
            if cost > self.batch_bytes {
                let _extra = self.budget.reserve(cost - self.batch_bytes)?;
                self.process(vec![b])?;
            } else {
                bytes += cost;
                batch.push(b);
            }
        }
        if !batch.is_empty() {
            self.process(batch)?;
        }
        self.finish()
    }

    /// Apex-derived context: keys, NSEC3 parameters, ZONEMD expectations.
    fn begin(&mut self, apex: &OwnerBlock) -> Result<()> {
        for rd in rdatas_of(apex, types::T_DNSKEY) {
            match DnskeyInfo::from_rdata(rd) {
                Some(k) => self.keys.push(k),
                None => self.report.error("malformed DNSKEY at the apex"),
            }
        }
        self.stats.dnskeys = self.keys.len() as u64;
        if self.keys.is_empty() {
            self.report
                .error(format!("no DNSKEY at apex {}", self.zone));
            bail!("verify failed: no DNSKEY at apex {}", self.zone);
        }
        if let Some(path) = self.policy.trust_anchor {
            let _scratch = self.budget.reserve(512 << 10)?;
            approve_keys(path, &self.zone, &mut self.keys)
                .with_context(|| format!("trust anchor {}", path.display()))?;
        }
        if self.policy.algorithm_coverage != super::AlgorithmCoverage::Any {
            use crate::crypto::multi_alg::{verify_any_of_required, verify_required_algorithms};
            use crate::crypto::SignCoverage;
            use std::collections::BTreeSet;
            let apex: BTreeSet<u8> = self.keys.iter().map(|k| k.algorithm).collect();
            let coverage = match self.policy.algorithm_coverage {
                super::AlgorithmCoverage::AllPublished => SignCoverage::All,
                super::AlgorithmCoverage::MultiAlgRules => SignCoverage::MultiAlgRules,
                super::AlgorithmCoverage::Any => SignCoverage::All,
            };
            self.coverage_any_of = verify_any_of_required(&apex, coverage);
            self.algorithms
                .extend(verify_required_algorithms(&apex, coverage));
            self.algorithms.sort_unstable();
            self.algorithms.dedup();
        }

        let soa = rdatas_of(apex, types::T_SOA);
        if soa.len() != 1 {
            self.report.error(format!(
                "apex must have exactly one SOA (found {})",
                soa.len()
            ));
        }
        if rdatas_of(apex, types::T_NS).is_empty() {
            self.report.error("apex has no NS RRset");
        }
        if !rdatas_of(apex, types::T_NSEC3).is_empty() {
            self.report.error("NSEC3 owner cannot be the zone apex");
        }
        let soa_numbers = soa.first().and_then(|rd| {
            let (_, a) = wire_name_to_string(rd)?;
            let (_, b) = wire_name_to_string(rd.get(a..)?)?;
            let numbers = rd.get(a + b..)?;
            (numbers.len() == 20).then_some(numbers)
        });
        if let Some(numbers) = soa_numbers {
            let min = u32::from_be_bytes(numbers[16..].try_into().expect("SOA minimum is 4 bytes"));
            let ttl = apex
                .records
                .iter()
                .find(|r| r.rtype == types::T_SOA)
                .map_or(min, |r| r.ttl);
            self.soa_limit = Some(ttl.min(min));
        } else if !soa.is_empty() {
            self.report.error("malformed apex SOA");
        }

        if self.mode == Mode::Nsec3 {
            let params = rdatas_of(apex, types::T_NSEC3PARAM);
            match params.as_slice() {
                [] => self
                    .report
                    .error("NSEC3 zone has no NSEC3PARAM at the apex"),
                [p, rest @ ..] => {
                    if !rest.is_empty() {
                        self.report.error("more than one NSEC3PARAM at the apex");
                    }
                    match p
                        .get(4)
                        .and_then(|&n| p.get(5..5 + n as usize).map(|s| (n, s)))
                    {
                        Some((_, salt)) if p[0] == 1 && p.len() == 5 + salt.len() => {
                            if p[1] != 0 {
                                self.report.error("NSEC3PARAM flags must be 0");
                            }
                            self.n3 = Some(Nsec3Ctx {
                                iterations: u16::from_be_bytes([p[2], p[3]]),
                                salt: salt.to_vec(),
                                store: BucketStore::new(
                                    &self.tmp_dir,
                                    &self.budget,
                                    self.store_mem,
                                    self.policy.direct_io,
                                )?,
                                q_wires: Vec::new(),
                                queued: Vec::new(),
                                queue_bytes: 0,
                                ancestors: Vec::new(),
                                _queue_memory: self.budget.reserve(512 << 10)?,
                            });
                        }
                        _ => self
                            .report
                            .error("unsupported or malformed NSEC3PARAM (only SHA-1, alg 1)"),
                    }
                }
            }
        }

        // ZONEMD (RFC 8976): digest over every RR except apex ZONEMD + its RRSIG.
        let soa_serial = soa_numbers
            .map(|s| u32::from_be_bytes(s[..4].try_into().expect("SOA serial is 4 bytes")));
        for rd in rdatas_of(apex, types::T_ZONEMD) {
            if rd.len() < 6 {
                self.report.error("malformed ZONEMD");
                continue;
            }
            let serial = u32::from_be_bytes([rd[0], rd[1], rd[2], rd[3]]);
            let (scheme, alg, digest) = (rd[4], rd[5], &rd[6..]);
            if let Some(s) = soa_serial {
                if serial != s {
                    self.report.error(format!(
                        "ZONEMD serial {serial} does not match SOA serial {s}"
                    ));
                }
            }
            let hash = match alg {
                1 => ZonemdHash::Sha384,
                2 => ZonemdHash::Sha512,
                _ => continue, // unsupported algorithm: ignorable per RFC 8976
            };
            let label = format!("scheme {scheme} alg {alg}");
            match scheme {
                1 => self.zonemd.push(ZonemdCheck::Simple {
                    hasher: ZonemdHasher::new(hash, &self.zone),
                    expected: digest.to_vec(),
                    label,
                }),
                SCHEME_MERKLE3 => self.zonemd.push(ZonemdCheck::Merkle3 {
                    acc: Merkle3Acc::new(hash),
                    apex: self.zone.clone(),
                    hash,
                    expected: digest.to_vec(),
                    label,
                }),
                _ => continue, // unsupported scheme: ignorable per RFC 8976
            }
        }
        Ok(())
    }

    fn process(&mut self, batch: Vec<OwnerBlock>) -> Result<()> {
        let infos: Vec<SigInfo> = {
            let keys = &self.keys;
            let zone = self.zone.as_str();
            let now = self.policy.now;
            let expire_in = self.policy.expire_in;
            batch
                .par_iter()
                .with_min_len(batch.len().div_ceil(self.workers))
                .map(|b| sig_check(b, keys, zone, now, expire_in))
                .collect()
        };
        for (b, info) in batch.iter().zip(infos) {
            self.check_block(b, info)?;
        }
        self.flush_expected()
    }

    fn classify(&mut self, b: &OwnerBlock, present: &[RrType]) -> Class {
        if b.key == self.apex_key {
            self.cut = None;
            self.cut_dname = false;
            if present.contains(&types::T_DELEG) {
                self.report.error("DELEG cannot appear at the zone apex");
            }
            return Class::Apex;
        }
        if let Some(c) = &self.cut {
            if !c.is_ancestor_of(&b.key) {
                self.cut = None;
                self.cut_dname = false;
            }
        }
        if self.cut.is_some() {
            return Class::Below;
        }
        if present.contains(&types::T_NSEC3) {
            return Class::DenialOwner;
        }
        if present.contains(&types::T_DELEG) && b.owner.starts_with("*.") {
            self.report
                .error(format!("{}: DELEG cannot appear at a wildcard", b.owner));
        }
        if present.contains(&types::T_DELEGPARAM)
            && (present.contains(&types::T_NS) || present.contains(&types::T_DELEG))
        {
            self.report.error(format!(
                "{}: DELEGPARAM cannot appear at a delegation",
                b.owner
            ));
        }
        if present.contains(&types::T_NS) || present.contains(&types::T_DELEG) {
            self.cut = Some(b.key.clone());
            self.cut_dname = false;
            return if present.contains(&types::T_DS) || present.contains(&types::T_DELEG) {
                Class::SecureDeleg
            } else {
                Class::InsecureDeleg
            };
        }
        if present.contains(&types::T_DNAME) {
            self.cut = Some(b.key.clone());
            self.cut_dname = true;
        }
        Class::Auth
    }

    fn check_coverage(&mut self, owner: &str, t: RrType, info: &SigInfo) {
        if !info.verified.iter().any(|&(ty, _)| ty == t) {
            self.report.error(format!(
                "{owner}: no valid RRSIG covering {}",
                rr_type_to_str(t)
            ));
            return;
        }
        if self.algorithms.is_empty() {
            return;
        }
        if self.coverage_any_of {
            let ok = self
                .algorithms
                .iter()
                .any(|&alg| info.verified.contains(&(t, alg)));
            if !ok {
                self.report.error(format!(
                    "{owner}: no valid RRSIG covering {} with a UNIVERSAL algorithm {:?} \
                     (multi-alg-rules)",
                    rr_type_to_str(t),
                    self.algorithms
                ));
            }
            return;
        }
        for &alg in &self.algorithms {
            if !info.verified.contains(&(t, alg)) {
                let mode = match self.policy.algorithm_coverage {
                    super::AlgorithmCoverage::MultiAlgRules => "multi-alg-rules",
                    _ => "publication",
                };
                self.report.error(format!(
                    "{owner}: no valid RRSIG covering {} for algorithm {alg} ({mode})",
                    rr_type_to_str(t)
                ));
            }
        }
    }

    fn check_block(&mut self, b: &OwnerBlock, info: SigInfo) -> Result<()> {
        self.stats.blocks += 1;
        self.stats.rrsigs_ok += info.ok;
        for sample in &info.expiries {
            self.stats.expiry.observe(sample);
        }
        for e in &info.errors {
            self.report.error(e);
        }
        let ttl_pairs: Vec<_> = b
            .records
            .iter()
            .filter(|r| r.rtype != types::T_RRSIG)
            .map(|r| (r.rtype, r.ttl))
            .collect();
        if let Err(e) = crate::zone::shape::check_rrset_ttls(&b.owner, &ttl_pairs) {
            self.report.error(format!("{e:#}"));
        }
        for z in &mut self.zonemd {
            match z {
                ZonemdCheck::Simple { hasher, .. } => {
                    for r in &b.records {
                        hasher.feed_rr(&b.owner, r.ttl, r.rtype, &r.rdata)?;
                    }
                }
                ZonemdCheck::Merkle3 {
                    acc, apex, hash, ..
                } => {
                    let mut group: Vec<(u16, u32, Vec<u8>)> = b
                        .records
                        .iter()
                        .map(|r| (r.rtype, r.ttl, r.rdata.clone()))
                        .collect();
                    group.sort_by(|a, c| a.0.cmp(&c.0).then_with(|| a.2.cmp(&c.2)));
                    let mut i = 0;
                    while i < group.len() {
                        let rtype = group[i].0;
                        let mut j = i + 1;
                        while j < group.len() && group[j].0 == rtype {
                            j += 1;
                        }
                        let mut rrs: Vec<(u32, Vec<u8>)> = Vec::new();
                        for item in &group[i..j] {
                            if exclude_apex_rr(apex, &b.owner, rtype, &item.2) {
                                continue;
                            }
                            rrs.push((item.1, item.2.clone()));
                        }
                        if !rrs.is_empty() {
                            let d = hash_rrset_owned(*hash, &b.owner, rtype, &rrs)?;
                            acc.insert(&d)?;
                        }
                        i = j;
                    }
                }
            }
        }
        if let Some(limit) = self.soa_limit {
            for r in &b.records {
                if matches!(r.rtype, types::T_NSEC | types::T_NSEC3) && r.ttl != limit {
                    self.ttl_mismatch += 1;
                    if self.ttl_first.is_none() {
                        self.ttl_first = Some(format!(
                            "{} {}: TTL {} differs from min(SOA TTL, SOA MINIMUM) = {limit}",
                            b.owner,
                            rr_type_to_str(r.rtype),
                            r.ttl
                        ));
                    }
                }
            }
        }

        let present = present_types(b);
        let all_types: Vec<_> = b.records.iter().map(|r| r.rtype).collect();
        if let Err(e) = crate::zone::shape::check_owner_shape(&b.owner, &self.zone, &all_types) {
            self.report.error(format!("{e:#}"));
        }
        if present.contains(&types::T_DELEG) {
            self.saw_deleg = true;
        }
        if present.contains(&types::T_DNSKEY) {
            for r in b.records.iter().filter(|r| r.rtype == types::T_DNSKEY) {
                if r.rdata.len() >= 2 {
                    let flags = u16::from_be_bytes([r.rdata[0], r.rdata[1]]);
                    if flags & crate::rr::deleg::DNSKEY_FLAG_ADT != 0 {
                        self.saw_adt = true;
                    }
                }
            }
        }
        let class = self.classify(b, &present);
        let owner = b.owner.as_str();

        match class {
            Class::Apex | Class::Auth => {
                if class == Class::Apex
                    && self.policy.trust_anchor.is_some()
                    && !info.authenticated_dnskey
                {
                    self.report.error(
                        "trust anchor did not authenticate a valid apex DNSKEY RRset signature",
                    );
                }
                for &t in present.iter().filter(|&&t| t != types::T_RRSIG) {
                    self.check_coverage(owner, t, &info);
                }
            }
            Class::SecureDeleg | Class::InsecureDeleg => {
                // DS, DELEG, and NSEC are authoritative at a cut; NS and any
                // glue at the cut owner must be unsigned.
                for &t in &[types::T_DS, types::T_DELEG, types::T_NSEC] {
                    if present.contains(&t) {
                        self.check_coverage(owner, t, &info);
                    }
                }
                for &t in &info.covered {
                    if t != types::T_DS && t != types::T_DELEG && t != types::T_NSEC {
                        self.report.error(format!(
                            "{owner}: RRSIG covers non-authoritative {} at a delegation",
                            rr_type_to_str(t)
                        ));
                    }
                }
            }
            Class::Below => {
                if self.cut_dname {
                    self.report.error(format!(
                        "{owner}: data below a DNAME is occluded (RFC 6672)"
                    ));
                }
                for &t in &present {
                    if matches!(t, types::T_RRSIG | types::T_NSEC | types::T_NSEC3) {
                        self.report.error(format!(
                            "{owner}: {} below a zone cut (glue/occluded data is never signed)",
                            rr_type_to_str(t)
                        ));
                    }
                }
            }
            Class::DenialOwner => {
                self.check_coverage(owner, types::T_NSEC3, &info);
                self.check_denial_owner(b, &present)?;
            }
        }

        if !matches!(class, Class::Below | Class::DenialOwner) {
            self.stats.members += 1;
            match self.mode {
                Mode::Nsec => self.check_nsec_member(b, class, &present),
                Mode::Nsec3 => self.queue_nsec3_member(b, class, &present)?,
                Mode::None => {}
            }
        }
        if self.mode == Mode::Nsec3
            && class != Class::DenialOwner
            && present.contains(&types::T_NSEC)
        {
            self.report.error(format!("{owner}: NSEC in an NSEC3 zone"));
        }
        Ok(())
    }

    // ---- NSEC ----------------------------------------------------------

    fn expected_types(class: Class, present: &[RrType], nsec: bool) -> Vec<RrType> {
        let mut v: Vec<RrType> = Vec::new();
        if class.is_delegation() {
            v.extend(present.iter().copied().filter(|&t| types::bitmap_at_cut(t)));
            // A cut with DS or DELEG has a signed RRset; NSEC is itself signed.
            if present.contains(&types::T_DS) || present.contains(&types::T_DELEG) || nsec {
                v.push(types::T_RRSIG);
            }
        } else {
            v.extend(
                present
                    .iter()
                    .copied()
                    .filter(|&t| !matches!(t, types::T_RRSIG | types::T_NSEC | types::T_NSEC3)),
            );
            v.push(types::T_RRSIG);
        }
        if nsec {
            v.push(types::T_NSEC);
        }
        v
    }

    fn check_nsec_member(&mut self, b: &OwnerBlock, class: Class, present: &[RrType]) {
        let owner = b.owner.as_str();
        if let Some((po, pn)) = self.nsec_pending.take() {
            if pn != owner {
                self.report.error(format!(
                    "NSEC chain: {po} points to {pn} but the next name is {owner}"
                ));
            }
        }
        if present.contains(&types::T_NSEC3) {
            self.report.error(format!("{owner}: NSEC3 in an NSEC zone"));
        }
        let nsecs = rdatas_of(b, types::T_NSEC);
        if nsecs.len() != 1 {
            self.report.error(format!(
                "{owner}: expected exactly one NSEC, found {}",
                nsecs.len()
            ));
            return;
        }
        let Some((next, used)) = wire_name_to_string(nsecs[0]) else {
            self.report.error(format!("{owner}: malformed NSEC"));
            return;
        };
        let have = &nsecs[0][used..];
        let want = TypeBitmap::from_types(&Self::expected_types(class, present, true));
        if have != want.as_bytes() {
            self.report.error(format!(
                "Bad NSEC record for {owner}, bit map mismatch: have [{}] want [{}]",
                type_list(have),
                type_list(want.as_bytes())
            ));
        }
        self.nsec_pending = Some((owner.to_string(), next));
    }

    // ---- NSEC3 ---------------------------------------------------------

    /// Queue the expected NSEC3 entries for a chain member and any empty
    /// non-terminals it introduces (RFC 5155 §7.1).
    fn queue_nsec3_member(
        &mut self,
        b: &OwnerBlock,
        class: Class,
        present: &[RrType],
    ) -> Result<()> {
        if self.n3.is_none() {
            return Ok(());
        }
        let bm = TypeBitmap::from_types(&Self::expected_types(class, present, false));
        // Ancestors strictly between the apex and this name that were not
        // already accounted for by the previous chain member.
        let labels = labels_of(&b.owner);
        for depth in (self.apex_labels + 1)..labels.len() {
            let name = format!("{}.", labels[labels.len() - depth..].join("."));
            let k = encode_sort_key(&name, &self.zone).context("invalid ENT name")?;
            let covered = match &self.prev_member {
                Some(pk) => &k == pk || k.is_ancestor_of(pk),
                None => false,
            };
            if !covered {
                self.queue_expected(&name, depth, Kind::Ent, TypeBitmap(Vec::new()))?;
            }
        }
        self.prev_member = Some(b.key.clone());
        let kind = if class == Class::InsecureDeleg {
            Kind::Insecure
        } else {
            Kind::Required
        };
        self.queue_expected(&b.owner, labels.len(), kind, bm)
    }

    fn queue_expected(
        &mut self,
        name: &str,
        depth: usize,
        kind: Kind,
        bm: TypeBitmap,
    ) -> Result<()> {
        let wire = to_wire_name(name)?;
        let Some(n3) = self.n3.as_mut() else {
            return Ok(());
        };
        n3.queue_bytes += wire.capacity() + bm.0.capacity() + 192;
        n3.q_wires.push(wire);
        n3.queued.push((depth - self.apex_labels, kind, bm));
        if n3.queue_bytes >= 128 << 10 {
            self.flush_expected()?;
        }
        Ok(())
    }

    fn flush_expected(&mut self) -> Result<()> {
        let Some(n3) = self.n3.as_mut() else {
            return Ok(());
        };
        if n3.q_wires.is_empty() {
            return Ok(());
        }
        let hashes = {
            let refs: Vec<&[u8]> = n3.q_wires.iter().map(|w| w.as_slice()).collect();
            sha1_nsec3_batch(&refs, &n3.salt, n3.iterations)
        };
        anyhow::ensure!(
            hashes.len() == n3.queued.len(),
            "incomplete NSEC3 hash batch"
        );
        for (hash, (depth, kind, bm)) in hashes.into_iter().zip(n3.queued.drain(..)) {
            // Canonical ordering is a preorder walk. Keep only the current
            // path, including across batches and interleaved denial owners.
            n3.ancestors.truncate(depth);
            anyhow::ensure!(n3.ancestors.len() == depth, "missing NSEC3 ancestor");
            let link = n3.ancestors.last().copied().flatten();
            n3.ancestors.push((kind == Kind::Ent).then_some(hash));
            n3.store.push(Rec {
                hash,
                kind,
                link,
                bitmap: bm.0.into_boxed_slice(),
            })?;
        }
        n3.q_wires.clear();
        n3.queue_bytes = 0;
        Ok(())
    }

    fn check_denial_owner(&mut self, b: &OwnerBlock, present: &[RrType]) -> Result<()> {
        let owner = b.owner.as_str();
        if self.mode != Mode::Nsec3 {
            self.report.error(format!(
                "{owner}: NSEC3 record in a zone without NSEC3 chain"
            ));
            return Ok(());
        }
        let recs = rdatas_of(b, types::T_NSEC3);
        if recs.len() != 1 {
            self.report.error(format!(
                "{owner}: expected exactly one NSEC3, found {}",
                recs.len()
            ));
            return Ok(());
        }
        let labels = labels_of(owner);
        let hash = (labels.len() == self.apex_labels + 1 && labels[0].len() == 32)
            .then(|| base32hex_decode(&labels[0]).ok())
            .flatten()
            .filter(|h| h.len() == 20);
        let Some(hash) = hash else {
            self.report.error(format!(
                "{owner}: NSEC3 owner is not <32-char base32hex hash>.{}",
                self.zone
            ));
            return Ok(());
        };
        let Some(w) = parse_nsec3_wire(recs[0]) else {
            self.report.error(format!("{owner}: malformed NSEC3"));
            return Ok(());
        };
        // Real owner names can collide with NSEC3 hash labels on large TLDs
        // (.com has at least one). Other types are allowed when the NSEC3
        // type bitmap covers them (RFC 5155); reject only uncovered types.
        let bm = TypeBitmap(w.bitmap.to_vec());
        for &t in present {
            if matches!(t, types::T_NSEC3 | types::T_RRSIG) {
                continue;
            }
            if !bm.contains(t) {
                self.report.error(format!(
                    "{owner}: NSEC3 owner has {} records not covered by type bitmap",
                    rr_type_to_str(t)
                ));
            }
        }
        let Some(n3) = self.n3.as_mut() else {
            return Ok(());
        };
        if w.alg != 1 || w.iterations != n3.iterations || w.salt != n3.salt.as_slice() {
            self.report
                .error(format!("{owner}: NSEC3 parameters differ from NSEC3PARAM"));
        }
        if w.flags > 1 {
            self.report
                .error(format!("{owner}: unexpected NSEC3 flags {}", w.flags));
        }
        if w.next.len() != 20 {
            self.report
                .error(format!("{owner}: NSEC3 next hash is not 20 bytes"));
            return Ok(());
        }
        let mut h = [0u8; 20];
        h.copy_from_slice(&hash);
        let mut next = [0u8; 20];
        next.copy_from_slice(w.next);
        n3.store.push(Rec {
            hash: h,
            kind: if w.flags == 1 {
                Kind::OptOut
            } else {
                Kind::Actual
            },
            link: Some(next),
            bitmap: w.bitmap.into(),
        })?;
        self.stats.nsec3_actual += 1;
        Ok(())
    }

    /// Compare expected vs actual NSEC3 sets bucket by bucket and walk the
    /// successor links in hash order.
    fn finish_nsec3(&mut self) -> Result<()> {
        self.flush_expected()?;
        let Some(n3) = self.n3.take() else {
            return Ok(());
        };
        if self.stats.nsec3_actual == 0 {
            self.report.error("NSEC3 zone has no NSEC3 records");
        }
        // ENT eligibility depends on which insecure descendants the producer
        // actually included. Join included-child edges to omitted ENTs on disk.
        let mut parents = BucketStore::new(
            &self.tmp_dir,
            &self.budget,
            self.store_mem / 4,
            self.policy.direct_io,
        )?;
        let mut previous: Option<(Hash, Hash, bool)> = None;
        let mut first = None;
        let mut before_first = None;
        let mut last_expected = None;
        let mut unmatched: Option<Rec> = None;
        n3.store.drain_sorted(|r| {
            if let Some(a) = &unmatched {
                if a.hash != r.hash {
                    self.report.error(format!(
                        "unexpected NSEC3 {}.{} (no matching name or ENT)",
                        base32hex_encode(&a.hash),
                        self.zone
                    ));
                    unmatched = None;
                }
            }
            if matches!(r.kind, Kind::Actual | Kind::OptOut) {
                let next = r.link.context("missing NSEC3 spill successor")?;
                if let Some((hash, successor, _)) = previous {
                    if hash == r.hash {
                        self.report
                            .error(format!("duplicate NSEC3 owner {}", base32hex_encode(&hash)));
                    } else if successor != r.hash {
                        self.report.error(format!(
                            "Break in NSEC3 chain at: {} (next is {}, expected {})",
                            base32hex_encode(&hash),
                            base32hex_encode(&successor),
                            base32hex_encode(&r.hash)
                        ));
                    }
                } else {
                    first = Some(r.hash);
                }
                previous = Some((r.hash, next, r.kind == Kind::OptOut));
                unmatched = Some(r);
                return Ok(());
            }
            anyhow::ensure!(
                matches!(r.kind, Kind::Required | Kind::Insecure | Kind::Ent),
                "invalid expected NSEC3 spill record"
            );
            if last_expected.replace(r.hash) == Some(r.hash) {
                self.report.error(format!(
                    "NSEC3 hash collision or duplicate name: {}",
                    base32hex_encode(&r.hash)
                ));
                return Ok(());
            }
            if let Some(a) = unmatched.take() {
                if a.bitmap != r.bitmap {
                    self.report.error(format!(
                        "Bad NSEC3 record for hash {}, bit map mismatch: have [{}] want [{}]",
                        base32hex_encode(&r.hash),
                        type_list(&a.bitmap),
                        type_list(&r.bitmap)
                    ));
                }
                if let Some(hash) = r.link {
                    parents.push(Rec {
                        hash,
                        kind: Kind::Needed,
                        link: None,
                        bitmap: Box::default(),
                    })?;
                }
            } else if r.kind == Kind::Required {
                self.report.error(format!(
                    "missing NSEC3 for hash {} (expected types: {})",
                    base32hex_encode(&r.hash),
                    type_list(&r.bitmap)
                ));
            } else {
                // The opt-out bit belongs to the predecessor, not the zone.
                // Every omitted hash before the first shares the last interval.
                match previous {
                    None => before_first = Some(r.hash),
                    Some((_, _, false)) => self.report.error(format!(
                        "missing NSEC3 for hash {}: covering interval lacks opt-out",
                        base32hex_encode(&r.hash)
                    )),
                    Some((_, _, true)) => {}
                }
                if r.kind == Kind::Ent {
                    parents.push(Rec {
                        hash: r.hash,
                        kind: Kind::Omitted,
                        link: None,
                        bitmap: Box::default(),
                    })?;
                } else {
                    self.stats.members = self
                        .stats
                        .members
                        .checked_sub(1)
                        .context("invalid NSEC3 member count")?;
                }
            }
            Ok(())
        })?;
        if let Some(a) = unmatched {
            self.report.error(format!(
                "unexpected NSEC3 {}.{} (no matching name or ENT)",
                base32hex_encode(&a.hash),
                self.zone
            ));
        }
        if let (Some((last, next, opt_out)), Some(first)) = (previous, first) {
            if next != first {
                self.report.error(format!(
                    "Break in NSEC3 chain: last {} points to {}, expected {}",
                    base32hex_encode(&last),
                    base32hex_encode(&next),
                    base32hex_encode(&first)
                ));
            }
            if let Some(hash) = before_first.filter(|_| !opt_out) {
                self.report.error(format!(
                    "missing NSEC3 for hash {}: wraparound interval lacks opt-out",
                    base32hex_encode(&hash)
                ));
            }
        }
        let mut omitted = None;
        parents.drain_sorted(|r| {
            if r.kind == Kind::Omitted {
                omitted = Some(r.hash);
            } else if omitted == Some(r.hash) {
                self.report.error(format!(
                    "missing NSEC3 for ENT {} with an included child",
                    base32hex_encode(&r.hash)
                ));
                omitted = None;
            }
            Ok(())
        })
    }

    fn finish(&mut self) -> Result<()> {
        if let Some((po, pn)) = self.nsec_pending.take() {
            if pn != self.zone {
                self.report.error(format!(
                    "NSEC chain: last name {po} points to {pn}, expected the apex {}",
                    self.zone
                ));
            }
        }
        if self.mode == Mode::Nsec3 {
            self.finish_nsec3()?;
        }
        if self.saw_deleg && !self.saw_adt {
            self.report
                .warn("zone publishes DELEG but no DNSKEY has the ADT flag");
        }
        if let Some(first) = &self.ttl_first {
            let msg = format!(
                "{} NSEC/NSEC3 record(s) have nonstandard TTL (RFC 9077); first: {first}",
                self.ttl_mismatch
            );
            if self.policy.allow_nonstandard_denial_ttl {
                self.report.warn(msg);
            } else {
                self.report.error(format!(
                    "{msg}; use --allow-nonstandard-denial-ttl to permit"
                ));
            }
        }
        for z in std::mem::take(&mut self.zonemd) {
            self.stats.zonemd_checked += 1;
            let (label, expected, digest) = match z {
                ZonemdCheck::Simple {
                    hasher,
                    expected,
                    label,
                } => {
                    let (_, _, _, digest) = hasher.finish();
                    (label, expected, digest)
                }
                ZonemdCheck::Merkle3 {
                    mut acc,
                    expected,
                    label,
                    ..
                } => {
                    let digest = acc.root()?;
                    (label, expected, digest)
                }
            };
            if digest != expected {
                self.report.error(format!(
                    "ZONEMD ({label}) digest mismatch: zone has {}, computed {}",
                    hex::encode(&expected),
                    hex::encode(&digest)
                ));
            } else {
                self.stats.zonemd_ok = true;
            }
        }
        Ok(())
    }

    /// Feed one already-sorted owner block. Used by `checkzone` so the
    /// zone-validity pass and DNSSEC pass share a single merge stream.
    pub fn ingest(&mut self, block: OwnerBlock) -> Result<()> {
        if self.stats.blocks == 0 && self.pending.is_empty() {
            if block.key != self.apex_key {
                self.report
                    .error(format!("no records at the zone apex {}", self.zone));
                bail!("verify failed: {} problem(s)", self.report.count);
            }
            self.apex_memory = Some(self.budget.reserve(batch_cost(&block))?);
            self.begin(&block)?;
            return self.process(vec![block]);
        }
        let cost = batch_cost(&block);
        if !self.pending.is_empty()
            && (self.pending.len() >= BATCH_BLOCKS || self.pending_bytes + cost > self.batch_bytes)
        {
            let batch = std::mem::take(&mut self.pending);
            self.process(batch)?;
            crate::mem::check_rss(self.budget.hard_limit())?;
            self.pending_bytes = 0;
        }
        if cost > self.batch_bytes {
            let _extra = self.budget.reserve(cost - self.batch_bytes)?;
            self.process(vec![block])?;
        } else {
            self.pending_bytes += cost;
            self.pending.push(block);
        }
        Ok(())
    }

    pub fn ingest_finish(&mut self) -> Result<()> {
        if !self.pending.is_empty() {
            let batch = std::mem::take(&mut self.pending);
            self.process(batch)?;
            self.pending_bytes = 0;
        }
        self.finish()
    }

    pub fn summary(&self) -> String {
        let denial = match self.mode {
            Mode::None => "none".to_string(),
            Mode::Nsec => "nsec".to_string(),
            Mode::Nsec3 if self.opt_out => "nsec3 (opt-out)".to_string(),
            Mode::Nsec3 => "nsec3".to_string(),
        };
        format!(
            "denial={denial} owners={} chain_members={} dnskeys={} rrsigs_ok={} nsec3_records={} zonemd_checked={}",
            self.stats.blocks,
            self.stats.members,
            self.stats.dnskeys,
            self.stats.rrsigs_ok,
            self.stats.nsec3_actual,
            self.stats.zonemd_checked,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::check_time;

    #[test]
    fn serial_time_wrap_and_ambiguous_intervals() {
        for now in [u32::MAX - 1, u32::MAX, 0, 1] {
            check_time(now, u32::MAX - 1, 1).unwrap();
        }
        assert!(check_time(2, u32::MAX - 1, 1).is_err());
        assert!(check_time(u32::MAX - 2, u32::MAX - 1, 1).is_err());
        assert!(check_time(0, 0, 1 << 31).is_err());
        assert!(check_time(3, 3, 2).is_err());
    }
}
