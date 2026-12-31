//! Full-zone resign using the offline parallel pipeline.
//!
//! Incremental NSEC/NSEC3 stays on the IXFR/UPDATE hot path. A from-scratch
//! load (zonefile bootstrap or full AXFR) is the same problem as offline
//! `sign`: sort, build denial, and sign every RRset. This module runs that
//! pipeline and fills the incremental [`ZoneStore`] indexes.

use crate::cli::{DenialMode as CliDenial, DnskeyPolicy, OutputOrder, SerialPolicy, ZonemdScheme};
use crate::denial::nsec3::hash::base32hex_decode;
use crate::inline::classify::{classify_owner, in_nsec3_chain};
use crate::inline::keys::{sync_apex_dnssec, ApexDnssecPolicy};
use crate::inline::state::{DenialMode, InlineZone, Nsec3Node, NsecNode, OwnerData, StoredRrsig};
use crate::inline::view::WireRr;
use crate::mem::MemoryBudget;
use crate::name::wire::from_wire_name;
use crate::output::write_presentation_rr;
use crate::progress::ProgressMode;
use crate::rr::types::{self, RrType};
use crate::rr::TypeBitmap;
use crate::sign::pipeline::{SignConfig, SignPipeline, TtlSpec};
use crate::zonefile::{ZoneReader, ZoneReaderConfig};
use anyhow::{bail, Context, Result};
use std::collections::{BinaryHeap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// Insert batch for filling a store from signed output. Larger than the
/// incremental stream-copy batch so a cold start is not commit-bound.
const BULK_INGEST_BATCH: usize = 8192;

/// Default RSS budget when the daemon has no `[daemon].memory_limit`.
fn default_bulk_memory() -> usize {
    crate::tune::bulk_memory()
}

/// Options for a from-scratch bulk resign into an [`InlineZone`].
#[derive(Clone, Debug)]
pub struct BulkSignOpts {
    pub now: i64,
    pub dnskey_ttl: u32,
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
    pub backend_version: bool,
    /// SOA serial written into the signed zone (published serial).
    pub published_serial: Option<u32>,
    pub memory_limit: Option<usize>,
    pub tmp_dir: Option<PathBuf>,
}

impl BulkSignOpts {
    pub fn new(now: i64) -> Self {
        Self {
            now,
            dnskey_ttl: 3600,
            apex_txt: Vec::new(),
            backend_version: false,
            published_serial: None,
            memory_limit: None,
            tmp_dir: None,
        }
    }
}

/// Sign `unsigned` (zonefile or AXFR dump) and replace `zone`'s store contents.
pub fn bulk_sign_unsigned_file(
    zone: &mut InlineZone,
    unsigned: &Path,
    opts: &BulkSignOpts,
) -> Result<u32> {
    let work = tempfile::Builder::new()
        .prefix("dwg-inline-bulk-")
        .tempdir_in(opts.tmp_dir.clone().unwrap_or_else(std::env::temp_dir))
        .context("bulk sign work dir")?;
    let signed_path = work.path().join("signed.zone");
    let unsigned_serial = run_offline_sign(zone, unsigned, &signed_path, work.path(), opts)?;
    ingest_signed_zonefile(zone, &signed_path)?;
    mark_nsec3_ents(zone)?;
    let serial = opts.published_serial.unwrap_or(unsigned_serial);
    zone.set_soa_serial(serial)?;
    zone.set_unsigned_soa_serial(unsigned_serial)?;
    let _ = sync_apex_dnssec(
        zone,
        opts.now,
        &ApexDnssecPolicy {
            dnskey_ttl: opts.dnskey_ttl,
            cds_ttl: zone.cfg.cds_ttl,
            cds_digests: zone.cfg.cds_digests.clone(),
            ..ApexDnssecPolicy::default()
        },
    )?;
    if zone.ns_merge {
        let _ = crate::inline::peer_ns::ensure_local_seeded(zone)?;
        crate::inline::peer_ns::strip_upstream_apex_ns(zone)?;
        let ns_set = zone.peer_ns.clone();
        let _ = crate::inline::peer_ns::sync_apex_ns(zone, &ns_set)?;
    }
    crate::inline::sign_queue::clear(zone);
    Ok(unsigned_serial)
}

/// Stream unsigned RRs from `source` into a presentation master.
pub fn write_unsigned_from_source(
    path: &Path,
    source: impl FnOnce(&mut dyn FnMut(WireRr) -> Result<()>) -> Result<()>,
    published_serial: Option<u32>,
) -> Result<(u64, u32)> {
    let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut out = BufWriter::new(file);
    let mut stripped = 0u64;
    let mut saw_soa = false;
    let mut unsigned_serial = 0u32;
    source(&mut |rr| {
        if types::is_stripped_inbound(rr.rtype) || types::is_apex_dnssec_material(rr.rtype) {
            stripped += 1;
            return Ok(());
        }
        let owner = InlineZone::normalize_owner(&rr.owner);
        if rr.rtype == types::T_SOA {
            if saw_soa {
                // AXFR bookend SOA.
                return Ok(());
            }
            saw_soa = true;
            unsigned_serial = soa_serial_from_rdata(&rr.rdata)?;
            let serial = published_serial.unwrap_or(unsigned_serial);
            let rdata = if serial != unsigned_serial {
                crate::inline::client::patch_soa_serial(&rr.rdata, serial)?
            } else {
                rr.rdata.clone()
            };
            let line = write_presentation_rr(&owner, rr.ttl, rr.rtype, &rdata)?;
            writeln!(out, "{line}")?;
            return Ok(());
        }
        let line = write_presentation_rr(&owner, rr.ttl, rr.rtype, &rr.rdata)
            .with_context(|| format!("present {owner} type {}", rr.rtype))?;
        writeln!(out, "{line}")?;
        Ok(())
    })?;
    out.flush()?;
    if !saw_soa {
        bail!("unsigned input has no SOA");
    }
    Ok((stripped, unsigned_serial))
}

fn run_offline_sign(
    zone: &InlineZone,
    unsigned: &Path,
    signed: &Path,
    tmp_dir: &Path,
    opts: &BulkSignOpts,
) -> Result<u32> {
    if zone.keys.is_empty() {
        bail!("bulk sign requires zone keys");
    }
    let memory = opts
        .memory_limit
        .or(zone.memory_limit)
        .unwrap_or_else(default_bulk_memory)
        .max(32 << 20);
    let threads = bulk_threads(memory);
    let denial = match zone.cfg.denial {
        DenialMode::Nsec => CliDenial::Nsec,
        DenialMode::Nsec3 => CliDenial::Nsec3,
        DenialMode::Nsec3OptOut => CliDenial::Nsec3OptOut,
    };
    let (nsec3_iterations, nsec3_salt) = match &zone.cfg.nsec3 {
        Some(p) => (p.iterations, p.salt.clone()),
        None => (0, Vec::new()),
    };
    let nsec_ttl = if zone.cfg.nsec_ttl == 0 {
        TtlSpec::Negative
    } else {
        TtlSpec::Fixed(zone.cfg.nsec_ttl)
    };
    let cds = zone.skr.is_some() || zone.peer_dnskeys.iter().any(|p| p.is_sep());
    let cfg = SignConfig {
        zone: zone.cfg.apex.clone(),
        input: unsigned.to_path_buf(),
        output: signed.to_path_buf(),
        keys: zone.keys.clone(),
        denial,
        nsec3_salt,
        nsec3_iterations,
        nsec_ttl,
        allow_nonstandard_denial_ttl: true,
        nsec3param_ttl: TtlSpec::Nsec,
        dnskey_ttl: TtlSpec::Fixed(opts.dnskey_ttl),
        cds_ttl: if zone.cfg.cds_ttl == 0 {
            TtlSpec::Dnskey
        } else {
            TtlSpec::Fixed(zone.cfg.cds_ttl)
        },
        zonemd_ttl: TtlSpec::Soa,
        budget: MemoryBudget::new(memory),
        tmp_dir: tmp_dir.to_path_buf(),
        threads,
        serial: SerialPolicy::Keep,
        dnskey_policy: DnskeyPolicy::DropForeign,
        extra_dnskeys: zone.peer_dnskeys.clone(),
        cds,
        cds_digests: zone.cfg.cds_digests.clone(),
        cdnskey: cds,
        key_dir: None,
        zonemd: None,
        zonemd_scheme: ZonemdScheme::Simple,
        apex_txt: opts.apex_txt.clone(),
        backend_version: opts.backend_version,
        order: OutputOrder::Canonical,
        presorted: false,
        direct_io: false,
        inception: zone.cfg.inception,
        expiration: zone.cfg.expiration,
        jitter: zone.cfg.jitter,
        now: opts.now,
        progress_mode: ProgressMode::Off,
        sign_batch_owners: crate::tune::sign_batch_owners(),
        sign_batch_bytes: crate::tune::sign_batch_bytes(),
        sign_batch_tasks: if zone.keys.iter().any(|k| k.algorithm.is_batch_signed()) {
            zone.mtl_batch.max(1)
        } else {
            crate::tune::sign_batch_tasks()
        },
        segment_owners: crate::tune::segment_owners(),
        segment_bytes: crate::tune::segment_bytes(),
        skr: zone.skr.clone(),
        sign_alg: zone.cfg.sign_alg.clone(),
        rss_current: true,
    };
    let unsigned_serial = peek_unsigned_serial(unsigned, &zone.cfg.apex)?;
    let (_stats, _progress) = SignPipeline::new(cfg)?.run()?;
    Ok(unsigned_serial)
}

fn peek_unsigned_serial(path: &Path, apex: &str) -> Result<u32> {
    let reader = ZoneReader::new(ZoneReaderConfig {
        apex: apex.to_string(),
        chunk_size: 1 << 16,
        threads: 1,
        keep_dnssec: false,
    });
    let mut serial = None;
    reader.parse_into(path, &mut |rec| {
        if rec.rtype == types::T_SOA && serial.is_none() {
            serial = Some(soa_serial_from_rdata(&rec.rdata)?);
        }
        Ok(())
    })?;
    serial.context("unsigned zone has no SOA")
}

fn bulk_threads(memory: usize) -> usize {
    let available = std::thread::available_parallelism().map_or(4, usize::from);
    available.min((memory / (8 << 20)).clamp(1, 128)).max(1)
}

/// Parse a signed master into unsigned data, denial nodes, and RRSIG indexes.
pub fn ingest_signed_zonefile(zone: &mut InlineZone, path: &Path) -> Result<()> {
    zone.begin_write()?;
    zone.store.clear_all()?;
    let file = File::open(path).with_context(|| format!("open signed zone {}", path.display()))?;
    let mut n = 0usize;
    for (i, line) in BufReader::new(file).lines().enumerate() {
        let line = line.with_context(|| format!("read {} line {}", path.display(), i + 1))?;
        let Some((owner, rtype, ttl, rdata)) = parse_signed_line(&line, &zone.cfg.apex)
            .with_context(|| format!("{}:{}", path.display(), i + 1))?
        else {
            continue;
        };
        if rtype == types::T_ZONEMD {
            continue;
        }
        ingest_signed_rr(zone, owner, rtype, ttl, rdata)?;
        n = n.saturating_add(1);
        if n >= BULK_INGEST_BATCH {
            zone.store.commit_write()?;
            zone.store.begin_write()?;
            n = 0;
        }
    }
    zone.store.commit_write()?;
    Ok(())
}

type SignedLine = (String, RrType, u32, Vec<u8>);

/// Parse one signed-master line, keeping DNSSEC records that `ZoneReader` strips.
fn parse_signed_line(line: &str, apex: &str) -> Result<Option<SignedLine>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let owner = parts.next().context("missing owner")?.to_ascii_lowercase();
    let ttl: u32 = parts
        .next()
        .context("missing TTL")?
        .parse()
        .context("TTL")?;
    let class = parts.next().context("missing class")?;
    if !class.eq_ignore_ascii_case("IN") {
        bail!("expected IN class");
    }
    let typ = parts.next().context("missing type")?;
    let rtype = types::rr_type_from_str(typ).with_context(|| format!("unknown type {typ}"))?;
    let rest: String = parts.collect::<Vec<_>>().join(" ");
    let rdata = match rtype {
        types::T_RRSIG => parse_rrsig_text(&rest)?,
        types::T_NSEC => parse_nsec_text(&rest)?,
        types::T_NSEC3 => parse_nsec3_text(&rest)?,
        types::T_NSEC3PARAM => parse_nsec3param_text(&rest)?,
        _ => crate::zonefile::general::parse_rdata_general(rtype, &rest, apex)?,
    };
    Ok(Some((owner, rtype, ttl, rdata)))
}

fn parse_rrsig_text(rest: &str) -> Result<Vec<u8>> {
    let mut parts = rest.split_whitespace();
    let covered = parts
        .next()
        .and_then(types::rr_type_from_str)
        .context("RRSIG type covered")?;
    let alg: u8 = parts.next().context("RRSIG algorithm")?.parse()?;
    let labels: u8 = parts.next().context("RRSIG labels")?.parse()?;
    let ottl: u32 = parts.next().context("RRSIG original TTL")?.parse()?;
    let exp = parse_rrsig_time(parts.next().context("RRSIG expiration")?)?;
    let inc = parse_rrsig_time(parts.next().context("RRSIG inception")?)?;
    let tag: u16 = parts.next().context("RRSIG key tag")?.parse()?;
    let signer = parts.next().context("RRSIG signer")?;
    let signer = crate::name::wire::to_wire_name(signer)?;
    use base64::Engine;
    let sig = base64::engine::general_purpose::STANDARD.decode(parts.collect::<String>())?;
    if sig.is_empty() {
        bail!("missing RRSIG signature");
    }
    let mut out = Vec::with_capacity(18 + signer.len() + sig.len());
    out.extend_from_slice(&covered.to_be_bytes());
    out.push(alg);
    out.push(labels);
    out.extend_from_slice(&ottl.to_be_bytes());
    out.extend_from_slice(&exp.to_be_bytes());
    out.extend_from_slice(&inc.to_be_bytes());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&signer);
    out.extend_from_slice(&sig);
    Ok(out)
}

fn parse_rrsig_time(s: &str) -> Result<u32> {
    if s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit()) {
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

fn parse_nsec_text(rest: &str) -> Result<Vec<u8>> {
    let mut parts = rest.split_whitespace();
    let next = parts.next().context("NSEC next")?;
    let mut out = crate::name::wire::to_wire_name(next)?;
    let types: Vec<RrType> = parts
        .map(|t| types::rr_type_from_str(t).with_context(|| format!("NSEC type {t}")))
        .collect::<Result<_>>()?;
    out.extend_from_slice(TypeBitmap::from_types(&types).as_bytes());
    Ok(out)
}

fn parse_nsec3_text(rest: &str) -> Result<Vec<u8>> {
    let mut parts = rest.split_whitespace();
    let mut out = parse_nsec3param_fields(&mut parts)?;
    let next = parts.next().context("NSEC3 successor")?;
    let next = base32hex_decode(next)?;
    if next.len() != 20 {
        bail!("NSEC3 successor hash must be 20 bytes");
    }
    out.push(20);
    out.extend_from_slice(&next);
    let types: Vec<RrType> = parts
        .map(|t| types::rr_type_from_str(t).with_context(|| format!("NSEC3 type {t}")))
        .collect::<Result<_>>()?;
    out.extend_from_slice(TypeBitmap::from_types(&types).as_bytes());
    Ok(out)
}

fn parse_nsec3param_text(rest: &str) -> Result<Vec<u8>> {
    let mut parts = rest.split_whitespace();
    let out = parse_nsec3param_fields(&mut parts)?;
    if parts.next().is_some() {
        bail!("NSEC3PARAM needs 4 fields");
    }
    Ok(out)
}

fn parse_nsec3param_fields<'a>(parts: &mut impl Iterator<Item = &'a str>) -> Result<Vec<u8>> {
    let hash: u8 = parts.next().context("NSEC3 algorithm")?.parse()?;
    let flags: u8 = parts.next().context("NSEC3 flags")?.parse()?;
    let iter: u16 = parts.next().context("NSEC3 iterations")?.parse()?;
    let salt_txt = parts.next().context("NSEC3 salt")?;
    let salt = if salt_txt == "-" {
        Vec::new()
    } else {
        hex::decode(salt_txt).context("NSEC3 salt hex")?
    };
    let mut out = Vec::with_capacity(5 + salt.len());
    out.push(hash);
    out.push(flags);
    out.extend_from_slice(&iter.to_be_bytes());
    out.push(salt.len() as u8);
    out.extend_from_slice(&salt);
    Ok(out)
}

fn ingest_signed_rr(
    zone: &mut InlineZone,
    owner: String,
    rtype: RrType,
    ttl: u32,
    rdata: Vec<u8>,
) -> Result<()> {
    let owner = InlineZone::normalize_owner(&owner);
    match rtype {
        types::T_RRSIG => {
            if rdata.len() < 2 {
                bail!("short RRSIG at {owner}");
            }
            let covered = u16::from_be_bytes([rdata[0], rdata[1]]);
            let key = zone.owner_key(&owner)?;
            let mut sigs = zone.store.get_rrsigs(&key, covered)?.unwrap_or_default();
            sigs.push(StoredRrsig {
                owner: owner.clone(),
                type_covered: covered,
                ttl,
                rdata,
            });
            zone.store.insert_rrsigs(key, covered, sigs)?;
        }
        types::T_NSEC => {
            let (next, consumed) = from_wire_name(&rdata).context("NSEC next")?;
            let key = zone.owner_key(&owner)?;
            zone.store.insert_nsec(
                key,
                NsecNode {
                    next,
                    bitmap: TypeBitmap(rdata[consumed..].to_vec()),
                    ttl,
                },
            )?;
        }
        types::T_NSEC3 => {
            let hash = nsec3_hash_from_owner(&owner)?;
            let node = parse_nsec3_node(&owner, ttl, &rdata, hash)?;
            zone.store.insert_nsec3(hash, node)?;
        }
        _ => {
            let key = zone.owner_key(&owner)?;
            let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
                owner: owner.clone(),
                records: Vec::new(),
            });
            entry.upsert_rr(rtype, ttl, rdata);
            zone.store.insert_data(key, entry)?;
        }
    }
    Ok(())
}

fn parse_nsec3_node(owner: &str, ttl: u32, rdata: &[u8], hash: [u8; 20]) -> Result<Nsec3Node> {
    if rdata.len() < 5 {
        bail!("short NSEC3 at {owner}");
    }
    let salt_len = rdata[4] as usize;
    if rdata.len() < 5 + salt_len + 1 {
        bail!("short NSEC3 salt at {owner}");
    }
    let i = 5 + salt_len;
    let next_len = rdata[i] as usize;
    if next_len != 20 || rdata.len() < i + 1 + next_len {
        bail!("bad NSEC3 next hash at {owner}");
    }
    let mut next_hash = [0u8; 20];
    next_hash.copy_from_slice(&rdata[i + 1..i + 1 + 20]);
    Ok(Nsec3Node {
        hash,
        owner: owner.to_string(),
        next_hash,
        bitmap: TypeBitmap(rdata[i + 1 + 20..].to_vec()),
        ttl,
        ent: false,
    })
}

fn nsec3_hash_from_owner(owner: &str) -> Result<[u8; 20]> {
    let label = owner
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .context("NSEC3 owner missing hash label")?;
    let bytes = base32hex_decode(label).with_context(|| format!("NSEC3 hash label {label}"))?;
    if bytes.len() != 20 {
        bail!("NSEC3 hash label {label} is {} bytes", bytes.len());
    }
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

fn mark_nsec3_ents(zone: &mut InlineZone) -> Result<()> {
    if !zone.cfg.denial.is_nsec3() {
        return Ok(());
    }
    let params = zone.cfg.nsec3.as_ref().context("NSEC3 params")?.clone();
    let opt_out = zone.cfg.denial.opt_out();
    if zone.store.as_redb().is_some() {
        mark_nsec3_ents_spilled(zone, &params, opt_out)
    } else {
        mark_nsec3_ents_memory(zone, &params, opt_out)
    }
}

fn mark_nsec3_ents_memory(
    zone: &mut InlineZone,
    params: &crate::denial::nsec3::Nsec3Params,
    opt_out: bool,
) -> Result<()> {
    let mut hashed_owners = HashSet::new();
    zone.store.for_each_data(&mut |_k, data| {
        let class = classify_owner(zone, data);
        if in_nsec3_chain(class, opt_out) {
            let h = crate::denial::nsec3::hash::nsec3_hash_owner(
                &data.owner,
                &params.salt,
                params.iterations,
            )?;
            hashed_owners.insert(h);
        }
        Ok(true)
    })?;
    apply_nsec3_ent_flags(zone, |h| !hashed_owners.contains(h))
}

/// Hash chain owners to disk, sort, then mark NSEC3 nodes with no matching owner.
fn mark_nsec3_ents_spilled(
    zone: &mut InlineZone,
    params: &crate::denial::nsec3::Nsec3Params,
    opt_out: bool,
) -> Result<()> {
    let dir = tempfile::Builder::new()
        .prefix("dwg-inline-nsec3-ents-")
        .tempdir()
        .context("NSEC3 ENT spill dir")?;
    let unsorted = dir.path().join("owners.hash");
    {
        let mut out = BufWriter::new(File::create(&unsorted)?);
        zone.store.for_each_data(&mut |_k, data| {
            let class = classify_owner(zone, data);
            if in_nsec3_chain(class, opt_out) {
                let h = crate::denial::nsec3::hash::nsec3_hash_owner(
                    &data.owner,
                    &params.salt,
                    params.iterations,
                )?;
                out.write_all(&h)?;
            }
            Ok(true)
        })?;
        out.flush()?;
    }
    let sorted = dir.path().join("owners.sorted");
    sort_hash_spill(&unsorted, &sorted)?;
    let mut owners = HashCursor::open(&sorted)?;
    apply_nsec3_ent_flags(zone, |h| {
        while owners.peek().ok().flatten().is_some_and(|p| p < *h) {
            let _ = owners.next_hash();
        }
        owners.peek().ok().flatten() != Some(*h)
    })
}

fn apply_nsec3_ent_flags(
    zone: &mut InlineZone,
    mut is_ent: impl FnMut(&[u8; 20]) -> bool,
) -> Result<()> {
    let mut pending = Vec::new();
    zone.store.for_each_nsec3(&mut |h, node| {
        if is_ent(h) && !node.ent {
            pending.push(*h);
        }
        Ok(true)
    })?;
    if pending.is_empty() {
        return Ok(());
    }
    zone.begin_write()?;
    let mut n = 0usize;
    for h in pending {
        let Some(mut node) = zone.store.get_nsec3(&h)? else {
            continue;
        };
        node.ent = true;
        zone.store.insert_nsec3(h, node)?;
        n += 1;
        if n >= BULK_INGEST_BATCH {
            zone.store.commit_write()?;
            zone.store.begin_write()?;
            n = 0;
        }
    }
    zone.store.commit_write()?;
    Ok(())
}

const HASH_SORT_RUN: usize = 1 << 20;

fn sort_hash_spill(unsorted: &Path, sorted: &Path) -> Result<()> {
    let mut reader = BufReader::new(File::open(unsorted)?);
    let mut runs: Vec<PathBuf> = Vec::new();
    let mut buf: Vec<[u8; 20]> = Vec::with_capacity(HASH_SORT_RUN);
    loop {
        buf.clear();
        while buf.len() < HASH_SORT_RUN {
            match read_hash(&mut reader)? {
                Some(h) => buf.push(h),
                None => break,
            }
        }
        if buf.is_empty() {
            break;
        }
        buf.sort_unstable();
        buf.dedup();
        let run_path = unsorted.with_extension(format!("run{}", runs.len()));
        let mut w = BufWriter::new(File::create(&run_path)?);
        for h in &buf {
            w.write_all(h)?;
        }
        w.flush()?;
        runs.push(run_path);
        if buf.len() < HASH_SORT_RUN {
            break;
        }
    }
    let mut readers: Vec<BufReader<File>> = Vec::new();
    let mut heap = BinaryHeap::new();
    for (i, path) in runs.iter().enumerate() {
        let mut r = BufReader::new(File::open(path)?);
        if let Some(hash) = read_hash(&mut r)? {
            heap.push(HashHead { hash, run: i });
        }
        readers.push(r);
    }
    let mut out = BufWriter::new(File::create(sorted)?);
    let mut last: Option<[u8; 20]> = None;
    while let Some(head) = heap.pop() {
        if last != Some(head.hash) {
            out.write_all(&head.hash)?;
            last = Some(head.hash);
        }
        if let Some(hash) = read_hash(&mut readers[head.run])? {
            heap.push(HashHead {
                hash,
                run: head.run,
            });
        }
    }
    out.flush()?;
    for path in runs {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

fn read_hash(r: &mut impl Read) -> Result<Option<[u8; 20]>> {
    let mut buf = [0u8; 20];
    match r.read(&mut buf)? {
        0 => Ok(None),
        20 => Ok(Some(buf)),
        n => {
            let mut got = n;
            while got < 20 {
                let k = r.read(&mut buf[got..])?;
                if k == 0 {
                    bail!("truncated NSEC3 hash spill");
                }
                got += k;
            }
            Ok(Some(buf))
        }
    }
}

struct HashHead {
    hash: [u8; 20],
    run: usize,
}

impl PartialEq for HashHead {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.run == other.run
    }
}
impl Eq for HashHead {}
impl PartialOrd for HashHead {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HashHead {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .hash
            .cmp(&self.hash)
            .then_with(|| other.run.cmp(&self.run))
    }
}

struct HashCursor {
    reader: BufReader<File>,
    peeked: Option<[u8; 20]>,
}

impl HashCursor {
    fn open(path: &Path) -> Result<Self> {
        let mut c = Self {
            reader: BufReader::new(File::open(path)?),
            peeked: None,
        };
        c.peeked = read_hash(&mut c.reader)?;
        Ok(c)
    }

    fn peek(&mut self) -> Result<Option<[u8; 20]>> {
        Ok(self.peeked)
    }

    fn next_hash(&mut self) -> Result<Option<[u8; 20]>> {
        let cur = self.peeked;
        self.peeked = read_hash(&mut self.reader)?;
        Ok(cur)
    }
}

fn soa_serial_from_rdata(rdata: &[u8]) -> Result<u32> {
    crate::inline::bootstrap::read_soa_serial(&OwnerData {
        owner: String::new(),
        records: vec![crate::rr::RecordRef {
            rtype: types::T_SOA,
            ttl: 0,
            rdata: rdata.to_vec(),
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::state::InlineConfig;
    use crate::inline::verify_chain::{assert_matches_rebuild, verify_denial_chain};
    use std::fs;
    use tempfile::TempDir;

    fn load(denial: DenialMode) -> (TempDir, InlineZone) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let loaded = crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let zonefile = dir.path().join("example.com.zone");
        fs::write(
            &zonefile,
            "example.com. 3600 IN SOA ns.example.com. a.example.com. 1 7200 3600 1209600 3600\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n\
             www.example.com. 300 IN A 192.0.2.80\n\
             deleg.example.com. 3600 IN NS ns.other.example.\n\
             a.ent.example.com. 300 IN A 192.0.2.9\n",
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let nsec3 = if denial.is_nsec3() {
            Some(crate::denial::nsec3::Nsec3Params {
                hash_alg: 1,
                flags: if denial.opt_out() { 1 } else { 0 },
                iterations: 0,
                salt: Vec::new(),
                apex: "example.com.".into(),
            })
        } else {
            None
        };
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial,
            nsec3,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 14 * 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, loaded, now).unwrap();
        bootstrap_from_zonefile(&mut zone, &zonefile, now, 3600).unwrap();
        (dir, zone)
    }

    #[test]
    fn bulk_bootstrap_redb_nsec3_opt_out_matches_rebuild() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let loaded = crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let zonefile = dir.path().join("example.com.zone");
        fs::write(
            &zonefile,
            "example.com. 3600 IN SOA ns.example.com. a.example.com. 1 7200 3600 1209600 3600\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n\
             www.example.com. 300 IN A 192.0.2.80\n\
             deleg.example.com. 3600 IN NS ns.other.example.\n\
             a.ent.example.com. 300 IN A 192.0.2.9\n",
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec3OptOut,
            nsec3: Some(crate::denial::nsec3::Nsec3Params {
                hash_alg: 1,
                flags: 1,
                iterations: 0,
                salt: Vec::new(),
                apex: "example.com.".into(),
            }),
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 14 * 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let db = dir.path().join("zone.redb");
        let mut zone = InlineZone::open_redb(cfg, loaded, now, &db).unwrap();
        zone.memory_limit = Some(64 << 20);
        bootstrap_from_zonefile(&mut zone, &zonefile, now, 3600).unwrap();
        verify_denial_chain(&zone).unwrap();
        assert_matches_rebuild(&mut zone).unwrap();
        assert!(!zone.store.nsec3s_is_empty().unwrap());
    }

    #[test]
    fn bulk_bootstrap_nsec_matches_rebuild() {
        let (_dir, mut zone) = load(DenialMode::Nsec);
        verify_denial_chain(&zone).unwrap();
        assert_matches_rebuild(&mut zone).unwrap();
        assert!(zone
            .store
            .get_rrsigs(&zone.apex_key().unwrap(), types::T_SOA)
            .unwrap()
            .is_some());
    }

    #[test]
    fn bulk_bootstrap_nsec3_opt_out_matches_rebuild() {
        let (_dir, mut zone) = load(DenialMode::Nsec3OptOut);
        verify_denial_chain(&zone).unwrap();
        assert_matches_rebuild(&mut zone).unwrap();
        assert!(!zone.store.nsec3s_is_empty().unwrap());
    }
}
