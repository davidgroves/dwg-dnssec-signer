//! End-to-end sign pipeline.

use crate::cli::{DenialMode, DnskeyPolicy, OutputOrder, SignArgs, ZonemdHash, ZonemdScheme};
use crate::crypto::keyfile::{load_key_pair, load_keys_from_dir, DnssecKey};
use crate::crypto::multi_alg::SignAlgOpts;
use crate::denial::nsec::NsecRecord;
use crate::denial::nsec3::{Nsec3ChainBuilder, Nsec3Params};
use crate::mem::{format_bytes, parse_memory_limit, MemoryBudget};
use crate::name::encode_sort_key;
use crate::output::merkle3::{hash_owner_batch_parallel, Merkle3ColdBuilder, OwnerGroupOwned};
use crate::output::{write_presentation_rr, OutputWriter, ZonemdHasher};
use crate::progress::{Progress, ProgressMode};
use crate::rr::types::{self, RrType};
use crate::rr::{OwnerBlock, TypeBitmap};
use crate::sign::parallel::{CompletedJob, PlanItem, SignJob, SignTask, SignWindow, WireRr};
use crate::sign::rrsig::{rrsig_to_presentation, sign_rrset, SigningPlan};
use crate::sort::{merge_runs_bounded, SpillEvent};
use crate::zone::scan::apex_dnssec_records;
use crate::zone::{OwnerClass, ScanEvent, ZoneScan, ZoneScanConfig};
use crate::zonefile::{ZoneReader, ZoneReaderConfig};
use anyhow::{bail, ensure, Context, Result};
use std::path::PathBuf;
use time::OffsetDateTime;

pub struct SignConfig {
    pub zone: String,
    pub input: PathBuf,
    pub output: PathBuf,
    pub keys: Vec<DnssecKey>,
    pub denial: DenialMode,
    pub nsec3_salt: Vec<u8>,
    pub nsec3_iterations: u16,
    /// TTL sources for generated apex/denial records.
    pub nsec_ttl: TtlSpec,
    pub allow_nonstandard_denial_ttl: bool,
    pub nsec3param_ttl: TtlSpec,
    pub dnskey_ttl: TtlSpec,
    pub cds_ttl: TtlSpec,
    pub zonemd_ttl: TtlSpec,
    pub budget: MemoryBudget,
    pub tmp_dir: PathBuf,
    pub threads: usize,
    pub serial: crate::cli::SerialPolicy,
    pub dnskey_policy: DnskeyPolicy,
    /// Peer public ZSKs from `--extra-dnskey` (RFC 8901 Model 2).
    pub extra_dnskeys: Vec<crate::crypto::peer_dnskey::PeerDnskey>,
    pub cds: bool,
    /// CDS digest types; empty means SHA-256 only.
    pub cds_digests: Vec<crate::crypto::ds::DigestType>,
    pub cdnskey: bool,
    /// Key directory used for roll-aware CDS when `--cds` is set (optional).
    pub key_dir: Option<PathBuf>,
    pub zonemd: Option<ZonemdHash>,
    pub zonemd_scheme: crate::cli::ZonemdScheme,
    /// Signer-owned apex TXT annotation rules (optional).
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
    /// Inject `_backend-version` TXT from input SOA serial.
    pub backend_version: bool,
    pub order: OutputOrder,
    pub presorted: bool,
    pub direct_io: bool,
    pub inception: u32,
    pub expiration: u32,
    pub jitter: u32,
    pub now: i64,
    pub progress_mode: ProgressMode,
    /// Owner/NSEC fragments per sign job before flush.
    pub sign_batch_owners: usize,
    /// Estimated bytes per sign job before flush.
    pub sign_batch_bytes: usize,
    /// RRSIG tasks per sign job before flush.
    pub sign_batch_tasks: usize,
    /// Min owners per scan segment (NSEC3 segmented mode).
    pub segment_owners: usize,
    /// Min estimated bytes per scan segment.
    pub segment_bytes: usize,
    /// Opt-in offline-KSK SKR (None = default local DNSKEY signing).
    pub skr: Option<crate::crypto::offline_ksk::Skr>,
    /// Which algorithms produce RRSIGs (RFC 4035 all vs multi-alg-rules).
    pub sign_alg: SignAlgOpts,
    /// Daemon bulk sign: enforce current RSS, not process-lifetime `VmHWM`.
    pub rss_current: bool,
}

/// Where a generated record's TTL comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlSpec {
    /// `min(SOA TTL, SOA MINIMUM)`: the negative-caching TTL (RFC 9077 §3, RFC 2308 §5).
    Negative,
    /// The SOA record's own TTL.
    Soa,
    /// The SOA MINIMUM field.
    SoaMinimum,
    /// The TTL in the key files (lowest among published keys; SOA TTL if none
    /// carries one). DNSKEY / CDS / CDNSKEY only.
    Key,
    /// Same as the DNSKEY TTL (CDS/CDNSKEY only).
    Dnskey,
    /// Same as the NSEC/NSEC3 TTL (NSEC3PARAM only).
    Nsec,
    Fixed(u32),
}

impl TtlSpec {
    pub fn parse(s: &str) -> Result<Self> {
        let t = s.trim().to_ascii_lowercase();
        match t.as_str() {
            "negative" => return Ok(Self::Negative),
            "soa" => return Ok(Self::Soa),
            "soa-minimum" => return Ok(Self::SoaMinimum),
            "key" => return Ok(Self::Key),
            "dnskey" => return Ok(Self::Dnskey),
            "nsec" => return Ok(Self::Nsec),
            _ => {}
        }
        let split = t.bytes().take_while(u8::is_ascii_digit).count();
        if split == 0 {
            bail!("invalid TTL '{s}' (use negative, soa, soa-minimum, key, or e.g. 300, 1h, 2d)");
        }
        let n: u32 = t[..split].parse().with_context(|| format!("TTL '{s}'"))?;
        let mult: u32 = match &t[split..] {
            "" | "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            "w" => 604_800,
            _ => bail!("invalid TTL unit in '{s}' (use s, m, h, d, w)"),
        };
        let v = n
            .checked_mul(mult)
            .with_context(|| format!("TTL '{s}' overflows"))?;
        if v > i32::MAX as u32 {
            bail!("TTL '{s}' exceeds 2^31-1 (RFC 2181 §8)");
        }
        Ok(Self::Fixed(v))
    }
}

/// Resolved TTLs for records the signer generates at or about the apex
/// (known once the apex SOA is seen).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApexTtls {
    pub nsec: u32,
    pub nsec3param: u32,
    pub dnskey: u32,
    pub cds: u32,
    pub zonemd: u32,
}

/// `(SOA TTL, SOA MINIMUM)` from the apex block.
fn soa_ttls(apex: &OwnerBlock) -> Option<(u32, u32)> {
    let mut ttl: Option<u32> = None;
    let mut minimum: Option<u32> = None;
    for r in apex.records.iter().filter(|r| r.rtype == types::T_SOA) {
        if r.rdata.len() < 22 {
            return None;
        }
        let m = u32::from_be_bytes(
            r.rdata[r.rdata.len() - 4..]
                .try_into()
                .expect("SOA minimum is 4 bytes"),
        );
        ttl = Some(ttl.map_or(r.ttl, |t| t.min(r.ttl)));
        minimum = Some(minimum.map_or(m, |x| x.min(m)));
    }
    Some((ttl?, minimum?))
}

fn resolve_apex_ttls(cfg: &SignConfig, apex: &OwnerBlock) -> Result<ApexTtls> {
    let soa = soa_ttls(apex);
    // Lowest TTL given in a published key's `.key` file (SEP keys only for CDS).
    let key_ttl = |sep_only: bool| -> Option<u32> {
        cfg.keys
            .iter()
            .filter(|k| k.is_published(cfg.now) && (!sep_only || k.signer.is_sep()))
            .filter_map(|k| k.ttl)
            .min()
    };
    let base = |spec: TtlSpec, flag: &str| -> Result<u32> {
        if let TtlSpec::Fixed(v) = spec {
            return Ok(v);
        }
        if spec == TtlSpec::Key {
            if !matches!(flag, "--dnskey-ttl" | "--cds-ttl") {
                bail!("{flag} cannot be 'key'");
            }
            if let Some(t) = key_ttl(flag == "--cds-ttl") {
                return Ok(t);
            }
            // No key file carries a TTL: fall back to the SOA TTL.
            return Ok(soa
                .with_context(|| format!("apex SOA required to derive the {flag} TTL"))?
                .0);
        }
        let (ttl, min) = soa.with_context(|| {
            format!("apex SOA required to derive the {flag} TTL (or give a fixed TTL)")
        })?;
        match spec {
            TtlSpec::Negative => Ok(ttl.min(min)),
            TtlSpec::Soa => Ok(ttl),
            TtlSpec::SoaMinimum => Ok(min),
            TtlSpec::Dnskey | TtlSpec::Nsec | TtlSpec::Key => bail!("{flag} cannot be '{spec:?}'"),
            TtlSpec::Fixed(v) => Ok(v),
        }
    };
    let nsec = base(cfg.nsec_ttl, "--nsec-ttl")?;
    let (ttl, minimum) = soa.context("zone apex requires an SOA")?;
    let required = ttl.min(minimum);
    if nsec != required {
        let msg = format!("RFC 9077 requires NSEC/NSEC3 TTL {required}, requested {nsec}");
        if !cfg.allow_nonstandard_denial_ttl {
            bail!("{msg}; use --allow-nonstandard-denial-ttl to override");
        }
        eprintln!("warning: {msg}");
    }
    let nsec3param = match cfg.nsec3param_ttl {
        TtlSpec::Nsec => nsec,
        s => base(s, "--nsec3param-ttl")?,
    };
    let dnskey = base(cfg.dnskey_ttl, "--dnskey-ttl")?;
    let cds = match cfg.cds_ttl {
        TtlSpec::Dnskey => dnskey,
        s => base(s, "--cds-ttl")?,
    };
    let zonemd = base(cfg.zonemd_ttl, "--zonemd-ttl")?;
    Ok(ApexTtls {
        nsec,
        nsec3param,
        dnskey,
        cds,
        zonemd,
    })
}

impl SignConfig {
    pub fn from_args(
        args: &SignArgs,
        budget: MemoryBudget,
        tmp_dir: PathBuf,
        threads: usize,
    ) -> Result<Self> {
        let wall = OffsetDateTime::now_utc().unix_timestamp();
        // `--now` relatives are against wall clock; inception/expiration against resolved now.
        let now = parse_time_arg(args.now.as_deref(), wall)?.unwrap_or(wall);
        u32::try_from(now).context("--now outside DNSSEC time range")?;
        let inception =
            u32::try_from(parse_time_arg(args.inception.as_deref(), now)?.unwrap_or(now))
                .context("--inception outside DNSSEC time range")?;
        let expiration = u32::try_from(
            parse_time_arg(args.expiration.as_deref(), now)?.unwrap_or(now + 30 * 86400),
        )
        .context("--expiration outside DNSSEC time range")?;

        let mut keys = Vec::new();
        if let Some(dir) = &args.key_dir {
            keys.extend(load_keys_from_dir(dir, &args.zone)?);
        }
        for k in &args.keys {
            keys.push(load_key_pair(k)?);
        }
        if keys.is_empty() {
            bail!("no keys loaded");
        }

        let salt = if args.nsec3_salt.is_empty() {
            Vec::new()
        } else {
            hex::decode(&args.nsec3_salt).context("nsec3-salt hex")?
        };

        let mut order = args.order;
        if args.zonemd.is_some() {
            order = OutputOrder::Canonical;
        }

        let mut zone = args.zone.to_ascii_lowercase();
        if !zone.ends_with('.') {
            zone.push('.');
        }

        if args.sign_batch_bytes.eq_ignore_ascii_case("auto") {
            bail!("--sign-batch-bytes does not accept 'auto' (use e.g. 512K)");
        }
        let sign_batch_bytes = parse_memory_limit(&args.sign_batch_bytes)
            .with_context(|| format!("--sign-batch-bytes {}", args.sign_batch_bytes))?;
        if args.sign_batch_owners == 0 {
            bail!("--sign-batch-owners must be >= 1");
        }
        if sign_batch_bytes == 0 {
            bail!("--sign-batch-bytes must be >= 1");
        }
        if args.sign_batch_tasks == 0 {
            bail!("--sign-batch-tasks must be >= 1");
        }
        if args.segment_bytes.eq_ignore_ascii_case("auto") {
            bail!("--segment-bytes does not accept 'auto' (use e.g. 16M)");
        }
        let segment_bytes = parse_memory_limit(&args.segment_bytes)
            .with_context(|| format!("--segment-bytes {}", args.segment_bytes))?;
        if args.segment_owners == 0 {
            bail!("--segment-owners must be >= 1");
        }
        if segment_bytes == 0 {
            bail!("--segment-bytes must be >= 1");
        }

        let sign_alg = {
            use crate::crypto::multi_alg::parse_algorithm_list;
            let mut opts = SignAlgOpts {
                coverage: args.multi_alg_policy.into(),
                rrsig_algorithms: None,
                ds_algorithms: None,
            };
            if let Some(s) = &args.rrsig_algorithms {
                opts.rrsig_algorithms =
                    Some(parse_algorithm_list(s).context("--rrsig-algorithms")?);
            }
            if let Some(s) = &args.ds_algorithms {
                opts.ds_algorithms = Some(parse_algorithm_list(s).context("--ds-algorithms")?);
            }
            if opts.rrsig_algorithms.is_some() && opts.coverage == crate::crypto::SignCoverage::All
            {
                // Explicit subset only makes sense under selective policy; the
                // resolver still accepts `all` when the list equals published.
                opts.coverage = crate::crypto::SignCoverage::MultiAlgRules;
            }
            opts
        };

        let extra_dnskeys = {
            use crate::crypto::peer_dnskey::{
                validate_peers_against_local, PeerDnskey, PeerDnskeyOrigin,
            };
            let mut peers = Vec::with_capacity(args.extra_dnskey.len());
            for (i, path) in args.extra_dnskey.iter().enumerate() {
                peers.push(
                    PeerDnskey::from_key_file(path, None, PeerDnskeyOrigin::Api)
                        .with_context(|| format!("--extra-dnskey[{i}] {}", path.display()))?,
                );
            }
            validate_peers_against_local(&keys, &peers, now, &sign_alg)
                .context("--extra-dnskey validation")?;
            peers
        };

        let offline = crate::crypto::offline_ksk::require_offline_ksk_mode(&keys)?;
        let skr = if let Some(path) = &args.skr {
            ensure!(
                offline,
                "--skr requires Engine: offline KSK stub(s) in --key-dir / --key \
                 (see docs/guides/offline-ksk.md)"
            );
            let txt = std::fs::read_to_string(path)
                .with_context(|| format!("reading --skr {}", path.display()))?;
            let skr = crate::crypto::offline_ksk::parse_skr(&txt)
                .with_context(|| format!("parsing --skr {}", path.display()))?;
            let skr_apex = skr.zone.trim_end_matches('.').to_ascii_lowercase();
            let arg_apex = args.zone.trim_end_matches('.').to_ascii_lowercase();
            ensure!(
                skr_apex == arg_apex,
                "--skr zone {} does not match --zone {}",
                skr.zone,
                args.zone
            );
            crate::crypto::offline_ksk::verify_skr_against_keys(
                &skr,
                &keys
                    .iter()
                    .filter(|k| k.signer.is_offline())
                    .cloned()
                    .collect::<Vec<_>>(),
            )
            .context("--skr signature verification")?;
            Some(skr)
        } else {
            ensure!(
                !offline,
                "Engine: offline KSK present but --skr was not set; \
                 offline KSK is opt-in (pass --skr <file> or remove the stub)"
            );
            None
        };

        Ok(Self {
            zone,
            input: args
                .input
                .clone()
                .context("--input is required (or --axfr-from to fetch the zone)")?,
            output: args.output.clone(),
            keys,
            denial: args.denial,
            nsec3_salt: salt,
            nsec3_iterations: args.nsec3_iterations,
            nsec_ttl: TtlSpec::parse(&args.nsec_ttl).context("--nsec-ttl")?,
            allow_nonstandard_denial_ttl: args.allow_nonstandard_denial_ttl,
            nsec3param_ttl: TtlSpec::parse(&args.nsec3param_ttl).context("--nsec3param-ttl")?,
            dnskey_ttl: TtlSpec::parse(&args.dnskey_ttl).context("--dnskey-ttl")?,
            cds_ttl: TtlSpec::parse(&args.cds_ttl).context("--cds-ttl")?,
            zonemd_ttl: TtlSpec::parse(&args.zonemd_ttl).context("--zonemd-ttl")?,
            budget,
            tmp_dir,
            threads,
            serial: args.serial,
            dnskey_policy: args.dnskey,
            extra_dnskeys,
            cds: args.cds,
            cds_digests: crate::crypto::ds::parse_cds_digest_list(&args.cds_digest)
                .context("--cds-digest")?,
            cdnskey: args.cdnskey,
            key_dir: args.key_dir.clone(),
            zonemd: args.zonemd,
            zonemd_scheme: args.zonemd_scheme,
            apex_txt: {
                let mut rules = Vec::with_capacity(args.apex_txt.len());
                for (i, spec) in args.apex_txt.iter().enumerate() {
                    rules.push(
                        crate::apex_txt::parse_cli_spec(spec)
                            .with_context(|| format!("--apex-txt[{i}]"))?,
                    );
                }
                rules
            },
            backend_version: args.backend_version,
            order,
            presorted: args.presorted,
            direct_io: args.direct_io,
            inception,
            expiration,
            jitter: args.jitter,
            now,
            progress_mode: ProgressMode::resolve(args.progress_lines, args.tui, args.quiet),
            sign_batch_owners: args.sign_batch_owners,
            sign_batch_bytes,
            sign_batch_tasks: args.sign_batch_tasks,
            segment_owners: args.segment_owners,
            segment_bytes,
            skr,
            sign_alg,
            rss_current: false,
        })
    }
}

fn check_sign_rss(cfg: &SignConfig) -> Result<()> {
    if cfg.rss_current {
        crate::mem::check_current_rss(cfg.budget.hard_limit())
    } else {
        crate::mem::check_rss(cfg.budget.hard_limit())
    }
}

/// Parse a signature-timing argument.
///
/// Accepts:
/// - absolute `YYYYMMDDHHMMSS` (UTC)
/// - absolute Unix timestamp (digits only)
/// - `now` (equals `base`)
/// - BIND-style relative `[+|-]N[s|mi|h|d|w|mo|y]` against `base`
/// - `now[+|-]N…` as sugar for the same relative form
pub(crate) fn parse_time_arg(s: Option<&str>, base: i64) -> Result<Option<i64>> {
    let Some(s) = s else { return Ok(None) };
    let s = s.trim();
    if s.is_empty() {
        bail!("empty time argument");
    }

    if s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit()) {
        let y: i32 = s[0..4].parse()?;
        let mo: u8 = s[4..6].parse()?;
        let d: u8 = s[6..8].parse()?;
        let h: u8 = s[8..10].parse()?;
        let mi: u8 = s[10..12].parse()?;
        let se: u8 = s[12..14].parse()?;
        let date = time::Date::from_calendar_date(y, time::Month::try_from(mo)?, d)?;
        let tod = time::Time::from_hms(h, mi, se)?;
        return Ok(Some(date.with_time(tod).assume_utc().unix_timestamp()));
    }

    if let Some(rest) = strip_prefix_ignore_ascii_case(s, "now") {
        if rest.is_empty() {
            return Ok(Some(base));
        }
        if rest.starts_with('+') || rest.starts_with('-') {
            let offset = parse_relative_offset(rest)?;
            return Ok(Some(base.checked_add(offset).context("time overflow")?));
        }
        bail!("invalid time after 'now' (expected +N… or -N…): {s}");
    }

    if s.starts_with('+') || s.starts_with('-') {
        let offset = parse_relative_offset(s)?;
        return Ok(Some(base.checked_add(offset).context("time overflow")?));
    }

    if s.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(Some(
            s.parse()
                .with_context(|| format!("invalid unix time '{s}'"))?,
        ));
    }

    bail!("invalid time '{s}' (use YYYYMMDDHHMMSS, unix time, or relative +30d / -1h / now+1w)");
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let pb = prefix.as_bytes();
    let sb = s.as_bytes();
    if sb.len() >= pb.len() && sb[..pb.len()].eq_ignore_ascii_case(pb) {
        Some(&s[pb.len()..])
    } else {
        None
    }
}

/// BIND dnssec-signzone style: `[+|-]N[s|mi|h|d|w|mo|y]` (bare N = seconds).
/// Months are 30 days and years 365 days, matching BIND's approximate offsets.
fn parse_relative_offset(s: &str) -> Result<i64> {
    let sign: i64 = if s.starts_with('-') { -1 } else { 1 };
    let body = &s[1..];
    if body.is_empty() {
        bail!("empty relative time");
    }
    let digit_end = body.bytes().take_while(u8::is_ascii_digit).count();
    if digit_end == 0 {
        bail!("relative time missing number: {s}");
    }
    let n: i64 = body[..digit_end]
        .parse()
        .with_context(|| format!("relative time number: {s}"))?;
    let unit = &body[digit_end..];
    let mult: i64 = match unit {
        "" | "s" => 1,
        "mi" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        "mo" => 30 * 86_400,
        "y" => 365 * 86_400,
        _ => bail!("unknown time unit '{unit}' in '{s}' (use s, mi, h, d, w, mo, y)"),
    };
    n.checked_mul(mult)
        .and_then(|v| v.checked_mul(sign))
        .with_context(|| format!("relative time overflow: {s}"))
}

#[derive(Debug, Clone)]
pub struct PhaseMetric {
    pub name: &'static str,
    pub wall_secs: f64,
    pub cpu_secs: f64,
}

/// A key pair that was loaded for this run.
#[derive(Debug, Clone)]
pub struct KeyFileInfo {
    pub key_file: PathBuf,
    pub private_file: PathBuf,
    pub key_tag: u16,
    pub algorithm: u8,
    pub flags: u16,
}

/// Absolute form of `p` for reporting (symlinks resolved when the file exists).
fn absolute_path(p: &std::path::Path) -> PathBuf {
    std::fs::canonicalize(p)
        .or_else(|_| std::path::absolute(p))
        .unwrap_or_else(|_| p.to_path_buf())
}

#[derive(Default)]
pub struct SignStats {
    /// Absolute input zone path and size.
    pub input: PathBuf,
    pub input_bytes: u64,
    /// Absolute path where the signed zone was written, and its size.
    pub output: PathBuf,
    pub output_bytes: u64,
    /// Key pairs loaded for this run.
    pub keys: Vec<KeyFileInfo>,
    pub records_parsed: u64,
    pub records_sorted: u64,
    pub records_merged: u64,
    pub owners: u64,
    pub rrsets_signed: u64,
    pub nsec3_records: u64,
    /// `nsec`, `nsec3`, or `nsec3optout`.
    pub denial_label: &'static str,
    pub phases: Vec<PhaseMetric>,
    pub window_wait_secs: f64,
    pub window_submitted: u64,
    pub window_inline: u64,
    pub window_max_in_flight: u64,
    pub window_max_pending: u64,
}

fn push_phase(
    stats: &mut SignStats,
    name: &'static str,
    start: std::time::Instant,
    cpu_start: f64,
) {
    stats.phases.push(PhaseMetric {
        name,
        wall_secs: start.elapsed().as_secs_f64(),
        cpu_secs: (crate::mem::cpu_time_seconds() - cpu_start).max(0.0),
    });
}

/// Stream the signed body into the final output, reporting byte progress
/// (this is a large serial copy; without ticks the phase looks hung).
fn copy_body_with_progress(
    body_path: &std::path::Path,
    out: &mut OutputWriter,
    progress: &mut Progress,
    direct: bool,
    total: u64,
) -> Result<()> {
    use std::io::Read;
    let mut src = crate::mem::SpillReader::open(body_path, direct)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    progress.tick_bytes(0, total, "copying signed body");
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_raw(&buf[..n])?;
        done += n as u64;
        progress.tick_bytes(done, total, "copying signed body");
    }
    ensure!(done == total, "incomplete signed body");
    Ok(())
}

fn snapshot_window(stats: &mut SignStats, window: &SignWindow) {
    let w = window.window_stats();
    stats.window_wait_secs = w.wait_blocked_secs;
    stats.window_submitted = w.submitted;
    stats.window_inline = w.inline_jobs;
    stats.window_max_in_flight = w.max_in_flight;
    stats.window_max_pending = w.max_pending;
}

pub struct SignPipeline {
    cfg: SignConfig,
    plan: SigningPlan,
    /// Set when the apex block is first seen (always the first owner).
    apex_ttls: std::sync::OnceLock<ApexTtls>,
    /// Queued after apex inject when `--backend-version` is set; drained in
    /// canonical owner order.
    pending_backend_version: std::sync::Mutex<Option<OwnerBlock>>,
    /// Matched SKR bundle RRSIGs for apex DNSKEY/CDS/CDNSKEY (opt-in offline KSK).
    skr_bundle: std::sync::OnceLock<crate::crypto::offline_ksk::SkrBundle>,
    /// Warn once when the zone publishes DELEG without an ADT DNSKEY.
    deleg_adt_warned: std::sync::atomic::AtomicBool,
}

impl SignPipeline {
    pub fn new(cfg: SignConfig) -> Result<Self> {
        if cfg.skr.is_some() {
            ensure!(
                crate::crypto::offline_ksk::has_offline_ksk(&cfg.keys),
                "internal: SKR set without Engine: offline keys"
            );
        } else {
            ensure!(
                !crate::crypto::offline_ksk::has_offline_ksk(&cfg.keys),
                "Engine: offline KSK requires --skr (opt-in)"
            );
        }
        let plan = SigningPlan::with_opts(
            &cfg.keys,
            &cfg.zone,
            cfg.now,
            cfg.inception,
            cfg.expiration,
            cfg.jitter,
            &cfg.sign_alg,
        )?;
        if plan.dnskey_is_offline() {
            ensure!(
                cfg.skr.is_some(),
                "offline KSK signing plan requires an SKR"
            );
        }
        Ok(Self {
            cfg,
            plan,
            apex_ttls: std::sync::OnceLock::new(),
            pending_backend_version: std::sync::Mutex::new(None),
            skr_bundle: std::sync::OnceLock::new(),
            deleg_adt_warned: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn skr_rrsigs_for(&self, rtype: RrType) -> Option<Vec<crate::crypto::offline_ksk::SkrRrsig>> {
        let b = self.skr_bundle.get()?;
        let covered = rtype;
        Some(
            b.rrsigs
                .iter()
                .filter(|s| {
                    s.rdata.len() >= 2 && u16::from_be_bytes([s.rdata[0], s.rdata[1]]) == covered
                })
                .cloned()
                .collect(),
        )
    }

    fn take_pending_backend_version_before(
        &self,
        next: &crate::name::SortKey,
    ) -> Option<OwnerBlock> {
        let mut g = self
            .pending_backend_version
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match g.as_ref() {
            Some(b) if b.key <= *next => g.take(),
            _ => None,
        }
    }

    fn take_remaining_backend_version(&self) -> Option<OwnerBlock> {
        self.pending_backend_version
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
    }

    /// Resolve generated-record TTLs from the apex SOA, then add the apex DNSSEC records.
    fn inject_apex(
        &self,
        mut block: OwnerBlock,
        nsec3param: Option<Vec<u8>>,
    ) -> Result<OwnerBlock> {
        if block
            .records
            .iter()
            .filter(|r| r.rtype == types::T_SOA)
            .count()
            != 1
            || !block.records.iter().any(|r| r.rtype == types::T_NS)
        {
            bail!("zone apex requires exactly one SOA and an NS RRset");
        }
        let before = block.records.len();
        block.records.retain(|r| r.rtype != types::T_ZONEMD);
        if before != block.records.len() && self.cfg.zonemd.is_none() {
            eprintln!("warning: removed existing apex ZONEMD; specify --zonemd to regenerate it");
        }
        let ttls = resolve_apex_ttls(&self.cfg, &block)?;
        self.apex_ttls
            .set(ttls)
            .map_err(|_| anyhow::anyhow!("duplicate apex"))?;
        let mut block = inject_apex_dnssec(
            block,
            &self.cfg.keys,
            self.cfg.now,
            self.cfg.dnskey_policy,
            &self.cfg.extra_dnskeys,
            self.cfg.cds,
            self.cfg.cdnskey,
            self.cfg.key_dir.as_deref(),
            (ttls.dnskey, ttls.cds),
            &self.cfg.cds_digests,
            nsec3param.map(|rd| (rd, ttls.nsec3param)),
        )?;
        if !self.cfg.apex_txt.is_empty() {
            let serial = soa_serial_from_block(&block).context("apex SOA for apex-txt")?;
            let soa_ttl = block
                .records
                .iter()
                .find(|r| r.rtype == types::T_SOA)
                .map(|r| r.ttl)
                .unwrap_or(3600);
            let mut as_tuples: Vec<(u16, u32, Vec<u8>)> = block
                .records
                .iter()
                .map(|r| (r.rtype, r.ttl, r.rdata.clone()))
                .collect();
            crate::apex_txt::strip_owned_txt(&mut as_tuples, &self.cfg.apex_txt);
            block.records = as_tuples
                .into_iter()
                .map(|(rtype, ttl, rdata)| crate::rr::RecordRef { rtype, ttl, rdata })
                .collect();
            for (ttl, rdata) in
                crate::apex_txt::render_owned_txt(&self.cfg.apex_txt, serial, soa_ttl)?
            {
                if !block
                    .records
                    .iter()
                    .any(|r| r.rtype == types::T_TXT && r.rdata == rdata)
                {
                    block.push(types::T_TXT, ttl, rdata);
                }
            }
            block.sort_records();
        }
        if self.cfg.backend_version {
            let serial = soa_serial_from_block(&block).context("apex SOA for backend-version")?;
            let soa_ttl = block
                .records
                .iter()
                .find(|r| r.rtype == types::T_SOA)
                .map(|r| r.ttl)
                .unwrap_or(3600);
            let bv = crate::backend_version::make_owner_block(&self.cfg.zone, serial, soa_ttl)?;
            *self
                .pending_backend_version
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(bv);
        }
        self.plan.check_apex(&block)?;
        if self.plan.dnskey_is_offline() {
            let skr = self
                .cfg
                .skr
                .as_ref()
                .context("offline KSK mode missing SKR")?;
            let want = apex_rrset_from_block(&block)?;
            let bundle = crate::crypto::offline_ksk::match_bundle(skr, &want, self.cfg.now, 0)
                .context("matching SKR bundle to apex")?;
            self.skr_bundle
                .set(bundle.clone())
                .map_err(|_| anyhow::anyhow!("duplicate SKR bundle install"))?;
        }
        Ok(block)
    }

    fn apex_ttls(&self) -> ApexTtls {
        *self
            .apex_ttls
            .get()
            .expect("apex is processed before any denial record is built")
    }

    /// Runs parse through write. Returns progress still open so the CLI can
    /// drive the trailing `finalize` phase (sync / publish / spill cleanup)
    /// before tearing down the TUI and printing `--stats`.
    pub fn run(&mut self) -> Result<(SignStats, Progress)> {
        self.apex_ttls.take();
        let mut stats = SignStats {
            denial_label: match self.cfg.denial {
                DenialMode::Nsec => "nsec",
                DenialMode::Nsec3 => "nsec3",
                DenialMode::Nsec3OptOut => "nsec3optout",
            },
            ..Default::default()
        };
        stats.input = absolute_path(&self.cfg.input);
        stats.input_bytes = std::fs::metadata(&self.cfg.input)
            .map(|m| m.len())
            .unwrap_or(0);
        stats.keys = self
            .cfg
            .keys
            .iter()
            .map(|k| KeyFileInfo {
                key_file: absolute_path(&k.key_file),
                private_file: absolute_path(&k.private_file),
                key_tag: k.key_tag,
                algorithm: k.algorithm.number(),
                flags: k.flags,
            })
            .collect();
        // Stages shown in the progress UI depend on denial mode and ZONEMD.
        // NSEC signs denial records during the scan. NSEC3 (and opt-out) add a
        // hash-chain stage and a later sign stage.
        let nsec3_mode = self.cfg.denial.is_nsec3();
        let opt_out = self.cfg.denial.opt_out();
        let scan_phase: &'static str = if nsec3_mode { "scan+sign" } else { "nsec sign" };
        let chain_phase: &'static str = if opt_out {
            "nsec3 opt-out chain"
        } else {
            "nsec3 chain"
        };
        let nsec3_sign_phase: &'static str = if opt_out {
            "nsec3 opt-out sign"
        } else {
            "nsec3 sign"
        };
        let canonical = matches!(self.cfg.order, OutputOrder::Canonical);
        let mut phase_names = if self.cfg.presorted {
            vec![scan_phase]
        } else {
            vec!["parse", "sort", scan_phase]
        };
        if nsec3_mode {
            phase_names.push(chain_phase);
        }
        if canonical {
            if nsec3_mode {
                phase_names.push(nsec3_sign_phase);
            }
            if self.cfg.zonemd.is_some() {
                phase_names.push("zonemd");
            }
            phase_names.push("merge+write");
        } else {
            phase_names.push("write body");
            if nsec3_mode {
                phase_names.push(nsec3_sign_phase);
            }
            phase_names.push("write file");
        }
        // sync / publish / tmp cleanup run in the CLI after this returns.
        phase_names.push("finalize");
        let progress = Progress::new(self.cfg.progress_mode, &phase_names);
        let apex_key = encode_sort_key(&self.cfg.zone, &self.cfg.zone).context("apex sort key")?;

        // Phase 1: parse into sort arena shards (may spill sorted runs as
        // arenas fill). Progress is shared with shard/spill worker threads.
        let reader = ZoneReader::new(ZoneReaderConfig {
            apex: self.cfg.zone.clone(),
            chunk_size: self.cfg.budget.parse_chunk_size(),
            threads: self.cfg.threads,
            keep_dnssec: false,
        });
        // Parser scratch plus one owner on each side of the rendezvous.
        let owner_limit = (self.cfg.budget.remaining() / 32).min(16 << 20);
        let _presorted_memory = if self.cfg.presorted {
            Some(self.cfg.budget.reserve((5 << 20) + 2 * owner_limit)?)
        } else {
            None
        };
        type Blocks = Box<dyn Iterator<Item = Result<OwnerBlock>> + Send>;
        let retained = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (merged, owner_total, mut progress): (Blocks, _, _) = if self.cfg.presorted {
            (
                Box::new(reader.presorted_counted(
                    &self.cfg.input,
                    retained.clone(),
                    owner_limit,
                )?),
                0,
                progress,
            )
        } else {
            let progress = std::sync::Arc::new(std::sync::Mutex::new(progress));
            let mut phase_start = std::time::Instant::now();
            let mut phase_cpu = crate::mem::cpu_time_seconds();
            progress
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .phase("parse");
            let spill_notify: std::sync::Arc<dyn Fn(SpillEvent) + Send + Sync> = {
                let progress = std::sync::Arc::clone(&progress);
                // Parse shards spill concurrently, each with its own run counter;
                // key by `shard-N/run-NNNNNN.bin` so every spill gets its own line.
                fn spill_name(path: &std::path::Path) -> String {
                    let file = path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "run.bin".into());
                    match path
                        .parent()
                        .and_then(|p| p.file_name())
                        .map(|s| s.to_string_lossy().into_owned())
                    {
                        Some(dir) if dir.starts_with("shard-") => format!("{dir}/{file}"),
                        _ => file,
                    }
                }
                std::sync::Arc::new(move |ev: SpillEvent| match ev {
                    SpillEvent::Begin {
                        path,
                        owners,
                        bytes,
                        ..
                    } => {
                        let name = spill_name(&path);
                        progress.lock().unwrap_or_else(|p| p.into_inner()).activity(
                            &name,
                            &format!(
                                "spilling {name} in background ({} owners, {}) — parse continues",
                                owners,
                                format_bytes(bytes),
                            ),
                        );
                    }
                    SpillEvent::End { path, .. } => {
                        progress
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .clear_activity(&spill_name(&path));
                    }
                })
            };
            let progress_cb = std::sync::Arc::clone(&progress);
            let (records_parsed, parts) = reader.parse_to_sort(
                &self.cfg.input,
                &self.cfg.budget,
                self.cfg.tmp_dir.clone(),
                self.cfg.direct_io,
                std::sync::Arc::clone(&spill_notify),
                &move |done, total| {
                    progress_cb
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .tick_bytes(done, total, "records");
                },
            )?;
            stats.records_parsed = records_parsed;
            stats.records_sorted = records_parsed;
            progress
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .done_phase(&format!("{} records parsed", stats.records_parsed));

            push_phase(&mut stats, "parse", phase_start, phase_cpu);
            phase_start = std::time::Instant::now();
            phase_cpu = crate::mem::cpu_time_seconds();
            progress
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .phase("sort");
            let finish = match parts {
                crate::zonefile::ParseSortParts::Single(arena) => {
                    let mut notify = |ev: SpillEvent| spill_notify(ev);
                    arena.finish_notified(&mut notify)?
                }
                crate::zonefile::ParseSortParts::Sharded {
                    paths,
                    owner_estimate,
                } => crate::sort::SortFinish::Runs {
                    paths,
                    owner_estimate,
                },
            };
            let owner_total = finish.owner_estimate();
            let merged = merge_runs_bounded(finish, &self.cfg.budget, self.cfg.direct_io)?;
            progress
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .done_phase(&format!("sorted runs ready (~{} owners)", owner_total));
            push_phase(&mut stats, "sort", phase_start, phase_cpu);
            drop(spill_notify);
            let progress = std::sync::Arc::try_unwrap(progress)
                .map_err(|_| anyhow::anyhow!("progress still shared after parse"))?
                .into_inner()
                .map_err(|_| anyhow::anyhow!("progress mutex poisoned"))?;
            (Box::new(merged), owner_total, progress)
        };
        let mut phase_start = std::time::Instant::now();
        let mut phase_cpu = crate::mem::cpu_time_seconds();

        // Stream the merged owners once, writing the body while collecting
        // spillable tuples for the subsequent NSEC3 pass.
        progress.phase(scan_phase);
        let body_path = self.cfg.tmp_dir.join("signed-body.txt");
        // ZONEMD: emit wire-only (no presentation scratch). Digest from the
        // wire spill, then one wire→presentation pass into the final file.
        let zonemd_hash = self.cfg.zonemd;
        let wire_only = zonemd_hash.is_some();
        let body_spill_path = self.cfg.tmp_dir.join("zonemd-body.spill");
        let available = self.cfg.budget.remaining();
        let _io = self
            .cfg
            .budget
            .reserve((available / 8).clamp(4 << 20, 32 << 20))?;
        let window_bytes = (available / 6).min(512 << 20);
        let batch_bytes = window_bytes / 4;
        // One open batch, two queued batches, and the batch being written.
        let _jobs = self.cfg.budget.reserve(window_bytes + 4 * batch_bytes)?;
        let mut body = if wire_only {
            EmitWriter::spawn_spill(SpillWriter::create(&body_spill_path, self.cfg.direct_io)?)?
        } else {
            EmitWriter::spawn(OutputWriter::scratch(&body_path, self.cfg.direct_io)?, None)?
        };
        let segment_bytes = (available / 5).min(768 << 20);
        let mut window = SignWindow::with_render(self.cfg.threads, window_bytes, !wire_only);

        let scan_cfg = ZoneScanConfig {
            apex: self.cfg.zone.clone(),
            apex_key: apex_key.clone(),
            serial_policy: self.cfg.serial,
            now_unix: self.cfg.now,
            nsec3_opt_out: self.cfg.denial.opt_out(),
            denial_nsec3: self.cfg.denial.is_nsec3(),
            has_zonemd: self.cfg.zonemd.is_some(),
        };
        let mut scan =
            ZoneScan::with_spill(scan_cfg.clone(), &self.cfg.tmp_dir, self.cfg.direct_io);
        let nsec3_mem = if nsec3_mode { available / 4 } else { 0 };
        let _tuples = self.cfg.budget.reserve(nsec3_mem)?;
        let mut nsec3 = if self.cfg.denial.is_nsec3() {
            Some(Nsec3ChainBuilder::with_io(
                Nsec3Params {
                    hash_alg: 1,
                    flags: if self.cfg.denial.opt_out() { 1 } else { 0 },
                    iterations: self.cfg.nsec3_iterations,
                    salt: self.cfg.nsec3_salt.clone(),
                    apex: self.cfg.zone.clone(),
                },
                self.cfg.tmp_dir.clone(),
                nsec3_mem,
                self.cfg.direct_io,
            ))
        } else {
            None
        };

        let mut apex_injected = false;
        // Merge emits unique owners; owner_total from sort is an upper bound when
        // spill runs may still coalesce. Track as we go and tighten display total.
        let mut owners_seen = 0u64;
        let mut batch: Option<SignJob> = None;
        let mut batch_units = 0usize;
        let mut segmented_soa: Option<u32> = None;

        // Serial scanning uses the same allowance for lookahead and the
        // current owner. The parallel path shares it across ordered segments.
        let scan_memory = self.cfg.budget.reserve(segment_bytes)?;
        if nsec3_mode && self.cfg.threads > 1 {
            segmented_soa = self.run_segmented(
                merged,
                owner_total,
                &apex_key,
                scan_cfg,
                &mut window,
                &mut body,
                nsec3.as_mut().expect("nsec3 builder for segmented mode"),
                &mut stats,
                &mut progress,
                segment_bytes,
            )?;
        } else {
            for block in merged {
                let block = block?;
                if self.cfg.backend_version
                    && crate::backend_version::is_backend_version_owner(
                        &block.owner,
                        &self.cfg.zone,
                    )
                {
                    continue;
                }
                stats.records_merged += block.records.len() as u64;
                owners_seen += 1;

                // Inject apex DNSKEY etc. when we see apex
                let mut block = block;
                if block.key == apex_key && !apex_injected {
                    block = self
                        .inject_apex(block, nsec3.as_ref().map(|n| n.params.nsec3param_rdata()))?;
                    apex_injected = true;
                } else if !apex_injected {
                    bail!("zone has no records at the apex {}", self.cfg.zone);
                }

                while let Some(bv) = self.take_pending_backend_version_before(&block.key) {
                    owners_seen += 1;
                    ensure!(
                        block_est_bytes(&bv, &self.cfg.keys) <= segment_bytes / 2,
                        "owner {} exceeds scan budget",
                        bv.owner
                    );
                    self.enqueue_events(
                        scan.push(bv)?,
                        &mut nsec3,
                        &mut batch,
                        &mut batch_units,
                        &mut window,
                        &mut body,
                        &mut stats,
                    )?;
                }

                ensure!(
                    block_est_bytes(&block, &self.cfg.keys) <= segment_bytes / 2,
                    "owner {} exceeds scan budget",
                    block.owner
                );
                self.enqueue_events(
                    scan.push(block)?,
                    &mut nsec3,
                    &mut batch,
                    &mut batch_units,
                    &mut window,
                    &mut body,
                    &mut stats,
                )?;
                if owners_seen & 0x3ff == 0 {
                    check_sign_rss(&self.cfg)?;
                    let total = owner_total.max(owners_seen);
                    progress.tick_frac(
                        owners_seen,
                        total,
                        "owners",
                        &format!("{} rrsets signed", window.signed_count()),
                    );
                }
            }
            if let Some(bv) = self.take_remaining_backend_version() {
                ensure!(
                    block_est_bytes(&bv, &self.cfg.keys) <= segment_bytes / 2,
                    "owner {} exceeds scan budget",
                    bv.owner
                );
                self.enqueue_events(
                    scan.push(bv)?,
                    &mut nsec3,
                    &mut batch,
                    &mut batch_units,
                    &mut window,
                    &mut body,
                    &mut stats,
                )?;
            }
            self.enqueue_events(
                scan.finish()?,
                &mut nsec3,
                &mut batch,
                &mut batch_units,
                &mut window,
                &mut body,
                &mut stats,
            )?;

            self.flush_batch(
                &mut batch,
                &mut batch_units,
                &mut window,
                &mut body,
                &mut stats,
            )?;
        }
        drop(scan_memory);
        // Drain all in-flight signing before final phase.
        while let Some(job) = window.wait_ready() {
            body.send(job)?;
        }
        window.check_error()?;
        let soa_serial = segmented_soa
            .or_else(|| scan.soa_serial())
            .context("missing apex SOA")?;
        if self.cfg.presorted {
            stats.records_parsed = retained.load(std::sync::atomic::Ordering::Relaxed);
        }
        let (signatures, mut expected_bytes) = body.finish()?;
        stats.rrsets_signed += signatures;
        progress.done_phase(&format!(
            "{} owners, {} rrsets signed",
            stats.owners, stats.rrsets_signed
        ));

        push_phase(&mut stats, scan_phase, phase_start, phase_cpu);
        phase_start = std::time::Instant::now();
        phase_cpu = crate::mem::cpu_time_seconds();
        // NSEC3 chain: order the spilled hash tuples and link successors.
        // Mostly sort/IO with no per-item progress, so it is its own phase.
        let nsec3_path = self.cfg.tmp_dir.join("signed-nsec3.txt");
        let nsec3_spill_path = self.cfg.tmp_dir.join("zonemd-nsec3.spill");
        let mut has_nsec3_file = false;

        let nsec3_records = match nsec3.take() {
            Some(builder) => {
                progress.phase(chain_phase);
                let nsec3_total = builder.names_added();
                let sorting = if opt_out {
                    "sorting opt-out hashes..."
                } else {
                    "sorting hashes..."
                };
                progress.tick_frac(0, nsec3_total, "nsec3", sorting);
                let records = builder.finish()?;
                stats.nsec3_records = records.len() as u64;
                let chained = if opt_out {
                    format!("{} nsec3 opt-out records chained", records.len())
                } else {
                    format!("{} nsec3 records chained", records.len())
                };
                progress.done_phase(&chained);
                push_phase(&mut stats, chain_phase, phase_start, phase_cpu);
                phase_start = std::time::Instant::now();
                phase_cpu = crate::mem::cpu_time_seconds();
                Some(records)
            }
            None => None,
        };

        if canonical {
            // NSEC3: presentation scratch (no ZONEMD) or wire spill (ZONEMD).
            if let Some(records) = nsec3_records {
                progress.phase(nsec3_sign_phase);
                let mut nsec3_writer = if wire_only {
                    EmitWriter::spawn_spill(SpillWriter::create(
                        &nsec3_spill_path,
                        self.cfg.direct_io,
                    )?)?
                } else {
                    EmitWriter::spawn(
                        OutputWriter::scratch(&nsec3_path, self.cfg.direct_io)?,
                        None,
                    )?
                };
                self.sign_nsec3_chain(
                    records,
                    &mut nsec3_writer,
                    &mut window,
                    &mut stats,
                    &mut progress,
                )?;
                let (signed, bytes) = nsec3_writer.finish()?;
                stats.rrsets_signed += signed;
                expected_bytes += bytes;
                has_nsec3_file = true;
                let signed_msg = if opt_out {
                    format!("{} nsec3 opt-out records signed", stats.nsec3_records)
                } else {
                    format!("{} nsec3 records signed", stats.nsec3_records)
                };
                progress.done_phase(&signed_msg);
                push_phase(&mut stats, nsec3_sign_phase, phase_start, phase_cpu);
                phase_start = std::time::Instant::now();
                phase_cpu = crate::mem::cpu_time_seconds();
            }

            // Hash spilled wire RRs, then sign the ZONEMD RRset.
            let mut extra_lines = Vec::new();
            if let Some(hash) = zonemd_hash {
                progress.phase("zonemd");
                let scheme = self.cfg.zonemd_scheme;
                let nsec3_spill = if has_nsec3_file {
                    Some(nsec3_spill_path.as_path())
                } else {
                    None
                };
                let digest = match scheme {
                    ZonemdScheme::Simple => {
                        progress.activity(
                            "zonemd",
                            "hashing zone in canonical order (SIMPLE, single-threaded)...",
                        );
                        let mut hasher = ZonemdHasher::new(hash, &self.cfg.zone);
                        hasher.set_serial(soa_serial);
                        merge_spills_hash(
                            &body_spill_path,
                            nsec3_spill,
                            &self.cfg.zone,
                            &mut hasher,
                            self.cfg.direct_io,
                        )?;
                        progress.clear_activity("zonemd");
                        let (_serial, _scheme, _alg, digest) = hasher.finish();
                        digest
                    }
                    ZonemdScheme::Merkle3 => {
                        progress.activity(
                            "zonemd",
                            "hashing RRsets into MERKLE3 tree (parallel, out-of-core)...",
                        );
                        let m3_dir = self.cfg.tmp_dir.join("zonemd-merkle3");
                        let digest = merge_spills_merkle3(
                            &body_spill_path,
                            nsec3_spill,
                            &self.cfg.zone,
                            hash,
                            &m3_dir,
                            self.cfg.direct_io,
                        )?;
                        progress.clear_activity("zonemd");
                        digest
                    }
                };
                let serial = soa_serial;
                let zonemd_rdata = ZonemdHasher::rdata_scheme(serial, scheme, hash, &digest);
                let zonemd_ttl = self.apex_ttls().zonemd;
                let zonemd_line = ZonemdHasher::presentation_scheme(
                    &self.cfg.zone,
                    zonemd_ttl,
                    serial,
                    scheme,
                    hash,
                    &digest,
                );
                extra_lines.push(zonemd_line);
                for k in self.plan.keys(&self.cfg.keys, types::T_ZONEMD) {
                    let sig = sign_rrset(
                        &self.cfg.zone,
                        types::T_ZONEMD,
                        zonemd_ttl,
                        &[&zonemd_rdata],
                        k,
                        self.cfg.inception,
                        self.expiration_for(&self.cfg.zone, types::T_ZONEMD),
                    )?;
                    extra_lines.push(rrsig_to_presentation(&self.cfg.zone, zonemd_ttl, &sig)?);
                    stats.rrsets_signed += 1;
                }
                progress.done_phase(match scheme {
                    ZonemdScheme::Simple => "ZONEMD SIMPLE computed and signed",
                    ZonemdScheme::Merkle3 => "ZONEMD MERKLE3 computed and signed",
                });
                push_phase(&mut stats, "zonemd", phase_start, phase_cpu);
                phase_start = std::time::Instant::now();
                phase_cpu = crate::mem::cpu_time_seconds();
            }

            // Final output: wire→presentation (ZONEMD) or presentation merge.
            progress.phase("merge+write");
            let mut final_out = OutputWriter::create(&self.cfg.output)?;
            let merge_msg = if wire_only && !has_nsec3_file {
                "rendering signed zone from wire spill..."
            } else if wire_only && opt_out {
                "merging wire body + NSEC3 opt-out into final output..."
            } else if wire_only {
                "merging wire body + NSEC3 into final output..."
            } else if !has_nsec3_file {
                "writing signed NSEC zone..."
            } else if opt_out {
                "merging body + NSEC3 opt-out into final output..."
            } else {
                "merging body + NSEC3 into final output..."
            };
            progress.activity("merge", merge_msg);
            if wire_only {
                let written = merge_wire_to_presentation(
                    &body_spill_path,
                    if has_nsec3_file {
                        Some(nsec3_spill_path.as_path())
                    } else {
                        None
                    },
                    &self.cfg.zone,
                    &extra_lines,
                    &mut final_out,
                    self.cfg.direct_io,
                )?;
                // Emit counted spill records, not presentation bytes.
                expected_bytes = written;
            } else {
                expected_bytes += extra_lines.iter().map(|s| line_bytes(s)).sum::<u64>();
                merge_presentation(
                    &body_path,
                    if has_nsec3_file {
                        Some(&nsec3_path)
                    } else {
                        None
                    },
                    &self.cfg.zone,
                    &extra_lines,
                    &mut final_out,
                    self.cfg.direct_io,
                )?;
            }
            final_out.flush()?;
            progress.clear_activity("merge");
            progress.done_phase(&format!("output {}", self.cfg.output.display()));
            push_phase(&mut stats, "merge+write", phase_start, phase_cpu);
        } else {
            // Body first (large serial copy), then NSEC3 appended in order.
            progress.phase("write body");
            let mut final_out = OutputWriter::create(&self.cfg.output)?;
            copy_body_with_progress(
                &body_path,
                &mut final_out,
                &mut progress,
                self.cfg.direct_io,
                expected_bytes,
            )?;
            if nsec3_records.is_none() {
                final_out.flush()?;
            }
            progress.done_phase("signed body written");
            push_phase(&mut stats, "write body", phase_start, phase_cpu);
            phase_start = std::time::Instant::now();
            phase_cpu = crate::mem::cpu_time_seconds();

            if let Some(records) = nsec3_records {
                progress.phase(nsec3_sign_phase);
                let mut final_writer = EmitWriter::spawn(final_out, None)?;
                self.sign_nsec3_chain(
                    records,
                    &mut final_writer,
                    &mut window,
                    &mut stats,
                    &mut progress,
                )?;
                let (signed, bytes) = final_writer.finish()?;
                stats.rrsets_signed += signed;
                expected_bytes += bytes;
                let signed_msg = if opt_out {
                    format!("{} nsec3 opt-out records signed", stats.nsec3_records)
                } else {
                    format!("{} nsec3 records signed", stats.nsec3_records)
                };
                progress.done_phase(&signed_msg);
                push_phase(&mut stats, nsec3_sign_phase, phase_start, phase_cpu);
            }

            // WorkDir owns all scratch cleanup, including --skip-clean.
            phase_start = std::time::Instant::now();
            phase_cpu = crate::mem::cpu_time_seconds();
            progress.phase("write file");
            stats.output = absolute_path(&self.cfg.output);
            stats.output_bytes = std::fs::metadata(&self.cfg.output)?.len();
            progress.done_phase(&format!(
                "{} ({})",
                stats.output.display(),
                format_bytes(stats.output_bytes as usize)
            ));
            push_phase(&mut stats, "write file", phase_start, phase_cpu);
        }

        if stats.output.as_os_str().is_empty() {
            stats.output = absolute_path(&self.cfg.output);
            stats.output_bytes = std::fs::metadata(&self.cfg.output)?.len();
        }
        ensure!(
            expected_bytes == stats.output_bytes,
            "incomplete signed zone: expected {expected_bytes} bytes, wrote {}",
            stats.output_bytes
        );
        snapshot_window(&mut stats, &window);
        let extra = if zonemd_hash.is_some() {
            self.plan.keys(&self.cfg.keys, types::T_ZONEMD).len() as u64
        } else {
            0
        };
        ensure!(
            stats.rrsets_signed > 0 && stats.rrsets_signed == window.signed_count() + extra,
            "incomplete signature output"
        );
        // Leave `finalize` pending for the CLI (sync, publish, tmp cleanup).
        Ok((stats, progress))
    }

    /// Prepare, sign, and emit the NSEC3 chain in order (parallel signing via
    /// `window`; the producer here only builds jobs and reports progress).
    fn sign_nsec3_chain(
        &self,
        records: crate::denial::nsec3::Nsec3ChainIter,
        writer: &mut EmitWriter,
        window: &mut SignWindow,
        stats: &mut SignStats,
        progress: &mut Progress,
    ) -> Result<()> {
        let total = records.len() as u64;
        let mut emitted = 0;
        let mut batch: Option<SignJob> = None;
        let mut batch_units = 0usize;
        for (i, rec) in records.enumerate() {
            if i & 0x3fff == 0 {
                check_sign_rss(&self.cfg)?;
            }
            let job = self.prepare_nsec3_job(&rec?, window.next_seq());
            emitted += 1;
            self.enqueue_batched(job, &mut batch, &mut batch_units, window, writer, stats)?;
            let unit = if self.cfg.denial.opt_out() {
                "nsec3 opt-out"
            } else {
                "nsec3"
            };
            progress.tick_frac(
                i as u64 + 1,
                total,
                unit,
                &format!("{} rrsets signed", window.signed_count()),
            );
        }
        ensure!(emitted == total && total > 0, "incomplete NSEC3 chain");
        self.flush_batch(&mut batch, &mut batch_units, window, writer, stats)?;
        while let Some(job) = window.wait_ready() {
            writer.send(job)?;
        }
        window.check_error()?;
        Ok(())
    }

    /// NSEC3 segments normally split at apex children. A hard byte cap
    /// can split a subtree; carry its outer cut and stitch included names.
    #[allow(clippy::too_many_arguments)]
    fn run_segmented(
        &self,
        merged: impl Iterator<Item = Result<OwnerBlock>>,
        owner_total: u64,
        apex_key: &crate::name::SortKey,
        scan_cfg: ZoneScanConfig,
        window: &mut SignWindow,
        out: &mut EmitWriter,
        nsec3: &mut Nsec3ChainBuilder,
        stats: &mut SignStats,
        progress: &mut Progress,
        segment_budget_bytes: usize,
    ) -> Result<Option<u32>> {
        let max_segments = self.cfg.threads.clamp(1, 16);
        let hard_segment = segment_budget_bytes / max_segments.min(4);
        let mut soa_serial: Option<u32> = None;
        let mut prev_included: Option<(String, crate::name::SortKey)> = None;
        let mut batch: Option<SignJob> = None;
        let mut batch_units = 0usize;
        let mut owners_seen = 0u64;

        std::thread::scope(|s| -> Result<()> {
            let mut segment: Vec<OwnerBlock> = Vec::new();
            let mut seg_bytes = 0usize;
            let mut seg_child: Option<String> = None;
            let mut current_cut: Option<crate::name::SortKey> = None;
            let mut current_cut_dname = false;
            let mut segment_cut = None;
            let mut segment_cut_dname = false;
            let mut apex_injected = false;
            let mut in_flight_bytes = 0usize;
            // Each handle owns exactly one ordered result. Never wait for
            // a channel whose producer might have failed before sending.
            let mut pending: std::collections::VecDeque<(
                usize,
                std::thread::ScopedJoinHandle<'_, Result<SegmentResult>>,
            )> = Default::default();

            macro_rules! process_result {
                ($res:expr) => {{
                    let mut res: SegmentResult = $res?;
                    // Stitch ENTs between the previous segment's last
                    // included owner and this segment's first included owner.
                    if let (Some((po, pk)), Some((co, ck, cclass))) =
                        (&prev_included, &res.first_included)
                    {
                        for (o, _) in crate::zone::scan::ents_between(
                            po,
                            pk,
                            co,
                            ck,
                            &self.cfg.zone,
                            apex_key,
                            self.cfg.denial.opt_out(),
                            *cclass == OwnerClass::InsecureDelegation,
                        ) {
                            nsec3.add_name(&o, TypeBitmap::from_types(&[]))?;
                        }
                    }
                    if let Some(last) = &res.last_included {
                        prev_included = Some(last.clone());
                    }
                    for (hash, bm) in std::mem::take(&mut res.names) {
                        nsec3.add_hashed(hash, bm)?;
                    }
                    stats.owners += res.owners;
                    if res.soa_serial.is_some() {
                        soa_serial = res.soa_serial;
                    }
                    for job in res.jobs {
                        self.enqueue_batched(
                            job,
                            &mut batch,
                            &mut batch_units,
                            window,
                            out,
                            stats,
                        )?;
                    }
                }};
            }

            macro_rules! process_next {
                () => {{
                    let (bytes, handle) = pending.pop_front().context("missing segment")?;
                    let r = handle
                        .join()
                        .map_err(|_| anyhow::anyhow!("segment worker panicked"))?;
                    process_result!(r);
                    in_flight_bytes -= bytes;
                }};
            }

            macro_rules! spawn_seg {
                ($blocks:expr, $bytes:expr) => {{
                    let blocks: Vec<OwnerBlock> = $blocks;
                    let bytes: usize = $bytes;
                    in_flight_bytes += bytes;
                    let cfgc = scan_cfg.clone();
                    let cut = segment_cut.take();
                    let cut_dname = segment_cut_dname;
                    let pipeline = self;
                    let worker = std::thread::Builder::new().spawn_scoped(
                        s,
                        move || -> Result<SegmentResult> {
                            let mut lscan = ZoneScan::new(cfgc);
                            lscan.set_inherited_cut_kind(cut, cut_dname);
                            let mut names: Vec<(String, TypeBitmap)> = Vec::new();
                            let mut owners = 0u64;
                            let mut jobs: Vec<SignJob> = Vec::new();
                            let mut sink = |owner: &str, bm: TypeBitmap| -> Result<()> {
                                names.push((owner.to_string(), bm));
                                Ok(())
                            };
                            for block in blocks {
                                for ev in lscan.push(block)? {
                                    jobs.extend(pipeline.prepare_event(
                                        ev,
                                        0,
                                        &mut sink,
                                        &mut owners,
                                    )?);
                                }
                            }
                            for ev in lscan.finish()? {
                                jobs.extend(pipeline.prepare_event(
                                    ev,
                                    0,
                                    &mut sink,
                                    &mut owners,
                                )?);
                            }
                            let (first_included, last_included) = lscan.segment_boundary();
                            // Hash this segment's names here (parallel)
                            // so the producer only interns/pushes tuples.
                            let mut wires: Vec<Vec<u8>> = Vec::with_capacity(names.len());
                            for (owner, _) in &names {
                                wires.push(crate::name::wire::to_wire_name(owner)?);
                            }
                            let refs: Vec<&[u8]> = wires.iter().map(|w| w.as_slice()).collect();
                            let hashes = crate::simd::sha1::sha1_nsec3_batch(
                                &refs,
                                &pipeline.cfg.nsec3_salt,
                                pipeline.cfg.nsec3_iterations,
                            );
                            let hashed: Vec<(crate::simd::sha1::Sha1Digest, TypeBitmap)> = hashes
                                .into_iter()
                                .zip(names.into_iter().map(|(_, bm)| bm))
                                .collect();
                            Ok(SegmentResult {
                                jobs,
                                names: hashed,
                                owners,
                                first_included,
                                last_included,
                                soa_serial: lscan.soa_serial(),
                            })
                        },
                    )?;
                    pending.push_back((bytes, worker));
                }};
            }

            for block in merged {
                let block = block?;
                if self.cfg.backend_version
                    && crate::backend_version::is_backend_version_owner(
                        &block.owner,
                        &self.cfg.zone,
                    )
                {
                    continue;
                }
                stats.records_merged += block.records.len() as u64;
                owners_seen += 1;

                let mut block = block;
                if block.key == *apex_key && !apex_injected {
                    block = self.inject_apex(block, Some(nsec3.params.nsec3param_rdata()))?;
                    apex_injected = true;
                } else if !apex_injected {
                    bail!("zone has no records at the apex {}", self.cfg.zone);
                }

                while let Some(bv) = self.take_pending_backend_version_before(&block.key) {
                    owners_seen += 1;
                    let child = child_of_apex(&bv.owner, &self.cfg.zone);
                    let child_changed = seg_child.as_deref() != Some(child);
                    let charge = block_est_bytes(&bv, &self.cfg.keys);
                    ensure!(
                        charge <= segment_budget_bytes,
                        "owner {} exceeds segment budget",
                        bv.owner
                    );
                    if !segment.is_empty()
                        && (seg_bytes + charge > hard_segment
                            || (child_changed
                                && (segment.len() >= self.cfg.segment_owners
                                    || seg_bytes >= self.cfg.segment_bytes)))
                    {
                        let blocks = std::mem::take(&mut segment);
                        let bytes = seg_bytes;
                        seg_bytes = 0;
                        spawn_seg!(blocks, bytes);
                    }
                    while pending.len() >= max_segments
                        || in_flight_bytes + seg_bytes + charge > segment_budget_bytes
                    {
                        process_next!();
                    }
                    if current_cut
                        .as_ref()
                        .is_some_and(|cut| !cut.is_ancestor_of(&bv.key))
                    {
                        current_cut = None;
                        current_cut_dname = false;
                    }
                    if segment.is_empty() {
                        segment_cut = current_cut.clone();
                        segment_cut_dname = current_cut_dname;
                    }
                    if child_changed {
                        seg_child = Some(child.to_string());
                    }
                    seg_bytes += charge;
                    segment.push(bv);
                }

                let child = child_of_apex(&block.owner, &self.cfg.zone);
                let child_changed = seg_child.as_deref() != Some(child);
                let charge = block_est_bytes(&block, &self.cfg.keys);
                ensure!(
                    charge <= segment_budget_bytes,
                    "owner {} exceeds segment budget",
                    block.owner
                );
                if !segment.is_empty()
                    && (seg_bytes + charge > hard_segment
                        || (child_changed
                            && (segment.len() >= self.cfg.segment_owners
                                || seg_bytes >= self.cfg.segment_bytes)))
                {
                    let blocks = std::mem::take(&mut segment);
                    let bytes = seg_bytes;
                    seg_bytes = 0;
                    spawn_seg!(blocks, bytes);
                }
                while pending.len() >= max_segments
                    || in_flight_bytes + seg_bytes + charge > segment_budget_bytes
                {
                    process_next!();
                }
                if current_cut
                    .as_ref()
                    .is_some_and(|cut| !cut.is_ancestor_of(&block.key))
                {
                    current_cut = None;
                    current_cut_dname = false;
                }
                if segment.is_empty() {
                    segment_cut = current_cut.clone();
                    segment_cut_dname = current_cut_dname;
                }
                if current_cut.is_none()
                    && block.key != *apex_key
                    && block
                        .records
                        .iter()
                        .any(|r| matches!(r.rtype, types::T_NS | types::T_DNAME))
                {
                    current_cut = Some(block.key.clone());
                    let types_at: Vec<_> = block.records.iter().map(|r| r.rtype).collect();
                    current_cut_dname = crate::zone::shape::is_dname_cut(&types_at);
                }
                if child_changed {
                    seg_child = Some(child.to_string());
                }
                seg_bytes += charge;
                segment.push(block);

                if owners_seen & 0x3ff == 0 {
                    check_sign_rss(&self.cfg)?;
                    let total = owner_total.max(owners_seen);
                    progress.tick_frac(
                        owners_seen,
                        total,
                        "owners",
                        &format!("{} rrsets signed", window.signed_count()),
                    );
                }
            }
            if let Some(bv) = self.take_remaining_backend_version() {
                owners_seen += 1;
                let child = child_of_apex(&bv.owner, &self.cfg.zone);
                let child_changed = seg_child.as_deref() != Some(child);
                let charge = block_est_bytes(&bv, &self.cfg.keys);
                ensure!(
                    charge <= segment_budget_bytes,
                    "owner {} exceeds segment budget",
                    bv.owner
                );
                if !segment.is_empty()
                    && (seg_bytes + charge > hard_segment
                        || (child_changed
                            && (segment.len() >= self.cfg.segment_owners
                                || seg_bytes >= self.cfg.segment_bytes)))
                {
                    let blocks = std::mem::take(&mut segment);
                    let bytes = seg_bytes;
                    seg_bytes = 0;
                    spawn_seg!(blocks, bytes);
                }
                while pending.len() >= max_segments
                    || in_flight_bytes + seg_bytes + charge > segment_budget_bytes
                {
                    process_next!();
                }
                if segment.is_empty() {
                    segment_cut = current_cut.clone();
                    segment_cut_dname = current_cut_dname;
                }
                seg_bytes += charge;
                segment.push(bv);
            }
            if !segment.is_empty() {
                let blocks = std::mem::take(&mut segment);
                spawn_seg!(blocks, seg_bytes);
            }
            while !pending.is_empty() {
                process_next!();
            }
            ensure!(in_flight_bytes == 0, "unfinished scan segment");
            Ok(())
        })?;

        self.flush_batch(&mut batch, &mut batch_units, window, out, stats)?;
        Ok(soa_serial)
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_events(
        &self,
        events: Vec<ScanEvent>,
        nsec3: &mut Option<Nsec3ChainBuilder>,
        batch: &mut Option<SignJob>,
        units: &mut usize,
        window: &mut SignWindow,
        writer: &mut EmitWriter,
        stats: &mut SignStats,
    ) -> Result<()> {
        let mut enqueue = |event| -> Result<()> {
            let mut sink = |owner: &str, bitmap| {
                nsec3
                    .as_mut()
                    .context("unexpected NSEC3 name")?
                    .add_name(owner, bitmap)
            };
            for job in self.prepare_event(event, window.next_seq(), &mut sink, &mut stats.owners)? {
                self.enqueue_batched(job, batch, units, window, writer, stats)?;
            }
            Ok(())
        };
        for event in events {
            match event {
                ScanEvent::GlueSpill(spill) => {
                    for block in spill {
                        enqueue(ScanEvent::glue(block?))?;
                    }
                }
                event => enqueue(event)?,
            }
        }
        Ok(())
    }

    /// Coalesce owner/NSEC fragments into larger Rayon work units.
    fn enqueue_batched(
        &self,
        job: SignJob,
        batch: &mut Option<SignJob>,
        batch_units: &mut usize,
        window: &mut SignWindow,
        out: &mut EmitWriter,
        _stats: &mut SignStats,
    ) -> Result<()> {
        if job.is_empty() {
            return Ok(());
        }
        let limit = window.max_bytes() / 4;
        ensure!(
            job.est_bytes <= limit,
            "owner signing job exceeds {limit}-byte batch budget"
        );
        // Assign seq at submit time; prepare_* may have used a provisional seq.
        match batch.as_mut() {
            None => {
                *batch = Some(job);
                *batch_units = 1;
            }
            Some(open) => {
                let flush = *batch_units >= self.cfg.sign_batch_owners
                    || open.est_bytes + job.est_bytes > self.cfg.sign_batch_bytes.min(limit)
                    || open.tasks.len() + job.tasks.len() > self.cfg.sign_batch_tasks;
                if flush {
                    let ready = batch.take().expect("open batch");
                    *batch_units = 0;
                    self.submit_and_drain(ready, window, out)?;
                    *batch = Some(job);
                    *batch_units = 1;
                } else {
                    open.append(job);
                    *batch_units += 1;
                }
            }
        }
        Ok(())
    }

    fn flush_batch(
        &self,
        batch: &mut Option<SignJob>,
        batch_units: &mut usize,
        window: &mut SignWindow,
        out: &mut EmitWriter,
        _stats: &mut SignStats,
    ) -> Result<()> {
        if let Some(job) = batch.take() {
            *batch_units = 0;
            self.submit_and_drain(job, window, out)?;
        }
        Ok(())
    }

    /// Backpressure + submit + emit any in-order completions.
    fn submit_and_drain(
        &self,
        mut job: SignJob,
        window: &mut SignWindow,
        out: &mut EmitWriter,
    ) -> Result<()> {
        // Re-stamp sequence at submit so batched appends stay contiguous.
        job.seq = window.next_seq();
        while window.at_capacity(job.est_bytes) && window.in_flight() > 0 {
            match window.wait_ready() {
                Some(done) => out.send(done)?,
                None => {
                    window.check_error()?;
                    bail!("missing signing result");
                }
            }
        }
        window.submit(job);
        window.check_error()?;
        while let Some(done) = window.take_ready() {
            out.send(done)?;
        }
        Ok(())
    }

    fn prepare_event(
        &self,
        ev: ScanEvent,
        seq_base: u64,
        chain_sink: &mut dyn FnMut(&str, TypeBitmap) -> Result<()>,
        owners: &mut u64,
    ) -> Result<Vec<SignJob>> {
        match ev {
            ScanEvent::GlueSpill(_) => bail!("unexpanded glue spill"),
            ScanEvent::EmptyNonTerminal { owner, key: _ } => {
                // ENT: no RR types at the original name, so an empty
                // bitmap (RFC 5155); the NSEC3 is still signed.
                let bm = TypeBitmap::from_types(&[]);
                chain_sink(&owner, bm)?;
                Ok(Vec::new())
            }
            ScanEvent::Owner {
                block,
                class,
                bitmap,
                sign_types,
                next,
            } => {
                *owners += 1;
                self.prepare_owner(
                    &block,
                    class,
                    &bitmap,
                    &sign_types,
                    next,
                    seq_base,
                    chain_sink,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_owner(
        &self,
        block: &OwnerBlock,
        class: OwnerClass,
        bitmap: &TypeBitmap,
        sign_types: &[RrType],
        next: Option<String>,
        seq_base: u64,
        chain_sink: &mut dyn FnMut(&str, TypeBitmap) -> Result<()>,
    ) -> Result<Vec<SignJob>> {
        if sign_types.contains(&types::T_DELEG)
            && !self
                .cfg
                .keys
                .iter()
                .any(|k| k.flags & crate::rr::deleg::DNSKEY_FLAG_ADT != 0)
            && !self
                .deleg_adt_warned
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            eprintln!(
                "warning: zone publishes DELEG but no DNSKEY has the ADT flag; \
                 generate keys with --adt (changing flags on an existing key changes its key tag)"
            );
        }
        let mut jobs = Vec::new();
        let mut nsec_rec: Option<NsecRecord> = None;
        let include_chain = !(matches!(class, OwnerClass::Glue | OwnerClass::Occluded)
            || (self.cfg.denial.opt_out() && class == OwnerClass::InsecureDelegation));

        if include_chain {
            match self.cfg.denial {
                DenialMode::Nsec => {
                    // Emitted right after this owner's data so the owner's
                    // records stay contiguous (glue follows, canonical order).
                    nsec_rec = Some(NsecRecord {
                        owner: block.owner.clone(),
                        next: next.unwrap_or_else(|| self.cfg.zone.clone()),
                        bitmap: bitmap.clone(),
                    });
                }
                DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
                    // At a zone cut only NS and DS are authoritative; other
                    // types at the owner (e.g. in-bailiwick glue A/AAAA when
                    // the NS target is the delegation name itself) are glue
                    // and must not appear in the bitmap (RFC 5155 §7.1 / 4035 §2.2).
                    let at_cut = matches!(
                        class,
                        OwnerClass::SecureDelegation | OwnerClass::InsecureDelegation
                    );
                    let mut types: Vec<RrType> = block
                        .records
                        .iter()
                        .map(|r| r.rtype)
                        .filter(|&t| !at_cut || types::bitmap_at_cut(t))
                        .collect();
                    if self.cfg.zonemd.is_some() && block.owner == self.cfg.zone {
                        types.push(types::T_ZONEMD);
                    }
                    // RFC 5155 App. A: bitmap lists types at the original
                    // owner plus RRSIG (when signed); NSEC3 itself is not
                    // listed. Insecure delegations sign nothing.
                    if !sign_types.is_empty() {
                        types.push(types::T_RRSIG);
                    }
                    let bm = TypeBitmap::from_types(&types);
                    chain_sink(&block.owner, bm)?;
                }
            }
        }

        let mut job = SignJob::new(seq_base + jobs.len() as u64);
        for (rtype, ttl, rdatas, _mismatch) in block.rrsets() {
            for rd in &rdatas {
                // Presentation line deferred to the signing worker.
                job.push_unsigned(WireRr {
                    owner: block.owner.clone(),
                    ttl,
                    rtype,
                    rdata: rd.to_vec(),
                    line: String::new(),
                });
            }
            if sign_types.contains(&rtype) {
                let splice_offline = self.plan.dnskey_is_offline()
                    && block.owner == self.cfg.zone
                    && matches!(rtype, types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY);
                if splice_offline {
                    // RRSIGs come from the matched SKR bundle (set in inject_apex).
                    if let Some(sigs) = self.skr_rrsigs_for(rtype) {
                        for sig in sigs {
                            let line = rrsig_to_presentation(&block.owner, sig.ttl, &sig.rdata)?;
                            job.push_unsigned(WireRr {
                                owner: block.owner.clone(),
                                ttl: sig.ttl,
                                rtype: types::T_RRSIG,
                                rdata: sig.rdata.clone(),
                                line,
                            });
                        }
                    }
                } else {
                    for k in self.plan.keys(&self.cfg.keys, rtype) {
                        job.push_task(SignTask {
                            owner: block.owner.clone(),
                            rtype,
                            ttl,
                            rdatas: rdatas.iter().map(|r| r.to_vec()).collect(),
                            key: k.clone(),
                            inception: self.cfg.inception,
                            expiration: self.expiration_for(&block.owner, rtype),
                        });
                    }
                }
            }
        }
        jobs.push(job);
        if let Some(rec) = nsec_rec {
            let seq = seq_base + jobs.len() as u64;
            jobs.push(self.prepare_nsec_job(&rec, seq)?);
        }
        Ok(jobs)
    }

    fn prepare_nsec_job(&self, rec: &crate::denial::nsec::NsecRecord, seq: u64) -> Result<SignJob> {
        let mut job = SignJob::new(seq);
        let ttl = self.apex_ttls().nsec;
        let rdata = rec.rdata_wire()?;
        job.push_unsigned(WireRr {
            owner: rec.owner.clone(),
            ttl,
            rtype: types::T_NSEC,
            rdata: rdata.clone(),
            line: rec.to_presentation(ttl),
        });
        for k in self.plan.keys(&self.cfg.keys, types::T_NSEC) {
            job.push_task(SignTask {
                owner: rec.owner.clone(),
                rtype: types::T_NSEC,
                ttl,
                rdatas: vec![rdata.clone()],
                key: k.clone(),
                inception: self.cfg.inception,
                expiration: self.expiration_for(&rec.owner, types::T_NSEC),
            });
        }
        Ok(job)
    }

    fn prepare_nsec3_job(&self, rec: &crate::denial::nsec3::Nsec3Record, seq: u64) -> SignJob {
        let mut job = SignJob::new(seq);
        let ttl = self.apex_ttls().nsec;
        let rdata = rec.rdata_wire();
        job.push_unsigned(WireRr {
            owner: rec.owner.clone(),
            ttl,
            rtype: types::T_NSEC3,
            rdata: rdata.clone(),
            line: rec.to_presentation(ttl),
        });
        for k in self.plan.keys(&self.cfg.keys, types::T_NSEC3) {
            job.push_task(SignTask {
                owner: rec.owner.clone(),
                rtype: types::T_NSEC3,
                ttl,
                rdatas: vec![rdata.clone()],
                key: k.clone(),
                inception: self.cfg.inception,
                expiration: self.expiration_for(&rec.owner, types::T_NSEC3),
            });
        }
        job
    }

    fn expiration_for(&self, owner: &str, rtype: RrType) -> u32 {
        if self.cfg.jitter == 0 {
            return self.cfg.expiration;
        }
        // Deterministic jitter from owner+type
        let mut h = 0u32;
        for b in owner.as_bytes() {
            h = h.wrapping_mul(31).wrapping_add(u32::from(*b));
        }
        h = h.wrapping_add(u32::from(rtype));
        self.cfg.expiration.wrapping_add(h % self.cfg.jitter)
    }
}

struct SegmentResult {
    jobs: Vec<SignJob>,
    /// NSEC3 (hash, bitmap) pairs, hashed by the segment worker so the
    /// producer only interns and pushes tuples.
    names: Vec<(crate::simd::sha1::Sha1Digest, TypeBitmap)>,
    owners: u64,
    first_included: Option<(String, crate::name::SortKey, OwnerClass)>,
    last_included: Option<(String, crate::name::SortKey)>,
    soa_serial: Option<u32>,
}

/// The child of the apex containing `owner` (e.g. `example.com.` for
/// `www.example.com.` in zone `com.`); the apex itself maps to itself.
/// Returns a suffix slice of `owner` (no allocation — called per block on
/// the producer's hot path).
fn child_of_apex<'a>(owner: &'a str, apex: &str) -> &'a str {
    if owner == apex || !owner.ends_with(apex) {
        return owner;
    }
    let prefix = &owner[..owner.len() - apex.len()];
    let prefix = prefix.strip_suffix('.').unwrap_or(prefix);
    match prefix.rfind('.') {
        Some(i) => &owner[i + 1..],
        None => owner,
    }
}

fn block_est_bytes(block: &OwnerBlock, keys: &[DnssecKey]) -> usize {
    // Source block, prepared output, per-key clones, and simultaneously
    // live presentation/wire/hash buffers for potential empty ancestors.
    let name = block.owner.len();
    let mut charge =
        1536 + block.key.as_bytes().len() + block.owner.matches('.').count() * (256 + 2 * name);
    for r in &block.records {
        charge += 512 + name + 2 * r.rdata.capacity();
        if r.rtype != types::T_NS || block.key.as_bytes().is_empty() {
            for k in keys {
                charge += 640
                    + name
                    + r.rdata.len()
                    + k.name.len()
                    + k.public_key.len()
                    + k.key_file.as_os_str().len()
                    + k.private_file.as_os_str().len();
            }
        }
    }
    charge
}

/// A slow writer applies backpressure after two completed batches.
struct EmitWriter {
    tx: Option<crossbeam_channel::Sender<CompletedJob>>,
    handle: Option<std::thread::JoinHandle<Result<(u64, u64)>>>,
}

impl EmitWriter {
    fn spawn<W: std::io::Write + Send + 'static>(
        mut out: OutputWriter<W>,
        mut spill: Option<SpillWriter>,
    ) -> Result<Self> {
        let (tx, rx) = crossbeam_channel::bounded::<CompletedJob>(2);
        let handle = std::thread::Builder::new()
            .name("emit-writer".into())
            .spawn(move || -> Result<(u64, u64)> {
                let mut signed = 0u64;
                let mut bytes = 0;
                while let Ok(job) = rx.recv() {
                    signed += job.rrsigs.len() as u64;
                    bytes += write_job(job, Some(&mut out), spill.as_mut())?;
                }
                out.flush()?;
                if let Some(s) = spill.as_mut() {
                    s.flush()?;
                }
                Ok((signed, bytes))
            })
            .context("spawn emit writer")?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    /// Wire spill only (ZONEMD path): no presentation scratch file.
    fn spawn_spill(mut spill: SpillWriter) -> Result<Self> {
        let (tx, rx) = crossbeam_channel::bounded::<CompletedJob>(2);
        let handle = std::thread::Builder::new()
            .name("emit-writer".into())
            .spawn(move || -> Result<(u64, u64)> {
                let mut signed = 0u64;
                let mut bytes = 0;
                while let Ok(job) = rx.recv() {
                    signed += job.rrsigs.len() as u64;
                    bytes += write_job::<std::fs::File>(job, None, Some(&mut spill))?;
                }
                spill.flush()?;
                Ok((signed, bytes))
            })
            .context("spawn emit writer")?;
        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    fn send(&self, job: CompletedJob) -> Result<()> {
        self.tx
            .as_ref()
            .expect("emit writer open")
            .send(job)
            .map_err(|_| anyhow::anyhow!("emit writer thread failed"))
    }

    fn finish(mut self) -> Result<(u64, u64)> {
        drop(self.tx.take());
        match self.handle.take().expect("emit writer handle").join() {
            Ok(r) => r,
            Err(_) => Err(anyhow::anyhow!("emit writer thread panicked")),
        }
    }
}

impl Drop for EmitWriter {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn line_bytes(line: &str) -> u64 {
    line.len() as u64 + u64::from(!line.ends_with('\n'))
}

fn presentation_line(rr: &WireRr) -> Result<String> {
    if !rr.line.is_empty() {
        return Ok(rr.line.clone());
    }
    if rr.rtype == types::T_RRSIG {
        rrsig_to_presentation(&rr.owner, rr.ttl, &rr.rdata)
    } else {
        write_presentation_rr(&rr.owner, rr.ttl, rr.rtype, &rr.rdata)
    }
}

/// Emit one completed job in plan order; optionally spill wire RRs.
fn write_job<W: std::io::Write>(
    job: CompletedJob,
    mut out: Option<&mut OutputWriter<W>>,
    mut spill: Option<&mut SpillWriter>,
) -> Result<u64> {
    let mut bytes = 0;
    for item in &job.plan {
        let rr = match item {
            PlanItem::Unsigned(i) => &job.unsigned[*i],
            PlanItem::Rrsig(i) => &job.rrsigs[*i],
        };
        if let Some(out) = out.as_deref_mut() {
            let line = presentation_line(rr)?;
            out.write_line(&line)?;
            bytes += line_bytes(&line);
        }
        if let Some(s) = spill.as_deref_mut() {
            s.push(rr)?;
        }
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// ZONEMD spill: length-prefixed wire RRs, grouped contiguously by owner.
// Format: u16 owner_len | owner | u16 type | u32 ttl | u32 rdlen | rdata (BE)
// ---------------------------------------------------------------------------

struct SpillWriter {
    file: std::io::BufWriter<crate::mem::SpillWriter>,
    count: u64,
}

impl SpillWriter {
    fn create(path: &std::path::Path, direct: bool) -> Result<Self> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        Ok(Self {
            file: std::io::BufWriter::new(crate::mem::SpillWriter::create(path, direct)?),
            count: 0,
        })
    }
    fn push(&mut self, rr: &WireRr) -> Result<()> {
        use std::io::Write;
        ensure!(
            (1..=1020).contains(&rr.owner.len()) && rr.rdata.len() <= 65535,
            "invalid wire spill record length"
        );
        self.file
            .write_all(&(rr.owner.len() as u16).to_be_bytes())?;
        self.file.write_all(rr.owner.as_bytes())?;
        self.file.write_all(&rr.rtype.to_be_bytes())?;
        self.file.write_all(&rr.ttl.to_be_bytes())?;
        self.file
            .write_all(&(rr.rdata.len() as u32).to_be_bytes())?;
        self.file.write_all(&rr.rdata)?;
        self.count += 1;
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        use std::io::Write;
        self.file.write_all(&0u16.to_be_bytes())?;
        self.file.write_all(&self.count.to_be_bytes())?;
        self.file.flush()?;
        Ok(())
    }
}

struct SpillGroupReader {
    reader: std::io::BufReader<crate::mem::SpillReader>,
    count: u64,
    peeked: Option<Vec<WireRr>>,
    pending_rr: Option<WireRr>,
    eof: bool,
}

impl SpillGroupReader {
    fn open(path: &std::path::Path, direct: bool) -> Result<Self> {
        Ok(Self {
            reader: std::io::BufReader::new(crate::mem::SpillReader::open(path, direct)?),
            count: 0,
            peeked: None,
            pending_rr: None,
            eof: false,
        })
    }

    fn read_rr(&mut self) -> Result<Option<WireRr>> {
        use std::io::Read;
        let mut len_buf = [0u8; 2];
        self.reader
            .read_exact(&mut len_buf)
            .context("truncated wire spill")?;
        let olen = u16::from_be_bytes(len_buf) as usize;
        if olen == 0 {
            let mut footer = [0; 8];
            self.reader.read_exact(&mut footer)?;
            ensure!(
                self.count == u64::from_be_bytes(footer),
                "wrong wire spill count"
            );
            ensure!(
                self.reader.read(&mut len_buf)? == 0,
                "trailing wire spill data"
            );
            return Ok(None);
        }
        ensure!(olen <= 1020, "invalid wire owner length");
        let mut owner = vec![0u8; olen];
        self.reader.read_exact(&mut owner)?;
        let mut fixed = [0u8; 10];
        self.reader.read_exact(&mut fixed)?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let ttl = u32::from_be_bytes([fixed[2], fixed[3], fixed[4], fixed[5]]);
        let rdlen = u32::from_be_bytes([fixed[6], fixed[7], fixed[8], fixed[9]]) as usize;
        ensure!(rdlen <= 65535, "invalid wire RDATA length");
        let mut rdata = vec![0u8; rdlen];
        self.reader.read_exact(&mut rdata)?;
        self.count += 1;
        Ok(Some(WireRr {
            owner: String::from_utf8(owner)?,
            ttl,
            rtype,
            rdata,
            line: String::new(),
        }))
    }

    /// Next contiguous owner group (sorted canonically before return).
    fn next_group(&mut self) -> Result<Option<Vec<WireRr>>> {
        if let Some(g) = self.peeked.take() {
            return Ok(Some(g));
        }
        if self.eof {
            return Ok(None);
        }
        let first = match self.pending_rr.take() {
            Some(r) => Some(r),
            None => self.read_rr()?,
        };
        let first = match first {
            Some(r) => r,
            None => {
                self.eof = true;
                return Ok(None);
            }
        };
        let owner = first.owner.clone();
        let mut group = vec![first];
        loop {
            match self.read_rr()? {
                Some(rr) if rr.owner == owner => group.push(rr),
                Some(rr) => {
                    self.pending_rr = Some(rr);
                    break;
                }
                None => {
                    self.eof = true;
                    break;
                }
            }
        }
        group.sort_by(|a, b| a.rtype.cmp(&b.rtype).then_with(|| a.rdata.cmp(&b.rdata)));
        Ok(Some(group))
    }

    fn peek_group(&mut self) -> Result<Option<&Vec<WireRr>>> {
        if self.peeked.is_none() && !self.eof {
            self.peeked = self.next_group()?;
        }
        Ok(self.peeked.as_ref())
    }

    fn take_group(&mut self) -> Result<Option<Vec<WireRr>>> {
        if self.peeked.is_some() {
            return Ok(self.peeked.take());
        }
        self.next_group()
    }
}

fn owner_sort_key(owner: &str, apex: &str) -> Result<crate::name::SortKey> {
    crate::name::encode_sort_key(owner, apex).context("invalid spilled owner")
}

/// Hash two spill streams in canonical owner order into `hasher`.
fn merge_spills_hash(
    body_path: &std::path::Path,
    nsec3_path: Option<&std::path::Path>,
    apex: &str,
    hasher: &mut ZonemdHasher,
    direct: bool,
) -> Result<()> {
    for_each_spill_owner_group(body_path, nsec3_path, apex, direct, |owner, group| {
        for rr in group {
            hasher.feed_rr(owner, rr.ttl, rr.rtype, &rr.rdata)?;
        }
        Ok(())
    })
}

/// Build MERKLE3 digest from wire spills: batch owners, parallel RRset hash,
/// serial digest spill, parallel L1 fold.
fn merge_spills_merkle3(
    body_path: &std::path::Path,
    nsec3_path: Option<&std::path::Path>,
    apex: &str,
    hash: ZonemdHash,
    m3_dir: &std::path::Path,
    direct: bool,
) -> Result<Vec<u8>> {
    /// Soft cap on owner-group batch heap before a parallel hash wave.
    const BATCH_BYTES: usize = 16 << 20;

    let _ = std::fs::remove_dir_all(m3_dir);
    let mut cold = Merkle3ColdBuilder::create(hash, m3_dir, direct)?;
    let mut batch: Vec<OwnerGroupOwned> = Vec::new();
    let mut batch_bytes = 0usize;

    let flush = |batch: &mut Vec<OwnerGroupOwned>,
                 batch_bytes: &mut usize,
                 cold: &mut Merkle3ColdBuilder|
     -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let leaves = hash_owner_batch_parallel(hash, apex, batch)?;
        for leaf in &leaves {
            cold.push_digest(&leaf.digest)?;
        }
        batch.clear();
        *batch_bytes = 0;
        Ok(())
    };

    for_each_spill_owner_group(body_path, nsec3_path, apex, direct, |owner, group| {
        let og = OwnerGroupOwned {
            owner: owner.to_owned(),
            rows: group
                .iter()
                .map(|rr| (rr.rtype, rr.ttl, rr.rdata.clone()))
                .collect(),
        };
        let sz = og.estimated_bytes();
        if !batch.is_empty() && batch_bytes.saturating_add(sz) > BATCH_BYTES {
            flush(&mut batch, &mut batch_bytes, &mut cold)?;
        }
        batch_bytes = batch_bytes.saturating_add(sz);
        batch.push(og);
        Ok(())
    })?;
    flush(&mut batch, &mut batch_bytes, &mut cold)?;

    let root = cold.finish()?;
    Merkle3ColdBuilder::cleanup_dir(m3_dir);
    Ok(root)
}

fn for_each_spill_owner_group(
    body_path: &std::path::Path,
    nsec3_path: Option<&std::path::Path>,
    apex: &str,
    direct: bool,
    mut f: impl FnMut(&str, &[WireRr]) -> Result<()>,
) -> Result<()> {
    let mut a = SpillGroupReader::open(body_path, direct)?;
    let mut b = match nsec3_path {
        Some(p) => Some(SpillGroupReader::open(p, direct)?),
        None => None,
    };
    loop {
        let a_key = match a.peek_group()? {
            Some(g) => Some(owner_sort_key(&g[0].owner, apex)?),
            None => None,
        };
        let b_key = match b.as_mut() {
            Some(r) => match r.peek_group()? {
                Some(g) => Some(owner_sort_key(&g[0].owner, apex)?),
                None => None,
            },
            None => None,
        };
        let take_a = match (&a_key, &b_key) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(x), Some(y)) => x <= y,
            (None, None) => break,
        };
        let mut group = if take_a {
            a.take_group()?
        } else {
            b.as_mut().expect("NSEC3 reader present").take_group()?
        }
        .context("missing wire group")?;
        if a_key == b_key {
            group.extend(
                b.as_mut()
                    .expect("NSEC3 reader present")
                    .take_group()?
                    .context("missing NSEC3 group")?,
            );
            group.sort_unstable_by(|a, b| (a.rtype, &a.rdata).cmp(&(b.rtype, &b.rdata)));
        }
        let owner = group[0].owner.clone();
        f(&owner, &group)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Presentation merge (body + optional NSEC3) grouped by owner first-token.
// ---------------------------------------------------------------------------

struct LineGroupReader {
    lines: std::io::Lines<std::io::BufReader<crate::mem::SpillReader>>,
    peeked: Option<Vec<String>>,
    pending: Option<String>,
    done: bool,
}

impl LineGroupReader {
    fn open(path: &std::path::Path, direct: bool) -> Result<Self> {
        use std::io::BufRead;
        Ok(Self {
            lines: std::io::BufReader::with_capacity(
                1024 * 1024,
                crate::mem::SpillReader::open(path, direct)?,
            )
            .lines(),
            peeked: None,
            pending: None,
            done: false,
        })
    }

    fn line_owner(line: &str) -> String {
        line.split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    }

    fn next_group(&mut self) -> Result<Option<Vec<String>>> {
        if let Some(g) = self.peeked.take() {
            return Ok(Some(g));
        }
        if self.done && self.pending.is_none() {
            return Ok(None);
        }
        let first = match self.pending.take() {
            Some(l) => l,
            None => match self.lines.next() {
                Some(l) => l?,
                None => {
                    self.done = true;
                    return Ok(None);
                }
            },
        };
        let owner = Self::line_owner(&first);
        let mut group = vec![first];
        loop {
            match self.lines.next() {
                Some(Ok(l)) => {
                    if Self::line_owner(&l) == owner {
                        group.push(l);
                    } else {
                        self.pending = Some(l);
                        break;
                    }
                }
                Some(Err(e)) => return Err(e.into()),
                None => {
                    self.done = true;
                    break;
                }
            }
        }
        Ok(Some(group))
    }

    fn peek_group(&mut self) -> Result<Option<&Vec<String>>> {
        if self.peeked.is_none() {
            // next_group consumes pending correctly; stash result
            if let Some(g) = self.next_group()? {
                self.peeked = Some(g);
            }
        }
        Ok(self.peeked.as_ref())
    }

    fn take_group(&mut self) -> Result<Option<Vec<String>>> {
        if self.peeked.is_some() {
            return Ok(self.peeked.take());
        }
        self.next_group()
    }
}

fn merge_presentation(
    body_path: &std::path::Path,
    nsec3_path: Option<&std::path::Path>,
    apex: &str,
    apex_extra_lines: &[String],
    out: &mut OutputWriter,
    direct: bool,
) -> Result<()> {
    let mut a = LineGroupReader::open(body_path, direct)?;
    let mut b = match nsec3_path {
        Some(p) => Some(LineGroupReader::open(p, direct)?),
        None => None,
    };
    let apex_norm = apex.to_ascii_lowercase();
    let mut inserted = false;
    loop {
        let a_key = match a.peek_group()? {
            Some(g) => Some(owner_sort_key(&LineGroupReader::line_owner(&g[0]), apex)?),
            None => None,
        };
        let b_key = match b.as_mut() {
            Some(r) => match r.peek_group()? {
                Some(g) => Some(owner_sort_key(&LineGroupReader::line_owner(&g[0]), apex)?),
                None => None,
            },
            None => None,
        };
        let take_a = match (&a_key, &b_key) {
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(x), Some(y)) => x <= y,
            (None, None) => break,
        };
        let group = if take_a {
            a.take_group()?
        } else {
            b.as_mut().expect("NSEC3 reader present").take_group()?
        };
        let Some(group) = group else { break };
        let owner = LineGroupReader::line_owner(&group[0]);
        for line in &group {
            out.write_line(line)?;
        }
        if !inserted && owner == apex_norm {
            for line in apex_extra_lines {
                out.write_line(line)?;
            }
            inserted = true;
        }
    }
    ensure!(inserted, "missing apex in presentation merge");
    Ok(())
}

/// Merge body (+ optional NSEC3) wire spills into presentation output, inserting
/// apex extras (ZONEMD + RRSIGs) after the apex owner group. Returns bytes written.
fn merge_wire_to_presentation(
    body_path: &std::path::Path,
    nsec3_path: Option<&std::path::Path>,
    apex: &str,
    apex_extra_lines: &[String],
    out: &mut OutputWriter,
    direct: bool,
) -> Result<u64> {
    let mut bytes = 0u64;
    let apex_norm = apex.to_ascii_lowercase();
    let mut inserted = false;
    for_each_spill_owner_group(body_path, nsec3_path, apex, direct, |owner, group| {
        for rr in group {
            let line = presentation_line(rr)?;
            out.write_line(&line)?;
            bytes += line_bytes(&line);
        }
        if !inserted && owner.eq_ignore_ascii_case(&apex_norm) {
            for line in apex_extra_lines {
                out.write_line(line)?;
                bytes += line_bytes(line);
            }
            inserted = true;
        }
        Ok(())
    })?;
    ensure!(inserted, "missing apex in wire presentation merge");
    Ok(bytes)
}

fn soa_serial_from_block(block: &OwnerBlock) -> Result<u32> {
    let soa = block
        .records
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .context("no SOA at apex")?;
    let mut i = 0;
    for _ in 0..2 {
        while i < soa.rdata.len() {
            let len = soa.rdata[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            i += len;
        }
    }
    if i + 4 > soa.rdata.len() {
        bail!("truncated SOA");
    }
    Ok(u32::from_be_bytes(
        soa.rdata[i..i + 4]
            .try_into()
            .expect("SOA serial is 4 bytes"),
    ))
}

/// Resolve CDS/CDNSKEY for offline `sign --cds`, honouring roll-phase policy
/// when `{key_dir}/.dwg-rollover.json` is present.
fn resolve_offline_cds(
    cds: bool,
    cdnskey: bool,
    key_dir: Option<&std::path::Path>,
) -> Result<(crate::zone::scan::CdsMode, bool)> {
    use crate::crypto::rollover::{load_roll_state, roll_cds_overlay};
    use crate::zone::scan::CdsMode;
    if !cds && !cdnskey {
        return Ok((CdsMode::None, false));
    }
    if let Some(dir) = key_dir {
        if let Some(state) = load_roll_state(dir)? {
            if let Some((mode, emit)) = roll_cds_overlay(&state) {
                // Active parent-DS roll: `--cds` means "follow the phase", not
                // "advertise every SEP". Suppress during double_sign / prepublish.
                return match mode {
                    CdsMode::None => Ok((CdsMode::None, false)),
                    other => Ok((other, cdnskey || emit)),
                };
            }
        }
    }
    let mode = if cds {
        CdsMode::SepKeys { include_tags: None }
    } else {
        CdsMode::None
    };
    Ok((mode, cdnskey))
}

fn apex_rrset_from_block(block: &OwnerBlock) -> Result<crate::crypto::offline_ksk::ApexRrset> {
    use crate::crypto::offline_ksk::{ApexRrset, SkrRr};
    let mut dnskeys = Vec::new();
    let mut cds = Vec::new();
    let mut cdnskey = Vec::new();
    let mut dnskey_ttl = 0u32;
    let mut cds_ttl = 0u32;
    for r in &block.records {
        match r.rtype {
            types::T_DNSKEY => {
                dnskey_ttl = r.ttl;
                dnskeys.push(SkrRr {
                    rtype: r.rtype,
                    ttl: r.ttl,
                    rdata: r.rdata.clone(),
                });
            }
            types::T_CDS => {
                cds_ttl = r.ttl;
                cds.push(SkrRr {
                    rtype: r.rtype,
                    ttl: r.ttl,
                    rdata: r.rdata.clone(),
                });
            }
            types::T_CDNSKEY => {
                cds_ttl = r.ttl;
                cdnskey.push(SkrRr {
                    rtype: r.rtype,
                    ttl: r.ttl,
                    rdata: r.rdata.clone(),
                });
            }
            _ => {}
        }
    }
    ensure!(!dnskeys.is_empty(), "apex has no DNSKEY for SKR match");
    Ok(ApexRrset {
        dnskey: {
            let mut v: Vec<_> = dnskeys.into_iter().map(|r| r.rdata).collect();
            v.sort();
            v.dedup();
            v
        },
        cds: {
            let mut v: Vec<_> = cds.into_iter().map(|r| r.rdata).collect();
            v.sort();
            v.dedup();
            v
        },
        cdnskey: {
            let mut v: Vec<_> = cdnskey.into_iter().map(|r| r.rdata).collect();
            v.sort();
            v.dedup();
            v
        },
        dnskey_ttl,
        cds_ttl,
    })
}

fn inject_apex_dnssec(
    mut block: OwnerBlock,
    keys: &[DnssecKey],
    now: i64,
    policy: DnskeyPolicy,
    extra_dnskeys: &[crate::crypto::peer_dnskey::PeerDnskey],
    cds: bool,
    cdnskey: bool,
    key_dir: Option<&std::path::Path>,
    (dnskey_ttl, cds_ttl): (u32, u32),
    cds_digests: &[crate::crypto::ds::DigestType],
    nsec3param: Option<(Vec<u8>, u32)>,
) -> Result<OwnerBlock> {
    match policy {
        DnskeyPolicy::DropForeign => {
            block.records.retain(|r| r.rtype != types::T_DNSKEY);
        }
        DnskeyPolicy::Keep => {
            for r in block
                .records
                .iter_mut()
                .filter(|r| r.rtype == types::T_DNSKEY)
            {
                r.ttl = dnskey_ttl;
            }
        }
    }
    let (cds_mode, emit_cdnskey) = resolve_offline_cds(cds, cdnskey, key_dir)?;
    let strip_cds = !matches!(cds_mode, crate::zone::scan::CdsMode::None);
    block.records.retain(|r| {
        !(strip_cds && r.rtype == types::T_CDS || emit_cdnskey && r.rtype == types::T_CDNSKEY)
    });
    for (t, ttl, rd) in apex_dnssec_records(
        &block.owner,
        keys,
        now,
        cds_mode.clone(),
        emit_cdnskey,
        dnskey_ttl,
        cds_ttl,
        cds_digests,
    )? {
        // Avoid dup DNSKEY if keep and already present
        if t == types::T_DNSKEY
            && block
                .records
                .iter()
                .any(|r| r.rtype == types::T_DNSKEY && r.rdata == rd)
        {
            continue;
        }
        block.push(t, ttl, rd);
    }
    for peer in extra_dnskeys {
        let rd = peer.dnskey_rdata();
        if peer.is_zsk() {
            if block
                .records
                .iter()
                .any(|r| r.rtype == types::T_DNSKEY && r.rdata == rd)
            {
                continue;
            }
            block.push(types::T_DNSKEY, dnskey_ttl, rd);
        } else if peer.is_sep() {
            if !matches!(cds_mode, crate::zone::scan::CdsMode::SepKeys { .. }) {
                continue;
            }
            if emit_cdnskey
                && !block
                    .records
                    .iter()
                    .any(|r| r.rtype == types::T_CDNSKEY && r.rdata == rd)
            {
                block.push(types::T_CDNSKEY, cds_ttl, rd.clone());
            }
            for digest in crate::crypto::ds::cds_digests_or_default(cds_digests) {
                let ds = crate::crypto::ds::cds_rdata_from_dnskey(
                    &block.owner,
                    peer.key_tag,
                    peer.algorithm,
                    &rd,
                    digest,
                )?;
                if !block
                    .records
                    .iter()
                    .any(|r| r.rtype == types::T_CDS && r.rdata == ds)
                {
                    block.push(types::T_CDS, cds_ttl, ds);
                }
            }
        }
    }
    if let Some((rd, ttl)) = nsec3param {
        block.push(types::T_NSEC3PARAM, ttl, rd);
    }
    block.sort_records();
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_spill_requires_complete_records_and_exact_footer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("wire");
        let mut writer = SpillWriter::create(&path, false)?;
        writer.push(&WireRr {
            owner: "example.".into(),
            ttl: 42,
            rtype: types::T_A,
            rdata: vec![192, 0, 2, 5],
            line: String::new(),
        })?;
        writer.flush()?;
        drop(writer);
        let mut bytes = std::fs::read(&path)?;
        let read = || -> Result<()> {
            let mut reader = SpillGroupReader::open(&path, false)?;
            while reader.take_group()?.is_some() {}
            Ok(())
        };
        read()?;
        for end in 0..bytes.len() {
            std::fs::write(&path, &bytes[..end])?;
            assert!(read().is_err(), "accepted {end} bytes");
        }
        *bytes.last_mut().unwrap() = 2;
        std::fs::write(&path, &bytes)?;
        assert!(read().is_err());
        *bytes.last_mut().unwrap() = 1;
        bytes.push(0);
        std::fs::write(&path, &bytes)?;
        assert!(read().is_err());
        Ok(())
    }

    #[test]
    fn parse_absolute_formats() {
        let base = 1_700_000_000;
        assert_eq!(parse_time_arg(None, base).unwrap(), None);
        assert_eq!(
            parse_time_arg(Some("1700000000"), base).unwrap(),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_time_arg(Some("20231114121314"), base).unwrap(),
            Some(
                time::Date::from_calendar_date(2023, time::Month::November, 14)
                    .unwrap()
                    .with_time(time::Time::from_hms(12, 13, 14).unwrap())
                    .assume_utc()
                    .unix_timestamp()
            )
        );
    }

    #[test]
    fn parse_relative_bind_units() {
        let base = 1_700_000_000_i64;
        assert_eq!(
            parse_time_arg(Some("+3600"), base).unwrap(),
            Some(base + 3600)
        );
        assert_eq!(
            parse_time_arg(Some("-1h"), base).unwrap(),
            Some(base - 3600)
        );
        assert_eq!(
            parse_time_arg(Some("+30d"), base).unwrap(),
            Some(base + 30 * 86_400)
        );
        assert_eq!(
            parse_time_arg(Some("+2w"), base).unwrap(),
            Some(base + 14 * 86_400)
        );
        assert_eq!(
            parse_time_arg(Some("+1mo"), base).unwrap(),
            Some(base + 30 * 86_400)
        );
        assert_eq!(
            parse_time_arg(Some("+1y"), base).unwrap(),
            Some(base + 365 * 86_400)
        );
        assert_eq!(
            parse_time_arg(Some("+45mi"), base).unwrap(),
            Some(base + 45 * 60)
        );
        assert_eq!(parse_time_arg(Some("+10s"), base).unwrap(), Some(base + 10));
    }

    #[test]
    fn parse_now_sugar() {
        let base = 1_700_000_000_i64;
        assert_eq!(parse_time_arg(Some("now"), base).unwrap(), Some(base));
        assert_eq!(parse_time_arg(Some("NOW"), base).unwrap(), Some(base));
        assert_eq!(
            parse_time_arg(Some("now+1d"), base).unwrap(),
            Some(base + 86_400)
        );
        assert_eq!(
            parse_time_arg(Some("now-1h"), base).unwrap(),
            Some(base - 3600)
        );
        assert!(parse_time_arg(Some("now1d"), base).is_err());
        assert!(parse_time_arg(Some("+1x"), base).is_err());
        assert!(parse_time_arg(Some("yesterday"), base).is_err());
    }
}
