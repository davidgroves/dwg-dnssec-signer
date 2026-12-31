//! Command-line interface.

pub mod checkzone;
pub mod complete;
pub mod ctl_output;
pub mod ds;
pub mod genzone;
pub mod inline;
pub mod keygen;
pub mod keys;
pub mod ksk;
pub mod nsec3_hash;
pub mod parent_agent;
pub mod revoke;
pub mod rollover;
pub mod settime;
pub mod sign;
pub mod stats;
pub mod tsig_keygen;
pub mod verify;
pub mod workdir;

pub use workdir::WorkDir;

use crate::crypto::algorithm::Algorithm;
use crate::crypto::ds::DigestType;
use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

// Reject unsupported policies before --start-clean or any output staging.
fn check_spill_mode(direct: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        !direct || cfg!(target_os = "linux"),
        "--direct-io requires Linux O_DIRECT; omit it for buffered scratch I/O"
    );
    Ok(())
}

fn configure_workers(requested: Option<usize>, limit: usize) -> anyhow::Result<usize> {
    let available = std::thread::available_parallelism().map_or(4, usize::from);
    let threads = requested.unwrap_or(available);
    anyhow::ensure!(threads > 0, "--threads must be at least 1");
    // Leave room for worker stacks, crypto scratch and the independent
    // parser/scan threads. Bound the global pool before it starts any work.
    let threads = threads.min((limit / (8 << 20)).clamp(4, 128));
    rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build_global()
        .context("starting worker pool")?;
    Ok(threads)
}

// Only the process limit warrants a warning, not batch or segment sizes.
fn resolve_memory_limit(value: &str) -> anyhow::Result<usize> {
    let limit = crate::mem::parse_memory_limit(value).context("parsing --memory-limit")?;
    if limit < 1 << 30 {
        let size = if limit % (1 << 20) == 0 {
            format!("{} MiB", limit >> 20)
        } else {
            format!("{limit} bytes")
        };
        eprintln!(
            "WARNING: --memory-limit resolved to {size}. Behaviour with less than 1 GiB of memory is untested."
        );
    }
    Ok(limit)
}

/// Build-time version: release tag (`v0.1.0`) or short commit hash.
pub const VERSION: &str = env!("DWG_DNSSEC_SIGNER_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "dwg-dnssec-signer",
    about = "Memory-bounded DNSSEC zone signer for very large zones",
    version = VERSION,
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)] // CLI parse-once enum; boxing adds churn
pub enum Commands {
    /// Sign a zone file or AXFR
    Sign(SignArgs),
    /// Verify a signed zone
    Verify(VerifyArgs),
    /// Check zone validity and, when signed, DNSSEC signatures
    Checkzone(CheckzoneArgs),
    /// Generate a DNSSEC or SIG(0) key pair
    Keygen(KeygenArgs),
    /// Print DS / CDS / CDNSKEY for a key or zone DNSKEYs
    Ds(DsArgs),
    /// Set BIND Publish/Activate/Inactive/Delete times on a key
    Settime(SettimeArgs),
    /// Set the RFC 5011 REVOKE bit on a DNSKEY
    Revoke(RevokeArgs),
    /// Hash owner names with NSEC3 (SHA-1, RFC 5155)
    Nsec3Hash(Nsec3HashArgs),
    /// Generate a BIND TSIG key block
    TsigKeygen(TsigKeygenArgs),
    /// DNSSEC key rollover orchestration (status / start / advance / ack)
    Rollover(RolloverArgs),
    /// Opt-in air-gapped KSK ceremony (KSR / SKR)
    Ksk(KskArgs),
    /// Key store: list / import / export / migrate / sealed backup
    Keys(KeysArgs),
    /// Generate a synthetic com-like unsigned zone (SIMD emit)
    Genzone(GenzoneArgs),
    /// Install bash/zsh completions for all shipped programs
    Completion,
}

#[derive(Debug, Clone, Parser)]
pub struct KeysArgs {
    #[command(subcommand)]
    pub cmd: KeysCmd,
    /// HSM/TPM TOML when `--kek-tpm` seals the database KEK
    #[arg(long = "hsm-config", global = true)]
    pub hsm_config: Option<PathBuf>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum KeysCmd {
    /// List keys in a store
    List {
        #[arg(long)]
        zone: String,
        #[arg(long, default_value = "files")]
        backend: String,
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long)]
        keys_db: Option<PathBuf>,
        #[arg(long)]
        kek_file: Option<PathBuf>,
        #[arg(long)]
        kek_passphrase: Option<String>,
        /// TPM-sealed KEK blob (`--features tpm`, Linux only)
        #[arg(long)]
        kek_tpm: Option<PathBuf>,
        /// `[[hsm.tpm]]` id for `--kek-tpm`
        #[arg(long)]
        kek_tpm_server: Option<String>,
    },
    /// Import BIND key pairs (or a SignerDump keys map) into a store
    Import {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        from_dir: Option<PathBuf>,
        #[arg(long)]
        from_key: Option<PathBuf>,
        #[arg(long)]
        from_dump: Option<PathBuf>,
        #[arg(long, default_value = "files")]
        backend: String,
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long)]
        keys_db: Option<PathBuf>,
        #[arg(long)]
        kek_file: Option<PathBuf>,
        #[arg(long)]
        kek_passphrase: Option<String>,
        #[arg(long)]
        kek_tpm: Option<PathBuf>,
        #[arg(long)]
        kek_tpm_server: Option<String>,
        #[arg(long, default_value_t = false)]
        replace: bool,
        #[arg(long, default_value_t = false)]
        skip: bool,
    },
    /// Export store keys to a BIND key_dir
    Export {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "files")]
        backend: String,
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long)]
        keys_db: Option<PathBuf>,
        #[arg(long)]
        kek_file: Option<PathBuf>,
        #[arg(long)]
        kek_passphrase: Option<String>,
        #[arg(long)]
        kek_tpm: Option<PathBuf>,
        #[arg(long)]
        kek_tpm_server: Option<String>,
    },
    /// Copy keys from one store backend to another
    Migrate {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        from_backend: String,
        #[arg(long)]
        from_key_dir: Option<PathBuf>,
        #[arg(long)]
        from_keys_db: Option<PathBuf>,
        #[arg(long)]
        to_backend: String,
        #[arg(long)]
        to_key_dir: Option<PathBuf>,
        #[arg(long)]
        to_keys_db: Option<PathBuf>,
        #[arg(long)]
        kek_file: Option<PathBuf>,
        #[arg(long)]
        kek_passphrase: Option<String>,
        #[arg(long)]
        kek_tpm: Option<PathBuf>,
        #[arg(long)]
        kek_tpm_server: Option<String>,
        #[arg(long, default_value_t = false)]
        replace: bool,
    },
    /// Sealed dual-credential KeyBundle backup
    Backup {
        #[arg(long)]
        zone: String,
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// a1 (split X25519×2) or b1 (dest X25519 + passphrase)
        #[arg(long, default_value = "a1")]
        mode: String,
        #[arg(long, default_value = "files")]
        backend: String,
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long)]
        keys_db: Option<PathBuf>,
        #[arg(long)]
        kek_file: Option<PathBuf>,
        #[arg(long)]
        kek_passphrase: Option<String>,
        #[arg(long)]
        kek_tpm: Option<PathBuf>,
        #[arg(long)]
        kek_tpm_server: Option<String>,
        #[arg(long)]
        operator_a_pub: Option<PathBuf>,
        #[arg(long)]
        operator_b_pub: Option<PathBuf>,
        #[arg(long)]
        dest_pub: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Restore a sealed KeyBundle into a store
    Restore {
        #[arg(long)]
        zone: Option<String>,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long, default_value = "a1")]
        mode: String,
        #[arg(long, default_value = "files")]
        backend: String,
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long)]
        keys_db: Option<PathBuf>,
        #[arg(long)]
        kek_file: Option<PathBuf>,
        #[arg(long)]
        kek_passphrase: Option<String>,
        #[arg(long)]
        kek_tpm: Option<PathBuf>,
        #[arg(long)]
        kek_tpm_server: Option<String>,
        #[arg(long)]
        operator_a_priv: Option<PathBuf>,
        #[arg(long)]
        operator_b_priv: Option<PathBuf>,
        #[arg(long)]
        dest_priv: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long, default_value_t = false)]
        replace: bool,
        #[arg(long, default_value_t = false)]
        skip: bool,
    },
    /// Generate an X25519 transport/operator keypair for KeyBundle wraps
    GenTransportKey {
        #[arg(long)]
        out_priv: PathBuf,
        #[arg(long)]
        out_pub: PathBuf,
    },
}

#[derive(Debug, Clone, Parser)]
pub struct KskArgs {
    #[command(subcommand)]
    pub cmd: KskCmd,
}

#[derive(Debug, Clone, Subcommand)]
pub enum KskCmd {
    /// Air gap: write Engine: offline public stub for the online host
    ExportPublic {
        /// Key base path (without .key/.private) of the real KSK
        #[arg(long)]
        key: PathBuf,
        /// Directory on the transfer medium / for the online key_dir
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Online: build a KSR (ZSK DNSKEYs only) for the air gap
    Request {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long, short = 'o')]
        output: PathBuf,
        /// Window start (default: now)
        #[arg(long, allow_hyphen_values = true)]
        from: Option<String>,
        /// Window end (default: now+90d)
        #[arg(long, allow_hyphen_values = true)]
        to: Option<String>,
        #[arg(long)]
        slot_secs: Option<i64>,
        #[arg(long)]
        validity_secs: Option<i64>,
        #[arg(long, default_value_t = 3600)]
        dnskey_ttl: u32,
        #[arg(long)]
        id: Option<String>,
        /// Previous SKR file (hash chain); default: key_dir `.dwg-skr.json`
        #[arg(long)]
        previous_skr: Option<PathBuf>,
    },
    /// Air gap: sign a KSR into an SKR with local KSK private material
    Sign {
        #[arg(long)]
        ksr: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        zone: Option<String>,
        #[arg(long, short = 'o')]
        output: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = true)]
        cds: bool,
        #[arg(long, default_value_t = true)]
        cdnskey: bool,
        #[arg(long, allow_hyphen_values = true)]
        now: Option<String>,
    },
    /// Online: verify SKR against Engine: offline stubs and store it
    Import {
        #[arg(long)]
        skr: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        zone: Option<String>,
    },
    /// Show SKR coverage / bundles
    Show {
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long)]
        skr: Option<PathBuf>,
        #[arg(long)]
        zone: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        now: Option<String>,
    },
}

#[derive(Debug, Clone, Parser)]
pub struct GenzoneArgs {
    /// Number of delegation owners (excluding apex / glue)
    #[arg(long, default_value_t = 10_000)]
    pub owners: u64,

    /// Fraction of owners that receive a DS (secure); ~0.025 matches sampled .com
    #[arg(long = "secure-frac", default_value_t = 0.025)]
    pub secure_frac: f64,

    /// Zone apex (trailing dot optional)
    #[arg(long, default_value = "example.")]
    pub apex: String,

    /// Apex nameserver (repeatable). Optional `NAME=ADDR` also writes glue.
    /// Default: `ns1.<apex>` and `ns2.<apex>`.
    #[arg(long = "ns", value_name = "NAME[=ADDR]")]
    pub ns: Vec<String>,

    /// Extra glue for an apex nameserver: `NAME=ADDR` (repeatable, A or AAAA)
    #[arg(long = "glue", value_name = "NAME=ADDR")]
    pub glue: Vec<String>,

    /// Output path for the unsigned zone file
    #[arg(short = 'o', long)]
    pub output: PathBuf,

    /// Print timing / secure count to stderr
    #[arg(long, default_value_t = false)]
    pub progress: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct SettimeArgs {
    /// Key base path (without .key/.private suffix)
    #[arg(long)]
    pub key: PathBuf,

    /// Publish time (YYYYMMDDHHMMSS or unix)
    #[arg(long)]
    pub publish: Option<String>,

    /// Activate time
    #[arg(long)]
    pub activate: Option<String>,

    /// Inactive time (`none` to clear)
    #[arg(long)]
    pub inactive: Option<String>,

    /// Delete time (`none` to clear)
    #[arg(long)]
    pub delete: Option<String>,

    /// Print current times without rewriting the key
    #[arg(
        long,
        default_value_t = false,
        conflicts_with_all = ["publish", "activate", "inactive", "delete"]
    )]
    pub print: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct RolloverArgs {
    /// Override "now" for timing gates (YYYYMMDDHHMMSS, unixtime, or relative to wall clock)
    #[arg(long, global = true)]
    pub now: Option<String>,

    #[command(subcommand)]
    pub cmd: RolloverCmd,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RolloverCmd {
    /// Show keys + active roll status as JSON
    Status {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Show durable roll state only
    Show {
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Start a rollover (writes timings + `.dwg-rollover.json`)
    Start {
        #[arg(long)]
        zone: String,
        #[arg(long)]
        key_dir: PathBuf,
        /// zsk_pre_publication | zsk_double_signature | ksk_double_ds | ksk_double_ksk | csk | algorithm | go_insecure | …
        #[arg(long)]
        method: String,
        #[arg(long)]
        successor: Option<PathBuf>,
        #[arg(long)]
        algorithm: Option<String>,
        /// RSA modulus bits when minting a successor (alg 8; default 2048)
        #[arg(long)]
        bits: Option<u32>,
        /// Algorithm roll: mint a single CSK even if the zone has ZSKs
        #[arg(long, default_value_t = false)]
        algorithm_csk: bool,
        /// DNSKEY RRset TTL used for Ipublication / Iretire (seconds)
        #[arg(long)]
        timing_ttl_dnskey: Option<u32>,
        /// Parent DS TTL estimate (seconds)
        #[arg(long)]
        timing_ttl_ds: Option<u32>,
        /// Longest authoritative data RR TTL (algorithm-roll publish/drain)
        #[arg(long)]
        timing_ttl_data: Option<u32>,
        /// Longest RRSIG validity used for Iretire (seconds)
        #[arg(long)]
        timing_signature_validity: Option<u32>,
        /// Propagation delay to secondaries / anycast (seconds)
        #[arg(long)]
        timing_propagation_delay: Option<u32>,
        /// Extra margin after publish before activation (seconds)
        #[arg(long)]
        timing_publish_safety: Option<u32>,
        /// Extra margin after last signature before delete (seconds)
        #[arg(long)]
        timing_retire_safety: Option<u32>,
        /// Optional parent registration delay when CDS is not used (seconds)
        #[arg(long)]
        timing_parent_registration_delay: Option<u32>,
    },
    /// Advance one phase when local gates pass
    Advance {
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long, default_value_t = 100)]
        resign_percent: u8,
        /// Break-glass: force the single next phase ignoring all gates (requires reason)
        #[arg(long, value_name = "REASON")]
        jfdi: Option<String>,
    },
    /// Acknowledge an external gate (parent_ds_seen, parent_ds_remove_seen, trust_anchor_seen)
    Ack {
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        kind: String,
    },
    /// Abort the active rollover
    Abort {
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Print suggested DS/CDS for the roll's new key(s)
    Ds {
        #[arg(long)]
        key_dir: PathBuf,
    },
}

#[derive(Debug, Clone, Parser)]
pub struct SignArgs {
    /// Zone apex (e.g. com.)
    #[arg(long)]
    pub zone: String,

    /// Input zone file (required unless `--axfr-from`)
    #[arg(
        long,
        required_unless_present = "axfr_from",
        conflicts_with = "axfr_from"
    )]
    pub input: Option<PathBuf>,

    /// TCP AXFR source `<ADDRESS>:<PORT>` (IPv6 as `[ADDR]:PORT`). QNAME is `--zone`
    #[arg(
        long = "axfr-from",
        value_name = "ADDRESS:PORT",
        conflicts_with = "input"
    )]
    pub axfr_from: Option<String>,

    /// Accept `--axfr-from` even when a present ZONEMD fails RFC 8976 verification
    #[arg(long, default_value_t = false, requires = "axfr_from")]
    pub ignore_bad_import_zonemd: bool,

    /// BIND-style TSIG key file (preferred; argv TSIG secrets appear in process lists)
    #[arg(
        long = "tsig-file",
        value_name = "FILE",
        requires = "axfr_from",
        conflicts_with_all = ["tsig_algo", "tsig_name", "tsig_value"]
    )]
    pub tsig_file: Option<PathBuf>,

    /// Discouraged: TSIG algorithm (prefer `--tsig-file`; secret on argv is visible in `ps`)
    #[arg(
        long = "tsig-algo",
        value_name = "ALG",
        hide = true,
        requires_all = ["axfr_from", "tsig_name", "tsig_value"]
    )]
    pub tsig_algo: Option<String>,

    /// Discouraged: TSIG key name (prefer `--tsig-file`)
    #[arg(
        long = "tsig-name",
        value_name = "NAME",
        hide = true,
        requires_all = ["axfr_from", "tsig_algo", "tsig_value"]
    )]
    pub tsig_name: Option<String>,

    /// Discouraged: base64 TSIG secret (prefer `--tsig-file`; visible in process lists)
    #[arg(
        long = "tsig-value",
        value_name = "BASE64",
        hide = true,
        requires_all = ["axfr_from", "tsig_algo", "tsig_name"]
    )]
    pub tsig_value: Option<String>,

    /// Output signed zone file
    #[arg(long)]
    pub output: PathBuf,

    /// Directory containing BIND K*.key / K*.private pairs
    #[arg(long)]
    pub key_dir: Option<PathBuf>,

    /// Explicit key base path (may be repeated; without .key/.private suffix)
    #[arg(long = "key")]
    pub keys: Vec<PathBuf>,

    /// Optional HSM TOML (`[[pkcs11]]` / `[[kmip]]` / `[[tpm]]` or `[hsm]`) for `Engine: pkcs11|kmip|tpm` keys
    #[arg(long = "hsm-config")]
    pub hsm_config: Option<PathBuf>,

    /// Denial of existence: nsec, nsec3, or nsec3optout
    #[arg(long, value_enum, default_value_t = DenialMode::Nsec3)]
    pub denial: DenialMode,

    /// NSEC3 salt as hex (empty for no salt)
    #[arg(long, default_value = "")]
    pub nsec3_salt: String,

    /// NSEC3 extra iterations (0 is RFC 9276 best practice)
    #[arg(long, default_value_t = 0)]
    pub nsec3_iterations: u16,

    /// TTL of NSEC/NSEC3 records: "negative" (the lesser of SOA TTL and SOA
    /// MINIMUM, RFC 9077), "soa", "soa-minimum", or a value (300, 1h, 2d)
    #[arg(long, default_value = "negative", value_name = "TTL")]
    pub nsec_ttl: String,

    /// Allow NSEC/NSEC3 TTLs other than min(SOA TTL, SOA MINIMUM), with a warning
    #[arg(long)]
    pub allow_nonstandard_denial_ttl: bool,

    /// TTL of the NSEC3PARAM record: "nsec" (same as --nsec-ttl), or as --nsec-ttl
    #[arg(long, default_value = "nsec", value_name = "TTL")]
    pub nsec3param_ttl: String,

    /// TTL of the DNSKEY RRset the signer adds: "soa" (SOA TTL), "key" (TTL in
    /// the .key files), "negative", "soa-minimum", or a value
    #[arg(long, default_value = "soa", value_name = "TTL")]
    pub dnskey_ttl: String,

    /// TTL of CDS/CDNSKEY records: "dnskey" (same as --dnskey-ttl), "key" (TTL in
    /// the SEP keys' .key files), or as --dnskey-ttl
    #[arg(long, default_value = "dnskey", value_name = "TTL")]
    pub cds_ttl: String,

    /// TTL of the ZONEMD record (RFC 8976 §3.1: SHOULD match the SOA TTL):
    /// "soa", or as --dnskey-ttl
    #[arg(long, default_value = "soa", value_name = "TTL")]
    pub zonemd_ttl: String,

    /// Peak RSS memory limit (e.g. 8G, 512M)
    #[arg(long, default_value = "auto")]
    pub memory_limit: String,

    /// Directory for spill files (must be empty unless --start-clean)
    #[arg(long = "tmpdir", visible_alias = "tmp-dir", value_name = "DIR")]
    pub tmp_dir: Option<PathBuf>,

    /// Empty --tmpdir before starting (required if it already has files)
    #[arg(long, default_value_t = false, requires = "tmp_dir")]
    pub start_clean: bool,

    /// Keep spill files after exit (for debugging)
    #[arg(long, default_value_t = false)]
    pub skip_clean: bool,

    /// Max master-file logical record bytes (default 524288)
    #[arg(long, default_value_t = 524288)]
    pub max_zonefile_text: usize,

    /// Max `$INCLUDE` nesting depth (default 16)
    #[arg(long, default_value_t = 16)]
    pub max_include_depth: usize,

    /// Worker threads (default: available parallelism)
    #[arg(long)]
    pub threads: Option<usize>,

    /// Max owner/NSEC fragments coalesced into one parallel sign job
    #[arg(long, default_value_t = 4096)]
    pub sign_batch_owners: usize,

    /// Max estimated bytes coalesced into one parallel sign job (e.g. 8M)
    #[arg(long, default_value = "8M")]
    pub sign_batch_bytes: String,

    /// Max RRSIG tasks coalesced into one parallel sign job.
    /// For alg 19 this is also the MTL node-set / signed-ladder batch size.
    #[arg(long, default_value_t = 512)]
    pub sign_batch_tasks: usize,

    /// Min owners per scan segment before splitting at an apex-child boundary (NSEC3 segmented mode)
    #[arg(long, default_value_t = 8192)]
    pub segment_owners: usize,

    /// Min estimated bytes per scan segment before splitting at an apex-child boundary
    #[arg(long, default_value = "16M")]
    pub segment_bytes: String,

    /// SOA serial policy
    #[arg(long, value_enum, default_value_t = SerialPolicy::Keep)]
    pub serial: SerialPolicy,

    /// How to treat DNSKEYs already in the zone
    #[arg(long, value_enum, default_value_t = DnskeyPolicy::DropForeign)]
    pub dnskey: DnskeyPolicy,

    /// Extra peer public ZSK (BIND `.key` path) for multi-signer Model 2.
    /// Repeatable. Merged into apex DNSKEY; signed by local KSK/CSK only.
    #[arg(long = "extra-dnskey", value_name = "PATH")]
    pub extra_dnskey: Vec<PathBuf>,

    /// Emit CDS records for KSK/CSK keys
    #[arg(long, default_value_t = false)]
    pub cds: bool,

    /// CDS digest types: `sha256`, `sha384`, or `sha256,sha384` (default sha256)
    #[arg(long = "cds-digest", value_name = "LIST", default_value = "sha256")]
    pub cds_digest: String,

    /// Emit CDNSKEY records for KSK/CSK keys
    #[arg(long, default_value_t = false)]
    pub cdnskey: bool,

    /// Opt-in offline-KSK: path to an SKR from `ksk sign` (requires Engine: offline stubs)
    #[arg(long = "skr", value_name = "FILE")]
    pub skr: Option<PathBuf>,

    /// Add ZONEMD (implies --order canonical)
    #[arg(long, value_enum)]
    pub zonemd: Option<ZonemdHash>,

    /// ZONEMD collation scheme (`simple` = RFC 8976; `merkle3` = experimental
    /// draft-aklpdw-dnsop-zonemd-incremental, private-use scheme 240)
    #[arg(long, value_enum, default_value_t = ZonemdScheme::Simple)]
    pub zonemd_scheme: ZonemdScheme,

    /// Signer-owned apex TXT: `match=REGEX;template=TEXT` (optional `;ttl=N`).
    /// Repeatable. `{serial}` in template is the input SOA serial.
    #[arg(long = "apex-txt", value_name = "SPEC")]
    pub apex_txt: Vec<String>,

    /// Publish `_backend-version.<apex> TXT "<input-SOA-serial>"` (draft-ubbink
    /// BACKEND-SERIAL carrier). No released secondary consumes ZONEVERSION
    /// BACKEND-SERIAL yet; the RR is for dig / future consumers.
    #[arg(long, default_value_t = false)]
    pub backend_version: bool,

    /// Output record order
    #[arg(long, value_enum, default_value_t = OutputOrder::Sectioned)]
    pub order: OutputOrder,

    /// Assert input is already in canonical order
    #[arg(long, default_value_t = false)]
    pub presorted: bool,

    /// Use O_DIRECT for spill I/O (Linux only)
    #[arg(long, default_value_t = false)]
    pub direct_io: bool,

    /// RRSIG inception (YYYYMMDDHHMMSS, unixtime, or relative to --now: +1h / -1d / now-1h; default: now)
    #[arg(long, allow_hyphen_values = true)]
    pub inception: Option<String>,

    /// RRSIG expiration (YYYYMMDDHHMMSS, unixtime, or relative to --now: +30d / now+1y; default: now+30d)
    #[arg(long, allow_hyphen_values = true)]
    pub expiration: Option<String>,

    /// Per-RRset expiration jitter in seconds
    #[arg(long, default_value_t = 0)]
    pub jitter: u32,

    /// Override "now" for timing and signatures (YYYYMMDDHHMMSS, unixtime, or relative to wall clock)
    #[arg(long, allow_hyphen_values = true)]
    pub now: Option<String>,

    /// RRSIG algorithm coverage: `all` (RFC 4035, default) or `multi-alg-rules`
    /// (draft-ietf-dnsop-multi-alg-rules). Selective mode is for multi-signer /
    /// pre-publish — not “orphan PQC DNSKEYs”. See STANDARDS.md.
    #[arg(long = "multi-alg-policy", value_enum, default_value_t = MultiAlgPolicy::All)]
    pub multi_alg_policy: MultiAlgPolicy,

    /// Algorithms that produce RRSIGs (comma/space list, e.g. `13` or `13,18`).
    /// Requires `--multi-alg-policy multi-alg-rules` unless the list is exactly
    /// every published algorithm.
    #[arg(long = "rrsig-algorithms", value_name = "LIST")]
    pub rrsig_algorithms: Option<String>,

    /// Algorithms treated as present in the parent DS / trust-anchor set for
    /// multi-alg-rules (default: published local DNSKEY algorithms).
    #[arg(long = "ds-algorithms", value_name = "LIST")]
    pub ds_algorithms: Option<String>,

    /// Verify the staged zone, including algorithm coverage, before replacing the output
    #[arg(long, default_value_t = false)]
    pub verify_after: bool,

    /// Require a local DNSKEY or parent DS to authenticate the apex DNSKEY RRset (implies --verify-after)
    #[arg(long, value_name = "FILE")]
    pub trust_anchor: Option<PathBuf>,

    /// External review program for the unsigned input (exit 0 = approve). Env: DWG_ZONE, DWG_STAGE=unsigned, DWG_ZONEFILE
    #[arg(long = "review-unsigned", value_name = "PROG")]
    pub review_unsigned: Option<PathBuf>,

    /// External review program for the staged signed zone before publish (exit 0 = approve). Env: DWG_ZONE, DWG_SERIAL, DWG_STAGE=signed, DWG_ZONEFILE
    #[arg(long = "review-signed", value_name = "PROG")]
    pub review_signed: Option<PathBuf>,

    /// Timeout for --review-unsigned / --review-signed (seconds)
    #[arg(long = "review-timeout", value_name = "SECS", default_value_t = 60)]
    pub review_timeout: u64,

    /// Print run statistics (peak RSS, phase timing) as TOML on stderr
    #[arg(long, default_value_t = false)]
    pub stats: bool,

    /// Line-by-line progress on stderr (one update per line)
    #[arg(long, default_value_t = false, conflicts_with = "tui")]
    pub progress_lines: bool,

    /// Full-screen TUI progress dashboard
    #[arg(long, default_value_t = false, conflicts_with = "progress_lines")]
    pub tui: bool,

    /// Suppress progress output
    #[arg(long, default_value_t = false, conflicts_with_all = ["progress_lines", "tui"])]
    pub quiet: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct VerifyArgs {
    /// Zone apex
    #[arg(long)]
    pub zone: String,

    /// Signed zone file
    #[arg(long)]
    pub input: PathBuf,

    /// Verification time (YYYYMMDDHHMMSS, unixtime, or relative to wall clock)
    #[arg(long, allow_hyphen_values = true)]
    pub now: Option<String>,

    /// Fail if any RRSIG expires in less than this remaining lifetime (`7d`, `3600`)
    #[arg(long = "expire-in", value_name = "DURATION")]
    pub expire_in: Option<String>,

    /// Require signature coverage by every published algorithm (RFC 4035)
    #[arg(long, conflicts_with = "multi_alg_rules")]
    pub publication: bool,

    /// Require draft-ietf-dnsop-multi-alg-rules coverage (≥1 UNIVERSAL when
    /// selective signing is allowed; otherwise every published algorithm)
    #[arg(long = "multi-alg-rules", conflicts_with = "publication")]
    pub multi_alg_rules: bool,

    /// Require a local DNSKEY or parent DS to authenticate the apex DNSKEY RRset
    #[arg(long, value_name = "FILE")]
    pub trust_anchor: Option<PathBuf>,

    /// Allow NSEC/NSEC3 TTLs other than min(SOA TTL, SOA MINIMUM), with a warning
    #[arg(long)]
    pub allow_nonstandard_denial_ttl: bool,

    /// Use O_DIRECT for spill I/O (Linux only)
    #[arg(long)]
    pub direct_io: bool,

    /// Peak RSS memory limit
    #[arg(long, default_value = "auto")]
    pub memory_limit: String,

    /// Directory for spill files (must be empty unless --start-clean)
    #[arg(long = "tmpdir", visible_alias = "tmp-dir", value_name = "DIR")]
    pub tmp_dir: Option<PathBuf>,

    /// Empty --tmpdir before starting (required if it already has files)
    #[arg(long, default_value_t = false, requires = "tmp_dir")]
    pub start_clean: bool,

    /// Keep spill files after exit (for debugging)
    #[arg(long, default_value_t = false)]
    pub skip_clean: bool,

    /// Worker threads
    #[arg(long)]
    pub threads: Option<usize>,

    /// Print stats
    #[arg(long, default_value_t = false)]
    pub stats: bool,

    /// Max verify errors printed before suppression (default 100)
    #[arg(long, default_value_t = 100)]
    pub max_errors: u64,

    /// Max zonefile line bytes accepted by verify (default 327680)
    #[arg(long, default_value_t = 327680)]
    pub max_line: usize,
}

#[derive(Debug, Clone, Parser)]
pub struct CheckzoneArgs {
    /// Zone apex
    #[arg(long)]
    pub zone: String,

    /// Zone file (`text/master` or expanded signed text)
    #[arg(long)]
    pub input: PathBuf,

    /// Verification time (YYYYMMDDHHMMSS, unixtime, or relative to wall clock)
    #[arg(long, allow_hyphen_values = true)]
    pub now: Option<String>,

    /// Fail if any RRSIG expires in less than this remaining lifetime (`7d`, `3600`)
    #[arg(long = "expire-in", value_name = "DURATION")]
    pub expire_in: Option<String>,

    /// Require signature coverage by every published algorithm (RFC 4035)
    #[arg(long, conflicts_with = "multi_alg_rules")]
    pub publication: bool,

    /// Require draft-ietf-dnsop-multi-alg-rules coverage (≥1 UNIVERSAL when
    /// selective signing is allowed; otherwise every published algorithm)
    #[arg(long = "multi-alg-rules", conflicts_with = "publication")]
    pub multi_alg_rules: bool,

    /// Require a local DNSKEY or parent DS to authenticate the apex DNSKEY RRset
    #[arg(long, value_name = "FILE")]
    pub trust_anchor: Option<PathBuf>,

    /// Allow NSEC/NSEC3 TTLs other than min(SOA TTL, SOA MINIMUM), with a warning
    #[arg(long)]
    pub allow_nonstandard_denial_ttl: bool,

    /// Use O_DIRECT for spill I/O (Linux only)
    #[arg(long)]
    pub direct_io: bool,

    /// Peak RSS memory limit
    #[arg(long, default_value = "auto")]
    pub memory_limit: String,

    /// Directory for spill files (must be empty unless --start-clean)
    #[arg(long = "tmpdir", visible_alias = "tmp-dir", value_name = "DIR")]
    pub tmp_dir: Option<PathBuf>,

    /// Empty --tmpdir before starting (required if it already has files)
    #[arg(long, default_value_t = false, requires = "tmp_dir")]
    pub start_clean: bool,

    /// Keep spill files after exit (for debugging)
    #[arg(long, default_value_t = false)]
    pub skip_clean: bool,

    /// Worker threads
    #[arg(long)]
    pub threads: Option<usize>,

    /// Print stats
    #[arg(long, default_value_t = false)]
    pub stats: bool,

    /// Max checkzone errors printed before suppression (default 100)
    #[arg(long, default_value_t = 100)]
    pub max_errors: u64,

    /// Max master-file logical record bytes (default 524288)
    #[arg(long, default_value_t = 524288)]
    pub max_line: usize,

    /// Max `$INCLUDE` nesting depth (default 16)
    #[arg(long, default_value_t = 16)]
    pub max_include_depth: usize,

    /// Line-by-line progress on stderr (one update per line)
    #[arg(long, default_value_t = false, conflicts_with = "tui")]
    pub progress_lines: bool,

    /// Full-screen TUI progress dashboard
    #[arg(long, default_value_t = false, conflicts_with = "progress_lines")]
    pub tui: bool,

    /// Suppress progress output
    #[arg(long, default_value_t = false, conflicts_with_all = ["progress_lines", "tui"])]
    pub quiet: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct KeygenArgs {
    /// Zone apex
    #[arg(long)]
    pub zone: String,

    /// Algorithm name or number (8, 13, 14, 15, 16, 18, 19)
    #[arg(long, value_name = "NAME|NUM")]
    pub algorithm: Algorithm,

    /// Key role
    #[arg(long, value_enum, default_value_t = KeyRole::Zsk)]
    pub role: KeyRole,

    /// RSA modulus bits (alg 8 only; default 2048)
    #[arg(long, default_value_t = 2048)]
    pub bits: u32,

    /// Directory for the new key pair (created if missing)
    #[arg(long = "out-dir", visible_alias = "key-dir", default_value = ".")]
    pub out_dir: PathBuf,

    /// Private key on-disk format (`bind` = classic `.private` fields; `pkcs8` = Engine pointer + PEM sidecar)
    #[arg(long = "key-format", value_enum, default_value_t = KeyFileFormat::Bind)]
    pub key_format: KeyFileFormat,

    /// HSM/TPM engine: `pkcs11`, `kmip`, or `tpm` (requires matching Cargo features and `--hsm-server`)
    #[arg(long)]
    pub engine: Option<String>,

    /// Named HSM server id from `--hsm-config` / `[hsm]`
    #[arg(long = "hsm-server")]
    pub hsm_server: Option<String>,

    /// HSM TOML when using `--engine` offline
    #[arg(long = "hsm-config")]
    pub hsm_config: Option<PathBuf>,

    /// Write `Spare: yes` (for-later pool); key is not published until a rollover claims it
    #[arg(long, default_value_t = false)]
    pub spare: bool,

    /// Set the DNSKEY ADT flag (Authoritative Delegation Types) for DELEG downgrade protection
    #[arg(long, default_value_t = false)]
    pub adt: bool,

    /// Record type: `dnskey` (zone signing) or `key` (SIG(0), flags 0)
    #[arg(long = "rrtype", value_enum, default_value_t = KeyRrType::Dnskey)]
    pub rrtype: KeyRrType,
}

#[derive(Debug, Clone, Parser)]
pub struct DsArgs {
    /// Key base path (without .key/.private suffix)
    #[arg(
        long,
        required_unless_present = "from_zone",
        conflicts_with = "from_zone"
    )]
    pub key: Option<PathBuf>,

    /// Signed or unsigned zone file; read apex DNSKEY records
    #[arg(
        long = "from-zone",
        value_name = "FILE",
        conflicts_with = "key",
        requires = "zone"
    )]
    pub from_zone: Option<PathBuf>,

    /// Zone apex (required with `--from-zone`)
    #[arg(long, requires = "from_zone", value_name = "NAME")]
    pub zone: Option<String>,

    /// With `--from-zone`, include ZSK DNSKEYs (default: SEP / KSK / CSK only)
    #[arg(long = "all-keys", default_value_t = false, requires = "from_zone")]
    pub all_keys: bool,

    /// Digest name or number (2=SHA-256, 4=SHA-384)
    #[arg(long, value_name = "NAME|NUM", default_value = "sha256")]
    pub digest: DigestType,

    /// Also print CDS
    #[arg(long, default_value_t = false)]
    pub cds: bool,

    /// Also print CDNSKEY
    #[arg(long, default_value_t = false)]
    pub cdnskey: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct RevokeArgs {
    /// Key base path (without .key/.private suffix)
    #[arg(long)]
    pub key: PathBuf,
}

#[derive(Debug, Clone, Parser)]
pub struct Nsec3HashArgs {
    /// Owner name to hash (repeatable)
    #[arg(long, required = true)]
    pub name: Vec<String>,

    /// NSEC3 salt as hex (empty or `-` for no salt)
    #[arg(long, default_value = "")]
    pub salt: String,

    /// NSEC3 extra iterations (0 is RFC 9276 best practice)
    #[arg(long, default_value_t = 0)]
    pub iterations: u16,
}

#[derive(Debug, Clone, Parser)]
pub struct TsigKeygenArgs {
    /// TSIG key name
    #[arg(long)]
    pub name: String,

    /// HMAC algorithm (`hmac-sha256`, `hmac-sha384`, `hmac-sha512`, `hmac-sha1`)
    #[arg(long, default_value = "hmac-sha256")]
    pub algorithm: String,

    /// Write a BIND `key` block here (0600). Default: stdout
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DenialMode {
    Nsec,
    Nsec3,
    /// NSEC3 with RFC 5155 opt-out (skip insecure delegations / ENTs leading only to them).
    #[value(name = "nsec3optout", aliases = ["nsec3-optout", "nsec3-opt-out"])]
    Nsec3OptOut,
}

impl DenialMode {
    /// True for NSEC3 and NSEC3 opt-out (hashed chain path).
    pub fn is_nsec3(self) -> bool {
        matches!(self, Self::Nsec3 | Self::Nsec3OptOut)
    }

    /// True only for NSEC3 opt-out.
    pub fn opt_out(self) -> bool {
        matches!(self, Self::Nsec3OptOut)
    }
}

/// Offline/inline RRSIG algorithm coverage policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum MultiAlgPolicy {
    /// Every published DNSKEY algorithm must produce RRSIGs (RFC 4035).
    #[default]
    All,
    /// draft-ietf-dnsop-multi-alg-rules selective coverage when DS/TA allows.
    #[value(name = "multi-alg-rules")]
    MultiAlgRules,
}

impl From<MultiAlgPolicy> for crate::crypto::SignCoverage {
    fn from(p: MultiAlgPolicy) -> Self {
        match p {
            MultiAlgPolicy::All => crate::crypto::SignCoverage::All,
            MultiAlgPolicy::MultiAlgRules => crate::crypto::SignCoverage::MultiAlgRules,
        }
    }
}

pub use crate::serial::SerialPolicy;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DnskeyPolicy {
    Keep,
    DropForeign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputOrder {
    Sectioned,
    Canonical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ZonemdHash {
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum ZonemdScheme {
    /// RFC 8976 SIMPLE collation (scheme 1).
    #[default]
    Simple,
    /// MERKLE3 incremental collation (experimental private-use scheme 240).
    Merkle3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyFileFormat {
    Bind,
    Pkcs8,
}

impl From<KeyFileFormat> for crate::crypto::keygen::KeyFormat {
    fn from(v: KeyFileFormat) -> Self {
        match v {
            KeyFileFormat::Bind => crate::crypto::keygen::KeyFormat::Bind,
            KeyFileFormat::Pkcs8 => crate::crypto::keygen::KeyFormat::Pkcs8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyRole {
    Zsk,
    Ksk,
    Csk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyRrType {
    Dnskey,
    /// SIG(0) KEY (RFC 2931 / RFC 2535): flags 0, protocol 3
    Key,
}
