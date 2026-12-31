//! Incremental zone state: config + ZoneStore backend.

use crate::crypto::multi_alg::SignAlgOpts;
use crate::crypto::peer_dnskey::PeerDnskey;
use crate::crypto::DnssecKey;
use crate::denial::nsec3::Nsec3Params;
use crate::inline::csync::CsyncDesire;
use crate::inline::peer_ns::PeerNs;
use crate::inline::sign_queue::{self, SignQueue};
use crate::inline::store::{MemoryStore, RedbStore, ZoneStore};
use crate::name::{encode_sort_key, SortKey};
use crate::rr::types::RrType;
use crate::rr::{RecordRef, TypeBitmap};
use crate::sign::rrsig::SigningPlan;
use anyhow::{bail, Context, Result};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialMode {
    Nsec,
    Nsec3,
    /// NSEC3 with RFC 5155 opt-out.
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

#[derive(Clone, Debug)]
pub struct InlineConfig {
    pub apex: String,
    pub denial: DenialMode,
    pub nsec3: Option<Nsec3Params>,
    pub nsec_ttl: u32,
    /// RRSIG inception / expiration used when (re)signing touched RRsets.
    pub inception: u32,
    pub expiration: u32,
    /// Which algorithms produce RRSIGs (default: every published algorithm).
    pub sign_alg: SignAlgOpts,
    /// Per-RRset expiration jitter in seconds (offline `--jitter`; default 0).
    pub jitter: u32,
    /// Apex DNSKEY TTL when rollover timing does not override it (default 3600).
    pub dnskey_ttl: u32,
    /// CDS/CDNSKEY TTL; `0` means match DNSKEY TTL.
    pub cds_ttl: u32,
    /// CDS digest types; empty means SHA-256 only.
    pub cds_digests: Vec<crate::crypto::ds::DigestType>,
}

/// Unsigned RRset content at one owner (DNSSEC meta excluded).
#[derive(Clone, Debug, Default)]
pub struct OwnerData {
    pub owner: String,
    pub records: Vec<RecordRef>,
}

impl OwnerData {
    pub fn rrset(&self, rtype: RrType) -> Vec<&RecordRef> {
        self.records.iter().filter(|r| r.rtype == rtype).collect()
    }

    pub fn has_type(&self, rtype: RrType) -> bool {
        self.records.iter().any(|r| r.rtype == rtype)
    }

    pub fn remove_rr(&mut self, rtype: RrType, rdata: &[u8]) -> Option<RecordRef> {
        if let Some(i) = self
            .records
            .iter()
            .position(|r| r.rtype == rtype && r.rdata == rdata)
        {
            Some(self.records.remove(i))
        } else {
            None
        }
    }

    pub fn upsert_rr(&mut self, rtype: RrType, ttl: u32, rdata: Vec<u8>) -> bool {
        if self
            .records
            .iter()
            .any(|r| r.rtype == rtype && r.rdata == rdata)
        {
            return false;
        }
        self.records.push(RecordRef { rtype, ttl, rdata });
        self.records
            .sort_unstable_by(|a, b| a.rtype.cmp(&b.rtype).then_with(|| a.rdata.cmp(&b.rdata)));
        true
    }
}

#[derive(Clone, Debug)]
pub struct NsecNode {
    pub next: String,
    pub bitmap: TypeBitmap,
    pub ttl: u32,
}

#[derive(Clone, Debug)]
pub struct Nsec3Node {
    pub hash: [u8; 20],
    pub owner: String,
    pub next_hash: [u8; 20],
    pub bitmap: TypeBitmap,
    pub ttl: u32,
    /// Empty non-terminal (no matching unsigned owner).
    pub ent: bool,
}

/// One RRSIG covering `(owner, type_covered)`.
#[derive(Clone, Debug)]
pub struct StoredRrsig {
    pub owner: String,
    pub type_covered: RrType,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

/// Live incremental zone (store-backed).
pub struct InlineZone {
    pub cfg: InlineConfig,
    pub keys: Vec<DnssecKey>,
    /// RFC 8901 Model 2 peer public ZSKs/SEPs (not in [`SigningPlan`]).
    pub peer_dnskeys: Vec<PeerDnskey>,
    /// Multi-signer NS union with per-provider ownership (`ns_merge`).
    pub peer_ns: Vec<PeerNs>,
    /// When true, [`crate::inline::peer_ns::sync_apex_ns`] owns apex NS + glue.
    pub ns_merge: bool,
    /// Signer-owned apex CSYNC (RFC 7477); `None` = not managing CSYNC.
    pub csync: Option<CsyncDesire>,
    /// RFC 9615 children whose CDS/CDNSKEY this zone republishes.
    pub signals: crate::inline::signals::SignalsConfig,
    /// Signal owner names currently published (withdrawn when a child drops CDS).
    pub signal_owners: Vec<String>,
    pub plan: SigningPlan,
    pub store: Box<dyn ZoneStore>,
    /// Deferred RRSIG work for batch-signed algorithms (and limit-1 passthrough).
    pub(crate) sign_queue: SignQueue,
    /// Max RRsets per MTL node set / signed ladder (`signing.mtl_batch`).
    pub mtl_batch: usize,
    /// Opt-in imported SKR when using Engine: offline KSKs.
    pub skr: Option<crate::crypto::offline_ksk::Skr>,
    /// Daemon `[daemon].memory_limit` for bulk sign / ingest spill.
    pub memory_limit: Option<usize>,
}

impl InlineZone {
    pub fn new(cfg: InlineConfig, keys: Vec<DnssecKey>, now: i64) -> Result<Self> {
        Self::with_store(cfg, keys, now, Box::new(MemoryStore::new()))
    }

    pub fn open_redb(
        cfg: InlineConfig,
        keys: Vec<DnssecKey>,
        now: i64,
        path: impl AsRef<Path>,
    ) -> Result<Self> {
        let store = RedbStore::open(path)?;
        Self::with_store(cfg, keys, now, Box::new(store))
    }

    pub fn with_store(
        cfg: InlineConfig,
        keys: Vec<DnssecKey>,
        now: i64,
        store: Box<dyn ZoneStore>,
    ) -> Result<Self> {
        if cfg.denial.is_nsec3() && cfg.nsec3.is_none() {
            bail!("NSEC3 denial requires Nsec3Params");
        }
        let plan = SigningPlan::with_opts(
            &keys,
            &cfg.apex,
            now,
            cfg.inception,
            cfg.expiration,
            cfg.jitter,
            &cfg.sign_alg,
        )?;
        Ok(Self {
            cfg,
            keys,
            peer_dnskeys: Vec::new(),
            peer_ns: Vec::new(),
            ns_merge: false,
            csync: None,
            signals: crate::inline::signals::SignalsConfig::default(),
            signal_owners: Vec::new(),
            plan,
            store,
            sign_queue: SignQueue::default(),
            mtl_batch: crate::inline::sign_queue::BATCH_LIMIT,
            skr: None,
            memory_limit: None,
        })
    }

    /// Construct an unsigned zone (no keys / denial / RRSIGs).
    pub fn with_store_unsigned(cfg: InlineConfig, store: Box<dyn ZoneStore>) -> Result<Self> {
        Ok(Self {
            plan: SigningPlan::empty_unsigned(&cfg.apex)?,
            cfg,
            keys: Vec::new(),
            peer_dnskeys: Vec::new(),
            peer_ns: Vec::new(),
            ns_merge: false,
            csync: None,
            signals: crate::inline::signals::SignalsConfig::default(),
            signal_owners: Vec::new(),
            store,
            sign_queue: SignQueue::default(),
            mtl_batch: crate::inline::sign_queue::BATCH_LIMIT,
            skr: None,
            memory_limit: None,
        })
    }

    pub fn soa_serial(&self) -> u32 {
        self.store.soa_serial().unwrap_or(0)
    }

    pub fn set_soa_serial(&mut self, serial: u32) -> Result<()> {
        self.store.set_soa_serial(serial)
    }

    /// Last unsigned upstream SOA serial, falling back to working SOA when unset.
    pub fn unsigned_soa_serial(&self) -> u32 {
        let u = self.store.unsigned_soa_serial().unwrap_or(0);
        if u != 0 {
            u
        } else {
            self.soa_serial()
        }
    }

    pub fn set_unsigned_soa_serial(&mut self, serial: u32) -> Result<()> {
        self.store.set_unsigned_soa_serial(serial)
    }

    pub fn begin_write(&mut self) -> Result<()> {
        self.store.begin_write()
    }

    pub fn commit_write(&mut self) -> Result<()> {
        sign_queue::ensure_empty(self)?;
        self.store.commit_write()
    }

    pub fn abort_write(&mut self) {
        sign_queue::clear(self);
        self.store.abort_write();
    }

    pub fn apex_key(&self) -> Result<SortKey> {
        encode_sort_key(&self.cfg.apex, &self.cfg.apex).context("encoding apex sort key")
    }

    pub fn owner_key(&self, owner: &str) -> Result<SortKey> {
        encode_sort_key(owner, &self.cfg.apex)
            .with_context(|| format!("owner {owner} not under apex {}", self.cfg.apex))
    }

    pub fn normalize_owner(owner: &str) -> String {
        let mut o = owner.trim().to_ascii_lowercase();
        if !o.ends_with('.') {
            o.push('.');
        }
        o
    }
}
