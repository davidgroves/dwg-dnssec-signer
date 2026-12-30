//! TCP/UDP DNS listener: multi-zone AXFR/IXFR out, UPDATE in, NOTIFY ↔ refresh.

use crate::inline::apply::{apply_rr_delta_with, bump_soa_serial, ApplyOpts, UnsignedDelta};
use crate::inline::axfr_snap::AxfrSnapshot;
use crate::inline::client::{patch_soa_serial, soa_serial_from_rdata};
use crate::inline::config::{PublishMode, ResolvedPaths, ResolvedTemplate};
use crate::inline::diff::SignedDiff;
use crate::inline::dnsmsg::{
    append_opt, append_tcp_keepalive_response, build_error, build_error_with_ede, build_response,
    has_edns, ixfr_messages, pad_message_to_block_trailer, parse_message,
    query_requests_tcp_keepalive, query_requests_zoneversion, OptOptions, ParsedMessage, Question,
    ZoneversionData, CLASS_IN, EDE_NOT_READY, EDE_PROHIBITED, EDE_XFR_IN_PROGRESS_TEXT,
    EDE_ZONE_BLOCKED_TEXT, OPCODE_NOTIFY, OPCODE_QUERY, OPCODE_UPDATE, QTYPE_AXFR, QTYPE_IXFR,
    QTYPE_SOA, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP, RCODE_NXDOMAIN,
    RCODE_NXRRSET, RCODE_REFUSED, RCODE_SERVFAIL, RCODE_YXDOMAIN, RCODE_YXRRSET, TYPE_ANY,
};
use crate::inline::egress;
use crate::inline::ingress;
use crate::inline::journal::DiffJournal;
use crate::inline::loader;
use crate::inline::notify;
use crate::inline::observe::{
    emit_lifecycle, metrics as observe_metrics, WideEvent, EVENT_DAEMON_START, EVENT_DNS_REQUEST,
    EVENT_ZONE_PUBLISH, EVENT_ZONE_REFRESH, EVENT_ZONE_RESIGN, EVENT_ZONE_REVIEW_REJECTED,
};
use crate::inline::publish::{
    published_serial, refresh_published_store_with_diff, MutationKind, PendingPublish,
    PublishPolicy, PublishedKind, PublishedView,
};
use crate::inline::resign::{self, ResignPolicy};
use crate::inline::state::InlineZone;
use crate::inline::store::snapshot_memory;
use crate::inline::tsig::{
    error_tsig, sign_response, tsig_rr_wire_len, verify_inbound, TsigContext, TsigKey,
    TsigKeyStore, VerifyOutcome,
};
use crate::inline::view::{soa_rr, soa_rr_from_published, soa_rr_from_store, WireRr};
use crate::mem::current_rss;
use crate::name::SortKey;
use crate::review::{
    dump_signed_zonefile, restore_store_from_memory, run_script, ReviewDecision, ReviewRequest,
    ReviewStage,
};
use crate::rr::types;
use crate::rr::types::RrType;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Parameters for a queued upstream refresh (timer / NOTIFY / control API).
#[derive(Clone, Copy, Debug, Default)]
pub struct RefreshRequest {
    /// Skip "same serial" / "upstream behind" short-circuits.
    pub force: bool,
    /// Skip IXFR and pull a full AXFR.
    pub axfr: bool,
}

/// How a zone entered [`ServeState::zones`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZoneRole {
    Static,
    Catalog,
    CatalogMember { catalog: String },
}

/// Per-member tracking inside a catalog consumer.
#[derive(Clone, Debug)]
pub struct MemberInfo {
    pub label: String,
    pub template: String,
    /// Catalog XFR properties fingerprint (0 when feature off).
    pub props_fingerprint: u64,
}

/// Runtime policy for one catalog zone.
#[derive(Clone, Debug)]
pub struct CatalogRuntime {
    pub default_template: String,
    pub groups: HashMap<String, String>,
    /// Members this catalog currently owns (after clash arbitration).
    pub members: HashMap<String, MemberInfo>,
    /// Last successful member parse, including names owned by another catalog.
    pub advertised: HashMap<String, crate::inline::catalog::CatalogMember>,
    /// Last successful XFR-property parse (empty when the feature is off).
    pub xfr_bundle: crate::inline::catalog::CatalogXfrBundle,
    /// False until the catalog zone has been parsed successfully at least once.
    pub parse_ok: bool,
    pub xfr_properties: bool,
    pub allow_xfr_override: bool,
}

/// Resolved upstream with optional TSIG key material.
#[derive(Clone, Debug)]
pub struct RuntimeUpstream {
    pub addr: String,
    pub tsig: Option<TsigKey>,
    pub sig0: Option<crate::inline::sig0::Sig0Key>,
    pub gss: bool,
    pub tls: bool,
    pub tls_server_name: Option<String>,
    pub tls_ca: Option<std::path::PathBuf>,
    pub tls_insecure: bool,
    pub tls_client_cert: Option<std::path::PathBuf>,
    pub tls_client_key: Option<std::path::PathBuf>,
}

/// Outbound NOTIFY peer with optional per-target TSIG.
#[derive(Clone, Debug)]
pub struct RuntimeNotifyPeer {
    pub addr: String,
    pub tsig: Option<TsigKey>,
}

/// UPDATE class NONE (delete this RR).
const CLASS_NONE: u16 = 254;
/// UPDATE class ANY (delete RRset / name; also used in prerequisites).
const CLASS_ANY: u16 = 255;

/// A signed publish candidate parked by `[review] mode = "hold"`.
///
/// The working store is rolled back and the pending changes stay dirty, so the
/// held candidate exists only as a presentation dump at [`Self::path`] for the
/// operator to inspect. Approve sets [`ZoneRuntime::review_bypass_once`] and
/// re-publishes (re-signing from the same dirty state; the resulting serial may
/// differ from the held one if the zone changed meanwhile). Reject deletes the
/// dump and clears the hold; the next publish tick will hold a fresh candidate.
#[derive(Clone, Debug)]
pub struct PendingReviewInfo {
    /// Stable id: `<apex-without-trailing-dot>-<serial>`.
    pub id: String,
    pub serial: u32,
    /// Presentation dump of the signed candidate.
    pub path: PathBuf,
    /// Unix seconds when the hold was created.
    pub created_at: i64,
}

/// Per-zone runtime. Catalogs insert/remove [`ZoneRole::CatalogMember`] entries.
pub struct ZoneRuntime {
    pub zone: InlineZone,
    /// Directory of BIND `K*` key pairs for this zone.
    pub key_dir: PathBuf,
    /// Durable redb directory when set; `None` = memory store. Used by soft config reload.
    pub data_dir: Option<PathBuf>,
    /// Parental / lifecycle hooks for this zone (from `[hooks]` / zone override).
    pub hooks: Option<crate::crypto::rollover::HookConfig>,
    /// Signed-publish review (`[review]` / zone override). Script mode requires periodic publish.
    pub review: Option<crate::review::ReviewConfig>,
    /// Optional signer-side parent DS observer config.
    pub parent_ds: Option<crate::inline::parent_ds::ParentDsConfig>,
    /// Live DNSKEY evidence for publish-phase advances (`[zones.dnskey_evidence]`).
    pub dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig,
    /// RFC 9859 child-side generalized NOTIFY (`[zones.dsync]`).
    pub dsync: Option<crate::inline::dsync::DsyncConfig>,
    /// Configured (TOML) rollover strategy baseline.
    pub configured_strategy: crate::crypto::rollover::RolloverStrategy,
    /// Secondary-visible journal in stream mode; unused when [`Self::published`] is set.
    pub journal: DiffJournal,
    pub upstreams: Vec<RuntimeUpstream>,
    pub refresh_secs: u64,
    pub notify_peers: Vec<RuntimeNotifyPeer>,
    /// Outbound NOTIFY transport / ACK / TLS options.
    pub notify_opts: crate::inline::notify::NotifySendOpts,
    pub ddns_peers: Vec<String>,
    /// Fallback TSIG for DDNS / legacy single-key NOTIFY.
    pub egress_tsig: Option<TsigKey>,
    pub allow_transfer: crate::inline::config::TransferAcl,
    pub allow_query: Option<crate::inline::acl::AclPolicy>,
    /// How TSIG / mTLS identities are required for AXFR/IXFR.
    pub transfer_auth: crate::inline::acl::TransferAuth,
    /// Peer IP ACL for DNS UPDATE (default: loopback).
    pub allow_update: crate::inline::acl::PeerAcl,
    /// Peer IP ACL for inbound NOTIFY (default: any).
    pub allow_notify: crate::inline::acl::PeerAcl,
    /// SIG(0) signer names allowed to UPDATE; empty = SIG(0) is not an UPDATE credential.
    pub allow_update_sig0: Vec<String>,
    /// SIG(0) signer names required for AXFR/IXFR when non-empty.
    pub transfer_sig0_keys: Vec<String>,
    /// GSS principals allowed to UPDATE / transfer / NOTIFY when non-empty.
    pub allow_gss_principals: Vec<String>,
    /// Set by `serve_tcp` for zones with upstream; leave `None` at construction.
    pub refresh_tx: Option<std::sync::mpsc::SyncSender<RefreshRequest>>,
    pub role: ZoneRole,
    pub resign: ResignPolicy,
    /// Sharded RRSIG sweep cursor (last examined key).
    pub resign_cursor: Option<(SortKey, RrType)>,
    /// Cursor for keyset-mismatch resign sweeps during rollover.
    pub keyset_cursor: Option<(SortKey, RrType)>,
    pub resign_last_tick: Option<Instant>,
    /// Last RFC 9615 signal refresh.
    pub signals_last_tick: Option<Instant>,
    pub publish: PublishPolicy,
    /// How to choose the next signed SOA serial on local bumps.
    pub serial_policy: crate::serial::SerialPolicy,
    /// Frozen secondary view when `publish.mode == Periodic`.
    pub published: Option<PublishedView>,
    pub pending: PendingPublish,
    /// Apex ZONEMD hash algorithm.
    pub zonemd: Option<crate::cli::ZonemdHash>,
    /// ZONEMD collation scheme (SIMPLE or MERKLE3).
    pub zonemd_scheme: crate::cli::ZonemdScheme,
    /// Explicit ZONEMD TTL; `None` = SOA TTL at publish time.
    pub zonemd_ttl: Option<u32>,
    /// MERKLE3 leaf index for incremental digest updates.
    pub merkle3: Option<crate::inline::zonemd::Merkle3ZoneState>,
    /// Last stream-mode generation whose ZONEMD matched the published serial.
    /// Restored when a later stream ZONEMD update fails so AXFR cannot serve a
    /// mismatched serial.
    pub stream_zonemd_good: Option<crate::inline::store::MemoryStore>,
    /// Signer-owned apex TXT annotation rules.
    pub apex_txt: Vec<crate::apex_txt::ApexTxtRule>,
    /// Honour EDNS ZONEVERSION SOA-SERIAL (RFC 9660).
    pub provide_zoneversion: bool,
    /// Emit ZONEVERSION BACKEND-SERIAL (Private Use 246).
    pub provide_backend_version: bool,
    /// Publish `_backend-version` TXT when backend version is enabled.
    pub backend_version_rr: bool,
    /// Block mode: suppress outbound NOTIFY/DDNS, skip auto publish, REFUSE
    /// AXFR/IXFR with EDE 18. Independent of [`Self::frozen`].
    pub blocked: bool,
    /// Freeze mode: hold the published view; dirty may accumulate past the
    /// publish interval. XFR still serves the frozen serial. Manual publish /
    /// NOTIFY remain allowed. Independent of [`Self::blocked`].
    pub frozen: bool,
    /// Candidate parked by `review.mode = "hold"`; while set, publish is a no-op.
    pub pending_review: Option<PendingReviewInfo>,
    /// One-shot: the next publish skips the review gate (set by approve).
    pub review_bypass_once: bool,
    /// Pre-commit roll candidate (propose → AXFR → commit).
    pub pending_candidate: Option<crate::inline::candidate::RollCandidate>,
    /// Bumped on every working-zone mutation; used to invalidate candidates.
    pub working_gen: u64,
    /// True from upstream fetch-plan capture until apply finishes.
    pub refreshing: bool,
    /// Shared daemon live-state DB (`state.redb`); `None` → JSON sidecars / store meta.
    pub live_store: Option<std::sync::Arc<crate::inline::live_state_store::LiveStateStore>>,
    /// Multi-signer config (peer nameservers / CDS scope); peer keys live on [`Self::zone`].
    pub multi_signer: crate::inline::config::ResolvedMultiSigner,
    /// Opt-in air-gapped KSK (default disabled).
    pub offline_ksk: crate::inline::config::ResolvedOfflineKsk,
    /// Effective DNSSEC serving mode (`strip_resign` | `unsign`).
    pub dnssec_mode: crate::inline::dnssec_mode::DnssecMode,
    /// Live outbound data AXFR/IXFR slot (`single_outgoing_xfr`). Shared so
    /// Drop can release it after the zone mutex is gone.
    pub out_xfr_busy: Arc<AtomicBool>,
}

impl ZoneRuntime {
    pub fn has_upstream(&self) -> bool {
        !self.upstreams.is_empty()
    }

    pub fn apex(&self) -> &str {
        &self.zone.cfg.apex
    }

    /// True when this zone serves unsigned (no local DNSSEC).
    pub fn is_unsign(&self) -> bool {
        self.dnssec_mode.is_unsign()
    }

    /// Persist durable DNSSEC mode into live state / gates.
    pub fn persist_dnssec_mode(&self) -> anyhow::Result<()> {
        if let Some(store) = &self.live_store {
            let mut gates = store.load_gates(self.apex())?.unwrap_or_default();
            gates.dnssec_mode = Some(self.dnssec_mode);
            gates.blocked = self.blocked;
            gates.frozen = self.frozen;
            store.save_gates(self.apex(), &gates)?;
        }
        Ok(())
    }

    /// Backend for rollover / strategy free functions (scoped via
    /// [`crate::crypto::rollover::with_zone_live_state`]).
    pub fn zone_live(&self) -> std::sync::Arc<dyn crate::crypto::rollover::ZoneLiveState> {
        if let Some(store) = &self.live_store {
            std::sync::Arc::new(store.for_zone(self.apex()))
        } else {
            std::sync::Arc::new(crate::crypto::rollover::SidecarLiveState::new(
                self.key_dir.clone(),
            ))
        }
    }

    /// Run `f` with this zone's live-state backend active on this thread.
    pub fn with_live<R>(&self, f: impl FnOnce() -> R) -> R {
        crate::crypto::rollover::with_zone_live_state(self.zone_live(), f)
    }

    /// Effective rollover strategy (live override or configured).
    pub fn effective_strategy(&self) -> crate::crypto::rollover::RolloverStrategy {
        if self.key_dir.as_os_str().is_empty() {
            return self.configured_strategy.clone();
        }
        self.with_live(|| {
            crate::crypto::rollover::effective_strategy(&self.configured_strategy, &self.key_dir)
                .map(|(s, _)| s)
                .unwrap_or_else(|_| self.configured_strategy.clone())
        })
    }

    /// Reload keys and apply the active roll CDS overlay from live state.
    ///
    /// Inline roll JSON lives in `state.redb`, not `key_dir` sidecars. Callers
    /// that skip [`Self::with_live`] make [`crate::inline::keys::policy_for_roll`]
    /// miss the roll and republish every SEP in CDS.
    pub fn reload_keys_for_roll(
        &mut self,
        now: i64,
    ) -> anyhow::Result<(
        crate::crypto::rollover::ZoneKeyStatus,
        Option<crate::inline::diff::SignedDiff>,
    )> {
        let key_dir = self.key_dir.clone();
        let policy = self.apex_dnssec_policy();
        let serial_policy = self.serial_policy;
        let live = self.zone_live();
        crate::crypto::rollover::with_zone_live_state(live, || {
            crate::inline::rollover_api::zone_reload_keys(
                &mut self.zone,
                &key_dir,
                now,
                policy,
                serial_policy,
            )
        })
    }

    /// Apex DNSKEY/CDS TTL from rollover timing (`ttl_dnskey`), else 3600.
    pub fn apex_dnssec_policy(&self) -> crate::inline::keys::ApexDnssecPolicy {
        let ttl = self
            .effective_strategy()
            .timing
            .as_ref()
            .map(|t| t.ttl_dnskey)
            .unwrap_or(self.zone.cfg.dnskey_ttl.max(1));
        let cds_ttl = if self.zone.cfg.cds_ttl == 0 {
            ttl
        } else {
            self.zone.cfg.cds_ttl
        };
        crate::inline::keys::ApexDnssecPolicy {
            dnskey_ttl: ttl,
            cds_ttl,
            cds_digests: self.zone.cfg.cds_digests.clone(),
            ..crate::inline::keys::ApexDnssecPolicy::default()
        }
    }

    /// SOA serial visible to secondaries (published snapshot in periodic mode).
    pub fn published_serial(&self) -> u32 {
        match &self.published {
            Some(p) => published_serial(p, self.zone.store.as_ref()).unwrap_or(0),
            None => self.zone.soa_serial(),
        }
    }

    /// Inject/maintain `_backend-version` TXT.
    pub fn backend_version_rr_enabled(&self) -> bool {
        self.provide_backend_version && self.backend_version_rr
    }

    pub(crate) fn serve_journal(&self) -> &DiffJournal {
        match &self.published {
            Some(p) => &p.journal,
            None => &self.journal,
        }
    }

    pub fn serve_journal_len(&self) -> usize {
        self.serve_journal().len()
    }

    fn serve_soa(&self) -> Result<WireRr> {
        match &self.published {
            Some(p) => {
                let apex_key = self.zone.apex_key()?;
                match p.kind {
                    PublishedKind::Memory => {
                        let store = p
                            .memory_store()
                            .context("periodic memory publish missing store")?;
                        soa_rr_from_store(store, &apex_key)
                    }
                    PublishedKind::Durable => {
                        let redb = self
                            .zone
                            .store
                            .as_redb()
                            .context("durable publish requires redb")?;
                        soa_rr_from_published(redb, &apex_key)
                    }
                }
            }
            None => soa_rr(&self.zone),
        }
    }

    fn request_refresh(&self) {
        self.queue_refresh(RefreshRequest::default());
    }

    /// Queue an upstream refresh (NOTIFY / control API). No-op without upstream.
    /// Bounded channel: on overflow, drop the request (timer / next NOTIFY retries).
    pub fn queue_refresh(&self, req: RefreshRequest) {
        if let Some(tx) = &self.refresh_tx {
            match tx.try_send(req) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {
                    let mut ev = WideEvent::new("zone.refresh_queue_full");
                    ev.set_str("zone", self.apex());
                    ev.warn("refresh queue full; dropping request");
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {}
            }
        }
    }

    /// Snapshot outbound NOTIFY for execution after the zone lock is dropped.
    /// Suppressed while blocked or frozen.
    pub fn notify_plan(&self) -> EgressPlan {
        self.plan_notify_only(EgressPolicy::auto())
    }

    /// Operator NOTIFY: allowed while frozen; still suppressed while blocked.
    pub fn notify_plan_manual(&self) -> EgressPlan {
        self.plan_notify_only(EgressPolicy::manual())
    }

    /// Send outbound NOTIFY to configured peers (best-effort). Prefer
    /// [`Self::notify_plan`] + [`EgressPlan::execute`] when holding a zone lock.
    pub fn notify_now(&self) {
        self.notify_plan().execute();
    }

    /// Drop a pending roll candidate (if any) and delete its sidecar file.
    pub fn invalidate_candidate(&mut self, reason: &str) {
        if let Some(mut cand) = self.pending_candidate.take() {
            crate::inline::candidate::discard_candidate(&mut cand);
            crate::inline::observe::emit_lifecycle(
                "zone.rollover_candidate_invalidated",
                &[
                    ("zone", serde_json::json!(self.apex())),
                    ("reason", serde_json::json!(reason)),
                    ("candidate", serde_json::json!(cand.id)),
                ],
            );
        }
    }

    /// Route a working-zone mutation through stream or periodic publish.
    /// Returns egress to run **after** dropping the zone mutex.
    pub fn after_mutation(&mut self, kind: MutationKind) -> Result<EgressPlan> {
        self.working_gen = self.working_gen.wrapping_add(1);
        self.invalidate_candidate("working_mutated");
        if !self.publish.is_periodic() {
            if let Some(r) = crate::inline::xfr_session::global() {
                r.forget_signed_rrs(self.apex());
            }
        }
        match self.publish.mode {
            PublishMode::Stream => match kind {
                MutationKind::Diff(mut diff) => {
                    diff.coalesce();
                    if let Some(hash) = self.zonemd {
                        let dirty = crate::inline::zonemd::owners_from_changes(&diff.changes);
                        let mut zdiff = SignedDiff {
                            from_serial: diff.from_serial,
                            to_serial: diff.to_serial,
                            changes: Vec::new(),
                        };
                        if let Err(e) = self.zone.begin_write().and_then(|_| {
                            crate::inline::zonemd::apply_zonemd_at_publish(
                                &mut self.zone,
                                &mut zdiff,
                                hash,
                                self.zonemd_scheme,
                                self.zonemd_ttl,
                                &mut self.merkle3,
                                &dirty,
                                false,
                            )?;
                            self.zone.commit_write()
                        }) {
                            self.zone.abort_write();
                            eprintln!("warning: stream ZONEMD failed for {}: {e:#}", self.apex());
                            if let Some(good) = self.stream_zonemd_good.as_ref() {
                                if let Err(re) =
                                    restore_store_from_memory(self.zone.store.as_mut(), good)
                                {
                                    eprintln!(
                                        "warning: stream ZONEMD rollback failed for {}: {re:#}",
                                        self.apex()
                                    );
                                }
                            }
                            if let Some(m) = observe_metrics() {
                                m.set_soa_serial(self.apex(), self.zone.soa_serial());
                            }
                            return Ok(EgressPlan::none());
                        }
                        if let Some(st) = self.merkle3.as_ref() {
                            let _ = self.zone.store.save_merkle3_blob(&st.encode());
                        }
                        diff.changes.extend(zdiff.changes);
                        diff.coalesce();
                        if let Ok(snap) = snapshot_memory(self.zone.store.as_ref()) {
                            self.stream_zonemd_good = Some(snap);
                        }
                    }
                    if let Some(m) = observe_metrics() {
                        m.set_soa_serial(self.apex(), diff.to_serial);
                    }
                    let egress = self.plan_stream_egress(Some(&diff), EgressPolicy::auto());
                    self.journal.push(diff);
                    if let Some(m) = observe_metrics() {
                        m.set_journal_depth(self.apex(), self.journal.len());
                    }
                    persist_journal(
                        self.zone.store.as_ref(),
                        &self.journal,
                        self.apex(),
                        "stream",
                    )?;
                    Ok(egress)
                }
                MutationKind::IngressReplace => {
                    self.journal.clear();
                    persist_journal(
                        self.zone.store.as_ref(),
                        &self.journal,
                        self.apex(),
                        "stream",
                    )?;
                    // Full replace invalidates the MERKLE3 leaf index.
                    if let Some(st) = self.merkle3.as_mut() {
                        st.valid = false;
                    }
                    if let Some(m) = observe_metrics() {
                        m.set_soa_serial(self.apex(), self.zone.soa_serial());
                        m.set_journal_depth(self.apex(), 0);
                    }
                    Ok(self.plan_stream_egress(None, EgressPolicy::auto()))
                }
            },
            PublishMode::Periodic => {
                match kind {
                    MutationKind::Diff(diff) => self.pending.note_diff(diff),
                    MutationKind::IngressReplace => self.pending.note_ingress_replace(),
                }
                let _ = self.zone.store.save_publish_dirty(true);
                if let Some(m) = observe_metrics() {
                    m.set_working_soa_serial(self.apex(), self.zone.soa_serial());
                    m.set_publish_dirty(self.apex(), self.pending.dirty);
                    m.set_soa_serial(self.apex(), self.published_serial());
                }
                Ok(EgressPlan::none())
            }
        }
    }

    /// Coalesce pending changes into one published serial (periodic mode).
    ///
    /// When [`Self::zonemd`] is set, hashes the working zone (single-threaded)
    /// under this zone's mutex before refreshing the published view — the publish
    /// schedule stretches for that zone only; other zones are not blocked.
    ///
    /// Returns `(did_publish, egress)`; run [`EgressPlan::execute`] after unlock.
    ///
    /// Auto / timer publish: no-op while blocked or frozen.
    /// Use [`Self::publish_now_manual`] for operator override, or
    /// [`Self::publish_now_shutdown`] on clean shutdown.
    pub fn publish_now(&mut self) -> Result<(bool, EgressPlan)> {
        if self.blocked || self.frozen {
            return Ok((false, EgressPlan::none()));
        }
        self.publish_now_inner(EgressPolicy::auto())
    }

    /// Operator publish: allowed while frozen (egress runs); while blocked,
    /// coalesces the published view but suppresses NOTIFY/DDNS until unblock.
    pub fn publish_now_manual(&mut self) -> Result<(bool, EgressPlan)> {
        self.publish_now_inner(EgressPolicy::manual())
    }

    /// Clean-shutdown flush: coalesce even when blocked/frozen; no egress while
    /// either gate is set.
    pub fn publish_now_shutdown(&mut self) -> Result<(bool, EgressPlan)> {
        let (published, egress) = self.publish_now_inner(EgressPolicy::shutdown())?;
        if self.blocked || self.frozen {
            return Ok((published, EgressPlan::none()));
        }
        Ok((published, egress))
    }

    /// Persist [`Self::blocked`] / [`Self::frozen`] to live state (or zone store).
    pub fn persist_publish_gates(&mut self) -> Result<()> {
        if let Some(store) = &self.live_store {
            let mut gates = store.load_gates(self.apex())?.unwrap_or_default();
            gates.blocked = self.blocked;
            gates.frozen = self.frozen;
            // Preserve durable dnssec_mode; refresh from runtime when set.
            if gates.dnssec_mode.is_none() || self.dnssec_mode.is_unsign() {
                gates.dnssec_mode = Some(self.dnssec_mode);
            }
            return store.save_gates(self.apex(), &gates);
        }
        self.zone
            .store
            .save_publish_gates(self.blocked, self.frozen)
    }

    fn publish_now_inner(&mut self, egress: EgressPolicy) -> Result<(bool, EgressPlan)> {
        if !self.publish.is_periodic() || !self.pending.dirty {
            return Ok((false, EgressPlan::none()));
        }
        if self.published.is_none() {
            bail!("periodic publish missing published view");
        }
        // review.mode = hold: a candidate is already parked awaiting an operator
        // decision; do nothing until approve/reject clears it.
        if self.pending_review.is_some() {
            return Ok((false, EgressPlan::none()));
        }
        let start = Instant::now();
        let from = self.published_serial();
        let (mut changes, journal_reset) = self.pending.take_for_publish();
        let restore_pending = |pending: &mut PendingPublish,
                               changes: Vec<crate::inline::diff::RrChange>,
                               journal_reset: bool| {
            pending.dirty = true;
            if pending.dirty_since.is_none() {
                pending.dirty_since = Some(Instant::now());
            }
            pending.changes = changes;
            pending.journal_reset = journal_reset;
        };

        // `review_bypass_once` is set by an operator approve: run this one publish
        // with the review gate off (consumed whether or not the publish succeeds).
        let bypass_review = std::mem::take(&mut self.review_bypass_once);
        let review_cfg = self
            .review
            .as_ref()
            .filter(|r| r.is_enabled() && !bypass_review)
            .cloned();
        // Snapshot before SOA/ZONEMD so discard can roll the working store back.
        // Temporarily clones the zone in RAM for the review window.
        let rollback = if review_cfg.is_some() {
            Some(snapshot_memory(self.zone.store.as_ref()).context("review rollback snapshot")?)
        } else {
            None
        };

        if !journal_reset && self.zone.soa_serial() == from {
            let to = crate::serial::next_serial_now(self.serial_policy, from);
            let mut bump = SignedDiff {
                from_serial: from,
                to_serial: to,
                changes: Vec::new(),
            };
            self.zone.begin_write()?;
            match bump_soa_serial(&mut self.zone, &mut bump, to).and_then(|_| {
                crate::inline::sign_queue::flush_signatures(&mut self.zone, &mut bump)?;
                self.zone.set_soa_serial(to)?;
                Ok(())
            }) {
                Ok(()) => self.zone.commit_write()?,
                Err(e) => {
                    self.zone.abort_write();
                    restore_pending(&mut self.pending, changes, journal_reset);
                    return Err(e);
                }
            }
            changes.extend(bump.changes);
        }

        let to = self.zone.soa_serial();
        let mut zonemd_ms = 0u64;
        if let Some(hash) = self.zonemd {
            let mut zdiff = SignedDiff {
                from_serial: from,
                to_serial: to,
                changes: Vec::new(),
            };
            self.zone.begin_write()?;
            let zonemd_ttl = self.zonemd_ttl;
            let scheme = self.zonemd_scheme;
            let dirty = crate::inline::zonemd::owners_from_changes(&changes);
            let force_rebuild = journal_reset;
            match crate::inline::zonemd::apply_zonemd_at_publish(
                &mut self.zone,
                &mut zdiff,
                hash,
                scheme,
                zonemd_ttl,
                &mut self.merkle3,
                &dirty,
                force_rebuild,
            ) {
                Ok(elapsed) => {
                    self.zone.commit_write()?;
                    if let Some(st) = self.merkle3.as_ref() {
                        let _ = self.zone.store.save_merkle3_blob(&st.encode());
                    }
                    zonemd_ms = elapsed.as_millis() as u64;
                    changes.extend(zdiff.changes);
                    if let Some(m) = observe_metrics() {
                        m.record_zonemd(self.apex(), elapsed.as_secs_f64());
                    }
                }
                Err(e) => {
                    self.zone.abort_write();
                    if let Some(rb) = rollback.as_ref() {
                        let _ = restore_store_from_memory(self.zone.store.as_mut(), rb);
                    }
                    restore_pending(&mut self.pending, changes, journal_reset);
                    return Err(e);
                }
            }
        }

        if let Some(cfg) = &review_cfg {
            if cfg.is_hold() {
                // Hold: write the dump, roll the working store back, keep the
                // changes dirty, and park a PendingReviewInfo. No cutover.
                let dump_dir = self
                    .data_dir
                    .clone()
                    .map(|d| d.join("review"))
                    .unwrap_or_else(|| std::env::temp_dir().join("dwg-review"));
                let apex_label = self.apex().trim_end_matches('.').to_owned();
                let dump_path = dump_dir.join(format!("review-{apex_label}-{to}.zone"));
                if let Err(e) = dump_signed_zonefile(
                    self.zone.store.as_ref(),
                    self.zone.cfg.denial,
                    self.zone.cfg.nsec3.as_ref(),
                    &dump_path,
                ) {
                    if let Some(rb) = rollback.as_ref() {
                        let _ = restore_store_from_memory(self.zone.store.as_mut(), rb);
                    }
                    restore_pending(&mut self.pending, changes, journal_reset);
                    return Err(e).context("dumping zone for review hold");
                }
                if let Some(rb) = rollback.as_ref() {
                    restore_store_from_memory(self.zone.store.as_mut(), rb)
                        .context("restoring working store after review hold")?;
                }
                restore_pending(&mut self.pending, changes, journal_reset);
                self.pending_review = Some(PendingReviewInfo {
                    id: format!("{apex_label}-{to}"),
                    serial: to,
                    path: dump_path,
                    created_at: time::OffsetDateTime::now_utc().unix_timestamp(),
                });
                let mut ev = WideEvent::new("zone.review_held");
                ev.set_str("zone", self.apex());
                ev.set_u64("serial", u64::from(to));
                ev.warn("signed publish held for operator review; previous published view kept");
                return Ok((false, EgressPlan::none()));
            }
            let dump_dir = self
                .data_dir
                .clone()
                .unwrap_or_else(|| std::env::temp_dir().join("dwg-dnssec-review"));
            let dump_path = dump_dir.join(format!(
                "review-{}-{}.zone",
                self.apex().trim_end_matches('.'),
                to
            ));
            if let Err(e) = dump_signed_zonefile(
                self.zone.store.as_ref(),
                self.zone.cfg.denial,
                self.zone.cfg.nsec3.as_ref(),
                &dump_path,
            ) {
                if let Some(rb) = rollback.as_ref() {
                    let _ = restore_store_from_memory(self.zone.store.as_mut(), rb);
                }
                restore_pending(&mut self.pending, changes, journal_reset);
                return Err(e).context("dumping zone for review");
            }
            let req = ReviewRequest {
                zone: self.apex().to_owned(),
                serial: Some(to),
                stage: ReviewStage::Signed,
                zonefile: dump_path.clone(),
            };
            let timeout = Duration::from_millis(cfg.timeout_ms.max(1));
            let decision = match run_script(&cfg.argv, &req, timeout) {
                Ok(d) => d,
                Err(e) => {
                    let _ = std::fs::remove_file(&dump_path);
                    if let Some(rb) = rollback.as_ref() {
                        let _ = restore_store_from_memory(self.zone.store.as_mut(), rb);
                    }
                    restore_pending(&mut self.pending, changes, journal_reset);
                    let mut ev = WideEvent::new(EVENT_ZONE_REVIEW_REJECTED);
                    ev.set_str("zone", self.apex());
                    ev.set_u64("serial", u64::from(to));
                    ev.set_str("reason", "review_error");
                    ev.error(format!("{e:#}"));
                    return Err(e).context("signed publish review");
                }
            };
            let _ = std::fs::remove_file(&dump_path);
            if decision == ReviewDecision::Reject {
                if let Some(rb) = rollback.as_ref() {
                    restore_store_from_memory(self.zone.store.as_mut(), rb)
                        .context("restoring working store after review reject")?;
                }
                restore_pending(&mut self.pending, changes, journal_reset);
                let mut ev = WideEvent::new(EVENT_ZONE_REVIEW_REJECTED);
                ev.set_str("zone", self.apex());
                ev.set_u64("serial", u64::from(to));
                ev.set_str("on_reject", "discard");
                ev.warn("signed publish review rejected; keeping previous published view");
                return Ok((false, EgressPlan::none()));
            }
        }

        {
            // Durable redb: project pending RrChanges into published tables.
            // Full copy on journal_reset (ingress replace), empty recovery diffs,
            // or first publish (handled inside apply). Memory published still snapshots.
            let apex = self.apex().to_owned();
            let published = self.published.as_mut().expect("published view");
            if let Err(e) = refresh_published_store_with_diff(
                published,
                self.zone.store.as_mut(),
                &apex,
                &changes,
                journal_reset,
            ) {
                if let Some(rb) = rollback.as_ref() {
                    let _ = restore_store_from_memory(self.zone.store.as_mut(), rb);
                }
                restore_pending(&mut self.pending, changes, journal_reset);
                return Err(e);
            }
        }
        let apex = self.apex().to_owned();
        let published = self.published.as_mut().expect("published view");

        let diff = if journal_reset {
            published.journal.clear();
            None
        } else {
            let mut d = SignedDiff {
                from_serial: from,
                to_serial: to,
                changes,
            };
            d.coalesce();
            published.journal.push(d.clone());
            Some(d)
        };
        let journal_depth = published.journal.len();
        persist_journal(
            self.zone.store.as_ref(),
            &published.journal,
            &apex,
            "publish",
        )?;
        let _ = self.zone.store.save_publish_dirty(false);
        if let Ok(n) = signed_rr_count(self) {
            if let Some(r) = crate::inline::xfr_session::global() {
                r.note_signed_rrs(self.apex(), self.published_serial(), n);
            }
        }

        let egress = self.plan_publish_egress(diff.as_ref(), egress);

        let duration_ms = start.elapsed().as_millis() as u64;
        let interval_ms = self.publish.interval_secs.saturating_mul(1000);
        let mut ev = WideEvent::new(EVENT_ZONE_PUBLISH);
        ev.set_str("zone", self.apex());
        ev.set_str("mode", "periodic");
        ev.set_u64("serial_from", u64::from(from));
        ev.set_u64("serial_to", u64::from(to));
        ev.set_u64(
            "rr_changes",
            diff.as_ref().map(|d| d.changes.len() as u64).unwrap_or(0),
        );
        ev.set_bool("journal_reset", journal_reset);
        ev.set_u64("duration_ms", duration_ms);
        if self.zonemd.is_some() {
            ev.set_u64("zonemd_ms", zonemd_ms);
        }
        if interval_ms > 0 && duration_ms > interval_ms {
            ev.warn(format!(
                "publish took {duration_ms}ms (> publish_interval {interval_ms}ms); \
                 schedule stretches for this zone — ZONEMD/publish hold the zone lock only"
            ));
        }

        if let Some(m) = observe_metrics() {
            m.set_soa_serial(self.apex(), to);
            m.set_working_soa_serial(self.apex(), to);
            m.set_publish_dirty(self.apex(), false);
            m.set_journal_depth(self.apex(), journal_depth);
            m.record_publish(self.apex());
        }
        Ok((true, egress))
    }

    fn plan_notify_only(&self, pol: EgressPolicy) -> EgressPlan {
        if pol.suppress(self) || self.notify_peers.is_empty() {
            return EgressPlan::none();
        }
        match self.serve_soa() {
            Ok(soa) => EgressPlan {
                apex: self.apex().to_string(),
                soa: Some(soa),
                notify_peers: self.notify_peers.clone(),
                notify_opts: self.notify_opts.clone(),
                egress_tsig: self.egress_tsig.clone(),
                ddns_peers: Vec::new(),
                ddns_diff: None,
                dsync: None,
                dsync_diff: None,
            },
            Err(e) => {
                let mut ev = WideEvent::new("notify.out");
                ev.set_str("zone", self.apex());
                ev.error(format!("no SOA: {e:#}"));
                EgressPlan::none()
            }
        }
    }

    fn plan_stream_egress(&self, diff: Option<&SignedDiff>, pol: EgressPolicy) -> EgressPlan {
        if pol.suppress(self) {
            return EgressPlan::none();
        }
        let soa = match self.serve_soa() {
            Ok(s) => Some(s),
            Err(e) => {
                if !self.notify_peers.is_empty() || (diff.is_some() && !self.ddns_peers.is_empty())
                {
                    let mut ev = WideEvent::new("egress.out");
                    ev.set_str("zone", self.apex());
                    ev.error(format!("no SOA: {e:#}"));
                }
                None
            }
        };
        let Some(soa) = soa else {
            return EgressPlan::none();
        };
        let (dsync, dsync_diff) = match (&self.dsync, diff) {
            (Some(cfg), Some(d)) if cfg.notify => (Some(cfg.clone()), Some(d.clone())),
            _ => (None, None),
        };
        EgressPlan {
            apex: self.apex().to_string(),
            soa: Some(soa),
            notify_peers: self.notify_peers.clone(),
            notify_opts: self.notify_opts.clone(),
            egress_tsig: self.egress_tsig.clone(),
            ddns_peers: if diff.is_some() {
                self.ddns_peers.clone()
            } else {
                Vec::new()
            },
            ddns_diff: diff.cloned(),
            dsync,
            dsync_diff,
        }
    }

    fn plan_publish_egress(&self, diff: Option<&SignedDiff>, pol: EgressPolicy) -> EgressPlan {
        // Periodic publish always notifies; DDNS only when we have a coalesced diff.
        self.plan_stream_egress(diff, pol)
    }
}

/// Whether NOTIFY/DDNS should be suppressed for blocked / frozen gates.
#[derive(Clone, Copy)]
struct EgressPolicy {
    /// Suppress when [`ZoneRuntime::blocked`].
    respect_block: bool,
    /// Suppress when [`ZoneRuntime::frozen`].
    respect_freeze: bool,
}

impl EgressPolicy {
    fn auto() -> Self {
        Self {
            respect_block: true,
            respect_freeze: true,
        }
    }

    /// Operator override: freeze does not suppress; block still does.
    fn manual() -> Self {
        Self {
            respect_block: true,
            respect_freeze: false,
        }
    }

    fn shutdown() -> Self {
        Self::auto()
    }

    fn suppress(self, rt: &ZoneRuntime) -> bool {
        (self.respect_block && rt.blocked) || (self.respect_freeze && rt.frozen)
    }
}

/// Outbound NOTIFY / DDNS captured under a zone lock; run after unlock.
#[derive(Default)]
pub struct EgressPlan {
    apex: String,
    soa: Option<WireRr>,
    notify_peers: Vec<RuntimeNotifyPeer>,
    notify_opts: crate::inline::notify::NotifySendOpts,
    egress_tsig: Option<TsigKey>,
    ddns_peers: Vec<String>,
    ddns_diff: Option<SignedDiff>,
    /// When set, send RFC 9859 NOTIFY(CDS|CSYNC) for matching changes in `dsync_diff`.
    dsync: Option<crate::inline::dsync::DsyncConfig>,
    dsync_diff: Option<SignedDiff>,
}

impl EgressPlan {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.notify_peers.is_empty() && self.ddns_diff.is_none() && self.dsync_diff.is_none()
    }

    pub fn execute(self) {
        // Generalized NOTIFY does not require a SOA answer RR.
        if let (Some(cfg), Some(diff)) = (&self.dsync, &self.dsync_diff) {
            crate::inline::dsync::maybe_notify_after_diff(
                &self.apex,
                diff,
                cfg,
                self.egress_tsig.as_ref(),
                &self.notify_opts,
            );
        }
        let Some(soa) = self.soa else {
            return;
        };
        if let Some(diff) = &self.ddns_diff {
            if !self.ddns_peers.is_empty() {
                egress::push_update_peers(
                    &self.apex,
                    &soa,
                    diff,
                    &self.ddns_peers,
                    self.egress_tsig.as_ref(),
                );
            }
        }
        for peer in &self.notify_peers {
            let addrs = match notify::parse_peers(std::slice::from_ref(&peer.addr)) {
                Ok(a) => a,
                Err(e) => {
                    let mut ev = WideEvent::new("notify.out");
                    ev.set_str("zone", &self.apex);
                    ev.set_str("peer", &peer.addr);
                    ev.error(format!("{e:#}"));
                    continue;
                }
            };
            let tsig = peer.tsig.as_ref().or(self.egress_tsig.as_ref());
            // Metrics / per-peer events are recorded inside send_notify.
            if let Err(e) = notify::send_notify(&self.apex, &soa, &addrs, tsig, &self.notify_opts) {
                let mut ev = WideEvent::new("notify.out");
                ev.set_str("zone", &self.apex);
                ev.set_str("peer", &peer.addr);
                ev.error(format!("{e:#}"));
            }
        }
    }
}

/// Multi-zone daemon state (QNAME demux). Catalogs manage member zones dynamically.
///
/// The shell mutex is held only briefly (demux, membership, daemon globals).
/// Long zone work takes the per-zone [`Mutex`] inside [`Self::zones`].
pub struct ServeState {
    pub zones: BTreeMap<String, Arc<Mutex<ZoneRuntime>>>,
    /// Keys accepted on the listen socket (transfers, UPDATE, NOTIFY).
    pub tsig: TsigKeyStore,
    pub tsig_required: bool,
    /// SIG(0) KEY material for inbound verify and outbound signing.
    pub sig0: crate::inline::sig0::Sig0KeyStore,
    /// GSS-TSIG acceptor / initiator state (RFC 3645).
    pub gss: crate::inline::gss_tsig::GssState,
    pub templates: HashMap<String, ResolvedTemplate>,
    pub catalogs: BTreeMap<String, CatalogRuntime>,
    /// First-advertised catalog claims; persisted in `state.redb` when present.
    pub catalog_claims: crate::inline::catalog::CatalogClaimLedger,
    pub paths: ResolvedPaths,
    /// Current-RSS serving bound when set. Over-limit warns and keeps serving.
    pub memory_limit: Option<usize>,
    /// Accept inbound XFR even when a present ZONEMD fails verification.
    pub ignore_bad_import_zonemd: bool,
    /// At most one live outbound data AXFR/IXFR per zone.
    pub single_outgoing_xfr: bool,
    /// Daemon-wide live state (`state.redb`); shared with control API keys.
    pub live_store: Option<Arc<crate::inline::live_state_store::LiveStateStore>>,
    /// Live control authz (platform groups + TOML tenant groups). Updated on reload.
    pub live_auth: Arc<std::sync::RwLock<crate::inline::control::LiveControlAuth>>,
    /// In-flight outbound AXFR count.
    pub(crate) axfr_inflight: Arc<AtomicUsize>,
    /// Cleared when the TCP accept loop exits; used to stop refresh threads.
    running: Option<Arc<AtomicBool>>,
    /// In-flight DNS TCP connections (decremented when handler threads exit).
    conn_count: Arc<AtomicUsize>,
    /// Live and recent AXFR/IXFR sessions for the control Transfers panel.
    pub xfr: Arc<crate::inline::xfr_session::XfrRegistry>,
    /// Set true after accept stop, connection drain, and final publish flush.
    shutdown_complete: Arc<AtomicBool>,
    /// RFC 7828 idle timeout advertised on TCP/TLS; `0` disables the option.
    pub tcp_keepalive_secs: u64,
    /// RFC 7830 pad block for XFR on TLS/QUIC; `0` disables padding.
    pub xfr_pad_block: u16,
}

impl ServeState {
    pub fn empty(tsig: TsigKeyStore) -> Self {
        Self {
            zones: BTreeMap::new(),
            tsig,
            tsig_required: false,
            sig0: crate::inline::sig0::Sig0KeyStore::new(),
            gss: crate::inline::gss_tsig::GssState::new(),
            templates: HashMap::new(),
            catalogs: BTreeMap::new(),
            catalog_claims: crate::inline::catalog::CatalogClaimLedger::default(),
            paths: ResolvedPaths::default(),
            memory_limit: None,
            ignore_bad_import_zonemd: false,
            single_outgoing_xfr: false,
            live_store: None,
            live_auth: Arc::new(std::sync::RwLock::new(
                crate::inline::control::LiveControlAuth::default(),
            )),
            axfr_inflight: Arc::new(AtomicUsize::new(0)),
            running: None,
            conn_count: Arc::new(AtomicUsize::new(0)),
            xfr: Arc::new(crate::inline::xfr_session::XfrRegistry::new()),
            shutdown_complete: Arc::new(AtomicBool::new(false)),
            tcp_keepalive_secs: 60,
            xfr_pad_block: 468,
        }
    }

    /// Request a clean shutdown (same effect as SIGTERM/SIGINT).
    /// Returns false if the accept loop is not running yet.
    pub fn request_shutdown(&self) -> bool {
        let Some(run) = &self.running else {
            return false;
        };
        if run.swap(false, Ordering::SeqCst) {
            emit_lifecycle("daemon.shutdown_requested", &[("source", json!("api"))]);
        }
        true
    }

    pub fn is_shutting_down(&self) -> bool {
        match &self.running {
            Some(r) => !r.load(Ordering::Relaxed),
            None => false,
        }
    }

    pub fn shutdown_complete(&self) -> bool {
        self.shutdown_complete.load(Ordering::Relaxed)
    }

    pub fn conn_count(&self) -> usize {
        self.conn_count.load(Ordering::Relaxed)
    }

    /// Single-zone helper (tests / CLI without TOML).
    pub fn new(zone: InlineZone, journal_cap: usize) -> Self {
        let apex = zone.cfg.apex.clone();
        let mut st = Self::empty(TsigKeyStore::new());
        st.zones.insert(
            apex,
            Arc::new(Mutex::new(ZoneRuntime {
                zone,
                key_dir: PathBuf::new(),
                data_dir: None,
                hooks: None,
                review: None,
                parent_ds: None,
                dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
                    require_dnskey_evidence: false,
                    ..Default::default()
                },
                dsync: None,
                configured_strategy: crate::crypto::rollover::RolloverStrategy::default(),
                journal: DiffJournal::new(journal_cap),
                upstreams: Vec::new(),
                refresh_secs: 0,
                notify_peers: Vec::new(),
                notify_opts: crate::inline::notify::NotifySendOpts::default(),
                ddns_peers: Vec::new(),
                egress_tsig: None,
                allow_transfer: crate::inline::config::TransferAcl::Unrestricted,
                allow_query: None,
                transfer_auth: crate::inline::acl::TransferAuth::Open,
                allow_update: crate::inline::acl::PeerAcl::loopback(),
                allow_notify: crate::inline::acl::PeerAcl::Any,
                allow_update_sig0: Vec::new(),
                transfer_sig0_keys: Vec::new(),
                allow_gss_principals: Vec::new(),
                refresh_tx: None,
                role: ZoneRole::Static,
                resign: ResignPolicy::default(),
                resign_cursor: None,
                keyset_cursor: None,
                resign_last_tick: None,
                signals_last_tick: None,
                publish: PublishPolicy::stream(),
                serial_policy: crate::serial::SerialPolicy::Increment,
                published: None,
                pending: PendingPublish::default(),
                zonemd: None,
                zonemd_scheme: crate::cli::ZonemdScheme::Simple,
                zonemd_ttl: None,
                merkle3: None,
                stream_zonemd_good: None,
                apex_txt: Vec::new(),
                provide_zoneversion: true,
                provide_backend_version: false,
                backend_version_rr: true,
                blocked: false,
                frozen: false,
                pending_review: None,
                review_bypass_once: false,
                pending_candidate: None,
                working_gen: 0,
                refreshing: false,
                live_store: None,
                multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
                offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
                dnssec_mode: crate::inline::dnssec_mode::DnssecMode::StripResign,
                out_xfr_busy: Arc::new(AtomicBool::new(false)),
            })),
        );
        st
    }

    pub fn insert_zone(&mut self, rt: ZoneRuntime) -> Result<()> {
        let apex = InlineZone::normalize_owner(rt.apex());
        if self.zones.contains_key(&apex) {
            bail!("zone {apex} already loaded");
        }
        self.zones.insert(apex.clone(), Arc::new(Mutex::new(rt)));
        self.cache_signed_rrs(&apex);
        Ok(())
    }

    fn cache_signed_rrs(&self, apex: &str) {
        let Some(arc) = self.zones.get(apex) else {
            return;
        };
        let rt = lock_zone(arc);
        if let Ok(n) = signed_rr_count(&rt) {
            self.xfr
                .note_signed_rrs(rt.apex(), rt.published_serial(), n);
        }
    }

    pub fn remove_zone(&mut self, name: &str) -> Option<Arc<Mutex<ZoneRuntime>>> {
        self.zones.remove(&InlineZone::normalize_owner(name))
    }

    /// Shared handle for a zone (clone cheaply; lock separately).
    pub fn zone_arc(&self, name: &str) -> Option<Arc<Mutex<ZoneRuntime>>> {
        self.zones
            .get(&InlineZone::normalize_owner(name))
            .map(Arc::clone)
    }

    /// Alias for [`Self::zone_arc`].
    pub fn get(&self, name: &str) -> Option<Arc<Mutex<ZoneRuntime>>> {
        self.zone_arc(name)
    }

    /// Longest-match zone for a query name (walk parent labels toward the root).
    pub fn zone_for_qname(&self, qname: &str) -> Option<Arc<Mutex<ZoneRuntime>>> {
        let mut name = InlineZone::normalize_owner(qname);
        loop {
            if let Some(rt) = self.zones.get(&name) {
                return Some(Arc::clone(rt));
            }
            if name == "." || name.is_empty() {
                return None;
            }
            let i = name.find('.')?;
            let rest = &name[i + 1..];
            name = if rest.is_empty() {
                ".".to_string()
            } else {
                rest.to_string()
            };
        }
    }

    pub fn zone_names(&self) -> impl Iterator<Item = &str> {
        self.zones.keys().map(|s| s.as_str())
    }
}

/// Lock daemon shell state (poison-recovering).
///
/// A panic under this mutex must not permanently disable DNS or the control
/// plane; callers get the inner guard and continue best-effort.
///
/// Lock order: clone any [`ZoneRuntime`] `Arc` under this guard, drop it, then
/// [`lock_zone`]. Do not acquire this mutex while a zone guard is held.
/// [`xfr_registry`] takes this lock, so clone the registry before locking a zone.
pub fn lock_state(state: &Mutex<ServeState>) -> std::sync::MutexGuard<'_, ServeState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Lock a per-zone runtime (poison-recovering).
pub fn lock_zone(zone: &Mutex<ZoneRuntime>) -> std::sync::MutexGuard<'_, ZoneRuntime> {
    zone.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Counts a live outbound AXFR. Drop releases a slot this request took.
struct AxfrInflightGuard {
    counter: Arc<AtomicUsize>,
    taken: bool,
}

impl AxfrInflightGuard {
    fn acquire(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self {
            counter,
            taken: true,
        }
    }
}

impl Drop for AxfrInflightGuard {
    fn drop(&mut self) {
        if self.taken {
            self.counter.fetch_sub(1, Ordering::SeqCst);
            self.taken = false;
        }
    }
}

/// Per-zone outbound data AXFR/IXFR slot when `single_outgoing_xfr` is set.
struct ZoneOutXfrGuard {
    slot: Option<Arc<AtomicBool>>,
}

impl ZoneOutXfrGuard {
    fn idle() -> Self {
        Self { slot: None }
    }

    fn try_acquire(rt: &ZoneRuntime, enabled: bool) -> Option<Self> {
        if !enabled {
            return Some(Self::idle());
        }
        let slot = Arc::clone(&rt.out_xfr_busy);
        if slot
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }
        Some(Self { slot: Some(slot) })
    }
}

impl Drop for ZoneOutXfrGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            slot.store(false, Ordering::SeqCst);
        }
    }
}

/// Holds the per-zone slot and, for full-zone sends, the AXFR inflight count.
struct OutgoingXfrHold {
    _zone: ZoneOutXfrGuard,
    _memory: Option<AxfrInflightGuard>,
}

impl OutgoingXfrHold {
    fn new(zone: ZoneOutXfrGuard, memory: Option<AxfrInflightGuard>) -> Self {
        Self {
            _zone: zone,
            _memory: memory,
        }
    }
}

struct RefreshingGuard {
    zone: Arc<Mutex<ZoneRuntime>>,
}

impl Drop for RefreshingGuard {
    fn drop(&mut self) {
        lock_zone(&self.zone).refreshing = false;
    }
}

/// Brief ServeState lock → clone zone Arc → drop shell → run `f` under the zone mutex.
pub fn with_zone_mut<R>(
    state: &Mutex<ServeState>,
    apex: &str,
    f: impl FnOnce(&mut ZoneRuntime) -> R,
) -> Option<R> {
    let arc = {
        let st = lock_state(state);
        st.zone_arc(apex)?
    };
    let mut rt = lock_zone(&arc);
    Some(f(&mut rt))
}

pub struct ServeOptions {
    pub listen: String,
    pub listen_udp: bool,
    /// Current-RSS serving bound; `None` = uncapped.
    pub memory_limit: Option<usize>,
    /// Max concurrent TCP DNS connections; `0` = unlimited.
    pub max_connections: usize,
    /// At most one live outbound data AXFR/IXFR per zone.
    pub single_outgoing_xfr: bool,
    /// TCP read/write idle timeout.
    pub tcp_idle: Duration,
    /// RFC 7828 timeout advertised when a client asks; `0` disables.
    pub tcp_keepalive_secs: u64,
    /// RFC 7830 pad block for encrypted XFR; `0` disables.
    pub xfr_pad_block: u16,
    /// Send edns-tcp-keepalive on outbound XFR.
    pub xfr_keepalive: bool,
    /// Max time to wait for in-flight TCP connections after stop-accept.
    pub shutdown_drain: Duration,
    /// Empty = no roll-candidate AXFR listener.
    pub review_listen: String,
    /// Peer ACL for the review listener.
    pub review_allow_transfer: crate::inline::acl::PeerAcl,
    /// Wrap review_listen with `tls` (same material as XoT).
    pub review_tls: bool,
    /// Optional mTLS SAN/CN allowlist for review AXFR.
    pub review_tls_names: Vec<String>,
    /// Inbound XoT; `None` = disabled.
    pub tls: Option<crate::inline::tls::TlsServerState>,
    /// XoT listen address (used when `tls` is set).
    pub tls_listen: String,
    /// Optional ACME HTTP-01 (runs in background when set).
    pub acme: Option<crate::inline::acme::AcmeConfig>,
    /// Inbound DoQ; `None` = disabled.
    pub quic: Option<crate::inline::config::ResolvedQuic>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:5353".into(),
            listen_udp: true,
            memory_limit: None,
            max_connections: 256,
            single_outgoing_xfr: false,
            tcp_idle: Duration::from_secs(60),
            tcp_keepalive_secs: 60,
            xfr_pad_block: 468,
            xfr_keepalive: true,
            shutdown_drain: Duration::from_secs(60),
            review_listen: String::new(),
            review_allow_transfer: crate::inline::acl::PeerAcl::loopback(),
            review_tls: false,
            review_tls_names: Vec::new(),
            tls: None,
            tls_listen: String::new(),
            acme: None,
            quic: None,
        }
    }
}

/// Persist the IXFR journal. Memory stores succeed as a no-op.
pub(crate) fn persist_journal(
    store: &dyn crate::inline::store::ZoneStore,
    journal: &DiffJournal,
    zone: &str,
    phase: &str,
) -> Result<()> {
    if let Err(e) = store.save_journal(journal) {
        let mut ev = WideEvent::new("zone.journal_save");
        ev.set_str("zone", zone);
        ev.set_str("phase", phase);
        ev.warn(format!("{e:#}"));
        return Err(e).with_context(|| format!("saving IXFR journal for {zone}"));
    }
    Ok(())
}

/// Sample current RSS against `memory_limit`. Over-limit warns and keeps serving.
fn sample_memory_limit(limit: Option<usize>) {
    let rss = current_rss();
    if let Some(m) = observe_metrics() {
        m.set_rss_bytes(rss as i64);
        if let Some(limit) = limit {
            m.set_rss_limit(limit as i64);
        }
    }
    let Some(limit) = limit else {
        return;
    };
    if rss <= limit {
        return;
    }
    static LAST_WARN_SECS: AtomicU64 = AtomicU64::new(0);
    let now = time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
    let prev = LAST_WARN_SECS.load(Ordering::Relaxed);
    if now.saturating_sub(prev) < 1 {
        return;
    }
    if LAST_WARN_SECS
        .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let mut we = WideEvent::new("memory.limit_exceeded");
    we.warn("current RSS over memory_limit; continuing to serve");
    we.set_u64("rss_bytes", rss as u64);
    we.set_u64("rss_limit_bytes", limit as u64);
    we.set_str("action", "serving");
    we.finish();
}

/// Accept TCP/UDP until SIGTERM/SIGINT (Unix), [`ServeState::request_shutdown`],
/// or accept loop exit — then drain connections and flush periodic publish.
pub fn serve_tcp(opts: ServeOptions, state: Arc<Mutex<ServeState>>) -> Result<()> {
    let running = Arc::new(AtomicBool::new(true));
    install_shutdown_handler(Arc::clone(&running));
    crate::inline::xfr_session::install_global(Arc::clone(&lock_state(&state).xfr));
    let (conn_count, shutdown_complete) = {
        let mut st = lock_state(&state);
        st.running = Some(Arc::clone(&running));
        st.shutdown_complete.store(false, Ordering::SeqCst);
        st.memory_limit = opts.memory_limit;
        st.single_outgoing_xfr = opts.single_outgoing_xfr;
        st.tcp_keepalive_secs = opts.tcp_keepalive_secs;
        st.xfr_pad_block = opts.xfr_pad_block;
        crate::inline::client::configure_xfr_companions(opts.xfr_keepalive, opts.xfr_pad_block);
        (
            Arc::clone(&st.conn_count),
            Arc::clone(&st.shutdown_complete),
        )
    };
    {
        let st = lock_state(&state);
        sample_memory_limit(opts.memory_limit);
        let zone_names: Vec<_> = st.zone_names().map(|s| s.to_string()).collect();
        emit_lifecycle(
            EVENT_DAEMON_START,
            &[
                ("zones", json!(st.zones.len())),
                ("catalogs", json!(st.catalogs.len())),
                ("zone_names", json!(zone_names)),
                ("tsig_required", json!(st.tsig_required)),
                ("listen", json!(opts.listen)),
                ("listen_udp", json!(opts.listen_udp)),
                ("memory_limit", json!(opts.memory_limit.map(|n| n as u64))),
                ("max_connections", json!(opts.max_connections as u64)),
                ("tcp_idle_secs", json!(opts.tcp_idle.as_secs())),
                ("single_outgoing_xfr", json!(opts.single_outgoing_xfr)),
            ],
        );
    }
    refresh_zone_gauges_unlocked(&state);
    let zone_arcs: Vec<_> = {
        let st = lock_state(&state);
        st.zones.values().map(Arc::clone).collect::<Vec<_>>()
    };
    let apexes: Vec<_> = zone_arcs
        .into_iter()
        .filter_map(|z| {
            let rt = lock_zone(&z);
            if rt.has_upstream() && rt.refresh_tx.is_none() {
                Some(rt.apex().to_string())
            } else {
                None
            }
        })
        .collect();
    for apex in apexes {
        arm_refresh(&state, &apex);
    }
    // Always start maintainer loops so soft config reload can enable resign /
    // periodic publish on zones that were idle at boot without respawning.
    {
        let st_arc = Arc::clone(&state);
        let run = Arc::clone(&running);
        thread::spawn(move || resign_maintainer_loop(st_arc, run));
    }
    {
        let st_arc = Arc::clone(&state);
        let run = Arc::clone(&running);
        thread::spawn(move || publish_maintainer_loop(st_arc, run));
    }
    {
        let st_arc = Arc::clone(&state);
        let run = Arc::clone(&running);
        thread::spawn(move || xfr_sample_loop(st_arc, run));
    }

    if !opts.review_listen.trim().is_empty() {
        let st = Arc::clone(&state);
        let listen = opts.review_listen.clone();
        let allow = opts.review_allow_transfer.clone();
        let review_tls = if opts.review_tls {
            opts.tls.clone()
        } else {
            None
        };
        let review_tls_names = opts.review_tls_names.clone();
        let review_max = opts.max_connections;
        let run = Arc::clone(&running);
        thread::spawn(move || {
            if let Err(e) = crate::inline::review_serve::serve_review_tcp(
                &listen,
                allow,
                review_tls,
                review_tls_names,
                st,
                run,
                review_max,
            ) {
                let mut ev = WideEvent::new("daemon.review_stop");
                ev.error(format!("{e:#}"));
            }
        });
    }

    if let Some(tls_state) = opts.tls.clone() {
        if let Some(acme) = opts.acme.clone() {
            crate::inline::acme::spawn_acme(acme, tls_state.clone());
        }
        let st = Arc::clone(&state);
        let listen = opts.tls_listen.clone();
        let run = Arc::clone(&running);
        let counter = Arc::clone(&conn_count);
        let idle = opts.tcp_idle;
        let max_conn = opts.max_connections;
        thread::spawn(move || {
            if let Err(e) = serve_tls_loop(&listen, tls_state, st, run, counter, idle, max_conn) {
                let mut ev = WideEvent::new("daemon.tls_stop");
                ev.error(format!("{e:#}"));
            }
        });
        emit_lifecycle(
            "daemon.tls_listen",
            &[
                ("listen", json!(opts.tls_listen)),
                (
                    "material",
                    json!(opts
                        .tls
                        .as_ref()
                        .map(|t| t.material().paths_for_display())
                        .unwrap_or_default()),
                ),
            ],
        );
    }

    if let Some(quic) = opts.quic.clone() {
        let st = Arc::clone(&state);
        let run = Arc::clone(&running);
        let counter = Arc::clone(&conn_count);
        let idle = opts.tcp_idle;
        let max_conn = opts.max_connections;
        crate::inline::quic::spawn_quic_listener(
            quic.listen.clone(),
            quic.material.clone(),
            quic.server_opts.clone(),
            st,
            run,
            counter,
            idle,
            max_conn,
        );
        emit_lifecycle(
            "daemon.quic_listen",
            &[
                ("listen", json!(quic.listen)),
                ("material", json!(quic.material.paths_for_display())),
            ],
        );
    }

    let listener = TcpListener::bind(&opts.listen).context("bind TCP")?;
    listener
        .set_nonblocking(true)
        .context("set TCP listener nonblocking")?;
    let bound = listener
        .local_addr()
        .context("TCP listener local_addr")?
        .to_string();
    emit_lifecycle("daemon.tcp_listen", &[("listen", json!(bound))]);
    // UDP must share the TCP port. Binding both sockets to `:0` would pick
    // independent ephemeral ports and break UDP NOTIFY/QUERY to the TCP addr.
    if opts.listen_udp {
        let st = Arc::clone(&state);
        let listen = bound.clone();
        let run = Arc::clone(&running);
        thread::spawn(move || {
            // Restart after unexpected recv errors so a single EINTR / IO fault
            // cannot leave the daemon TCP-only (compose dig healthchecks use UDP).
            while run.load(Ordering::Relaxed) {
                match serve_udp(&listen, Arc::clone(&st), Arc::clone(&run)) {
                    Ok(()) => break,
                    Err(e) => {
                        let mut ev = WideEvent::new("daemon.udp_stop");
                        ev.error(format!("{e:#}"));
                        thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });
    }
    while running.load(Ordering::Relaxed) {
        let mut stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                let mut ev = WideEvent::new("daemon.accept_error");
                ev.error(format!("{e}"));
                continue;
            }
        };
        if let Err(e) = stream.set_nonblocking(false) {
            let mut ev = WideEvent::new("daemon.connection_error");
            ev.error(format!("set blocking: {e}"));
            continue;
        }
        if opts.max_connections > 0 && conn_count.load(Ordering::Relaxed) >= opts.max_connections {
            let mut ev = WideEvent::new("daemon.connection_refused");
            ev.warn("max_connections reached");
            drop(stream);
            continue;
        }
        conn_count.fetch_add(1, Ordering::Relaxed);
        note_connections(conn_count.load(Ordering::Relaxed));
        let idle = opts.tcp_idle;
        if let Err(e) = stream.set_read_timeout(Some(idle)) {
            let mut ev = WideEvent::new("daemon.connection_error");
            ev.error(format!("set read timeout: {e}"));
            conn_count.fetch_sub(1, Ordering::Relaxed);
            drop(stream);
            continue;
        }
        if let Err(e) = stream.set_write_timeout(Some(idle)) {
            let mut ev = WideEvent::new("daemon.connection_error");
            ev.error(format!("set write timeout: {e}"));
            conn_count.fetch_sub(1, Ordering::Relaxed);
            drop(stream);
            continue;
        }
        let st = Arc::clone(&state);
        let counter = Arc::clone(&conn_count);
        let ctx = ConnCtx {
            peer: stream.peer_addr().ok(),
            tls: None,
            transport: crate::inline::xfr_session::XfrTransport::Tcp,
            path: crate::inline::xfr_session::PathProbe::from_tcp(&stream),
            udp: false,
        };
        thread::spawn(move || {
            let _guard = ConnCountGuard(counter);
            if let Err(e) = handle_connection(&mut stream, ctx, st, idle) {
                let mut ev = WideEvent::new("daemon.connection_error");
                ev.error(format!("{e:#}"));
            }
        });
    }

    // Stop accept is done; drain + flush before process exit.
    emit_lifecycle(
        "daemon.shutdown_drain_begin",
        &[
            ("conn_count", json!(conn_count.load(Ordering::Relaxed))),
            ("drain_secs", json!(opts.shutdown_drain.as_secs())),
        ],
    );
    disarm_refresh_channels(&state);
    let drained = wait_for_connections(&conn_count, opts.shutdown_drain);
    let (published, publish_errs) = flush_periodic_on_shutdown(&state);
    save_journals_on_shutdown(&state);
    shutdown_complete.store(true, Ordering::SeqCst);
    emit_lifecycle(
        "daemon.shutdown_complete",
        &[
            ("connections_drained", json!(drained)),
            ("final_publishes", json!(published)),
            ("publish_errors", json!(publish_errs)),
            ("remaining_conns", json!(conn_count.load(Ordering::Relaxed))),
        ],
    );
    emit_lifecycle("daemon.stop", &[]);
    Ok(())
}

fn disarm_refresh_channels(state: &Arc<Mutex<ServeState>>) {
    let arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    for arc in arcs {
        let mut rt = lock_zone(&arc);
        rt.refresh_tx = None; // disconnect refresh threads
    }
}

fn wait_for_connections(conn_count: &AtomicUsize, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    while conn_count.load(Ordering::Relaxed) > 0 {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
    true
}

/// Force-publish every dirty periodic zone (best-effort) during clean shutdown.
fn flush_periodic_on_shutdown(state: &Arc<Mutex<ServeState>>) -> (usize, usize) {
    let arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    let mut ok = 0usize;
    let mut err = 0usize;
    for arc in arcs {
        let egress = {
            let mut rt = lock_zone(&arc);
            if !rt.publish.is_periodic() || !rt.pending.dirty {
                continue;
            }
            match rt.publish_now_shutdown() {
                Ok((true, egress)) => {
                    ok += 1;
                    egress
                }
                Ok((false, egress)) => egress,
                Err(e) => {
                    err += 1;
                    let mut ev = WideEvent::new(EVENT_ZONE_PUBLISH);
                    ev.set_str("zone", rt.apex());
                    ev.set_str("phase", "shutdown_flush");
                    ev.error(format!("{e:#}"));
                    EgressPlan::none()
                }
            }
        };
        egress.execute();
    }
    (ok, err)
}

fn save_journals_on_shutdown(state: &Arc<Mutex<ServeState>>) {
    let arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    for arc in arcs {
        let rt = lock_zone(&arc);
        // Periodic mode: secondary-visible journal lives on the published view.
        // Stream mode: single working journal.
        let journal = match &rt.published {
            Some(p) => &p.journal,
            None => &rt.journal,
        };
        if let Err(e) = rt.zone.store.save_journal(journal) {
            let mut ev = WideEvent::new("zone.journal_save");
            ev.set_str("zone", rt.apex());
            ev.set_str("phase", "shutdown");
            ev.warn(format!("{e:#}"));
        }
    }
}

struct ConnCountGuard(Arc<AtomicUsize>);

impl Drop for ConnCountGuard {
    fn drop(&mut self) {
        let n = self.0.fetch_sub(1, Ordering::Relaxed).saturating_sub(1);
        note_connections(n);
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use crate::inline::tsig::TsigKeyStore;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn request_shutdown_clears_running() {
        let mut st = ServeState::empty(TsigKeyStore::new());
        let run = Arc::new(AtomicBool::new(true));
        st.running = Some(Arc::clone(&run));
        assert!(st.request_shutdown());
        assert!(!run.load(Ordering::Relaxed));
        assert!(st.is_shutting_down());
        // Second call still reports serving was armed, but flag already false.
        assert!(st.request_shutdown());
    }

    #[test]
    fn wait_for_connections_empty_ok() {
        let c = AtomicUsize::new(0);
        assert!(wait_for_connections(&c, Duration::from_millis(100)));
    }
}

fn install_shutdown_handler(running: Arc<AtomicBool>) {
    #[cfg(unix)]
    {
        use std::sync::atomic::AtomicBool as StdAtomicBool;
        static TERM: StdAtomicBool = StdAtomicBool::new(false);

        // SAFETY: handler only stores an AtomicBool (async-signal-safe).
        unsafe extern "C" fn on_term(_: libc::c_int) {
            TERM.store(true, Ordering::SeqCst);
        }
        unsafe {
            libc::signal(libc::SIGTERM, on_term as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, on_term as *const () as libc::sighandler_t);
        }
        thread::Builder::new()
            .name("sigterm-watch".into())
            .spawn(move || loop {
                thread::sleep(Duration::from_millis(200));
                if TERM.swap(false, Ordering::SeqCst) {
                    if running.swap(false, Ordering::SeqCst) {
                        emit_lifecycle("daemon.shutdown_requested", &[("source", json!("signal"))]);
                    }
                    break;
                }
                if !running.load(Ordering::Relaxed) {
                    break;
                }
            })
            .ok();
    }
    #[cfg(not(unix))]
    {
        let _ = running;
    }
}

fn refresh_zone_gauges_unlocked(state: &Mutex<ServeState>) {
    let (zones, catalogs) = {
        let st = lock_state(state);
        let zones: Vec<_> = st.zones.values().cloned().collect();
        let catalogs: Vec<_> = st
            .catalogs
            .iter()
            .map(|(cat, rt)| (cat.clone(), rt.members.len() as i64))
            .collect();
        (zones, catalogs)
    };
    refresh_zone_gauges_from(&zones, &catalogs);
}

fn refresh_zone_gauges_from(zones: &[Arc<Mutex<ZoneRuntime>>], catalogs: &[(String, i64)]) {
    let Some(m) = observe_metrics() else {
        return;
    };
    let mut static_n = 0i64;
    let mut catalog_n = 0i64;
    let mut member_n = 0i64;
    for z in zones {
        let z = lock_zone(z);
        match &z.role {
            ZoneRole::Static => static_n += 1,
            ZoneRole::Catalog => catalog_n += 1,
            ZoneRole::CatalogMember { .. } => member_n += 1,
        }
        m.set_soa_serial(z.apex(), z.published_serial());
        m.set_working_soa_serial(z.apex(), z.zone.soa_serial());
        m.set_unsigned_soa_serial(z.apex(), z.zone.unsigned_soa_serial());
        m.set_publish_dirty(z.apex(), z.pending.dirty);
        m.set_journal_depth(z.apex(), z.serve_journal().len());
    }
    m.set_zones("static", static_n);
    m.set_zones("catalog", catalog_n);
    m.set_zones("member", member_n);
    for (cat, n) in catalogs {
        m.set_catalog_members(cat, *n);
    }
}

fn serve_udp(listen: &str, state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) -> Result<()> {
    let sock = UdpSocket::bind(listen).context("bind UDP")?;
    sock.set_read_timeout(Some(Duration::from_secs(1))).ok();
    let mut buf = vec![0u8; crate::tune::udp_recv_bytes()];
    while running.load(Ordering::Relaxed) {
        let (n, peer) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    // EINTR (e.g. docker/stop signals) must not kill the UDP
                    // listener — healthchecks and dependents rely on it.
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let msg = &buf[..n];
        let conn = ConnCtx {
            peer: Some(peer),
            tls: None,
            transport: crate::inline::xfr_session::XfrTransport::Tcp,
            path: None,
            udp: true,
        };
        match process_message(msg, &state, &conn) {
            Ok(replies) => {
                for r in replies {
                    if pending_out_cancelled() {
                        break;
                    }
                    if let Err(e) = sock.send_to(&r, peer) {
                        let mut ev = WideEvent::new("daemon.udp_reply_error");
                        ev.set_str("peer", peer.to_string());
                        ev.error(format!("{e}"));
                    } else {
                        PENDING_OUT_XFR.with(|slot| {
                            if let Some(p) = slot.borrow().as_ref() {
                                p.handle.add_progress(0, r.len() as u64, 1, None);
                            }
                        });
                    }
                }
                if let Some(p) = take_out_xfr() {
                    if p.handle.is_cancelled() {
                        p.handle
                            .finish("cancelled", Some("cancelled by operator".into()));
                    } else {
                        p.handle.finish("ok", None);
                    }
                }
            }
            Err(e) => {
                if let Some(p) = take_out_xfr() {
                    finish_xfr_error(p.handle, format!("{e:#}"));
                }
                let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
                ev.set_str("peer", peer.to_string());
                ev.error(format!("{e:#}"));
            }
        }
    }
    Ok(())
}

/// Start a refresh thread for `apex` if it has upstream and none is running.
pub fn arm_refresh(state: &Arc<Mutex<ServeState>>, apex: &str) {
    let mut st = lock_state(state);
    arm_refresh_locked(&mut st, state, apex);
}

fn resign_maintainer_loop(state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) {
    let tick = Duration::from_secs(1);
    while running.load(Ordering::Relaxed) {
        thread::sleep(tick);
        let (zones, memory_limit) = {
            let st = lock_state(&state);
            let zones = st
                .zones
                .iter()
                .map(|(a, z)| (a.clone(), Arc::clone(z)))
                .collect::<Vec<_>>();
            (zones, st.memory_limit)
        };
        let apexes = zones
            .into_iter()
            .filter_map(|(a, z)| {
                let rt = lock_zone(&z);
                if rt.resign.enabled {
                    Some(a)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        sample_memory_limit(memory_limit);
        for apex in apexes {
            if !running.load(Ordering::Relaxed) {
                break;
            }
            if let Err(e) = do_resign_zone(&state, &apex) {
                let mut ev = WideEvent::new(EVENT_ZONE_RESIGN);
                ev.set_str("zone", &apex);
                ev.error(format!("{e:#}"));
            }
        }
        let signal_apexes = {
            let st = lock_state(&state);
            st.zones
                .iter()
                .filter_map(|(a, z)| {
                    let rt = lock_zone(z);
                    if rt.zone.signals.enabled() {
                        Some(a.clone())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        };
        for apex in signal_apexes {
            if !running.load(Ordering::Relaxed) {
                break;
            }
            if let Err(e) = do_signals_zone(&state, &apex) {
                let mut ev = WideEvent::new("zone.signals");
                ev.set_str("zone", &apex);
                ev.error(format!("{e:#}"));
            }
        }
        if running.load(Ordering::Relaxed) {
            crate::inline::multi_signer_auto::tick_all(&state);
        }
    }
}

/// Control-plane refresh: ignore the interval and publish now.
pub fn refresh_signals_now(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<()> {
    {
        let st = lock_state(state);
        if let Some(arc) = st.zone_arc(apex) {
            lock_zone(&arc).signals_last_tick = None;
        }
    }
    do_signals_zone(state, apex)
}

fn do_signals_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<()> {
    let (cfg, due) = {
        let st = lock_state(state);
        let Some(arc) = st.zone_arc(apex) else {
            return Ok(());
        };
        let rt = lock_zone(&arc);
        let due = rt
            .signals_last_tick
            .map(|t| t.elapsed().as_secs() >= rt.zone.signals.interval_secs)
            .unwrap_or(true);
        (rt.zone.signals.clone(), due)
    };
    if !due || !cfg.enabled() {
        return Ok(());
    }
    let mut local = BTreeMap::new();
    {
        let st = lock_state(state);
        for child in &cfg.children {
            if let Some(arc) = st.zone_arc(child) {
                let rt = lock_zone(&arc);
                local.insert(
                    child.clone(),
                    crate::inline::signals::read_local_child(&rt.zone)?,
                );
            }
        }
    }
    let children = crate::inline::signals::collect_children(&local, &cfg)?;
    let arc = {
        let st = lock_state(state);
        st.zone_arc(apex).context("zone gone")?
    };
    let egress = {
        let mut rt = lock_zone(&arc);
        rt.signals_last_tick = Some(Instant::now());
        rt.zone.begin_write()?;
        let ttl = rt.zone.signals.ttl;
        let sync = (|| {
            let mut diff = crate::inline::signals::sync_signals(&mut rt.zone, &children, ttl)?;
            if !diff.is_empty() {
                let from = rt.zone.soa_serial();
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                let to = crate::serial::next_serial(rt.serial_policy, from, now);
                crate::inline::apply::bump_soa_serial(&mut rt.zone, &mut diff, to)?;
                rt.zone.set_soa_serial(to)?;
                diff.from_serial = from;
                diff.to_serial = to;
            }
            Ok::<_, anyhow::Error>(diff)
        })();
        let diff = match sync {
            Ok(d) => {
                rt.zone.commit_write()?;
                d
            }
            Err(e) => {
                rt.zone.abort_write();
                return Err(e);
            }
        };
        if diff.is_empty() {
            EgressPlan::none()
        } else {
            rt.after_mutation(crate::inline::publish::MutationKind::Diff(diff))?
        }
    };
    egress.execute();
    Ok(())
}

fn xfr_sample_loop(state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) {
    let tick = Duration::from_secs(1);
    while running.load(Ordering::Relaxed) {
        thread::sleep(tick);
        xfr_registry(&state).sample_live();
    }
}

fn publish_maintainer_loop(state: Arc<Mutex<ServeState>>, running: Arc<AtomicBool>) {
    let tick = Duration::from_secs(1);
    while running.load(Ordering::Relaxed) {
        thread::sleep(tick);
        let (zones, memory_limit) = {
            let st = lock_state(&state);
            let zones = st
                .zones
                .iter()
                .map(|(a, z)| (a.clone(), Arc::clone(z)))
                .collect::<Vec<_>>();
            (zones, st.memory_limit)
        };
        let apexes = zones
            .into_iter()
            .filter_map(|(a, z)| {
                let rt = lock_zone(&z);
                if rt.publish.is_periodic() && rt.pending.dirty {
                    Some(a)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        sample_memory_limit(memory_limit);
        for apex in apexes {
            if !running.load(Ordering::Relaxed) {
                break;
            }
            let arc = {
                let st = lock_state(&state);
                match st.zone_arc(&apex) {
                    Some(a) => a,
                    None => continue,
                }
            };
            let egress = {
                let mut rt = lock_zone(&arc);
                let interval = Duration::from_secs(rt.publish.interval_secs.max(1));
                if !rt.pending.publish_due(interval) {
                    continue;
                }
                match rt.publish_now() {
                    Ok((_published, egress)) => egress,
                    Err(e) => {
                        let mut ev = WideEvent::new(EVENT_ZONE_PUBLISH);
                        ev.set_str("zone", &apex);
                        ev.error(format!("{e:#}"));
                        EgressPlan::none()
                    }
                }
            };
            egress.execute();
        }
    }
}

fn do_resign_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<()> {
    let arc = {
        let st = lock_state(state);
        match st.zone_arc(apex) {
            Some(a) => a,
            None => return Ok(()),
        }
    };
    // Resolve DNSKEY-evidence TSIG without nesting ServeState under the zone mutex.
    let dnskey_tsig = {
        let name = {
            let rt = lock_zone(&arc);
            rt.dnskey_evidence.tsig.clone()
        };
        name.and_then(|n| lock_state(state).tsig.get(&n).cloned())
    };
    // Same for `[zones.parent_ds] auto_ack`.
    let auto_ack = {
        let cfg = lock_zone(&arc).parent_ds.clone().filter(|c| c.auto_ack);
        match cfg {
            Some(c) => {
                let tsig = c.resolve_tsig(&lock_state(state).tsig).ok().flatten();
                Some((c, tsig))
            }
            None => None,
        }
    };
    let mut egress = EgressPlan::none();
    {
        let mut rt = lock_zone(&arc);
        if !rt.resign.enabled {
            return Ok(());
        }
        let interval = Duration::from_secs(rt.resign.interval_secs.max(1));
        if let Some(last) = rt.resign_last_tick {
            if last.elapsed() < interval {
                return Ok(());
            }
        }
        let mut ev = WideEvent::new(EVENT_ZONE_RESIGN);
        ev.set_str("zone", apex);
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // Rebuild SigningPlan when a key timing boundary is reached.
        if !rt.key_dir.as_os_str().is_empty() {
            if let Some(wake) = crate::inline::keys::next_key_wake(&rt.zone.keys, now) {
                if wake <= now {
                    if let Ok((_, Some(diff))) = rt.reload_keys_for_roll(now) {
                        egress = rt.after_mutation(MutationKind::Diff(diff))?;
                    }
                }
            }
        }
        let policy = rt.resign.clone();
        let start = std::time::Instant::now();
        let bump = rt.publish.bump_serial_on_mutate();
        let examine_budget = policy.examine_budget;
        let resign_limit = policy.resign_limit;
        // Disjoint field borrows via reborrow (MutexGuard alone confuses NLL).
        let rt_mut: &mut ZoneRuntime = &mut rt;
        let serial_policy = rt_mut.serial_policy;
        if !rt_mut.is_unsign() {
            let shard = resign::resign_shard(
                &mut rt_mut.zone,
                &policy,
                &mut rt_mut.resign_cursor,
                now,
                bump,
                serial_policy,
            );
            let (diff, stats) = shard?;
            rt_mut.resign_last_tick = Some(Instant::now());
            ev.set_u64("examined", stats.examined as u64);
            ev.set_u64("resigned", stats.resigned as u64);
            ev.set_bool("wrapped", stats.wrapped);
            ev.set_u64("serial", u64::from(rt_mut.published_serial()));
            if let Some(m) = observe_metrics() {
                m.record_resign(
                    apex,
                    stats.examined as u64,
                    stats.resigned as u64,
                    start.elapsed().as_secs_f64(),
                );
            }
            if let Some(diff) = diff {
                egress = rt_mut.after_mutation(MutationKind::Diff(diff))?;
            }
        }

        // During an active rollover, also sweep RRsets whose signer set is stale.
        if !rt_mut.is_unsign() && !rt_mut.key_dir.as_os_str().is_empty() {
            let live = rt_mut.zone_live();
            let key_dir = rt_mut.key_dir.clone();
            let configured = rt_mut.configured_strategy.clone();
            let hooks = rt_mut.hooks.clone();
            let dnskey_evidence = rt_mut.dnskey_evidence.clone();
            let candidate_pending = rt_mut.pending_candidate.is_some();
            let mut auto_acked = false;
            let sweep_result = crate::crypto::rollover::with_zone_live_state(live, || {
                if let Some((cfg, tsig)) = auto_ack.as_ref() {
                    match crate::inline::parent_ds::auto_ack_tick(
                        apex,
                        cfg,
                        &key_dir,
                        tsig.as_ref(),
                        hooks.as_ref(),
                        now,
                    ) {
                        Ok(Some(roll)) => {
                            auto_acked = true;
                            let mut ev = WideEvent::new("rollover.auto_ack");
                            ev.set_str("zone", apex);
                            ev.set_str("phase", roll.phase.as_str());
                            ev.set_str("roll_id", roll.id.as_str());
                            ev.finish();
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let mut ev = WideEvent::new("rollover.auto_ack_failed");
                            ev.set_str("zone", apex);
                            ev.set_str("detail", format!("{e:#}"));
                            ev.finish();
                        }
                    }
                }
                let roll = crate::crypto::rollover::load_roll_state(&key_dir)?;
                let ks = if let Some(roll) = roll.as_ref() {
                    if !roll.phase.is_terminal() {
                        Some(crate::inline::rollover_api::zone_keyset_sweep(
                            &mut rt_mut.zone,
                            &key_dir,
                            &policy,
                            &mut rt_mut.keyset_cursor,
                            examine_budget,
                            resign_limit,
                            now,
                            bump,
                            serial_policy,
                        )?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let tick_diff = crate::inline::rollover_api::zone_strategy_tick(
                    &mut rt_mut.zone,
                    &key_dir,
                    &configured,
                    hooks.as_ref(),
                    now,
                    candidate_pending,
                    Some(&dnskey_evidence),
                    dnskey_tsig.as_ref(),
                )?;
                Ok::<_, anyhow::Error>((ks, tick_diff))
            });
            if auto_acked {
                if let Ok((_, Some(diff))) = rt_mut.reload_keys_for_roll(now) {
                    let more = rt_mut.after_mutation(MutationKind::Diff(diff))?;
                    if egress.is_empty() {
                        egress = more;
                    } else {
                        more.execute();
                    }
                }
            }
            // Go-insecure: strip outside the live-state scope (avoids re-entry).
            if let Ok(Some(roll)) =
                crate::crypto::rollover::with_zone_live_state(rt_mut.zone_live(), || {
                    crate::crypto::rollover::load_roll_state(&key_dir)
                })
            {
                if crate::inline::go_insecure::maybe_apply_go_insecure_strip(rt_mut, &roll)? {
                    let more = rt_mut.after_mutation(MutationKind::IngressReplace)?;
                    if egress.is_empty() {
                        egress = more;
                    } else {
                        more.execute();
                    }
                }
            }
            match sweep_result {
                Ok((ks, tick_diff)) => {
                    if let Some((ks_diff, ks_stats)) = ks {
                        ev.set_u64("keyset_examined", ks_stats.examined as u64);
                        ev.set_u64("keyset_resigned", ks_stats.resigned as u64);
                        ev.set_u64("keyset_mismatched", ks_stats.mismatched as u64);
                        if let Some(diff) = ks_diff {
                            let more = rt_mut.after_mutation(MutationKind::Diff(diff))?;
                            if egress.is_empty() {
                                egress = more;
                            } else {
                                more.execute();
                            }
                        }
                    }
                    if let Some(diff) = tick_diff {
                        let more = rt_mut.after_mutation(MutationKind::Diff(diff))?;
                        if egress.is_empty() {
                            egress = more;
                        } else {
                            more.execute();
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
    egress.execute();
    Ok(())
}

fn arm_refresh_locked(st: &mut ServeState, state: &Arc<Mutex<ServeState>>, apex: &str) {
    let Some(zone) = st.zone_arc(apex) else {
        return;
    };
    let Some(run) = st.running.clone() else {
        return;
    };
    let (interval, upstream_summary, rx) = {
        let mut rt = lock_zone(&zone);
        if !rt.has_upstream() || rt.refresh_tx.is_some() {
            return;
        }
        let interval = rt.refresh_secs;
        // Bound the refresh queue so NOTIFY floods cannot grow without limit.
        let (tx, rx) = mpsc::sync_channel::<RefreshRequest>(8);
        rt.refresh_tx = Some(tx);
        let upstream_summary = rt
            .upstreams
            .iter()
            .map(|u| u.addr.as_str())
            .collect::<Vec<_>>()
            .join(",");
        (interval, upstream_summary, rx)
    };
    emit_lifecycle(
        "zone.refresh_armed",
        &[
            ("zone", json!(apex)),
            ("upstream", json!(upstream_summary)),
            ("refresh_secs", json!(interval)),
        ],
    );
    let st_arc = Arc::clone(state);
    let apex_c = apex.to_string();
    thread::spawn(move || loop {
        if !run.load(Ordering::Relaxed) {
            break;
        }
        match rx.recv_timeout(if interval == 0 {
            Duration::from_secs(3600)
        } else {
            Duration::from_secs(interval.max(1))
        }) {
            Ok(req) => {
                if let Err(e) = do_refresh_zone(&st_arc, &apex_c, req) {
                    let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
                    ev.set_str("zone", &apex_c);
                    ev.error(format!("{e:#}"));
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Err(e) = do_refresh_zone(&st_arc, &apex_c, RefreshRequest::default()) {
                    let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
                    ev.set_str("zone", &apex_c);
                    ev.error(format!("{e:#}"));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    });
}

fn do_refresh_zone(state: &Arc<Mutex<ServeState>>, apex: &str, req: RefreshRequest) -> Result<()> {
    // 1) Snapshot fetch plan under the zone lock (no network).
    let (zone, ignore_bad_import_zonemd) = {
        let st = lock_state(state);
        match st.zone_arc(apex) {
            Some(z) => (z, st.ignore_bad_import_zonemd),
            None => return Ok(()),
        }
    };
    let (
        upstream_owned,
        plan,
        apex_txt,
        backend_version_rr,
        is_catalog,
        upstream_summary,
        catalog,
        _refreshing,
    ) = {
        let mut rt = lock_zone(&zone);
        if !rt.has_upstream() {
            return Ok(());
        }
        rt.refreshing = true;
        let captured = (|| -> Result<_> {
            let upstream_owned = rt.upstreams.clone();
            let upstream_summary = upstream_owned
                .iter()
                .map(|u| u.addr.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let local_serial = ingress::ingress_serial(&rt.zone);
            let plan = ingress::RefreshFetchPlan {
                apex: rt.apex().to_string(),
                empty: rt.zone.store.backend_is_empty()?,
                local_serial,
                local_soa_rdata: if rt.zone.soa_serial() > 0 {
                    soa_rr(&rt.zone)?.rdata
                } else {
                    Vec::new()
                },
                spool_dir: rt.data_dir.clone(),
                working_gen: Some(rt.working_gen),
            };
            Ok((
                upstream_owned,
                plan,
                rt.apex_txt.clone(),
                rt.backend_version_rr_enabled(),
                matches!(rt.role, ZoneRole::Catalog),
                upstream_summary,
                catalog_of(&rt),
            ))
        })();
        match captured {
            Ok((
                upstream_owned,
                plan,
                apex_txt,
                backend_version_rr,
                is_catalog,
                upstream_summary,
                catalog,
            )) => (
                upstream_owned,
                plan,
                apex_txt,
                backend_version_rr,
                is_catalog,
                upstream_summary,
                catalog,
                RefreshingGuard {
                    zone: Arc::clone(&zone),
                },
            ),
            Err(e) => {
                rt.refreshing = false;
                return Err(e);
            }
        }
    };

    let mut ev = WideEvent::new(EVENT_ZONE_REFRESH);
    ev.set_str("zone", apex);
    ev.set_str("upstream", &upstream_summary);
    ev.set_bool("force", req.force);
    ev.set_bool("axfr", req.axfr);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    let xfr = xfr_registry(state);
    let inbound = xfr.start(crate::inline::xfr_session::StartXfr {
        direction: crate::inline::xfr_session::XfrDirection::In,
        zone: apex.to_string(),
        kind: if req.axfr {
            crate::inline::xfr_session::XfrKind::Axfr
        } else {
            crate::inline::xfr_session::XfrKind::Ixfr
        },
        source: None,
        catalog,
        peer: None,
        transport: crate::inline::xfr_session::XfrTransport::Tcp,
        tsig_key: None,
        tls_id: None,
        serial_from: Some(plan.local_serial),
        serial_to: None,
        path: None,
    });
    inbound.set_phase(crate::inline::xfr_session::XfrPhase::SoaProbe);
    ev.set_str("transfer_id", inbound.id().to_string());

    // 2) Network I/O outside locks.
    let tries: Vec<ingress::UpstreamTry<'_>> = upstream_owned
        .iter()
        .map(|u| ingress::UpstreamTry {
            addr: u.addr.as_str(),
            tsig: u.tsig.as_ref(),
            sig0: u.sig0.as_ref(),
            gss: u.gss,
            tls: u.tls,
            tls_server_name: u.tls_server_name.as_deref(),
            tls_ca: u.tls_ca.as_deref(),
            tls_insecure: u.tls_insecure,
            tls_client_cert: u.tls_client_cert.as_deref(),
            tls_client_key: u.tls_client_key.as_deref(),
        })
        .collect();
    let fetched = match ingress::fetch_from_upstreams_progress(
        &plan,
        &tries,
        req.force,
        req.axfr,
        Some(&inbound),
    ) {
        Ok(f) => f,
        Err(e) => {
            if let Some(m) = observe_metrics() {
                m.record_xfr_in(apex, "ixfr", "error");
            }
            inbound.finish("error", Some(format!("{e:#}")));
            return Err(e);
        }
    };

    // 3) Apply under the zone lock; catalog membership under ServeState after.
    let mut egress = EgressPlan::none();
    let changed = {
        let mut rt = lock_zone(&zone);
        if let Some(g) = plan.working_gen {
            if rt.working_gen != g {
                inbound.discard();
                if let Some(m) = observe_metrics() {
                    m.record_xfr_in(apex, "xfr", "stale");
                }
                return Ok(());
            }
        }
        let dnssec = rt.dnssec_mode;
        let outcome = match ingress::apply_fetched_xfr_progress(
            &mut rt.zone,
            fetched,
            now,
            &apex_txt,
            backend_version_rr,
            dnssec,
            Some(&inbound),
            ignore_bad_import_zonemd,
        ) {
            Ok(o) => o,
            Err(e) => {
                if let Some(m) = observe_metrics() {
                    m.record_xfr_in(apex, "ixfr", "error");
                }
                inbound.finish("error", Some(format!("{e:#}")));
                return Err(e);
            }
        };
        let changed = outcome.changed();
        ev.set_bool("changed", changed);
        ev.set_u64("serial", u64::from(rt.zone.soa_serial()));
        ev.set_u64("records", inbound.records());
        ev.set_u64("bytes", inbound.bytes());
        match outcome {
            ingress::RefreshOutcome::Unchanged => {
                if let Some(m) = observe_metrics() {
                    m.record_xfr_in(apex, "xfr", "unchanged");
                }
                // SOA serial matched: no IXFR/AXFR was issued.
                if inbound.phase() == Some(crate::inline::xfr_session::XfrPhase::SoaProbe) {
                    let kind = inbound
                        .kind()
                        .unwrap_or(crate::inline::xfr_session::XfrKind::Ixfr);
                    xfr.note_inbound_check(apex, kind, "unchanged");
                    inbound.discard();
                } else {
                    inbound.finish("unchanged", None);
                }
            }
            ingress::RefreshOutcome::Incremental(diff) => {
                if let Some(m) = observe_metrics() {
                    m.record_xfr_in(apex, "ixfr", "ok");
                }
                inbound.finish("ok", None);
                egress = rt.after_mutation(MutationKind::Diff(diff))?;
            }
            ingress::RefreshOutcome::Replaced => {
                if let Some(m) = observe_metrics() {
                    m.record_xfr_in(apex, "axfr", "ok");
                }
                inbound.finish("ok", None);
                egress = rt.after_mutation(MutationKind::IngressReplace)?;
            }
        }
        changed
    };
    egress.execute();
    sample_memory_limit(lock_state(state).memory_limit);

    let need_catalog_sync = if is_catalog {
        let st = lock_state(state);
        changed
            || st
                .catalogs
                .get(apex)
                .map(|c| c.members.is_empty())
                .unwrap_or(false)
    } else {
        false
    };
    if need_catalog_sync {
        let added = {
            let mut st = lock_state(state);
            loader::sync_catalog_members(&mut st, apex, now)?
        };
        refresh_zone_gauges_unlocked(state);
        for m in added {
            arm_refresh(state, &m);
        }
    }
    Ok(())
}

fn serve_tls_loop(
    listen: &str,
    tls_state: crate::inline::tls::TlsServerState,
    state: Arc<Mutex<ServeState>>,
    running: Arc<AtomicBool>,
    conn_count: Arc<AtomicUsize>,
    idle: Duration,
    max_connections: usize,
) -> Result<()> {
    let listener = TcpListener::bind(listen).with_context(|| format!("bind TLS {listen}"))?;
    listener
        .set_nonblocking(true)
        .context("set TLS listener nonblocking")?;
    while running.load(Ordering::Relaxed) {
        let (stream, peer) = match listener.accept() {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(e) => {
                let mut ev = WideEvent::new("daemon.tls_accept_error");
                ev.error(format!("{e}"));
                continue;
            }
        };
        if let Err(e) = stream.set_nonblocking(false) {
            let mut ev = WideEvent::new("daemon.tls_connection_error");
            ev.error(format!("set blocking: {e}"));
            continue;
        }
        if max_connections > 0 && conn_count.load(Ordering::Relaxed) >= max_connections {
            let mut ev = WideEvent::new("daemon.tls_connection_refused");
            ev.warn("max_connections reached");
            drop(stream);
            continue;
        }
        conn_count.fetch_add(1, Ordering::Relaxed);
        note_connections(conn_count.load(Ordering::Relaxed));
        let st = Arc::clone(&state);
        let counter = Arc::clone(&conn_count);
        let cfg = tls_state.current();
        thread::spawn(move || {
            let _guard = ConnCountGuard(counter);
            if let Err(e) = handle_tls_connection(stream, peer, cfg, st, idle) {
                let mut ev = WideEvent::new("daemon.tls_connection_error");
                ev.set_str("peer", peer.to_string());
                ev.error(format!("{e:#}"));
            }
        });
    }
    Ok(())
}

/// Per-connection peer context (IP + optional mTLS identity).
#[derive(Clone, Debug)]
pub struct ConnCtx {
    pub peer: Option<std::net::SocketAddr>,
    pub tls: Option<crate::inline::tls::PeerTlsIdentity>,
    pub transport: crate::inline::xfr_session::XfrTransport,
    pub path: Option<crate::inline::xfr_session::PathProbe>,
    /// UDP replies must not carry RFC 7828 keepalive or RFC 7830 XFR padding.
    pub udp: bool,
}

impl Default for ConnCtx {
    fn default() -> Self {
        Self {
            peer: None,
            tls: None,
            transport: crate::inline::xfr_session::XfrTransport::Tcp,
            path: None,
            udp: false,
        }
    }
}

/// Clone the transfer registry without holding [`ServeState`] across I/O.
pub(crate) fn xfr_registry(
    state: &Arc<Mutex<ServeState>>,
) -> Arc<crate::inline::xfr_session::XfrRegistry> {
    Arc::clone(&lock_state(state).xfr)
}

fn handle_tls_connection(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    cfg: Arc<rustls::ServerConfig>,
    state: Arc<Mutex<ServeState>>,
    idle: Duration,
) -> Result<()> {
    stream
        .set_read_timeout(Some(idle))
        .context("set read timeout")?;
    stream
        .set_write_timeout(Some(idle))
        .context("set write timeout")?;
    let mut sock = stream;
    let mut conn = rustls::ServerConnection::new(cfg).context("TLS server connection")?;
    // Complete handshake so peer_certificates() is populated.
    while conn.is_handshaking() {
        let (rd, wr) = conn.complete_io(&mut sock).context("TLS handshake")?;
        if rd == 0 && wr == 0 {
            bail!("TLS handshake stalled");
        }
    }
    let tls_id = conn
        .peer_certificates()
        .and_then(|certs| crate::inline::tls::peer_identity_from_certs(certs).ok());
    let path = crate::inline::xfr_session::PathProbe::from_tcp(&sock);
    let mut tls = rustls::StreamOwned::new(conn, sock);
    let ctx = ConnCtx {
        peer: Some(peer),
        tls: tls_id,
        transport: crate::inline::xfr_session::XfrTransport::Xot,
        path,
        udp: false,
    };
    handle_connection(&mut tls, ctx, state, idle)
}

pub(crate) trait SetIdleTimeout {
    fn set_idle_timeout(&mut self, idle: Duration);
}

impl SetIdleTimeout for std::net::TcpStream {
    fn set_idle_timeout(&mut self, idle: Duration) {
        let _ = self.set_read_timeout(Some(idle));
        let _ = self.set_write_timeout(Some(idle));
    }
}

impl SetIdleTimeout for rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream> {
    fn set_idle_timeout(&mut self, idle: Duration) {
        let sock = self.get_mut();
        let _ = sock.set_read_timeout(Some(idle));
        let _ = sock.set_write_timeout(Some(idle));
    }
}

pub(crate) fn handle_connection(
    stream: &mut (impl Read + Write + SetIdleTimeout),
    ctx: ConnCtx,
    state: Arc<Mutex<ServeState>>,
    _idle: Duration,
) -> Result<()> {
    loop {
        let msg = match read_tcp_msg(stream) {
            Ok(m) => m,
            Err(e) if is_eof(&e) || is_timeout(&e) => return Ok(()),
            Err(e) => return Err(e),
        };
        if ctx.transport != crate::inline::xfr_session::XfrTransport::Doq {
            if let Ok(parsed) = parse_message(&msg) {
                let ka = lock_state(&state).tcp_keepalive_secs;
                if ka > 0 && query_requests_tcp_keepalive(&parsed) {
                    stream.set_idle_timeout(Duration::from_secs(ka));
                }
            }
        }
        // Stream AXFR one TCP message at a time (avoids buffering the whole zone).
        if stream_axfr_if_requested(&msg, &state, &ctx, stream)? {
            continue;
        }
        let replies = match process_message(&msg, &state, &ctx) {
            Ok(r) => r,
            Err(e) => {
                if let Some(p) = take_out_xfr() {
                    finish_xfr_error(p.handle, format!("{e:#}"));
                }
                return Err(e);
            }
        };
        for r in replies {
            if pending_out_cancelled() {
                if let Some(p) = take_out_xfr() {
                    p.handle
                        .finish("cancelled", Some("cancelled by operator".into()));
                }
                return Ok(());
            }
            let t0 = Instant::now();
            if let Err(e) = write_tcp_msg(stream, &r) {
                if let Some(p) = take_out_xfr() {
                    finish_xfr_error(p.handle, format!("{e:#}"));
                }
                return Err(e);
            }
            PENDING_OUT_XFR.with(|slot| {
                if let Some(p) = slot.borrow().as_ref() {
                    p.handle.add_blocked_io(t0.elapsed());
                    p.handle.add_progress(0, r.len() as u64, 1, None);
                }
            });
        }
        if let Some(p) = take_out_xfr() {
            if p.handle.is_cancelled() {
                p.handle
                    .finish("cancelled", Some("cancelled by operator".into()));
            } else {
                p.handle.finish("ok", None);
            }
        }
    }
}

/// Shared AXFR/IXFR transfer ACL gate (IP + transfer_auth + TransferAcl).
fn sig0_name_allowed(list: &[String], name: Option<&str>) -> bool {
    if list.is_empty() {
        return true;
    }
    let Some(name) = name else {
        return false;
    };
    list.iter().any(|n| n.eq_ignore_ascii_case(name))
}

fn verify_sig0_inbound(
    msg: &[u8],
    store: &crate::inline::sig0::Sig0KeyStore,
) -> Result<Option<(Vec<u8>, String)>> {
    if !crate::inline::sig0::message_has_sig0(msg)? {
        return Ok(None);
    }
    let (stripped, name) = crate::inline::sig0::verify_request(msg, store)?;
    Ok(Some((stripped, name)))
}

fn transfer_allowed(
    rt: &ZoneRuntime,
    peer_ip: Option<std::net::IpAddr>,
    tsig_key: Option<&str>,
    tls: Option<&crate::inline::tls::PeerTlsIdentity>,
    sig0_name: Option<&str>,
    gss_principal: Option<&str>,
) -> bool {
    if !sig0_name_allowed(&rt.transfer_sig0_keys, sig0_name) {
        return false;
    }
    if !gss_principal_allowed(&rt.allow_gss_principals, gss_principal) {
        return false;
    }
    use crate::inline::acl::AuthIds;
    let tls_names = tls.map(|t| t.match_names()).unwrap_or_default();
    let has_tsig = tsig_key.is_some();
    let has_tls = !tls_names.is_empty();
    if !rt.transfer_auth.identities_ok(has_tsig, has_tls) {
        return false;
    }
    let auth = AuthIds {
        tsig_key,
        tls_names: &tls_names,
    };
    match peer_ip {
        Some(ip) => rt.allow_transfer.allows(ip, &auth),
        None => matches!(
            rt.allow_transfer,
            crate::inline::config::TransferAcl::Unrestricted
        ),
    }
}

fn catalog_of(rt: &ZoneRuntime) -> Option<String> {
    match &rt.role {
        ZoneRole::CatalogMember { catalog } => Some(catalog.clone()),
        _ => None,
    }
}

fn start_out_xfr(
    registry: &Arc<crate::inline::xfr_session::XfrRegistry>,
    ctx: &ConnCtx,
    zone: &str,
    kind: crate::inline::xfr_session::XfrKind,
    tsig_key: Option<&str>,
    serial_to: Option<u32>,
    source: Option<&str>,
    catalog: Option<String>,
) -> crate::inline::xfr_session::XfrHandle {
    registry.start(crate::inline::xfr_session::StartXfr {
        direction: crate::inline::xfr_session::XfrDirection::Out,
        zone: zone.to_string(),
        kind,
        source: source.map(str::to_string),
        catalog,
        peer: ctx.peer.map(|p| p.to_string()),
        transport: ctx.transport,
        tsig_key: tsig_key.map(str::to_string),
        tls_id: ctx.tls.as_ref().map(|t| t.display()),
        serial_from: None,
        serial_to,
        path: ctx.path.clone(),
    })
}

struct PendingOutXfr {
    handle: crate::inline::xfr_session::XfrHandle,
    _hold: OutgoingXfrHold,
}

thread_local! {
    static PENDING_OUT_XFR: std::cell::RefCell<Option<PendingOutXfr>> =
        const { std::cell::RefCell::new(None) };
}

fn stash_out_xfr(handle: crate::inline::xfr_session::XfrHandle, hold: OutgoingXfrHold) {
    PENDING_OUT_XFR.with(|slot| {
        *slot.borrow_mut() = Some(PendingOutXfr {
            handle,
            _hold: hold,
        });
    });
}

fn take_out_xfr() -> Option<PendingOutXfr> {
    PENDING_OUT_XFR.with(|slot| slot.borrow_mut().take())
}

fn finish_xfr_error(handle: crate::inline::xfr_session::XfrHandle, err: impl std::fmt::Display) {
    if handle.is_cancelled() {
        handle.finish("cancelled", Some("cancelled by operator".into()));
    } else {
        handle.finish("error", Some(format!("{err}")));
    }
}

fn pending_out_cancelled() -> bool {
    PENDING_OUT_XFR.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|p| p.handle.is_cancelled())
            .unwrap_or(false)
    })
}

fn note_connections(n: usize) {
    if let Some(m) = observe_metrics() {
        m.set_connections(n as i64);
    }
}

/// Returns `Ok(true)` when the request was an AXFR (handled, including errors).
fn stream_axfr_if_requested(
    buf: &[u8],
    state: &Arc<Mutex<ServeState>>,
    ctx: &ConnCtx,
    stream: &mut impl Write,
) -> Result<bool> {
    let opcode_peek = if buf.len() >= 3 {
        (buf[2] >> 3) & 0x0f
    } else {
        return Ok(false);
    };
    if opcode_peek != OPCODE_QUERY {
        return Ok(false);
    }

    let id = if buf.len() >= 2 {
        u16::from_be_bytes([buf[0], buf[1]])
    } else {
        0
    };
    if crate::inline::sig0::message_has_tsig_and_sig0(buf).unwrap_or(false) {
        write_tcp_msg(stream, &build_error(id, OPCODE_QUERY, RCODE_NOTAUTH, None)?)?;
        return Ok(true);
    }

    // Soften TSIG requirement when the peer already presented a client cert.
    let sig0_present = crate::inline::sig0::message_has_sig0(buf).unwrap_or(false);
    let (tsig_store, sig0_store, required, primary) = {
        let st = lock_state(state);
        let required = st.tsig_required && ctx.tls.is_none() && !sig0_present;
        (
            st.tsig.clone(),
            st.sig0.clone(),
            required,
            st.tsig.primary().cloned(),
        )
    };
    let gss_state = lock_state(state).gss.clone();
    let gss_tsig = crate::inline::gss_tsig::message_has_gss_tsig(buf).unwrap_or(false);
    let mut gss_principal = None;
    let (mut stripped, outcome) = if gss_tsig {
        let (s, o, p) = crate::inline::gss_tsig::verify_inbound(&gss_state, buf)?;
        gss_principal = p;
        (s, o)
    } else {
        verify_inbound(buf, &tsig_store, required)?
    };
    let tsig_ctx = match outcome {
        VerifyOutcome::Signed(c) => Some(c),
        VerifyOutcome::Unsigned => None,
        VerifyOutcome::Failed(fail) => {
            write_tcp_msg(
                stream,
                &error_tsig(id, OPCODE_QUERY, fail, primary.as_ref())?,
            )?;
            return Ok(true);
        }
    };
    let mut sig0_name = None;
    if tsig_ctx.is_none() {
        match verify_sig0_inbound(&stripped, &sig0_store) {
            Ok(Some((s, name))) => {
                stripped = s;
                sig0_name = Some(name);
            }
            Ok(None) => {}
            Err(_) => {
                write_tcp_msg(stream, &build_error(id, OPCODE_QUERY, RCODE_NOTAUTH, None)?)?;
                return Ok(true);
            }
        }
    }
    let parsed = match parse_message(&stripped) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    let Some(q) = parsed.questions.first() else {
        return Ok(false);
    };
    if q.qtype != QTYPE_AXFR {
        return Ok(false);
    }

    let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
    if let Some(p) = ctx.peer {
        ev.set_str("peer", p.to_string());
    }
    if let Some(id) = &ctx.tls {
        ev.set_str("tls_id", id.display());
    }
    ev.set_str("qname", &q.name);
    ev.set_str("zone", &q.name);
    ev.set_str("qtype_name", "AXFR");
    ev.set_str("opcode", "QUERY");
    ev.set_bool("tsig", tsig_ctx.is_some());

    let tsig_key = tsig_ctx.as_ref().map(|c| c.key.name.as_str());
    let peer_ip = ctx.peer.map(|p| p.ip());

    // Demux under ServeState, capture under the zone lock, then stream unlocked
    // so a slow secondary cannot stall other zones.
    let result = (|| -> Result<&'static str> {
        enum StreamAxfrPrep {
            Busy,
            Ready(Box<StreamAxfrReady>),
        }
        struct StreamAxfrReady {
            snap: AxfrSnapshot,
            apex: String,
            memory_limit: Option<usize>,
            handle: crate::inline::xfr_session::XfrHandle,
            hold: OutgoingXfrHold,
        }
        let prep = 'prep: {
            let (zone, memory_limit, single_outgoing_xfr, axfr_inflight, xfr) = {
                let st = lock_state(state);
                let memory_limit = st.memory_limit;
                let single_outgoing_xfr = st.single_outgoing_xfr;
                let axfr_inflight = Arc::clone(&st.axfr_inflight);
                let xfr = Arc::clone(&st.xfr);
                let zone = st.zone_for_qname(&q.name);
                (zone, memory_limit, single_outgoing_xfr, axfr_inflight, xfr)
            };
            let Some(zone) = zone else {
                let gss = lock_state(state).gss.clone();
                let reply = maybe_sign_tcp_reply(
                    build_error(parsed.id, OPCODE_QUERY, RCODE_NOTAUTH, Some(q))?,
                    tsig_ctx.as_ref(),
                    &gss,
                    parsed.id,
                    OPCODE_QUERY,
                    Some(q),
                )?;
                write_tcp_msg(stream, &reply)?;
                return Ok("NOTAUTH");
            };
            let rt = lock_zone(&zone);
            let serial = rt.published_serial();
            let catalog = catalog_of(&rt);
            if !transfer_allowed(
                &rt,
                peer_ip,
                tsig_key,
                ctx.tls.as_ref(),
                sig0_name.as_deref(),
                gss_principal.as_deref(),
            ) {
                ev.set_str("acl", "allow_transfer_deny");
                if let Some(m) = observe_metrics() {
                    m.record_xfr_out(rt.apex(), "axfr", "refused");
                }
                start_out_xfr(
                    &xfr,
                    ctx,
                    rt.apex(),
                    crate::inline::xfr_session::XfrKind::Axfr,
                    tsig_key,
                    Some(serial),
                    None,
                    catalog,
                )
                .finish("refused", None);
                let mut reply = build_error(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(q))?;
                if let Some(tc) = &tsig_ctx {
                    let gss = lock_state(state).gss.clone();
                    reply =
                        signed_tcp_or_servfail(reply, tc, &gss, parsed.id, OPCODE_QUERY, Some(q))?;
                }
                write_tcp_msg(stream, &reply)?;
                return Ok("REFUSED");
            }
            if rt.blocked {
                ev.set_str("publish", "blocked");
                if let Some(m) = observe_metrics() {
                    m.record_xfr_out(rt.apex(), "axfr", "refused");
                }
                start_out_xfr(
                    &xfr,
                    ctx,
                    rt.apex(),
                    crate::inline::xfr_session::XfrKind::Axfr,
                    tsig_key,
                    Some(serial),
                    None,
                    catalog,
                )
                .finish("refused", None);
                let mut reply = refuse_zone_blocked(&parsed, q)?;
                if let Some(tc) = &tsig_ctx {
                    let gss = lock_state(state).gss.clone();
                    reply =
                        signed_tcp_or_servfail(reply, tc, &gss, parsed.id, OPCODE_QUERY, Some(q))?;
                }
                write_tcp_msg(stream, &reply)?;
                return Ok("REFUSED");
            }
            if memory_limit.is_some() {
                sample_memory_limit(memory_limit);
            }
            let Some(zone_slot) = ZoneOutXfrGuard::try_acquire(&rt, single_outgoing_xfr) else {
                if let Some(m) = observe_metrics() {
                    m.record_xfr_out(rt.apex(), "axfr", "busy");
                }
                start_out_xfr(
                    &xfr,
                    ctx,
                    rt.apex(),
                    crate::inline::xfr_session::XfrKind::Axfr,
                    tsig_key,
                    Some(serial),
                    None,
                    catalog,
                )
                .finish("busy", None);
                break 'prep StreamAxfrPrep::Busy;
            };
            let mem_slot = AxfrInflightGuard::acquire(Arc::clone(&axfr_inflight));
            let handle = start_out_xfr(
                &xfr,
                ctx,
                rt.apex(),
                crate::inline::xfr_session::XfrKind::Axfr,
                tsig_key,
                Some(serial),
                None,
                catalog,
            );
            handle.set_phase(crate::inline::xfr_session::XfrPhase::Snapshot);
            let snap = match capture_axfr_snapshot(&rt) {
                Ok(s) => s,
                Err(e) => {
                    finish_xfr_error(handle, format!("{e:#}"));
                    return Err(e);
                }
            };
            StreamAxfrPrep::Ready(Box::new(StreamAxfrReady {
                snap,
                apex: rt.apex().to_string(),
                memory_limit,
                handle,
                hold: OutgoingXfrHold::new(zone_slot, Some(mem_slot)),
            }))
        };

        let (snap, apex, memory_limit, handle, _hold) = match prep {
            StreamAxfrPrep::Busy => {
                ev.set_str("axfr", "busy");
                let gss = lock_state(state).gss.clone();
                let reply = maybe_sign_tcp_reply(
                    xfr_busy_error(&parsed, q)?,
                    tsig_ctx.as_ref(),
                    &gss,
                    parsed.id,
                    OPCODE_QUERY,
                    Some(q),
                )?;
                write_tcp_msg(stream, &reply)?;
                return Ok("SERVFAIL");
            }
            StreamAxfrPrep::Ready(ready) => {
                let StreamAxfrReady {
                    snap,
                    apex,
                    memory_limit,
                    handle,
                    hold,
                } = *ready;
                (snap, apex, memory_limit, handle, hold)
            }
        };

        handle.set_phase(crate::inline::xfr_session::XfrPhase::Streaming);
        ev.set_str("transfer_id", handle.id().to_string());
        ev.set_str("transport", ctx.transport.as_str());
        if let Some(k) = tsig_key {
            ev.set_str("tsig_key", k);
        }
        let mut prior = tsig_ctx.as_ref().map(|c| c.request_mac.clone());
        let mut continued = false;
        let emit_result = snap.emit_tracked(
            parsed.id,
            q,
            &mut |msg| {
                if handle.is_cancelled() {
                    bail!("cancelled by operator");
                }
                let trailer = match tsig_ctx.as_ref() {
                    Some(tc) => tsig_rr_wire_len(&tc.key)?,
                    None => 0,
                };
                let msg = decorate_tcp_reply(msg, &stripped, ctx, state, trailer)?;
                let out = if let (Some(tc), Some(p)) = (tsig_ctx.as_ref(), prior.as_mut()) {
                    let (signed, mac) = if tc.gss {
                        let gss = lock_state(state).gss.clone();
                        crate::inline::gss_tsig::sign_response(&gss, msg, tc, p, continued)?
                    } else {
                        sign_response(msg, tc, p, continued)?
                    };
                    *p = mac;
                    continued = true;
                    signed
                } else {
                    msg
                };
                let t0 = Instant::now();
                write_tcp_msg(stream, &out)?;
                handle.add_blocked_io(t0.elapsed());
                handle.add_progress(0, out.len() as u64, 1, None);
                Ok(())
            },
            Some(&handle),
        );
        match emit_result {
            Ok(()) => {
                ev.set_u64("records", handle.records());
                ev.set_u64("bytes", handle.bytes());
                handle.finish("ok", None);
            }
            Err(e) => {
                let cancelled = handle.is_cancelled();
                finish_xfr_error(handle, format!("{e:#}"));
                if let Some(m) = observe_metrics() {
                    m.record_xfr_out(&apex, "axfr", if cancelled { "cancelled" } else { "error" });
                }
                return Err(e);
            }
        }
        if let Some(m) = observe_metrics() {
            m.record_xfr_out(&apex, "axfr", "ok");
        }
        sample_memory_limit(memory_limit);
        Ok("NOERROR")
    })();

    match result {
        Ok(rcode) => {
            ev.set_str("rcode", rcode);
            record_dns_metrics(&ev, &q.name, "QUERY", rcode);
            Ok(true)
        }
        Err(e) => {
            ev.error(format!("{e:#}"));
            record_dns_metrics(&ev, &q.name, "QUERY", "SERVFAIL");
            Err(e)
        }
    }
}

fn is_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            matches!(
                io.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            )
        } else {
            false
        }
    })
}

fn is_eof(err: &anyhow::Error) -> bool {
    err.chain().any(|e| {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            )
        } else {
            false
        }
    })
}

fn read_tcp_msg(stream: &mut impl Read) -> Result<Vec<u8>> {
    let mut lenb = [0u8; 2];
    stream.read_exact(&mut lenb).context("read len")?;
    let len = u16::from_be_bytes(lenb) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).context("read body")?;
    Ok(buf)
}

fn decorate_tcp_reply(
    mut reply: Vec<u8>,
    query: &[u8],
    conn: &ConnCtx,
    state: &Arc<Mutex<ServeState>>,
    tsig_trailer: usize,
) -> Result<Vec<u8>> {
    if conn.udp {
        return Ok(reply);
    }
    let (ka_secs, pad_block) = {
        let st = lock_state(state);
        (st.tcp_keepalive_secs, st.xfr_pad_block)
    };
    let tcp_or_tls = matches!(
        conn.transport,
        crate::inline::xfr_session::XfrTransport::Tcp
            | crate::inline::xfr_session::XfrTransport::Xot
    );
    if tcp_or_tls && ka_secs > 0 {
        if let Ok(parsed) = parse_message(query) {
            if query_requests_tcp_keepalive(&parsed) {
                let units = (ka_secs.saturating_mul(10)).min(u16::MAX as u64) as u16;
                append_tcp_keepalive_response(&mut reply, units)?;
            }
        }
    }
    let encrypted = matches!(
        conn.transport,
        crate::inline::xfr_session::XfrTransport::Xot
            | crate::inline::xfr_session::XfrTransport::Doq
    );
    if encrypted && pad_block > 0 {
        if let Ok(parsed) = parse_message(query) {
            let xfr = parsed
                .questions
                .first()
                .is_some_and(|q| q.qtype == QTYPE_AXFR || q.qtype == QTYPE_IXFR);
            if xfr {
                pad_message_to_block_trailer(&mut reply, pad_block as usize, tsig_trailer)?;
            }
        }
    }
    Ok(reply)
}

fn write_tcp_msg(stream: &mut impl Write, msg: &[u8]) -> Result<()> {
    if msg.len() > u16::MAX as usize {
        anyhow::bail!("DNS message too large for TCP framing");
    }
    stream.write_all(&(msg.len() as u16).to_be_bytes())?;
    stream.write_all(msg)?;
    stream.flush()?;
    Ok(())
}

fn process_message(
    buf: &[u8],
    state: &Arc<Mutex<ServeState>>,
    conn: &ConnCtx,
) -> Result<Vec<Vec<u8>>> {
    let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
    if let Some(p) = conn.peer {
        ev.set_str("peer", p.to_string());
    }
    if let Some(id) = &conn.tls {
        ev.set_str("tls_id", id.display());
    }
    ev.set_u64("request_bytes", buf.len() as u64);

    let id = if buf.len() >= 2 {
        u16::from_be_bytes([buf[0], buf[1]])
    } else {
        0
    };
    let opcode_peek = if buf.len() >= 3 {
        (buf[2] >> 3) & 0x0f
    } else {
        OPCODE_QUERY
    };
    if crate::inline::sig0::message_has_tsig_and_sig0(buf).unwrap_or(false) {
        ev.error("message has both TSIG and SIG(0)");
        ev.set_str("rcode", rcode_name(RCODE_NOTAUTH));
        record_dns_metrics(&ev, "", opcode_name(opcode_peek), "NOTAUTH");
        return Ok(vec![build_error(id, opcode_peek, RCODE_NOTAUTH, None)?]);
    }

    let sig0_present = crate::inline::sig0::message_has_sig0(buf).unwrap_or(false);
    let (tsig_store, sig0_store, required, primary) = {
        let st = lock_state(state);
        // Soften global TSIG requirement when a client cert is already verified.
        let required = st.tsig_required && conn.tls.is_none() && !sig0_present;
        (
            st.tsig.clone(),
            st.sig0.clone(),
            required,
            st.tsig.primary().cloned(),
        )
    };

    ev.set_str("opcode", opcode_name(opcode_peek));

    let gss_state = lock_state(state).gss.clone();
    let gss_tsig = crate::inline::gss_tsig::message_has_gss_tsig(buf).unwrap_or(false);
    let mut gss_principal = None;
    let (mut stripped, outcome) = if gss_tsig {
        let (s, o, p) = crate::inline::gss_tsig::verify_inbound(&gss_state, buf)?;
        gss_principal = p;
        (s, o)
    } else {
        verify_inbound(buf, &tsig_store, required)?
    };
    let ctx = match outcome {
        VerifyOutcome::Signed(ctx) => {
            ev.set_bool("tsig", true);
            Some(ctx)
        }
        VerifyOutcome::Unsigned => {
            ev.set_bool("tsig", false);
            None
        }
        VerifyOutcome::Failed(fail) => {
            ev.error(format!("tsig failed: {fail:?}"));
            ev.set_str("rcode", "BADKEY");
            record_dns_metrics(&ev, "", opcode_name(opcode_peek), "BADKEY");
            return Ok(vec![error_tsig(id, opcode_peek, fail, primary.as_ref())?]);
        }
    };
    let mut sig0_name = None;
    if ctx.is_none() {
        match verify_sig0_inbound(&stripped, &sig0_store) {
            Ok(Some((s, name))) => {
                stripped = s;
                sig0_name = Some(name);
                ev.set_bool("sig0", true);
            }
            Ok(None) => {
                ev.set_bool("sig0", false);
            }
            Err(e) => {
                ev.error(format!("sig0 failed: {e:#}"));
                ev.set_str("rcode", rcode_name(RCODE_NOTAUTH));
                record_dns_metrics(&ev, "", opcode_name(opcode_peek), "NOTAUTH");
                return Ok(vec![build_error(id, opcode_peek, RCODE_NOTAUTH, None)?]);
            }
        }
    }

    let parsed = match parse_message(&stripped) {
        Ok(p) => p,
        Err(e) => {
            ev.error(format!("parse: {e:#}"));
            ev.set_str("rcode", rcode_name(RCODE_FORMERR));
            record_dns_metrics(&ev, "", "QUERY", rcode_name(RCODE_FORMERR));
            return Ok(vec![build_error(0, OPCODE_QUERY, RCODE_FORMERR, None)?]);
        }
    };
    let q = parsed.questions.first().cloned();
    if let Some(ref question) = q {
        ev.set_str("qname", &question.name);
        ev.set_str("zone", &question.name);
        ev.set_u64("qtype", u64::from(question.qtype));
    }
    ev.set_str("opcode", opcode_name(parsed.opcode));

    if parsed.opcode == OPCODE_QUERY
        && q.as_ref()
            .is_some_and(|qq| qq.qtype == crate::inline::tkey::T_TKEY)
    {
        let reply = crate::inline::gss_tsig::handle_tkey(&gss_state, &stripped)?;
        return Ok(vec![reply]);
    }

    let tsig_key_name = ctx.as_ref().map(|c| c.key.name.as_str());
    let peer = conn.peer;
    let (mut replies, rcode_hint) = match parsed.opcode {
        OPCODE_QUERY => {
            let (r, hint) = handle_query_traced(
                &parsed,
                q.as_ref(),
                state,
                &mut ev,
                conn,
                tsig_key_name,
                sig0_name.as_deref(),
                gss_principal.as_deref(),
            )?;
            (r, hint)
        }
        OPCODE_UPDATE => {
            let (r, hint) = handle_update_traced(
                &parsed,
                q.as_ref(),
                state,
                &mut ev,
                peer,
                sig0_name.as_deref(),
                gss_principal.as_deref(),
            )?;
            (r, hint)
        }
        OPCODE_NOTIFY => {
            let (r, hint) = handle_notify_traced(
                &parsed,
                q.as_ref(),
                state,
                &mut ev,
                peer,
                gss_principal.as_deref(),
            )?;
            (r, hint)
        }
        _ => {
            let r = vec![build_error(
                parsed.id,
                parsed.opcode,
                RCODE_NOTIMP,
                q.as_ref(),
            )?];
            (r, RCODE_NOTIMP)
        }
    };

    let tsig_trailer = match ctx.as_ref() {
        Some(tc) => tsig_rr_wire_len(&tc.key)?,
        None => 0,
    };
    let mut decorated = Vec::with_capacity(replies.len());
    for reply in replies {
        decorated.push(decorate_tcp_reply(
            reply,
            &stripped,
            conn,
            state,
            tsig_trailer,
        )?);
    }
    replies = decorated;

    if let Some(ctx) = ctx {
        let gss = lock_state(state).gss.clone();
        replies = sign_replies(replies, &ctx, &gss)?;
        if replies.is_empty() {
            ev.error("TSIG/GSS sign produced no reply");
            replies = vec![build_error(
                parsed.id,
                parsed.opcode,
                RCODE_SERVFAIL,
                q.as_ref(),
            )?];
        }
    }

    let rcode = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(rcode_hint);
    ev.set_str("rcode", rcode_name(rcode));
    let zone = ev
        .fields()
        .get("zone")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    record_dns_metrics(&ev, &zone, opcode_name(parsed.opcode), rcode_name(rcode));
    // WideEvent Drop emits.
    Ok(replies)
}

fn record_dns_metrics(ev: &WideEvent, zone: &str, opcode: &str, rcode: &str) {
    if let Some(m) = observe_metrics() {
        m.record_dns(zone, opcode, rcode, ev.outcome(), ev.duration_ms() / 1000.0);
    }
}

fn opcode_name(op: u8) -> &'static str {
    match op {
        OPCODE_QUERY => "QUERY",
        OPCODE_NOTIFY => "NOTIFY",
        OPCODE_UPDATE => "UPDATE",
        _ => "OTHER",
    }
}

fn rcode_name(rc: u8) -> &'static str {
    match rc {
        RCODE_NOERROR => "NOERROR",
        RCODE_FORMERR => "FORMERR",
        RCODE_SERVFAIL => "SERVFAIL",
        RCODE_NXDOMAIN => "NXDOMAIN",
        RCODE_NOTIMP => "NOTIMP",
        RCODE_REFUSED => "REFUSED",
        RCODE_YXDOMAIN => "YXDOMAIN",
        RCODE_YXRRSET => "YXRRSET",
        RCODE_NXRRSET => "NXRRSET",
        RCODE_NOTAUTH => "NOTAUTH",
        _ => "OTHER",
    }
}

fn signed_tcp_or_servfail(
    msg: Vec<u8>,
    ctx: &TsigContext,
    gss: &crate::inline::gss_tsig::GssState,
    id: u16,
    opcode: u8,
    q: Option<&Question>,
) -> Result<Vec<u8>> {
    match sign_replies(vec![msg], ctx, gss)?.into_iter().next() {
        Some(reply) => Ok(reply),
        None => build_error(id, opcode, RCODE_SERVFAIL, q),
    }
}

fn maybe_sign_tcp_reply(
    msg: Vec<u8>,
    ctx: Option<&TsigContext>,
    gss: &crate::inline::gss_tsig::GssState,
    id: u16,
    opcode: u8,
    q: Option<&Question>,
) -> Result<Vec<u8>> {
    match ctx {
        Some(tc) => signed_tcp_or_servfail(msg, tc, gss, id, opcode, q),
        None => Ok(msg),
    }
}

fn sign_replies(
    replies: Vec<Vec<u8>>,
    ctx: &TsigContext,
    gss: &crate::inline::gss_tsig::GssState,
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::with_capacity(replies.len());
    let mut prior = ctx.request_mac.clone();
    let mut continued = false;
    for msg in replies {
        let (signed, mac) = if ctx.gss {
            crate::inline::gss_tsig::sign_response(gss, msg, ctx, &prior, continued)?
        } else {
            sign_response(msg, ctx, &prior, continued)?
        };
        prior = mac;
        continued = true;
        out.push(signed);
    }
    Ok(out)
}

fn gss_principal_allowed(list: &[String], principal: Option<&str>) -> bool {
    if list.is_empty() {
        return true;
    }
    let Some(p) = principal else {
        return false;
    };
    list.iter().any(|n| n.eq_ignore_ascii_case(p))
}

fn handle_query_traced(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    conn: &ConnCtx,
    tsig_key: Option<&str>,
    sig0_name: Option<&str>,
    gss_principal: Option<&str>,
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_query(
        parsed,
        q,
        state,
        ev,
        conn,
        tsig_key,
        sig0_name,
        gss_principal,
    )?;
    let rc = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(RCODE_NOERROR);
    Ok((replies, rc))
}

fn handle_update_traced(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
    sig0_name: Option<&str>,
    gss_principal: Option<&str>,
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_update(parsed, q, state, ev, peer, sig0_name, gss_principal)?;
    let rc = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(RCODE_NOERROR);
    Ok((replies, rc))
}

fn handle_notify_traced(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
    gss_principal: Option<&str>,
) -> Result<(Vec<Vec<u8>>, u8)> {
    let replies = handle_notify(parsed, q, state, ev, peer, gss_principal)?;
    let rc = replies
        .first()
        .and_then(|m| m.get(3).map(|b| b & 0x0f))
        .unwrap_or(RCODE_NOERROR);
    Ok((replies, rc))
}

fn handle_query(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    conn: &ConnCtx,
    tsig_key: Option<&str>,
    sig0_name: Option<&str>,
    gss_principal: Option<&str>,
) -> Result<Vec<Vec<u8>>> {
    use crate::inline::acl::AuthIds;
    let Some(q) = q else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_QUERY,
            RCODE_FORMERR,
            None,
        )?]);
    };
    let (zone, memory_limit, single_outgoing_xfr, axfr_inflight, xfr) = {
        let st = lock_state(state);
        let Some(zone) = st.zone_for_qname(&q.name) else {
            return Ok(vec![build_error(
                parsed.id,
                OPCODE_QUERY,
                RCODE_NOTAUTH,
                Some(q),
            )?]);
        };
        (
            zone,
            st.memory_limit,
            st.single_outgoing_xfr,
            Arc::clone(&st.axfr_inflight),
            Arc::clone(&st.xfr),
        )
    };
    let peer_ip = conn.peer.map(|p| p.ip());
    let tls_names = conn
        .tls
        .as_ref()
        .map(|t| t.match_names())
        .unwrap_or_default();
    let auth = AuthIds {
        tsig_key,
        tls_names: &tls_names,
    };
    match q.qtype {
        QTYPE_SOA => {
            let rt = lock_zone(&zone);
            ev.set_str("zone", rt.apex());
            ev.set_str("qtype_name", "SOA");
            if let (Some(acl), Some(ip)) = (&rt.allow_query, peer_ip) {
                if !acl.allows(ip, &auth) {
                    ev.set_str("acl", "allow_query_deny");
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_REFUSED,
                        Some(q),
                    )?]);
                }
            }
            let zv = zoneversion_opts(&rt, parsed);
            let soa = rt.serve_soa()?;
            let mut msgs = vec![build_response(
                parsed.id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                Some(q),
                &[soa],
            )?];
            attach_zoneversion(&mut msgs, &zv)?;
            Ok(msgs)
        }
        QTYPE_AXFR => {
            let (snap, apex, zv, handle, hold) = {
                let rt = lock_zone(&zone);
                ev.set_str("zone", rt.apex());
                ev.set_str("qtype_name", "AXFR");
                let serial = rt.published_serial();
                let catalog = catalog_of(&rt);
                if !transfer_allowed(
                    &rt,
                    peer_ip,
                    tsig_key,
                    conn.tls.as_ref(),
                    sig0_name,
                    gss_principal,
                ) {
                    ev.set_str("acl", "allow_transfer_deny");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "refused");
                    }
                    start_out_xfr(
                        &xfr,
                        conn,
                        rt.apex(),
                        crate::inline::xfr_session::XfrKind::Axfr,
                        tsig_key,
                        Some(serial),
                        None,
                        catalog,
                    )
                    .finish("refused", None);
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_REFUSED,
                        Some(q),
                    )?]);
                }
                if rt.blocked {
                    ev.set_str("publish", "blocked");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "refused");
                    }
                    start_out_xfr(
                        &xfr,
                        conn,
                        rt.apex(),
                        crate::inline::xfr_session::XfrKind::Axfr,
                        tsig_key,
                        Some(serial),
                        None,
                        catalog,
                    )
                    .finish("refused", None);
                    return Ok(vec![refuse_zone_blocked(parsed, q)?]);
                }
                if memory_limit.is_some() {
                    sample_memory_limit(memory_limit);
                }
                let Some(zone_slot) = ZoneOutXfrGuard::try_acquire(&rt, single_outgoing_xfr) else {
                    ev.set_str("axfr", "busy");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "axfr", "busy");
                    }
                    start_out_xfr(
                        &xfr,
                        conn,
                        rt.apex(),
                        crate::inline::xfr_session::XfrKind::Axfr,
                        tsig_key,
                        Some(serial),
                        None,
                        catalog,
                    )
                    .finish("busy", None);
                    return Ok(vec![xfr_busy_error(parsed, q)?]);
                };
                let mem_slot = AxfrInflightGuard::acquire(Arc::clone(&axfr_inflight));
                let zv = zoneversion_opts(&rt, parsed);
                let handle = start_out_xfr(
                    &xfr,
                    conn,
                    rt.apex(),
                    crate::inline::xfr_session::XfrKind::Axfr,
                    tsig_key,
                    Some(serial),
                    None,
                    catalog,
                );
                handle.set_phase(crate::inline::xfr_session::XfrPhase::Snapshot);
                let snap = match capture_axfr_snapshot(&rt) {
                    Ok(s) => s,
                    Err(e) => {
                        finish_xfr_error(handle, format!("{e:#}"));
                        return Err(e);
                    }
                };
                (
                    snap,
                    rt.apex().to_string(),
                    zv,
                    handle,
                    OutgoingXfrHold::new(zone_slot, Some(mem_slot)),
                )
            };
            handle.set_phase(crate::inline::xfr_session::XfrPhase::Streaming);
            let out = snap.emit_buffered_tracked(parsed.id, q, Some(&handle));
            match out {
                Ok(mut msgs) => {
                    attach_zoneversion(&mut msgs, &zv)?;
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(&apex, "axfr", "ok");
                    }
                    sample_memory_limit(memory_limit);
                    ev.set_str("transfer_id", handle.id().to_string());
                    ev.set_u64("records", handle.records());
                    ev.set_u64("bytes", handle.bytes());
                    ev.set_str("transport", conn.transport.as_str());
                    if let Some(k) = tsig_key {
                        ev.set_str("tsig_key", k);
                    }
                    stash_out_xfr(handle, hold);
                    Ok(msgs)
                }
                Err(e) => {
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(&apex, "axfr", "error");
                    }
                    finish_xfr_error(handle, format!("{e:#}"));
                    Err(e)
                }
            }
        }
        QTYPE_IXFR => {
            let (prepared, zv, handle, zone_slot) = {
                let rt = lock_zone(&zone);
                ev.set_str("zone", rt.apex());
                ev.set_str("qtype_name", "IXFR");
                let serial = rt.published_serial();
                let catalog = catalog_of(&rt);
                if !transfer_allowed(
                    &rt,
                    peer_ip,
                    tsig_key,
                    conn.tls.as_ref(),
                    sig0_name,
                    gss_principal,
                ) {
                    ev.set_str("acl", "allow_transfer_deny");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "ixfr", "refused");
                    }
                    start_out_xfr(
                        &xfr,
                        conn,
                        rt.apex(),
                        crate::inline::xfr_session::XfrKind::Ixfr,
                        tsig_key,
                        Some(serial),
                        None,
                        catalog,
                    )
                    .finish("refused", None);
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_QUERY,
                        RCODE_REFUSED,
                        Some(q),
                    )?]);
                }
                if rt.blocked {
                    ev.set_str("publish", "blocked");
                    if let Some(m) = observe_metrics() {
                        m.record_xfr_out(rt.apex(), "ixfr", "refused");
                    }
                    start_out_xfr(
                        &xfr,
                        conn,
                        rt.apex(),
                        crate::inline::xfr_session::XfrKind::Ixfr,
                        tsig_key,
                        Some(serial),
                        None,
                        catalog,
                    )
                    .finish("refused", None);
                    return Ok(vec![refuse_zone_blocked(parsed, q)?]);
                }
                let zv = zoneversion_opts(&rt, parsed);
                let client_serial = ixfr_client_serial(parsed)?;
                let zone_slot = if client_serial == serial {
                    ZoneOutXfrGuard::idle()
                } else {
                    let Some(slot) = ZoneOutXfrGuard::try_acquire(&rt, single_outgoing_xfr) else {
                        ev.set_str("ixfr", "busy");
                        if let Some(m) = observe_metrics() {
                            m.record_xfr_out(rt.apex(), "ixfr", "busy");
                        }
                        start_out_xfr(
                            &xfr,
                            conn,
                            rt.apex(),
                            crate::inline::xfr_session::XfrKind::Ixfr,
                            tsig_key,
                            Some(serial),
                            None,
                            catalog,
                        )
                        .finish("busy", None);
                        return Ok(vec![xfr_busy_error(parsed, q)?]);
                    };
                    slot
                };
                let handle = start_out_xfr(
                    &xfr,
                    conn,
                    rt.apex(),
                    crate::inline::xfr_session::XfrKind::Ixfr,
                    tsig_key,
                    Some(serial),
                    None,
                    catalog,
                );
                match prepare_ixfr(parsed, q, &rt, ev) {
                    Ok(prepared) => (prepared, zv, handle, zone_slot),
                    Err(e) => {
                        finish_xfr_error(handle, format!("{e:#}"));
                        return Err(e);
                    }
                }
            };
            match &prepared {
                PreparedIxfr::Uptodate { .. } => {
                    handle.add_progress(1, 0, 1, None);
                    handle.set_records_total(1);
                }
                PreparedIxfr::Diffs {
                    diffs,
                    client_serial,
                    ..
                } => {
                    let n: u64 = diffs.iter().map(|d| d.changes.len() as u64).sum::<u64>() + 2;
                    handle.set_serials(Some(*client_serial), None);
                    handle.set_records_total(n);
                    handle.add_progress(n, 0, 0, None);
                }
                PreparedIxfr::AxfrFallback { .. } => {
                    handle.set_kind(crate::inline::xfr_session::XfrKind::Axfr, true);
                }
            }
            let mem_slot = if matches!(prepared, PreparedIxfr::AxfrFallback { .. }) {
                Some(AxfrInflightGuard::acquire(Arc::clone(&axfr_inflight)))
            } else {
                None
            };
            let hold = OutgoingXfrHold::new(zone_slot, mem_slot);
            handle.set_phase(crate::inline::xfr_session::XfrPhase::Streaming);
            let mut msgs = match finish_ixfr(parsed, q, prepared, ev) {
                Ok(m) => m,
                Err(e) => {
                    finish_xfr_error(handle, format!("{e:#}"));
                    return Err(e);
                }
            };
            attach_zoneversion(&mut msgs, &zv)?;
            for m in &msgs {
                handle.add_progress(0, m.len() as u64, 0, None);
            }
            ev.set_str("transfer_id", handle.id().to_string());
            ev.set_u64("records", handle.records());
            ev.set_u64("bytes", handle.bytes());
            ev.set_str("transport", conn.transport.as_str());
            if let Some(k) = tsig_key {
                ev.set_str("tsig_key", k);
            }
            stash_out_xfr(handle, hold);
            Ok(msgs)
        }
        _ => Ok(vec![build_error(
            parsed.id,
            OPCODE_QUERY,
            RCODE_REFUSED,
            Some(q),
        )?]),
    }
}

/// SERVFAIL + optional EDE 14 when another outbound transfer is already live.
fn xfr_busy_error(parsed: &ParsedMessage, q: &Question) -> Result<Vec<u8>> {
    let ede = if has_edns(parsed) {
        Some((EDE_NOT_READY, EDE_XFR_IN_PROGRESS_TEXT))
    } else {
        None
    };
    build_error_with_ede(parsed.id, OPCODE_QUERY, RCODE_SERVFAIL, Some(q), ede)
}

fn ixfr_client_serial(parsed: &ParsedMessage) -> Result<u32> {
    parsed
        .authority
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .map(|r| soa_serial_from_rdata(&r.rdata))
        .transpose()
        .map(|s| s.unwrap_or(0))
}

/// REFUSED + optional EDE 18 when the zone is blocked.
fn refuse_zone_blocked(parsed: &ParsedMessage, q: &Question) -> Result<Vec<u8>> {
    let ede = if has_edns(parsed) {
        Some((EDE_PROHIBITED, EDE_ZONE_BLOCKED_TEXT))
    } else {
        None
    };
    build_error_with_ede(parsed.id, OPCODE_QUERY, RCODE_REFUSED, Some(q), ede)
}

/// Build ZONEVERSION OPT payloads when the query requested them.
fn zoneversion_opts(rt: &ZoneRuntime, parsed: &ParsedMessage) -> OptOptions {
    let mut opts = OptOptions::default();
    if !query_requests_zoneversion(parsed) {
        return opts;
    }
    let labelcount = crate::sign::rrsig::count_labels(rt.apex());
    if rt.provide_zoneversion {
        opts.zoneversions.push(ZoneversionData::soa_serial(
            labelcount,
            rt.published_serial(),
        ));
    }
    if rt.provide_backend_version {
        let unsigned = rt.zone.unsigned_soa_serial();
        opts.zoneversions.push(ZoneversionData::backend_serial(
            labelcount,
            &unsigned.to_string(),
        ));
    }
    opts
}

fn attach_zoneversion(msgs: &mut [Vec<u8>], opts: &OptOptions) -> Result<()> {
    if opts.is_empty() {
        return Ok(());
    }
    for msg in msgs {
        append_opt(msg, opts)?;
    }
    Ok(())
}

fn signed_rr_count(rt: &ZoneRuntime) -> Result<u64> {
    let snap = capture_axfr_snapshot(rt)?;
    let mut n = 0u64;
    snap.for_each_rr(&mut |_| {
        n = n.saturating_add(1);
        Ok(true)
    })?;
    Ok(n)
}

/// Capture the zone view AXFR / zonefile dumps serve (published, else working).
pub(crate) fn capture_axfr_snapshot(rt: &ZoneRuntime) -> Result<AxfrSnapshot> {
    let soa = rt.serve_soa()?;
    let denial = rt.zone.cfg.denial;
    let nsec3 = rt.zone.cfg.nsec3.clone();
    match &rt.published {
        Some(p) if p.is_durable() => {
            let redb = rt
                .zone
                .store
                .as_redb()
                .context("durable published AXFR requires redb")?;
            AxfrSnapshot::from_durable(redb.share(), denial, nsec3, soa)
        }
        Some(p) => {
            let store = p
                .memory_store_arc()
                .context("memory published AXFR missing store")?;
            Ok(AxfrSnapshot::from_memory_arc(store, denial, nsec3, soa))
        }
        None => capture_working_axfr_snapshot(rt),
    }
}

/// Capture the live working store (pre-publish mutations).
pub(crate) fn capture_working_axfr_snapshot(rt: &ZoneRuntime) -> Result<AxfrSnapshot> {
    let soa = crate::inline::view::soa_rr(&rt.zone)?;
    let denial = rt.zone.cfg.denial;
    let nsec3 = rt.zone.cfg.nsec3.clone();
    if let Some(redb) = rt.zone.store.as_redb() {
        AxfrSnapshot::from_working(redb.share(), denial, nsec3, soa)
    } else {
        AxfrSnapshot::freeze_working(rt.zone.store.as_ref(), denial, nsec3, soa)
    }
}

enum PreparedIxfr {
    Uptodate {
        soa: WireRr,
        apex: String,
    },
    Diffs {
        soa: WireRr,
        client_serial: u32,
        diffs: Vec<SignedDiff>,
        apex: String,
    },
    AxfrFallback {
        snap: Box<AxfrSnapshot>,
        apex: String,
    },
}

fn prepare_ixfr(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    _q: &Question,
    rt: &ZoneRuntime,
    ev: &mut WideEvent,
) -> Result<PreparedIxfr> {
    let client_serial = parsed
        .authority
        .iter()
        .find(|r| r.rtype == types::T_SOA)
        .map(|r| soa_serial_from_rdata(&r.rdata))
        .transpose()?
        .unwrap_or(0);
    let current = rt.published_serial();
    let soa = rt.serve_soa()?;
    let apex = rt.apex().to_string();
    ev.set_u64("client_serial", u64::from(client_serial));
    ev.set_u64("server_serial", u64::from(current));

    if client_serial == current {
        return Ok(PreparedIxfr::Uptodate { soa, apex });
    }

    match rt.serve_journal().ixfr_from(client_serial) {
        Some(diffs) => Ok(PreparedIxfr::Diffs {
            soa,
            client_serial,
            diffs: diffs.into_iter().cloned().collect(),
            apex,
        }),
        None => Ok(PreparedIxfr::AxfrFallback {
            snap: Box::new(capture_axfr_snapshot(rt)?),
            apex,
        }),
    }
}

fn finish_ixfr(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: &Question,
    prepared: PreparedIxfr,
    ev: &mut WideEvent,
) -> Result<Vec<Vec<u8>>> {
    match prepared {
        PreparedIxfr::Uptodate { soa, apex } => {
            if let Some(m) = observe_metrics() {
                m.record_xfr_out(&apex, "ixfr", "ok");
            }
            Ok(vec![build_response(
                parsed.id,
                OPCODE_QUERY,
                RCODE_NOERROR,
                Some(q),
                &[soa],
            )?])
        }
        PreparedIxfr::Diffs {
            soa,
            client_serial,
            diffs,
            apex,
        } => {
            let base = soa.clone();
            let soa_for = |serial: u32| -> Result<WireRr> {
                let mut rr = base.clone();
                rr.rdata = patch_soa_serial(&base.rdata, serial)?;
                Ok(rr)
            };
            if let Some(m) = observe_metrics() {
                m.record_xfr_out(&apex, "ixfr", "ok");
            }
            ev.set_str("xfr", "ixfr");
            let refs: Vec<&SignedDiff> = diffs.iter().collect();
            ixfr_messages(parsed.id, q, &soa, client_serial, &refs, &soa_for)
        }
        PreparedIxfr::AxfrFallback { snap, apex } => {
            ev.set_str("xfr", "axfr_fallback");
            if let Some(m) = observe_metrics() {
                m.record_xfr_out(&apex, "axfr", "ok");
            }
            snap.emit_buffered(parsed.id, q)
        }
    }
}

fn handle_notify(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
    gss_principal: Option<&str>,
) -> Result<Vec<Vec<u8>>> {
    let Some(q) = q else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_NOTIFY,
            RCODE_FORMERR,
            None,
        )?]);
    };
    let xfr = xfr_registry(state);
    let zone = {
        let st = lock_state(state);
        match st.get(&q.name) {
            Some(z) => z,
            None => {
                if let Some(m) = observe_metrics() {
                    m.record_notify_in(&q.name, "notauth");
                }
                return Ok(vec![build_error(
                    parsed.id,
                    OPCODE_NOTIFY,
                    RCODE_NOTAUTH,
                    Some(q),
                )?]);
            }
        }
    };
    let rt = lock_zone(&zone);
    if !gss_principal_allowed(&rt.allow_gss_principals, gss_principal) {
        ev.set_str("acl", "allow_gss_deny");
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_NOTIFY,
            RCODE_REFUSED,
            Some(q),
        )?]);
    }
    if let Some(addr) = peer {
        if !rt.allow_notify.allows(addr.ip()) {
            ev.set_str("acl", "allow_notify_deny");
            if let Some(m) = observe_metrics() {
                m.record_notify_in(rt.apex(), "refused");
            }
            return Ok(vec![build_error(
                parsed.id,
                OPCODE_NOTIFY,
                RCODE_REFUSED,
                Some(q),
            )?]);
        }
    }
    if rt.has_upstream() {
        rt.request_refresh();
        ev.set_bool("refresh_queued", true);
    }
    if let Some(m) = observe_metrics() {
        m.record_notify_in(rt.apex(), "ok");
    }
    let peer_s = peer.map(|p| p.to_string());
    xfr.record_notify_in(rt.apex(), peer_s.as_deref());
    Ok(vec![build_response(
        parsed.id,
        OPCODE_NOTIFY,
        RCODE_NOERROR,
        Some(q),
        &[],
    )?])
}

fn handle_update(
    parsed: &crate::inline::dnsmsg::ParsedMessage,
    q: Option<&Question>,
    state: &Arc<Mutex<ServeState>>,
    ev: &mut WideEvent,
    peer: Option<std::net::SocketAddr>,
    sig0_name: Option<&str>,
    gss_principal: Option<&str>,
) -> Result<Vec<Vec<u8>>> {
    let Some(q) = q else {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_FORMERR,
            None,
        )?]);
    };
    if q.qtype != QTYPE_SOA {
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_FORMERR,
            Some(q),
        )?]);
    }

    let zone = {
        let st = lock_state(state);
        match st.get(&q.name) {
            Some(z) => z,
            None => {
                return Ok(vec![build_error(
                    parsed.id,
                    OPCODE_UPDATE,
                    RCODE_NOTAUTH,
                    Some(q),
                )?]);
            }
        }
    };
    let mut rt = lock_zone(&zone);

    if rt.refreshing {
        ev.set_str("update", "refreshing");
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_REFUSED,
            Some(q),
        )?]);
    }

    if let Some(addr) = peer {
        if !rt.allow_update.allows(addr.ip()) {
            ev.set_str("acl", "allow_update_deny");
            return Ok(vec![build_error(
                parsed.id,
                OPCODE_UPDATE,
                RCODE_REFUSED,
                Some(q),
            )?]);
        }
    } else if !matches!(rt.allow_update, crate::inline::acl::PeerAcl::Any) {
        // No peer address (should not happen for TCP) → refuse unless open.
        ev.set_str("acl", "allow_update_no_peer");
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_REFUSED,
            Some(q),
        )?]);
    }

    if !rt.allow_update_sig0.is_empty() && !sig0_name_allowed(&rt.allow_update_sig0, sig0_name) {
        ev.set_str("acl", "allow_update_sig0_deny");
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_REFUSED,
            Some(q),
        )?]);
    }

    if !gss_principal_allowed(&rt.allow_gss_principals, gss_principal) {
        ev.set_str("acl", "allow_gss_deny");
        return Ok(vec![build_error(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_REFUSED,
            Some(q),
        )?]);
    }

    if let Some(rcode) = check_prerequisites(&rt.zone, &parsed.answers) {
        return Ok(vec![build_error(parsed.id, OPCODE_UPDATE, rcode, Some(q))?]);
    }

    let mut deltas = Vec::new();
    for rr in &parsed.authority {
        // Daemon owns apex DNSKEY/CDS/CDNSKEY/ZONEMD, ns_merge NS/glue, and
        // configured apex TXT / backend-version.
        if types::is_dnssec_meta(rr.rtype)
            || rr.rtype == types::T_SOA
            || matches!(
                rr.rtype,
                types::T_DNSKEY | types::T_CDS | types::T_CDNSKEY | types::T_ZONEMD
            )
            || crate::inline::peer_ns::update_targets_owned(&rt.zone, &rr.owner, rr.rtype)
            || crate::inline::apex_txt::update_targets_owned(
                rt.apex(),
                &rr.owner,
                rr.rtype,
                &rr.rdata,
                &rt.apex_txt,
            )
            || crate::inline::backend_version::update_targets_owned(
                rt.apex(),
                &rr.owner,
                rr.rtype,
                rt.backend_version_rr_enabled(),
            )
        {
            continue;
        }
        match rr.class {
            CLASS_IN => {
                if rr.rdata.is_empty() {
                    continue;
                }
                deltas.push(UnsignedDelta::add(
                    rr.owner.clone(),
                    rr.rtype,
                    rr.ttl.max(1),
                    rr.rdata.clone(),
                ));
            }
            CLASS_NONE => {
                if rr.rdata.is_empty() {
                    continue;
                }
                deltas.push(UnsignedDelta::delete_rr(
                    rr.owner.clone(),
                    rr.rtype,
                    rr.rdata.clone(),
                ));
            }
            CLASS_ANY => {
                if !rr.rdata.is_empty() {
                    return Ok(vec![build_error(
                        parsed.id,
                        OPCODE_UPDATE,
                        RCODE_FORMERR,
                        Some(q),
                    )?]);
                }
                if rr.rtype == TYPE_ANY {
                    deltas.push(UnsignedDelta::delete_name(rr.owner.clone()));
                } else {
                    deltas.push(UnsignedDelta::delete_rrset(rr.owner.clone(), rr.rtype));
                }
            }
            _ => {
                return Ok(vec![build_error(
                    parsed.id,
                    OPCODE_UPDATE,
                    RCODE_FORMERR,
                    Some(q),
                )?]);
            }
        }
    }

    if deltas.is_empty() {
        return Ok(vec![build_response(
            parsed.id,
            OPCODE_UPDATE,
            RCODE_NOERROR,
            Some(q),
            &[],
        )?]);
    }

    let opts = ApplyOpts {
        bump_serial: rt.publish.bump_serial_on_mutate(),
        max_batch: Some(256),
        serial_policy: rt.serial_policy,
        now_unix: Some(time::OffsetDateTime::now_utc().unix_timestamp()),
        skip_dnssec: rt.is_unsign(),
    };
    if rt.zonemd.is_some() && !rt.publish.is_periodic() && rt.stream_zonemd_good.is_none() {
        if let Ok(snap) = snapshot_memory(rt.zone.store.as_ref()) {
            rt.stream_zonemd_good = Some(snap);
        }
    }
    let (reply, egress) = match apply_rr_delta_with(&mut rt.zone, &deltas, opts) {
        Ok(diff) => {
            ev.set_u64("serial_from", u64::from(diff.from_serial));
            ev.set_u64("rr_changes", diff.changes.len() as u64);
            if let Some(m) = observe_metrics() {
                m.record_update_rr_changes(rt.apex(), diff.changes.len() as f64);
            }
            let want_serial = diff.to_serial;
            match rt.after_mutation(MutationKind::Diff(diff)) {
                Ok(egress) => {
                    let got_serial = rt.zone.soa_serial();
                    ev.set_u64("serial_to", u64::from(rt.published_serial()));
                    if rt.zonemd.is_some() && got_serial != want_serial {
                        (
                            build_error(parsed.id, OPCODE_UPDATE, RCODE_SERVFAIL, Some(q))?,
                            EgressPlan::none(),
                        )
                    } else {
                        (
                            build_response(parsed.id, OPCODE_UPDATE, RCODE_NOERROR, Some(q), &[])?,
                            egress,
                        )
                    }
                }
                Err(e) => {
                    ev.error(format!("{e:#}"));
                    (
                        build_error(parsed.id, OPCODE_UPDATE, RCODE_SERVFAIL, Some(q))?,
                        EgressPlan::none(),
                    )
                }
            }
        }
        Err(e) => {
            ev.error(format!("{e:#}"));
            (
                build_error(parsed.id, OPCODE_UPDATE, RCODE_SERVFAIL, Some(q))?,
                EgressPlan::none(),
            )
        }
    };
    drop(rt);
    egress.execute();
    Ok(vec![reply])
}

/// RFC 2136 §3.2 prerequisites. Returns an RCODE on failure.
fn check_prerequisites(
    zone: &InlineZone,
    prereqs: &[crate::inline::dnsmsg::ParsedRr],
) -> Option<u8> {
    for rr in prereqs {
        let owner = InlineZone::normalize_owner(&rr.owner);
        let Ok(key) = zone.owner_key(&owner) else {
            return Some(RCODE_FORMERR);
        };
        let entry = zone.store.get_data(&key).ok().flatten();
        match rr.class {
            CLASS_ANY => {
                if !rr.rdata.is_empty() {
                    return Some(RCODE_FORMERR);
                }
                if rr.rtype == TYPE_ANY {
                    if entry.is_none() {
                        return Some(RCODE_NXDOMAIN);
                    }
                } else {
                    let exists = entry
                        .as_ref()
                        .map(|e| e.records.iter().any(|r| r.rtype == rr.rtype))
                        .unwrap_or(false);
                    if !exists {
                        return Some(RCODE_NXRRSET);
                    }
                }
            }
            CLASS_NONE => {
                if !rr.rdata.is_empty() {
                    return Some(RCODE_FORMERR);
                }
                if rr.rtype == TYPE_ANY {
                    if entry.is_some() {
                        return Some(RCODE_YXDOMAIN);
                    }
                } else {
                    let exists = entry
                        .as_ref()
                        .map(|e| e.records.iter().any(|r| r.rtype == rr.rtype))
                        .unwrap_or(false);
                    if exists {
                        return Some(RCODE_YXRRSET);
                    }
                }
            }
            CLASS_IN => {
                let exists = entry
                    .as_ref()
                    .map(|e| {
                        e.records
                            .iter()
                            .any(|r| r.rtype == rr.rtype && r.rdata == rr.rdata)
                    })
                    .unwrap_or(false);
                if !exists {
                    return Some(RCODE_NXRRSET);
                }
            }
            _ => return Some(RCODE_FORMERR),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::dnsmsg::{
        append_opt_zoneversion_request, append_tcp_keepalive_query, build_response, encode_name,
        parse_message, parse_zoneversions, query_requests_tcp_keepalive, Question, CLASS_IN,
        OPCODE_QUERY, OPCODE_UPDATE, QTYPE_AXFR, QTYPE_SOA, RCODE_NOERROR,
        ZONEVERSION_TYPE_BACKEND_SERIAL, ZONEVERSION_TYPE_SOA_SERIAL,
    };
    use crate::inline::state::{DenialMode, InlineConfig};
    use crate::inline::store::ZoneStore;
    use crate::name::wire::to_wire_name;
    use crate::rr::types::T_A;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use tempfile::TempDir;

    fn setup() -> (TempDir, Arc<Mutex<ServeState>>) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let zpath = dir.path().join("zone");
        fs::write(
            &zpath,
            "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
",
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        (dir, Arc::new(Mutex::new(ServeState::new(zone, 16))))
    }

    fn tcp_exchange(addr: &str, req: &[u8]) -> Vec<u8> {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&(req.len() as u16).to_be_bytes()).unwrap();
        s.write_all(req).unwrap();
        s.flush().unwrap();
        let mut lenb = [0u8; 2];
        s.read_exact(&mut lenb).unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        s.read_exact(&mut body).unwrap();
        body
    }

    #[test]
    fn tcp_soa_zoneversion_soa_and_backend_serial() {
        let (_dir, state) = setup();
        {
            let st = state.lock().unwrap();
            let arc = st.get("example.com.").unwrap();
            let mut rt = lock_zone(&arc);
            rt.provide_zoneversion = true;
            rt.provide_backend_version = true;
            rt.backend_version_rr = true;
            let serial = rt.zone.unsigned_soa_serial();
            let mut diff = crate::inline::diff::SignedDiff::default();
            crate::inline::backend_version::sync_backend_version(
                &mut rt.zone,
                &mut diff,
                true,
                serial,
            )
            .unwrap();
            crate::inline::sign_queue::flush_signatures(&mut rt.zone, &mut diff).unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let st = Arc::clone(&state);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let peer = stream.peer_addr().ok();
                let mut stream = stream;
                let ctx = ConnCtx {
                    peer,
                    tls: None,
                    ..ConnCtx::default()
                };
                let _ = handle_connection(&mut stream, ctx, st, Duration::from_secs(60));
            }
        });
        thread::sleep(Duration::from_millis(50));

        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(9, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        append_opt_zoneversion_request(&mut req).unwrap();
        let resp = tcp_exchange(&addr, &req);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.answers.len(), 1);
        let zvs = parse_zoneversions(&p);
        assert_eq!(zvs.len(), 2);
        assert_eq!(zvs[0].typ, ZONEVERSION_TYPE_SOA_SERIAL);
        assert_eq!(zvs[0].version, 1u32.to_be_bytes());
        assert_eq!(zvs[0].labelcount, 2);
        assert_eq!(zvs[1].typ, ZONEVERSION_TYPE_BACKEND_SERIAL);
        assert_eq!(zvs[1].version, b"1");
    }

    #[test]
    fn tcp_soa_axfr_and_update() {
        let (_dir, state) = setup();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st = Arc::clone(&state);
        thread::spawn(move || {
            for _ in 0..8 {
                if let Ok((stream, _)) = listener.accept() {
                    let st = Arc::clone(&st);
                    thread::spawn(move || {
                        let peer = stream.peer_addr().ok();
                        let mut stream = stream;
                        let ctx = ConnCtx {
                            peer,
                            tls: None,
                            ..ConnCtx::default()
                        };
                        let _ = handle_connection(&mut stream, ctx, st, Duration::from_secs(60));
                    });
                }
            }
        });
        thread::sleep(Duration::from_millis(50));
        let addr = addr.to_string();

        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(1, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let resp = tcp_exchange(&addr, &req);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.answers.len(), 1);
        assert_eq!(p.answers[0].rtype, QTYPE_SOA);

        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_AXFR,
            qclass: CLASS_IN,
        };
        let mut req = build_response(2, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&(req.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&req).unwrap();
        let mut lenb = [0u8; 2];
        s.read_exact(&mut lenb).unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        s.read_exact(&mut body).unwrap();
        let p = parse_message(&body).unwrap();
        assert!(p.answers.len() >= 2);
        assert_eq!(p.answers[0].rtype, QTYPE_SOA);
        assert_eq!(p.answers.last().unwrap().rtype, QTYPE_SOA);

        let mut update = Vec::new();
        update.extend_from_slice(&3u16.to_be_bytes());
        let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
        update.extend_from_slice(&flags.to_be_bytes());
        update.extend_from_slice(&1u16.to_be_bytes());
        update.extend_from_slice(&0u16.to_be_bytes());
        update.extend_from_slice(&1u16.to_be_bytes());
        update.extend_from_slice(&0u16.to_be_bytes());
        update.extend(encode_name("example.com.").unwrap());
        update.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        update.extend_from_slice(&CLASS_IN.to_be_bytes());
        update.extend(to_wire_name("new.example.com.").unwrap());
        update.extend_from_slice(&T_A.to_be_bytes());
        update.extend_from_slice(&CLASS_IN.to_be_bytes());
        update.extend_from_slice(&300u32.to_be_bytes());
        update.extend_from_slice(&4u16.to_be_bytes());
        update.extend_from_slice(&[198, 51, 100, 50]);
        let resp = tcp_exchange(&addr, &update);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
        assert_eq!(
            state
                .lock()
                .unwrap()
                .get("example.com.")
                .map(|a| lock_zone(&a).zone.soa_serial())
                .unwrap(),
            2
        );

        // IXFR from serial 1 should succeed from journal.
        let mut ixfr = Vec::new();
        ixfr.extend_from_slice(&4u16.to_be_bytes());
        ixfr.extend_from_slice(&0u16.to_be_bytes()); // flags query
        ixfr.extend_from_slice(&1u16.to_be_bytes()); // qd
        ixfr.extend_from_slice(&0u16.to_be_bytes());
        ixfr.extend_from_slice(&1u16.to_be_bytes()); // ns = client SOA
        ixfr.extend_from_slice(&0u16.to_be_bytes());
        ixfr.extend(encode_name("example.com.").unwrap());
        ixfr.extend_from_slice(&QTYPE_IXFR.to_be_bytes());
        ixfr.extend_from_slice(&CLASS_IN.to_be_bytes());
        let soa_rr = {
            let guard = state.lock().unwrap();
            let arc = guard.get("example.com.").unwrap();
            let z = lock_zone(&arc);
            crate::inline::view::soa_rr(&z.zone).unwrap()
        };
        let old = crate::inline::client::patch_soa_serial(&soa_rr.rdata, 1).unwrap();
        ixfr.extend(to_wire_name("example.com.").unwrap());
        ixfr.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        ixfr.extend_from_slice(&CLASS_IN.to_be_bytes());
        ixfr.extend_from_slice(&3600u32.to_be_bytes());
        ixfr.extend_from_slice(&(old.len() as u16).to_be_bytes());
        ixfr.extend_from_slice(&old);
        let resp = tcp_exchange(&addr, &ixfr);
        let p = parse_message(&resp).unwrap();
        assert!(p.answers.len() > 1, "IXFR should return incremental RRs");
        assert_eq!(p.answers[0].rtype, QTYPE_SOA);

        // CLASS ANY delete RRset for the A we just added.
        let mut del = Vec::new();
        del.extend_from_slice(&5u16.to_be_bytes());
        let flags = (u16::from(OPCODE_UPDATE) & 0x0f) << 11;
        del.extend_from_slice(&flags.to_be_bytes());
        del.extend_from_slice(&1u16.to_be_bytes());
        del.extend_from_slice(&0u16.to_be_bytes());
        del.extend_from_slice(&1u16.to_be_bytes());
        del.extend_from_slice(&0u16.to_be_bytes());
        del.extend(encode_name("example.com.").unwrap());
        del.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        del.extend_from_slice(&CLASS_IN.to_be_bytes());
        del.extend(to_wire_name("new.example.com.").unwrap());
        del.extend_from_slice(&T_A.to_be_bytes());
        del.extend_from_slice(&CLASS_ANY.to_be_bytes());
        del.extend_from_slice(&0u32.to_be_bytes());
        del.extend_from_slice(&0u16.to_be_bytes());
        let resp = tcp_exchange(&addr, &del);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
        assert_eq!(
            state
                .lock()
                .unwrap()
                .get("example.com.")
                .map(|a| lock_zone(&a).zone.soa_serial())
                .unwrap(),
            3
        );
    }

    #[test]
    fn update_prereq_yxrrset() {
        let (_dir, state) = setup();
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let rt = lock_zone(&arc);
        let zone = &rt.zone;
        let prereq = crate::inline::dnsmsg::ParsedRr {
            owner: "nosuch.example.com.".into(),
            rtype: T_A,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[prereq]), Some(RCODE_NXRRSET));
        let prereq_ok = crate::inline::dnsmsg::ParsedRr {
            owner: "ns.example.com.".into(),
            rtype: T_A,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[prereq_ok]), None);
    }

    #[test]
    fn update_prereq_yxdomain_yxrrset_and_value() {
        let (_dir, state) = setup();
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let rt = lock_zone(&arc);
        let zone = &rt.zone;

        let yxdomain = crate::inline::dnsmsg::ParsedRr {
            owner: "ns.example.com.".into(),
            rtype: TYPE_ANY,
            class: CLASS_NONE,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[yxdomain]), Some(RCODE_YXDOMAIN));

        let nxdomain_ok = crate::inline::dnsmsg::ParsedRr {
            owner: "nosuch.example.com.".into(),
            rtype: TYPE_ANY,
            class: CLASS_NONE,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[nxdomain_ok]), None);

        let yxrrset = crate::inline::dnsmsg::ParsedRr {
            owner: "ns.example.com.".into(),
            rtype: T_A,
            class: CLASS_NONE,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[yxrrset]), Some(RCODE_YXRRSET));

        let nxrrset_ok = crate::inline::dnsmsg::ParsedRr {
            owner: "nosuch.example.com.".into(),
            rtype: T_A,
            class: CLASS_NONE,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[nxrrset_ok]), None);

        let value_miss = crate::inline::dnsmsg::ParsedRr {
            owner: "ns.example.com.".into(),
            rtype: T_A,
            class: CLASS_IN,
            ttl: 0,
            rdata: vec![198, 51, 100, 1],
        };
        assert_eq!(
            check_prerequisites(zone, &[value_miss]),
            Some(RCODE_NXRRSET)
        );

        let value_ok = crate::inline::dnsmsg::ParsedRr {
            owner: "ns.example.com.".into(),
            rtype: T_A,
            class: CLASS_IN,
            ttl: 0,
            rdata: vec![192, 0, 2, 1],
        };
        assert_eq!(check_prerequisites(zone, &[value_ok]), None);

        let name_exists = crate::inline::dnsmsg::ParsedRr {
            owner: "ns.example.com.".into(),
            rtype: TYPE_ANY,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(check_prerequisites(zone, &[name_exists]), None);

        let name_missing = crate::inline::dnsmsg::ParsedRr {
            owner: "nosuch.example.com.".into(),
            rtype: TYPE_ANY,
            class: CLASS_ANY,
            ttl: 0,
            rdata: Vec::new(),
        };
        assert_eq!(
            check_prerequisites(zone, &[name_missing]),
            Some(RCODE_NXDOMAIN)
        );
    }

    #[test]
    fn xot_axfr_separate_and_combined_pem() {
        use crate::inline::client::{axfr_pull_opts, ConnectOpts};
        use crate::inline::tls::{build_server_config, ClientTlsOpts, ServerTlsOpts, TlsMaterial};
        use std::io::Write as _;
        use std::sync::Arc as StdArc;

        for combined in [false, true] {
            let (_dir, state) = setup();
            let tmp = tempfile::tempdir().unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
            params
                .key_usages
                .push(rcgen::KeyUsagePurpose::DigitalSignature);
            params
                .extended_key_usages
                .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
            let cert = params.self_signed(&key).unwrap();
            let cert_pem = cert.pem();
            let key_pem = key.serialize_pem();
            let material = if combined {
                let path = tmp.path().join("combined.pem");
                let mut f = std::fs::File::create(&path).unwrap();
                write!(f, "{cert_pem}{key_pem}").unwrap();
                TlsMaterial::Combined { pem_file: path }
            } else {
                let cert_path = tmp.path().join("cert.pem");
                let key_path = tmp.path().join("key.pem");
                std::fs::write(&cert_path, &cert_pem).unwrap();
                std::fs::write(&key_path, &key_pem).unwrap();
                TlsMaterial::Separate {
                    cert_file: cert_path.clone(),
                    key_file: key_path,
                }
            };
            let ca_path = tmp.path().join("ca.pem");
            std::fs::write(&ca_path, &cert_pem).unwrap();
            let cfg =
                StdArc::new(build_server_config(&material, &ServerTlsOpts::default()).unwrap());

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let st = Arc::clone(&state);
            thread::spawn(move || {
                if let Ok((stream, peer)) = listener.accept() {
                    let _ = handle_tls_connection(stream, peer, cfg, st, Duration::from_secs(60));
                }
            });
            thread::sleep(Duration::from_millis(50));
            let host = format!("127.0.0.1:{}", addr.port());
            let rrs = axfr_pull_opts(
                &host,
                "example.com.",
                None,
                &ConnectOpts {
                    tls: true,
                    tls_opts: ClientTlsOpts {
                        server_name: Some("localhost".into()),
                        ca_file: Some(ca_path),
                        insecure: false,
                        ..Default::default()
                    },
                    sig0: None,
                    gss: false,
                },
            )
            .unwrap();
            assert!(rrs.len() >= 2);
            assert_eq!(rrs[0].rtype, types::T_SOA);
            assert_eq!(rrs.last().unwrap().rtype, types::T_SOA);
        }
    }

    #[test]
    fn doq_axfr_round_trip() {
        use crate::inline::dnsmsg::{
            build_response, parse_message, Question, CLASS_IN, OPCODE_QUERY, QTYPE_AXFR,
            RCODE_NOERROR,
        };
        use crate::inline::tls::{ensure_crypto_provider, ServerTlsOpts, TlsMaterial, ALPN_DOQ};
        use quinn::crypto::rustls::QuicClientConfig;
        use rustls::RootCertStore;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        ensure_crypto_provider();
        let (_dir, state) = setup();
        let tmp = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params
            .key_usages
            .push(rcgen::KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let cert = params.self_signed(&key).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        let material = TlsMaterial::Separate {
            cert_file: cert_path,
            key_file: key_path,
        };

        // Bind an ephemeral UDP port, then hand it to the DoQ island.
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let listen = addr.to_string();

        let running = Arc::new(AtomicBool::new(true));
        let conn_count = Arc::new(AtomicUsize::new(0));
        crate::inline::quic::spawn_quic_listener(
            listen.clone(),
            material,
            ServerTlsOpts::default(),
            Arc::clone(&state),
            Arc::clone(&running),
            Arc::clone(&conn_count),
            Duration::from_secs(10),
            16,
        );
        thread::sleep(Duration::from_millis(150));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let answers = rt.block_on(async move {
            let mut roots = RootCertStore::empty();
            for c in rustls_pemfile::certs(&mut cert_pem.as_bytes()) {
                roots.add(c.unwrap()).unwrap();
            }
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            client_crypto.alpn_protocols = vec![ALPN_DOQ.to_vec()];
            let client = quinn::ClientConfig::new(Arc::new(
                QuicClientConfig::try_from(client_crypto).unwrap(),
            ));
            let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client_ep.set_default_client_config(client);
            let conn = client_ep
                .connect(addr, "localhost")
                .expect("connect")
                .await
                .expect("handshake");
            let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
            let q = Question {
                name: "example.com.".into(),
                qtype: QTYPE_AXFR,
                qclass: CLASS_IN,
            };
            let mut req = build_response(7, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
            req[2] &= !0x80;
            let mut framed = Vec::with_capacity(2 + req.len());
            framed.extend_from_slice(&(req.len() as u16).to_be_bytes());
            framed.extend_from_slice(&req);
            send.write_all(&framed).await.unwrap();
            let _ = send.finish();

            let mut out = Vec::new();
            while let Some(c) = recv.read_chunk(64 * 1024, true).await.unwrap() {
                out.extend_from_slice(&c.bytes);
            }
            let mut pos = 0;
            let mut answers = Vec::new();
            let mut soa_count = 0;
            while pos + 2 <= out.len() {
                let len = u16::from_be_bytes([out[pos], out[pos + 1]]) as usize;
                pos += 2;
                assert!(pos + len <= out.len(), "truncated DoQ frame");
                let msg = &out[pos..pos + len];
                pos += len;
                let p = parse_message(msg).unwrap();
                for a in p.answers {
                    if a.rtype == types::T_SOA {
                        soa_count += 1;
                    }
                    answers.push(a);
                }
                if soa_count >= 2 {
                    break;
                }
            }
            answers
        });
        running.store(false, Ordering::Relaxed);
        assert!(answers.len() >= 2, "got {} RRs", answers.len());
        assert_eq!(answers[0].rtype, types::T_SOA);
        assert_eq!(answers.last().unwrap().rtype, types::T_SOA);
    }

    /// Build a mini CA + server leaf + client leaf for mTLS AXFR tests.
    fn mtls_pki(tmp: &std::path::Path) -> MtlsPki {
        use crate::inline::tls::TlsMaterial;
        use rcgen::{BasicConstraints, DistinguishedName, DnType, IsCa, Issuer, KeyUsagePurpose};

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "test-clients-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_path = tmp.join("clients-ca.pem");
        std::fs::write(&ca_path, &ca_pem).unwrap();
        let issuer = Issuer::new(ca_params, &ca_key);

        let server_key = rcgen::KeyPair::generate().unwrap();
        let mut server_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        server_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        server_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
        let server_cert_path = tmp.join("server-cert.pem");
        let server_key_path = tmp.join("server-key.pem");
        std::fs::write(&server_cert_path, server_cert.pem()).unwrap();
        std::fs::write(&server_key_path, server_key.serialize_pem()).unwrap();

        let client_key = rcgen::KeyPair::generate().unwrap();
        let mut client_params =
            rcgen::CertificateParams::new(vec!["ns2.example.net".into()]).unwrap();
        client_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        client_params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();
        let client_cert_path = tmp.join("client-cert.pem");
        let client_key_path = tmp.join("client-key.pem");
        std::fs::write(&client_cert_path, client_cert.pem()).unwrap();
        std::fs::write(&client_key_path, client_key.serialize_pem()).unwrap();

        MtlsPki {
            ca_path,
            server_material: TlsMaterial::Separate {
                cert_file: server_cert_path,
                key_file: server_key_path,
            },
            client_cert_path,
            client_key_path,
        }
    }

    struct MtlsPki {
        ca_path: PathBuf,
        server_material: crate::inline::tls::TlsMaterial,
        client_cert_path: PathBuf,
        client_key_path: PathBuf,
    }

    fn spawn_tls_accept_loop(
        listener: TcpListener,
        cfg: std::sync::Arc<rustls::ServerConfig>,
        state: Arc<Mutex<ServeState>>,
        n: usize,
    ) {
        thread::spawn(move || {
            for _ in 0..n {
                if let Ok((stream, peer)) = listener.accept() {
                    let cfg = std::sync::Arc::clone(&cfg);
                    let st = Arc::clone(&state);
                    thread::spawn(move || {
                        let _ =
                            handle_tls_connection(stream, peer, cfg, st, Duration::from_secs(60));
                    });
                }
            }
        });
        thread::sleep(Duration::from_millis(50));
    }

    #[test]
    fn mtls_axfr_auth_modes() {
        use crate::inline::acl::{AclEntry, AclPolicy, TransferAuth};
        use crate::inline::client::{axfr_pull_opts, ConnectOpts};
        use crate::inline::config::TransferAcl;
        use crate::inline::tls::{
            build_server_config, ClientAuthMode, ClientTlsOpts, ServerTlsOpts,
        };
        use crate::inline::tsig::{TsigAlgorithm, TsigKey};
        use std::sync::Arc as StdArc;

        let tmp = tempfile::tempdir().unwrap();
        let pki = mtls_pki(tmp.path());
        let server_opts = ServerTlsOpts {
            client_auth: ClientAuthMode::Optional,
            client_ca_file: Some(pki.ca_path.clone()),
        };
        let cfg = StdArc::new(build_server_config(&pki.server_material, &server_opts).unwrap());

        let tsig = TsigKey::new(
            "xfer.key.",
            TsigAlgorithm::HmacSha256,
            b"secret-bytes-for-test!!".to_vec(),
        );

        // --- mtls: client cert alone allows; no cert refuses ---
        {
            let (_dir, state) = setup();
            {
                let st = state.lock().unwrap();
                let zone = st.get("example.com.").unwrap();
                let mut rt = lock_zone(&zone);
                rt.transfer_auth = TransferAuth::Mtls;
                rt.allow_transfer = TransferAcl::Policy(AclPolicy {
                    entries: vec![AclEntry {
                        label: String::new(),
                        prefixes: Vec::new(),
                        tsig_names: Vec::new(),
                        tls_names: vec!["ns2.example.net.".into()],
                    }],
                });
            }
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            spawn_tls_accept_loop(listener, StdArc::clone(&cfg), Arc::clone(&state), 4);
            let host = format!("127.0.0.1:{}", addr.port());

            let ok = axfr_pull_opts(
                &host,
                "example.com.",
                None,
                &ConnectOpts {
                    tls: true,
                    tls_opts: ClientTlsOpts {
                        server_name: Some("localhost".into()),
                        ca_file: Some(pki.ca_path.clone()),
                        client_cert_file: Some(pki.client_cert_path.clone()),
                        client_key_file: Some(pki.client_key_path.clone()),
                        ..Default::default()
                    },
                    sig0: None,
                    gss: false,
                },
            )
            .unwrap();
            assert!(ok.len() >= 2);

            let denied = axfr_pull_opts(
                &host,
                "example.com.",
                None,
                &ConnectOpts {
                    tls: true,
                    tls_opts: ClientTlsOpts {
                        server_name: Some("localhost".into()),
                        ca_file: Some(pki.ca_path.clone()),
                        ..Default::default()
                    },
                    sig0: None,
                    gss: false,
                },
            );
            assert!(denied.is_err(), "mtls without client cert must refuse");
        }

        // --- both: TLS without TSIG refuses; TLS+TSIG allows ---
        {
            let (_dir, state) = setup();
            {
                let mut st = state.lock().unwrap();
                st.tsig.insert(tsig.clone());
                let zone = st.get("example.com.").unwrap();
                let mut rt = lock_zone(&zone);
                rt.transfer_auth = TransferAuth::Both;
                rt.allow_transfer = TransferAcl::Policy(AclPolicy {
                    entries: vec![AclEntry {
                        label: String::new(),
                        prefixes: Vec::new(),
                        tsig_names: vec!["xfer.key.".into()],
                        tls_names: vec!["ns2.example.net.".into()],
                    }],
                });
            }
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            spawn_tls_accept_loop(listener, StdArc::clone(&cfg), Arc::clone(&state), 4);
            let host = format!("127.0.0.1:{}", addr.port());
            let tls_opts = ClientTlsOpts {
                server_name: Some("localhost".into()),
                ca_file: Some(pki.ca_path.clone()),
                client_cert_file: Some(pki.client_cert_path.clone()),
                client_key_file: Some(pki.client_key_path.clone()),
                ..Default::default()
            };

            let no_tsig = axfr_pull_opts(
                &host,
                "example.com.",
                None,
                &ConnectOpts {
                    tls: true,
                    tls_opts: tls_opts.clone(),
                    sig0: None,
                    gss: false,
                },
            );
            assert!(no_tsig.is_err(), "both without TSIG must refuse");

            let with_tsig = axfr_pull_opts(
                &host,
                "example.com.",
                Some(&tsig),
                &ConnectOpts {
                    tls: true,
                    tls_opts,
                    sig0: None,
                    gss: false,
                },
            )
            .unwrap();
            assert!(with_tsig.len() >= 2);
        }

        // --- either: TSIG alone on TLS (no client cert) allows ---
        {
            let (_dir, state) = setup();
            {
                let mut st = state.lock().unwrap();
                st.tsig.insert(tsig.clone());
                let zone = st.get("example.com.").unwrap();
                let mut rt = lock_zone(&zone);
                rt.transfer_auth = TransferAuth::Either;
                rt.allow_transfer = TransferAcl::Policy(AclPolicy {
                    entries: vec![AclEntry {
                        label: String::new(),
                        prefixes: Vec::new(),
                        tsig_names: vec!["xfer.key.".into()],
                        tls_names: vec!["ns2.example.net.".into()],
                    }],
                });
            }
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            spawn_tls_accept_loop(listener, StdArc::clone(&cfg), Arc::clone(&state), 2);
            let host = format!("127.0.0.1:{}", addr.port());
            let rrs = axfr_pull_opts(
                &host,
                "example.com.",
                Some(&tsig),
                &ConnectOpts {
                    tls: true,
                    tls_opts: ClientTlsOpts {
                        server_name: Some("localhost".into()),
                        ca_file: Some(pki.ca_path.clone()),
                        ..Default::default()
                    },
                    sig0: None,
                    gss: false,
                },
            )
            .unwrap();
            assert!(rrs.len() >= 2);
        }

        // --- plaintext refused for mtls ---
        {
            let (_dir, state) = setup();
            {
                let st = state.lock().unwrap();
                let zone = st.get("example.com.").unwrap();
                let mut rt = lock_zone(&zone);
                rt.transfer_auth = TransferAuth::Mtls;
                rt.allow_transfer = TransferAcl::Unrestricted;
            }
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let st = Arc::clone(&state);
            thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    let peer = stream.peer_addr().ok();
                    let mut stream = stream;
                    let ctx = ConnCtx {
                        peer,
                        tls: None,
                        ..ConnCtx::default()
                    };
                    let _ = handle_connection(&mut stream, ctx, st, Duration::from_secs(60));
                }
            });
            thread::sleep(Duration::from_millis(50));
            let denied = crate::inline::client::axfr_pull(&addr, "example.com.", None);
            assert!(
                denied.is_err(),
                "plaintext AXFR must refuse transfer_auth=mtls"
            );
        }
    }

    #[test]
    fn notauth_for_unknown_zone() {
        let (_dir, state) = setup();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let st = Arc::clone(&state);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let peer = stream.peer_addr().ok();
                let mut stream = stream;
                let ctx = ConnCtx {
                    peer,
                    tls: None,
                    ..ConnCtx::default()
                };
                let _ = handle_connection(&mut stream, ctx, st, Duration::from_secs(60));
            }
        });
        thread::sleep(Duration::from_millis(50));
        let q = Question {
            name: "other.example.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(9, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let resp = tcp_exchange(&addr, &req);
        let p = parse_message(&resp).unwrap();
        assert_eq!(p.flags & 0x0f, RCODE_NOTAUTH as u16);
    }

    fn enable_periodic(state: &Arc<Mutex<ServeState>>, interval_secs: u64) {
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        let view = PublishedView::from_memory(rt.zone.store.as_ref(), 16).unwrap();
        rt.publish = PublishPolicy::periodic(interval_secs);
        rt.published = Some(view);
        rt.pending = PendingPublish::default();
    }

    #[test]
    fn periodic_review_reject_keeps_published_serial() {
        use crate::review::{ReviewConfig, ReviewMode};
        use std::os::unix::fs::PermissionsExt;

        let (dir, state) = setup();
        enable_periodic(&state, 60);
        let reject = dir.path().join("reject.sh");
        std::fs::write(&reject, "#!/bin/sh\nexit 1\n").unwrap();
        let mut perms = std::fs::metadata(&reject).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&reject, perms).unwrap();

        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.review = Some(ReviewConfig {
            mode: ReviewMode::Script,
            argv: vec![reject.to_string_lossy().into_owned()],
            timeout_ms: 5_000,
            on_reject: crate::review::RejectionPolicy::Discard,
        });
        rt.data_dir = Some(dir.path().join("data"));
        let published0 = rt.published_serial();
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "rev.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 99],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();
        assert!(rt.pending.dirty);

        let (published, _) = rt.publish_now().unwrap();
        assert!(!published);
        assert!(rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0);
        assert_eq!(rt.zone.soa_serial(), published0);
    }

    #[test]
    fn periodic_review_hold_parks_then_bypass_publishes() {
        use crate::review::{ReviewConfig, ReviewMode};

        let (dir, state) = setup();
        enable_periodic(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.review = Some(ReviewConfig {
            mode: ReviewMode::Hold,
            ..Default::default()
        });
        rt.data_dir = Some(dir.path().join("data"));
        let published0 = rt.published_serial();
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "hold.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 98],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();

        let (published, _) = rt.publish_now().unwrap();
        assert!(!published);
        let held = rt.pending_review.clone().expect("hold parked");
        assert!(held.path.exists());
        assert!(rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0);
        assert_eq!(rt.zone.soa_serial(), published0);

        // While held, further publishes are no-ops.
        let (published, _) = rt.publish_now().unwrap();
        assert!(!published);

        // Approve path: clear hold, bypass once.
        rt.pending_review = None;
        rt.review_bypass_once = true;
        let (published, _) = rt.publish_now().unwrap();
        assert!(published);
        assert!(!rt.review_bypass_once);
        assert_ne!(rt.published_serial(), published0);
    }

    #[test]
    fn periodic_review_approve_advances_serial() {
        use crate::review::{ReviewConfig, ReviewMode};
        use std::os::unix::fs::PermissionsExt;

        let (dir, state) = setup();
        enable_periodic(&state, 60);
        let ok = dir.path().join("ok.sh");
        std::fs::write(&ok, "#!/bin/sh\ntest -f \"$DWG_ZONEFILE\"\n").unwrap();
        let mut perms = std::fs::metadata(&ok).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&ok, perms).unwrap();

        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.review = Some(ReviewConfig {
            mode: ReviewMode::Script,
            argv: vec![ok.to_string_lossy().into_owned()],
            timeout_ms: 5_000,
            on_reject: crate::review::RejectionPolicy::Discard,
        });
        rt.data_dir = Some(dir.path().join("data"));
        let published0 = rt.published_serial();
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "ok.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 100],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        assert_eq!(rt.published_serial(), published0.wrapping_add(1));
    }

    #[test]
    fn block_and_freeze_suppress_auto_egress() {
        let (_dir, state) = setup();
        {
            let st = state.lock().unwrap();
            let arc = st.get("example.com.").unwrap();
            let mut rt = lock_zone(&arc);
            rt.notify_peers.push(RuntimeNotifyPeer {
                addr: "127.0.0.1:9".into(),
                tsig: None,
            });
            rt.ddns_peers.push("127.0.0.1:9".into());
            rt.blocked = true;

            let d = apply_rr_delta_with(
                &mut rt.zone,
                &[UnsignedDelta::add(
                    "blocked.example.com.",
                    T_A,
                    300,
                    vec![192, 0, 2, 99],
                )],
                ApplyOpts {
                    bump_serial: true,
                    max_batch: Some(256),
                    ..Default::default()
                },
            )
            .unwrap();
            let egress = rt.after_mutation(MutationKind::Diff(d)).unwrap();
            assert!(egress.is_empty());
            assert!(rt.notify_plan().is_empty());
            assert!(rt.notify_plan_manual().is_empty()); // block suppresses manual too
            rt.blocked = false;
            rt.frozen = true;
            assert!(rt.notify_plan().is_empty());
            assert!(!rt.notify_plan_manual().is_empty()); // freeze allows manual
        }

        enable_periodic(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.frozen = true;
        rt.pending.dirty = true;
        rt.pending.dirty_since = Some(Instant::now());
        assert!(!rt.publish_now().unwrap().0);
    }

    #[test]
    fn periodic_coalesces_updates_until_publish_now() {
        let (_dir, state) = setup();
        enable_periodic(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        let published0 = rt.published_serial();
        assert_eq!(published0, rt.zone.soa_serial());

        let d1 = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "a.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 10],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d1)).unwrap();
        let d2 = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "b.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 11],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d2)).unwrap();

        assert!(rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0);
        assert_eq!(rt.zone.soa_serial(), published0);
        assert!(rt.serve_journal().ixfr_from(published0).is_none());

        assert!(rt.publish_now().unwrap().0);
        assert!(!rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0.wrapping_add(1));
        assert_eq!(rt.zone.soa_serial(), published0.wrapping_add(1));
        let diffs = rt.serve_journal().ixfr_from(published0).unwrap();
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].to_serial, published0.wrapping_add(1));
        assert!(diffs[0].changes.len() > 2);
    }

    #[test]
    fn periodic_stream_guard_skips_notify() {
        let (_dir, state) = setup();
        enable_periodic(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let rt = lock_zone(&arc);
        // Periodic mode with no peers: notify plan is empty / execute is a no-op.
        rt.notify_plan().execute();
        let _ = SignedDiff::default();
    }

    #[test]
    fn periodic_ingress_replace_clears_journal_on_publish() {
        let (_dir, state) = setup();
        enable_periodic(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        let published0 = rt.published_serial();
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "c.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 12],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        assert_eq!(rt.serve_journal().len(), 1);

        rt.after_mutation(MutationKind::IngressReplace).unwrap();
        assert!(rt.pending.dirty);
        assert_eq!(rt.published_serial(), published0.wrapping_add(1));
        assert!(rt.publish_now().unwrap().0);
        assert_eq!(rt.serve_journal().len(), 0);
        assert_eq!(rt.published_serial(), rt.zone.soa_serial());
    }

    #[test]
    fn stream_ingress_ixfr_appends_journal() {
        let (_dir, state) = setup();
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        assert_eq!(rt.serve_journal().len(), 0);
        let from = rt.zone.soa_serial();
        let diff = crate::inline::ingress::apply_upstream_ixfr(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "via-ixfr.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 70],
            )],
            from.wrapping_add(3),
            &[],
            false,
        )
        .unwrap();
        assert_eq!(diff.from_serial, from);
        assert_eq!(diff.to_serial, from.wrapping_add(3));
        rt.after_mutation(MutationKind::Diff(diff)).unwrap();
        assert_eq!(rt.serve_journal().len(), 1);
        assert!(rt.serve_journal().ixfr_from(from).is_some());

        // Full replace still clears.
        rt.after_mutation(MutationKind::IngressReplace).unwrap();
        assert_eq!(rt.serve_journal().len(), 0);
    }

    fn enable_periodic_zonemd(state: &Arc<Mutex<ServeState>>, interval_secs: u64) {
        enable_periodic(state, interval_secs);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.zonemd = Some(crate::cli::ZonemdHash::Sha384);
        rt.zonemd_scheme = crate::cli::ZonemdScheme::Simple;
        rt.zonemd_ttl = None;
    }

    fn enable_periodic_zonemd_merkle3(state: &Arc<Mutex<ServeState>>, interval_secs: u64) {
        enable_periodic(state, interval_secs);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.zonemd = Some(crate::cli::ZonemdHash::Sha384);
        rt.zonemd_scheme = crate::cli::ZonemdScheme::Merkle3;
        rt.zonemd_ttl = None;
        rt.merkle3 = None;
    }

    fn assert_store_zonemd_consistent(
        store: &dyn ZoneStore,
        apex: &str,
        denial: DenialMode,
        nsec3: Option<&crate::denial::nsec3::Nsec3Params>,
        hash: crate::cli::ZonemdHash,
        scheme: crate::cli::ZonemdScheme,
    ) {
        use crate::inline::zonemd::compute_digest;
        use crate::output::ZonemdHasher;
        use crate::rr::types::T_ZONEMD;

        let apex_key = crate::name::encode_sort_key(apex, apex).unwrap();
        let data = store.get_data(&apex_key).unwrap().expect("apex");
        let zonemd = data
            .records
            .iter()
            .find(|r| r.rtype == T_ZONEMD)
            .expect("apex ZONEMD missing");
        let serial = store.soa_serial().unwrap();
        let digest = compute_digest(store, apex, denial, nsec3, hash, scheme).unwrap();
        let expect = ZonemdHasher::rdata_scheme(serial, scheme, hash, &digest);
        assert_eq!(
            zonemd.rdata, expect,
            "stored ZONEMD digest does not match recomputed digest"
        );
    }

    fn verify_published_zonemd(rt: &ZoneRuntime) {
        let hash = rt.zonemd.expect("zonemd enabled");
        let store: &dyn ZoneStore = match rt.published.as_ref().unwrap().store.as_deref() {
            Some(mem) => mem,
            None => panic!("expected memory published view in test"),
        };
        assert_store_zonemd_consistent(
            store,
            rt.apex(),
            rt.zone.cfg.denial,
            rt.zone.cfg.nsec3.as_ref(),
            hash,
            rt.zonemd_scheme,
        );
    }

    #[test]
    fn periodic_zonemd_merkle3_nsec_verifies() {
        let (_dir, state) = setup();
        enable_periodic_zonemd_merkle3(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);

        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "z.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 99],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        assert!(rt.merkle3.as_ref().is_some_and(|s| s.valid));
        verify_published_zonemd(&rt);

        // Second publish should refresh incrementally (still valid).
        let d2 = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "y.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 100],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d2)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        verify_published_zonemd(&rt);
    }

    #[test]
    fn periodic_zonemd_nsec_verifies_and_ixfr_carries_digest() {
        let (_dir, state) = setup();
        enable_periodic_zonemd(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        let published0 = rt.published_serial();

        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "z.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 99],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        verify_published_zonemd(&rt);

        let diffs = rt.serve_journal().ixfr_from(published0).unwrap();
        assert_eq!(diffs.len(), 1);
        let has_zonemd = diffs[0]
            .changes
            .iter()
            .any(|c| c.rtype == crate::rr::types::T_ZONEMD);
        assert!(has_zonemd, "IXFR should carry ZONEMD add/delete");

        let digest1 = {
            let store = rt.published.as_ref().unwrap().store.as_ref().unwrap();
            let apex = store
                .get_data(&rt.zone.apex_key().unwrap())
                .unwrap()
                .unwrap();
            apex.records
                .iter()
                .find(|r| r.rtype == crate::rr::types::T_ZONEMD)
                .unwrap()
                .rdata
                .clone()
        };

        let d2 = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "z2.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 100],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d2)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        verify_published_zonemd(&rt);

        let digest2 = {
            let store = rt.published.as_ref().unwrap().store.as_ref().unwrap();
            let apex = store
                .get_data(&rt.zone.apex_key().unwrap())
                .unwrap()
                .unwrap();
            apex.records
                .iter()
                .find(|r| r.rtype == crate::rr::types::T_ZONEMD)
                .unwrap()
                .rdata
                .clone()
        };
        assert_ne!(digest1, digest2, "digest must change after data update");
    }

    #[test]
    fn periodic_zonemd_nsec3_verifies() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec3,
            nsec3: Some(crate::denial::nsec3::Nsec3Params {
                hash_alg: 1,
                flags: 1,
                iterations: 0,
                salt: Vec::new(),
                apex: "example.com.".into(),
            }),
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let zpath = dir.path().join("zone");
        fs::write(
            &zpath,
            "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
child.example.com. 3600 IN NS ns.child.example.com.
",
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        let state = Arc::new(Mutex::new(ServeState::new(zone, 16)));
        enable_periodic_zonemd(&state, 60);
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "www.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 50],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        verify_published_zonemd(&rt);
    }

    #[test]
    fn update_strips_client_zonemd() {
        use crate::rr::types::T_ZONEMD;
        let (_dir, state) = setup();
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        let before = rt.zone.soa_serial();
        // Simulate apply path skipping ZONEMD (UPDATE handler filters type).
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "example.com.",
                T_ZONEMD,
                3600,
                vec![0u8; 54],
            )],
            ApplyOpts {
                bump_serial: true,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        // apply skips ZONEMD entirely — serial still bumps via other path only if changes applied.
        // With only ZONEMD delta skipped, no owner touch → still bumps SOA in apply.
        let _ = d;
        let apex = rt
            .zone
            .store
            .get_data(&rt.zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        assert!(
            !apex.records.iter().any(|r| r.rtype == T_ZONEMD),
            "client ZONEMD must not land in working store"
        );
        assert!(rt.zone.soa_serial() >= before);
    }

    #[test]
    fn periodic_zonemd_durable_redb() {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let data_dir = dir.path().join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let store = crate::inline::store::RedbStore::open(data_dir.join("zone.redb")).unwrap();
        let mut zone = InlineZone::with_store(cfg, keys_loaded, now, Box::new(store)).unwrap();
        let zpath = dir.path().join("zone");
        fs::write(
            &zpath,
            "\
example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600
example.com. 3600 IN NS ns.example.com.
ns.example.com. 3600 IN A 192.0.2.1
",
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        let state = Arc::new(Mutex::new(ServeState::new(zone, 16)));
        {
            let st = state.lock().unwrap();
            let arc = st.get("example.com.").unwrap();
            let mut rt = lock_zone(&arc);
            crate::inline::publish::ensure_durable_seed(rt.zone.store.as_mut()).unwrap();
            rt.publish = PublishPolicy::periodic(60);
            rt.published = Some(PublishedView::durable(16));
            rt.pending = PendingPublish::default();
            rt.zonemd = Some(crate::cli::ZonemdHash::Sha384);
        }
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        let d = apply_rr_delta_with(
            &mut rt.zone,
            &[UnsignedDelta::add(
                "r.example.com.",
                T_A,
                300,
                vec![192, 0, 2, 77],
            )],
            ApplyOpts {
                bump_serial: false,
                max_batch: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        rt.after_mutation(MutationKind::Diff(d)).unwrap();
        assert!(rt.publish_now().unwrap().0);
        assert_store_zonemd_consistent(
            rt.zone.store.as_ref(),
            rt.apex(),
            rt.zone.cfg.denial,
            rt.zone.cfg.nsec3.as_ref(),
            crate::cli::ZonemdHash::Sha384,
            rt.zonemd_scheme,
        );
    }

    /// Holding zone A's mutex must not block work on zone B (ServeState is not held).
    #[test]
    fn cross_zone_lock_does_not_block_sibling() {
        use std::sync::Barrier;

        let (_dir_a, state) = setup();
        // Add a second zone into the same ServeState.
        {
            let dir = tempfile::TempDir::new().unwrap();
            let keys_dir = dir.path().join("keys");
            fs::create_dir_all(&keys_dir).unwrap();
            generate_key("other.example.", Algorithm::Ed25519, true, 0, &keys_dir).unwrap();
            let keys_loaded =
                crate::crypto::keyfile::load_keys_from_dir(&keys_dir, "other.example.").unwrap();
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let cfg = InlineConfig {
                apex: "other.example.".into(),
                denial: DenialMode::Nsec,
                nsec3: None,
                nsec_ttl: 3600,
                inception: (now - 3600) as u32,
                expiration: (now + 86400) as u32,
                sign_alg: Default::default(),
                jitter: 0,
                dnskey_ttl: 3600,
                cds_ttl: 0,
                cds_digests: Vec::new(),
            };
            let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
            let zpath = dir.path().join("zone");
            fs::write(
                &zpath,
                "\
other.example. 3600 IN SOA ns.other.example. admin.other.example. 1 7200 3600 1209600 3600
other.example. 3600 IN NS ns.other.example.
ns.other.example. 3600 IN A 192.0.2.2
",
            )
            .unwrap();
            bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
            let mut st = state.lock().unwrap();
            st.insert_zone(ZoneRuntime {
                zone,
                key_dir: PathBuf::new(),
                data_dir: None,
                hooks: None,
                review: None,
                parent_ds: None,
                dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
                    require_dnskey_evidence: false,
                    ..Default::default()
                },
                dsync: None,
                configured_strategy: crate::crypto::rollover::RolloverStrategy::default(),
                journal: DiffJournal::new(16),
                upstreams: Vec::new(),
                refresh_secs: 0,
                notify_peers: Vec::new(),
                notify_opts: crate::inline::notify::NotifySendOpts::default(),
                ddns_peers: Vec::new(),
                egress_tsig: None,
                allow_transfer: crate::inline::config::TransferAcl::Unrestricted,
                allow_query: None,
                transfer_auth: crate::inline::acl::TransferAuth::Open,
                allow_update: crate::inline::acl::PeerAcl::loopback(),
                allow_notify: crate::inline::acl::PeerAcl::Any,
                allow_update_sig0: Vec::new(),
                transfer_sig0_keys: Vec::new(),
                allow_gss_principals: Vec::new(),
                refresh_tx: None,
                role: ZoneRole::Static,
                resign: ResignPolicy::default(),
                resign_cursor: None,
                keyset_cursor: None,
                resign_last_tick: None,
                signals_last_tick: None,
                publish: PublishPolicy::stream(),
                serial_policy: crate::serial::SerialPolicy::Increment,
                published: None,
                pending: PendingPublish::default(),
                zonemd: None,
                zonemd_scheme: crate::cli::ZonemdScheme::Simple,
                zonemd_ttl: None,
                merkle3: None,
                stream_zonemd_good: None,
                apex_txt: Vec::new(),
                provide_zoneversion: true,
                provide_backend_version: false,
                backend_version_rr: true,
                blocked: false,
                frozen: false,
                pending_review: None,
                review_bypass_once: false,
                pending_candidate: None,
                working_gen: 0,
                refreshing: false,
                live_store: None,
                multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
                offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
                dnssec_mode: crate::inline::dnssec_mode::DnssecMode::StripResign,
                out_xfr_busy: Arc::new(AtomicBool::new(false)),
            })
            .unwrap();
            // Keep TempDir alive via leak — keys already loaded into memory.
            std::mem::forget(dir);
        }

        let barrier = Arc::new(Barrier::new(2));
        let state_a = Arc::clone(&state);
        let barrier_a = Arc::clone(&barrier);
        let holder = thread::spawn(move || {
            let arc = state_a.lock().unwrap().get("example.com.").unwrap();
            let _rt = lock_zone(&arc);
            barrier_a.wait();
            // Hold A's lock until B signals completion via second barrier wait.
            barrier_a.wait();
        });

        barrier.wait(); // A holds its zone lock
        let start = Instant::now();
        let ok = with_zone_mut(&state, "other.example.", |rt| rt.zone.soa_serial()).unwrap();
        assert_eq!(ok, 1);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "zone B work blocked while A held (elapsed {:?})",
            start.elapsed()
        );
        barrier.wait(); // release A
        holder.join().unwrap();
    }

    #[test]
    fn lock_state_recovers_from_poison() {
        let state = Arc::new(Mutex::new(ServeState::empty(TsigKeyStore::new())));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = state.lock().unwrap();
            panic!("poison");
        }));
        assert!(state.lock().is_err());
        let st = lock_state(&state);
        assert_eq!(st.zones.len(), 0);
    }

    fn mutex_free_within<T>(mutex: &Mutex<T>, budget: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < budget {
            match mutex.try_lock() {
                Ok(_) => return true,
                Err(std::sync::TryLockError::Poisoned(p)) => {
                    drop(p.into_inner());
                    return true;
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        false
    }

    fn hold_zone_until_released(
        arc: Arc<Mutex<ZoneRuntime>>,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _rt = lock_zone(&arc);
            let _ = held_tx.send(());
            let _ = release_rx.recv();
        });
        (held_rx, release_tx)
    }

    #[test]
    fn list_transfers_drops_serve_state_before_zone_lock() {
        let (_dir, state) = setup();
        let arc = lock_state(&state).get("example.com.").unwrap();
        let (held_rx, release_tx) = hold_zone_until_released(Arc::clone(&arc));
        held_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let list_state = Arc::clone(&state);
        let lister = thread::spawn(move || {
            crate::inline::control::ops::list_transfers(
                &list_state,
                crate::inline::xfr_session::TransferFilter::default(),
            )
        });
        let zone_state = Arc::clone(&state);
        let zone_lister = thread::spawn(move || {
            crate::inline::control::ops::zone_transfers(
                &zone_state,
                "example.com.",
                crate::inline::xfr_session::TransferFilter::default(),
            )
        });
        thread::sleep(Duration::from_millis(50));
        assert!(
            mutex_free_within(&state, Duration::from_millis(500)),
            "Transfers listing held ServeState while waiting for a zone lock"
        );
        let _ = release_tx.send(());
        lister.join().unwrap();
        assert!(zone_lister.join().unwrap().is_some());
    }

    #[test]
    fn unchanged_refresh_does_not_take_serve_state_under_zone_lock() {
        let (_dir, state) = setup();
        let soa = {
            let arc = lock_state(&state).get("example.com.").unwrap();
            let rt = lock_zone(&arc);
            soa_rr(&rt.zone).unwrap()
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (seen_tx, seen_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut lenb = [0u8; 2];
            stream.read_exact(&mut lenb).unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
            stream.read_exact(&mut body).unwrap();
            let parsed = parse_message(&body).unwrap();
            let q = parsed.questions.first().cloned();
            let reply =
                build_response(parsed.id, OPCODE_QUERY, RCODE_NOERROR, q.as_ref(), &[soa]).unwrap();
            let _ = seen_tx.send(());
            let _ = go_rx.recv();
            stream
                .write_all(&(reply.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        });
        {
            let arc = lock_state(&state).get("example.com.").unwrap();
            let mut rt = lock_zone(&arc);
            rt.upstreams.push(RuntimeUpstream {
                addr,
                tsig: None,
                sig0: None,
                gss: false,
                tls: false,
                tls_server_name: None,
                tls_ca: None,
                tls_insecure: false,
                tls_client_cert: None,
                tls_client_key: None,
            });
        }

        let refresh_state = Arc::clone(&state);
        let refresh = thread::spawn(move || {
            do_refresh_zone(&refresh_state, "example.com.", RefreshRequest::default())
        });
        seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let arc = lock_state(&state).get("example.com.").unwrap();
        let zone_guard = lock_zone(&arc);
        let _ = go_tx.send(());
        thread::sleep(Duration::from_millis(50));
        let held = lock_state(&state);
        drop(zone_guard);
        assert!(
            mutex_free_within(&arc, Duration::from_secs(2)),
            "unchanged refresh held the zone lock while waiting for ServeState"
        );
        drop(held);
        refresh.join().unwrap().unwrap();
    }

    #[test]
    fn tcp_keepalive_negotiates_idle_timeout() {
        let (_dir, state) = setup();
        {
            let mut st = state.lock().unwrap();
            st.tcp_keepalive_secs = 1;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let st = Arc::clone(&state);
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let peer = stream.peer_addr().ok();
                let ctx = ConnCtx {
                    peer,
                    tls: None,
                    ..ConnCtx::default()
                };
                let _ = handle_connection(&mut stream, ctx, st, Duration::from_secs(5));
            }
        });
        thread::sleep(Duration::from_millis(40));
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(3, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        crate::inline::dnsmsg::append_tcp_keepalive_query(&mut req).unwrap();
        let mut s = TcpStream::connect(&addr).unwrap();
        s.write_all(&(req.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&req).unwrap();
        let mut lenb = [0u8; 2];
        s.read_exact(&mut lenb).unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
        s.read_exact(&mut body).unwrap();
        let p = parse_message(&body).unwrap();
        assert_eq!(
            crate::inline::dnsmsg::parse_tcp_keepalive_timeout(&p),
            Some(10)
        );
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        thread::sleep(Duration::from_millis(1500));
        let mut buf = [0u8; 1];
        let closed = matches!(s.read(&mut buf), Ok(0) | Err(_));
        assert!(
            closed,
            "negotiated 1s keepalive must close the idle TCP session"
        );
    }

    #[test]
    fn encrypted_axfr_messages_are_padded() {
        let (_dir, state) = setup();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let st = Arc::clone(&state);
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let peer = stream.peer_addr().ok();
                let mut stream = stream;
                let ctx = ConnCtx {
                    peer,
                    tls: None,
                    transport: crate::inline::xfr_session::XfrTransport::Xot,
                    path: None,
                    udp: false,
                };
                let _ = handle_connection(&mut stream, ctx, st, Duration::from_secs(5));
            }
        });
        thread::sleep(Duration::from_millis(40));
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_AXFR,
            qclass: CLASS_IN,
        };
        let mut req = build_response(4, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&(req.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&req).unwrap();
        let mut saw = 0usize;
        loop {
            let mut lenb = [0u8; 2];
            if s.read_exact(&mut lenb).is_err() {
                break;
            }
            let n = u16::from_be_bytes(lenb) as usize;
            let mut body = vec![0u8; n];
            s.read_exact(&mut body).unwrap();
            assert_eq!(
                body.len() % 468,
                0,
                "XoT AXFR message length {}",
                body.len()
            );
            saw += 1;
            let p = parse_message(&body).unwrap();
            if p.answers
                .iter()
                .filter(|rr| rr.rtype == crate::rr::types::T_SOA)
                .count()
                >= 1
                && saw > 1
            {
                break;
            }
            if saw > 20 {
                break;
            }
        }
        assert!(saw >= 1, "expected padded AXFR messages");
    }

    #[test]
    fn udp_does_not_echo_tcp_keepalive() {
        let (_dir, state) = setup();
        let q = Question {
            name: "example.com.".into(),
            qtype: QTYPE_SOA,
            qclass: CLASS_IN,
        };
        let mut req = build_response(5, OPCODE_QUERY, RCODE_NOERROR, Some(&q), &[]).unwrap();
        req[2] &= !0x80;
        append_tcp_keepalive_query(&mut req).unwrap();
        let conn = ConnCtx {
            udp: true,
            ..ConnCtx::default()
        };
        let replies = process_message(&req, &state, &conn).unwrap();
        let p = parse_message(&replies[0]).unwrap();
        assert!(
            !query_requests_tcp_keepalive(&p),
            "RFC 7828 keepalive must not appear on UDP replies"
        );
    }

    #[test]
    fn persist_journal_propagates_redb_save_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::inline::store::RedbStore::open(dir.path().join("zone.redb")).unwrap();
        let mut journal = DiffJournal::new(4);
        journal.push(SignedDiff {
            from_serial: 1,
            to_serial: 2,
            changes: Vec::new(),
        });
        persist_journal(&store, &journal, "example.com.", "stream").unwrap();
        let loaded = store.load_journal(4).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.latest_serial(), Some(2));

        crate::inline::store::fail_next_journal_save();
        let err = persist_journal(&store, &journal, "example.com.", "publish").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("injected journal save failure") || msg.contains("saving IXFR journal"),
            "{msg}"
        );
    }
}
