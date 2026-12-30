//! Replace or patch unsigned zone content from upstream XFR and resign.

use crate::inline::apply::{apply_rr_delta_with, bump_soa_serial, ApplyOpts};
use crate::inline::bootstrap::read_soa_serial;
use crate::inline::client::{self, ConnectOpts, IxfrSpoolResult};
use crate::inline::diff::SignedDiff;
use crate::inline::state::{InlineZone, OwnerData};
use crate::inline::store::commit_redb_batch;
use crate::inline::tls::ClientTlsOpts;
use crate::inline::tsig::TsigKey;
use crate::inline::view::{soa_rr, WireRr};
use crate::inline::xfr_spool::{for_each_spool_rr, AxfrSpool};
use crate::rr::types;
use anyhow::{bail, ensure, Context, Result};
use std::path::PathBuf;

/// Result of an upstream refresh for journal / publish routing.
#[derive(Debug)]
pub enum RefreshOutcome {
    /// Remote SOA matches (or IXFR said up-to-date).
    Unchanged,
    /// Upstream IXFR applied; signed diff is safe to append to the outbound journal.
    Incremental(SignedDiff),
    /// Full AXFR reload; outbound IXFR history must be cleared.
    Replaced,
}

impl RefreshOutcome {
    pub fn changed(&self) -> bool {
        !matches!(self, Self::Unchanged)
    }
}

/// Network-only result of an upstream pull (no zone mutation).
#[derive(Debug)]
pub enum FetchedXfr {
    Unchanged {
        peer: String,
        remote_serial: u32,
    },
    Ixfr {
        peer: String,
        from_serial: u32,
        to_serial: u32,
        deltas: Vec<crate::inline::apply::UnsignedDelta>,
    },
    Axfr {
        peer: String,
        reason: &'static str,
        spool: AxfrSpool,
    },
}

/// Snapshot of local zone facts needed to fetch without holding ServeState.
#[derive(Clone, Debug)]
pub struct RefreshFetchPlan {
    pub apex: String,
    pub empty: bool,
    /// Unsigned upstream serial (falls back to the published SOA serial).
    pub local_serial: u32,
    pub local_soa_rdata: Vec<u8>,
    /// Directory for AXFR spool files; `None` uses the process temp dir.
    pub spool_dir: Option<PathBuf>,
    /// Working-zone generation captured with the fetch plan. `None` skips the check.
    pub working_gen: Option<u64>,
}

/// Serial used for IXFR/AXFR against the unsigned primary.
///
/// Published SOA serials may run ahead under `serial_policy=increment`; the
/// primary still speaks the unsigned serial stored at the last successful XFR.
pub fn ingress_serial(zone: &InlineZone) -> u32 {
    let unsigned = zone.unsigned_soa_serial();
    if unsigned > 0 {
        unsigned
    } else {
        zone.soa_serial()
    }
}

/// RFC 1982 serial `a` is strictly after `b`.
fn serial_after(a: u32, b: u32) -> bool {
    let delta = a.wrapping_sub(b);
    delta != 0 && delta < 0x8000_0000
}

/// Keep the published serial moving forward when unsigned content changes.
fn published_serial_after_upstream(published: u32, remote_unsigned: u32) -> u32 {
    if published == 0 || serial_after(remote_unsigned, published) {
        remote_unsigned
    } else {
        published.wrapping_add(1)
    }
}

fn fetch_plan_for_zone(zone: &InlineZone) -> Result<RefreshFetchPlan> {
    let local_serial = ingress_serial(zone);
    Ok(RefreshFetchPlan {
        apex: zone.cfg.apex.clone(),
        empty: zone.store.backend_is_empty()?,
        local_serial,
        local_soa_rdata: if zone.soa_serial() > 0 {
            soa_rr(zone)?.rdata
        } else {
            Vec::new()
        },
        spool_dir: None,
        working_gen: None,
    })
}

/// One upstream candidate for multi-primary refresh.
pub struct UpstreamTry<'a> {
    pub addr: &'a str,
    pub tsig: Option<&'a TsigKey>,
    pub sig0: Option<&'a crate::inline::sig0::Sig0Key>,
    pub gss: bool,
    pub tls: bool,
    pub tls_server_name: Option<&'a str>,
    pub tls_ca: Option<&'a std::path::Path>,
    pub tls_insecure: bool,
    pub tls_client_cert: Option<&'a std::path::Path>,
    pub tls_client_key: Option<&'a std::path::Path>,
}

/// Try each upstream's network fetch in order until one succeeds.
pub fn fetch_from_upstreams(
    plan: &RefreshFetchPlan,
    upstreams: &[UpstreamTry<'_>],
    force: bool,
    force_axfr: bool,
) -> Result<FetchedXfr> {
    fetch_from_upstreams_progress(plan, upstreams, force, force_axfr, None)
}

pub fn fetch_from_upstreams_progress(
    plan: &RefreshFetchPlan,
    upstreams: &[UpstreamTry<'_>],
    force: bool,
    force_axfr: bool,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
) -> Result<FetchedXfr> {
    ensure!(!upstreams.is_empty(), "no upstreams configured");
    let mut last_err: Option<anyhow::Error> = None;
    for (i, u) in upstreams.iter().enumerate() {
        if let Some(h) = progress {
            h.set_peer(u.addr);
            h.set_tsig(u.tsig.map(|k| k.name.clone()));
            h.set_transport(if u.tls {
                crate::inline::xfr_session::XfrTransport::Xot
            } else {
                crate::inline::xfr_session::XfrTransport::Tcp
            });
            h.set_phase(crate::inline::xfr_session::XfrPhase::SoaProbe);
        }
        match fetch_from_upstream_progress(
            plan,
            u.addr,
            force,
            force_axfr,
            u.tsig,
            &ConnectOpts {
                tls: u.tls,
                tls_opts: ClientTlsOpts {
                    server_name: u.tls_server_name.map(|s| s.to_string()),
                    ca_file: u.tls_ca.map(|p| p.to_path_buf()),
                    insecure: u.tls_insecure,
                    client_cert_file: u.tls_client_cert.map(|p| p.to_path_buf()),
                    client_key_file: u.tls_client_key.map(|p| p.to_path_buf()),
                },
                sig0: u.sig0.cloned(),
                gss: u.gss,
            },
            progress,
        ) {
            Ok(o) => return Ok(o),
            Err(e) => {
                crate::inline::observe::emit_lifecycle(
                    "zone.xfr_in",
                    &[
                        ("zone", serde_json::json!(plan.apex.as_str())),
                        ("peer", serde_json::json!(u.addr)),
                        ("warning", serde_json::json!("upstream_try_failed")),
                        ("error.message", serde_json::json!(format!("{e:#}"))),
                        ("try", serde_json::json!(i)),
                    ],
                );
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all upstreams failed")))
}

/// Apply a previously fetched XFR under the serve lock.
pub fn apply_fetched_xfr(
    zone: &mut InlineZone,
    fetched: FetchedXfr,
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
) -> Result<RefreshOutcome> {
    apply_fetched_xfr_with(
        zone,
        fetched,
        now,
        apex_txt,
        backend_version_rr,
        crate::inline::dnssec_mode::DnssecMode::StripResign,
        false,
    )
}

/// Apply fetched XFR with an explicit DNSSEC serving mode.
pub fn apply_fetched_xfr_with(
    zone: &mut InlineZone,
    fetched: FetchedXfr,
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
    ignore_bad_import_zonemd: bool,
) -> Result<RefreshOutcome> {
    apply_fetched_xfr_progress(
        zone,
        fetched,
        now,
        apex_txt,
        backend_version_rr,
        dnssec,
        None,
        ignore_bad_import_zonemd,
    )
}

pub fn apply_fetched_xfr_progress(
    zone: &mut InlineZone,
    fetched: FetchedXfr,
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
    ignore_bad_import_zonemd: bool,
) -> Result<RefreshOutcome> {
    match fetched {
        FetchedXfr::Unchanged { .. } => Ok(RefreshOutcome::Unchanged),
        FetchedXfr::Ixfr {
            peer,
            from_serial,
            to_serial,
            deltas,
        } => {
            let local = ingress_serial(zone);
            if local != from_serial {
                // Concurrent mutation while we were fetching — skip stale IXFR.
                crate::inline::observe::emit_lifecycle(
                    "zone.xfr_in",
                    &[
                        ("zone", serde_json::json!(zone.cfg.apex.as_str())),
                        ("peer", serde_json::json!(peer)),
                        ("warning", serde_json::json!("ixfr_base_moved")),
                        ("serial_expected", serde_json::json!(from_serial)),
                        ("serial_local", serde_json::json!(local)),
                    ],
                );
                return Ok(RefreshOutcome::Unchanged);
            }
            crate::inline::observe::emit_lifecycle(
                "zone.xfr_in",
                &[
                    ("zone", serde_json::json!(zone.cfg.apex.as_str())),
                    ("type", serde_json::json!("ixfr")),
                    ("peer", serde_json::json!(peer)),
                    ("deltas", serde_json::json!(deltas.len())),
                    ("serial_to", serde_json::json!(to_serial)),
                    ("dnssec", serde_json::json!(dnssec.as_str())),
                ],
            );
            if let Some(h) = progress {
                h.set_phase(crate::inline::xfr_session::XfrPhase::Applying);
                h.set_kind(crate::inline::xfr_session::XfrKind::Ixfr, false);
                h.set_serials(Some(from_serial), Some(to_serial));
                h.add_applied(deltas.len() as u64, None);
            }
            let diff = apply_upstream_ixfr_with(
                zone,
                &deltas,
                to_serial,
                apex_txt,
                backend_version_rr,
                dnssec,
            )?;
            if let Some(h) = progress {
                h.set_phase(crate::inline::xfr_session::XfrPhase::Signing);
            }
            Ok(RefreshOutcome::Incremental(diff))
        }
        FetchedXfr::Axfr {
            peer,
            reason,
            spool,
        } => {
            crate::inline::observe::emit_lifecycle(
                "zone.xfr_in",
                &[
                    ("zone", serde_json::json!(zone.cfg.apex.as_str())),
                    ("type", serde_json::json!("axfr")),
                    ("peer", serde_json::json!(peer)),
                    ("reason", serde_json::json!(reason)),
                    ("dnssec", serde_json::json!(dnssec.as_str())),
                ],
            );
            if let Some(h) = progress {
                h.set_phase(crate::inline::xfr_session::XfrPhase::Applying);
                h.set_kind(
                    crate::inline::xfr_session::XfrKind::Axfr,
                    reason == "ixfr_fallback",
                );
                h.set_reason(reason);
            }
            crate::inline::import_zonemd::verify_import_spool(
                zone.cfg.apex.as_str(),
                &spool,
                ignore_bad_import_zonemd,
            )?;
            load_axfr_from_spool_progress(
                zone,
                &spool,
                now,
                apex_txt,
                backend_version_rr,
                dnssec,
                progress,
            )?;
            Ok(RefreshOutcome::Replaced)
        }
    }
}

/// Try each upstream: fetch outside any serve lock, apply under the caller's lock.
pub fn refresh_from_upstreams(
    zone: &mut InlineZone,
    upstreams: &[UpstreamTry<'_>],
    now: i64,
    force: bool,
    force_axfr: bool,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    ignore_bad_import_zonemd: bool,
) -> Result<RefreshOutcome> {
    let plan = fetch_plan_for_zone(zone)?;
    let fetched = fetch_from_upstreams(&plan, upstreams, force, force_axfr)?;
    apply_fetched_xfr_with(
        zone,
        fetched,
        now,
        apex_txt,
        backend_version_rr,
        crate::inline::dnssec_mode::DnssecMode::StripResign,
        ignore_bad_import_zonemd,
    )
}

/// Network pull only (no zone mutation). Safe to run without ServeState locked.
pub fn fetch_from_upstream(
    plan: &RefreshFetchPlan,
    upstream: &str,
    force: bool,
    force_axfr: bool,
    tsig: Option<&TsigKey>,
    connect: &ConnectOpts,
) -> Result<FetchedXfr> {
    fetch_from_upstream_progress(plan, upstream, force, force_axfr, tsig, connect, None)
}

pub fn fetch_from_upstream_progress(
    plan: &RefreshFetchPlan,
    upstream: &str,
    force: bool,
    force_axfr: bool,
    tsig: Option<&TsigKey>,
    connect: &ConnectOpts,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
) -> Result<FetchedXfr> {
    let apex = plan.apex.as_str();
    // Preserve hostname for SNI; still verify it resolves to at least one address.
    let addrs = crate::inline::dns_target::resolve_target(
        upstream,
        crate::inline::dns_target::DEFAULT_DNS_PORT,
    )
    .with_context(|| format!("resolve upstream {upstream}"))?;
    ensure!(
        !addrs.is_empty(),
        "upstream {upstream} resolved to no addresses"
    );
    let peer = upstream.to_string();
    let (remote_serial, _) = client::query_soa_serial_opts(upstream, apex, tsig, connect)?;
    if let Some(h) = progress {
        h.set_serials(Some(plan.local_serial), Some(remote_serial));
    }
    let spool_dir = plan.spool_dir.as_deref();
    if plan.empty || plan.local_serial == 0 {
        if let Some(h) = progress {
            h.set_kind(crate::inline::xfr_session::XfrKind::Axfr, false);
            h.set_reason("empty");
        }
        let spool =
            client::axfr_pull_spool_progress(upstream, apex, tsig, connect, spool_dir, progress)?;
        return Ok(FetchedXfr::Axfr {
            peer,
            reason: "empty",
            spool,
        });
    }
    if force_axfr {
        if let Some(h) = progress {
            h.set_kind(crate::inline::xfr_session::XfrKind::Axfr, false);
            h.set_reason("force_axfr");
        }
        let spool =
            client::axfr_pull_spool_progress(upstream, apex, tsig, connect, spool_dir, progress)?;
        return Ok(FetchedXfr::Axfr {
            peer,
            reason: "force_axfr",
            spool,
        });
    }
    if !force && remote_serial == plan.local_serial {
        return Ok(FetchedXfr::Unchanged {
            peer,
            remote_serial,
        });
    }
    if !force && remote_serial < plan.local_serial {
        crate::inline::observe::emit_lifecycle(
            "zone.xfr_in",
            &[
                ("zone", serde_json::json!(apex)),
                ("peer", serde_json::json!(peer.clone())),
                ("serial_local", serde_json::json!(plan.local_serial)),
                ("serial_remote", serde_json::json!(remote_serial)),
                ("warning", serde_json::json!("upstream_behind")),
            ],
        );
    }

    if let Some(h) = progress {
        h.set_kind(crate::inline::xfr_session::XfrKind::Ixfr, false);
    }
    match client::ixfr_pull_spool_progress(
        upstream,
        apex,
        plan.local_serial,
        &plan.local_soa_rdata,
        tsig,
        connect,
        spool_dir,
        progress,
    ) {
        Ok(IxfrSpoolResult::UpToDate) => Ok(FetchedXfr::Unchanged {
            peer,
            remote_serial,
        }),
        Ok(IxfrSpoolResult::Diffs { deltas, saw_zonemd }) => {
            // RFC 8976 hashes the full transferred zone. An IXFR delta cannot
            // reconstruct the upstream signed image, so a ZONEMD-bearing IXFR
            // is re-fetched as AXFR and verified before strip.
            if saw_zonemd {
                if let Some(h) = progress {
                    h.set_kind(crate::inline::xfr_session::XfrKind::Axfr, true);
                    h.set_reason("zonemd_ixfr");
                }
                let spool = client::axfr_pull_spool_progress(
                    upstream, apex, tsig, connect, spool_dir, progress,
                )?;
                return Ok(FetchedXfr::Axfr {
                    peer,
                    reason: "zonemd_ixfr",
                    spool,
                });
            }
            // Empty after stripping DNSSEC meta / apex key material means the
            // upstream only re-signed — bump serial to match, do not AXFR.
            if deltas.is_empty() && remote_serial == plan.local_serial {
                return Ok(FetchedXfr::Unchanged {
                    peer,
                    remote_serial,
                });
            }
            Ok(FetchedXfr::Ixfr {
                peer,
                from_serial: plan.local_serial,
                to_serial: remote_serial,
                deltas,
            })
        }
        Ok(IxfrSpoolResult::Axfr(spool)) => {
            if let Some(h) = progress {
                h.set_kind(crate::inline::xfr_session::XfrKind::Axfr, true);
                h.set_reason("upstream_axfr");
            }
            Ok(FetchedXfr::Axfr {
                peer,
                reason: "upstream_axfr",
                spool,
            })
        }
        Err(e) => {
            crate::inline::observe::emit_lifecycle(
                "zone.xfr_in",
                &[
                    ("zone", serde_json::json!(apex)),
                    ("type", serde_json::json!("axfr")),
                    ("peer", serde_json::json!(peer.clone())),
                    ("reason", serde_json::json!("ixfr_fallback")),
                    ("error.message", serde_json::json!(format!("{e:#}"))),
                ],
            );
            if let Some(h) = progress {
                h.set_kind(crate::inline::xfr_session::XfrKind::Axfr, true);
                h.set_reason("ixfr_fallback");
            }
            let spool = client::axfr_pull_spool_progress(
                upstream, apex, tsig, connect, spool_dir, progress,
            )?;
            Ok(FetchedXfr::Axfr {
                peer,
                reason: "ixfr_fallback",
                spool,
            })
        }
    }
}

/// Convenience: fetch + apply while holding whatever lock the caller already has.
pub fn refresh_from_upstream(
    zone: &mut InlineZone,
    upstream: &str,
    now: i64,
    force: bool,
    force_axfr: bool,
    tsig: Option<&TsigKey>,
    connect: &ConnectOpts,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    ignore_bad_import_zonemd: bool,
) -> Result<RefreshOutcome> {
    let plan = fetch_plan_for_zone(zone)?;
    let fetched = fetch_from_upstream(&plan, upstream, force, force_axfr, tsig, connect)?;
    apply_fetched_xfr_with(
        zone,
        fetched,
        now,
        apex_txt,
        backend_version_rr,
        crate::inline::dnssec_mode::DnssecMode::StripResign,
        ignore_bad_import_zonemd,
    )
}

/// Apply upstream IXFR deltas, set SOA to `remote_serial`, and return one signed
/// diff from the previous local serial → `remote_serial` for the outbound journal.
pub fn apply_upstream_ixfr(
    zone: &mut InlineZone,
    deltas: &[crate::inline::apply::UnsignedDelta],
    remote_serial: u32,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
) -> Result<SignedDiff> {
    apply_upstream_ixfr_with(
        zone,
        deltas,
        remote_serial,
        apex_txt,
        backend_version_rr,
        crate::inline::dnssec_mode::DnssecMode::StripResign,
    )
}

/// Apply upstream IXFR under an explicit DNSSEC serving mode.
pub fn apply_upstream_ixfr_with(
    zone: &mut InlineZone,
    deltas: &[crate::inline::apply::UnsignedDelta],
    remote_serial: u32,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
) -> Result<SignedDiff> {
    let from = zone.soa_serial();
    let published_to = published_serial_after_upstream(from, remote_serial);
    // Drop deltas that would clobber ns_merge-owned apex NS / managed glue,
    // plus any residual apex DNSSEC material (parity with AXFR strip).
    let filtered: Vec<_> = deltas
        .iter()
        .filter(|d| {
            if types::is_stripped_inbound(d.rtype) || types::is_apex_dnssec_material(d.rtype) {
                return false;
            }
            !crate::inline::peer_ns::update_targets_owned(zone, &d.owner, d.rtype)
        })
        .cloned()
        .collect();
    let mut diff = apply_rr_delta_with(
        zone,
        &filtered,
        ApplyOpts {
            // Defer SOA bump so the published tip matches upstream's serial.
            bump_serial: false,
            max_batch: None,
            skip_dnssec: dnssec.is_unsign(),
            ..Default::default()
        },
    )?;
    zone.begin_write()?;
    match bump_soa_serial(zone, &mut diff, published_to).and_then(|_| {
        zone.set_unsigned_soa_serial(remote_serial)?;
        crate::inline::apex_txt::sync_apex_txt(zone, &mut diff, apex_txt, remote_serial)?;
        crate::inline::backend_version::sync_backend_version(
            zone,
            &mut diff,
            backend_version_rr,
            remote_serial,
        )?;
        // Belt-and-suspenders: re-assert owned NS after any residual IXFR noise.
        if zone.ns_merge {
            let ns_set = zone.peer_ns.clone();
            let ns_diff = crate::inline::peer_ns::sync_apex_ns(zone, &ns_set)?;
            for ch in ns_diff.changes {
                diff.changes.push(ch);
            }
        }
        if dnssec.signs() {
            crate::inline::sign_queue::flush_signatures(zone, &mut diff)?;
        }
        zone.set_soa_serial(published_to)?;
        Ok(())
    }) {
        Ok(()) => zone.commit_write()?,
        Err(e) => {
            zone.abort_write();
            return Err(e);
        }
    }
    diff.from_serial = from;
    diff.to_serial = published_to;
    Ok(diff)
}

pub fn load_axfr_into_zone(
    zone: &mut InlineZone,
    rrs: &[WireRr],
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
) -> Result<()> {
    load_axfr_into_zone_with(
        zone,
        rrs,
        now,
        apex_txt,
        backend_version_rr,
        crate::inline::dnssec_mode::DnssecMode::StripResign,
        false,
    )
}

fn load_axfr_from_spool_progress(
    zone: &mut InlineZone,
    spool: &AxfrSpool,
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
) -> Result<()> {
    load_axfr_with_source(
        zone,
        |sink| {
            for_each_spool_rr(spool.path(), |rr| {
                if let Some(h) = progress {
                    h.add_applied(1, Some(&rr.owner));
                }
                sink(rr)
            })
        },
        now,
        apex_txt,
        backend_version_rr,
        dnssec,
        progress,
    )
}

/// Load AXFR under an explicit DNSSEC serving mode (`strip_resign` or `unsign`).
pub fn load_axfr_into_zone_with(
    zone: &mut InlineZone,
    rrs: &[WireRr],
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
    ignore_bad_import_zonemd: bool,
) -> Result<()> {
    crate::inline::import_zonemd::verify_import_rrs(
        zone.cfg.apex.as_str(),
        rrs,
        ignore_bad_import_zonemd,
    )?;
    load_axfr_with_source(
        zone,
        |sink| {
            for rr in rrs {
                sink(rr.clone())?;
            }
            Ok(())
        },
        now,
        apex_txt,
        backend_version_rr,
        dnssec,
        None,
    )
}

fn load_axfr_with_source(
    zone: &mut InlineZone,
    source: impl FnOnce(&mut dyn FnMut(WireRr) -> Result<()>) -> Result<()>,
    now: i64,
    apex_txt: &[crate::apex_txt::ApexTxtRule],
    backend_version_rr: bool,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
    progress: Option<&crate::inline::xfr_session::XfrHandle>,
) -> Result<()> {
    let published_before = zone.soa_serial();

    if dnssec.signs() {
        if let Some(h) = progress {
            h.set_phase(crate::inline::xfr_session::XfrPhase::Signing);
        }
        let unsigned = tempfile::Builder::new()
            .prefix("dwg-inline-axfr-")
            .suffix(".zone")
            .tempfile()
            .context("AXFR unsigned dump")?;
        let (stripped, serial) =
            crate::inline::bulk::write_unsigned_from_source(unsigned.path(), source, None)?;
        let published_to = published_serial_after_upstream(published_before, serial);
        let mut opts = crate::inline::bulk::BulkSignOpts::new(now);
        opts.apex_txt = apex_txt.to_vec();
        opts.backend_version = backend_version_rr;
        opts.published_serial = Some(serial);
        crate::inline::bulk::bulk_sign_unsigned_file(zone, unsigned.path(), &opts)?;
        if published_to != serial {
            patch_published_soa(zone, published_to)?;
        }
        if zone.store.data_is_empty()? {
            bail!("AXFR produced empty zone");
        }
        zone.commit_write()?;
        if stripped > 0 {
            crate::inline::observe::emit_lifecycle(
                "zone.xfr_in",
                &[
                    ("zone", serde_json::json!(zone.cfg.apex.as_str())),
                    ("warning", serde_json::json!("stripped_inbound_dnssec")),
                    ("stripped_rr_count", serde_json::json!(stripped)),
                    ("dnssec", serde_json::json!(dnssec.as_str())),
                ],
            );
        }
        if !apex_txt.is_empty() {
            crate::inline::apex_txt::note_inject(zone.cfg.apex.as_str(), serial);
        }
        if backend_version_rr {
            crate::inline::backend_version::note_inject(zone.cfg.apex.as_str(), serial);
        }
        return Ok(());
    }

    zone.begin_write()?;
    zone.store.clear_all()?;

    let mut stripped = 0u64;
    let mut inserted = 0usize;
    source(&mut |rr| {
        if types::is_stripped_inbound(rr.rtype) || types::is_apex_dnssec_material(rr.rtype) {
            stripped += 1;
            return Ok(());
        }
        let owner = InlineZone::normalize_owner(&rr.owner);
        let key = zone.owner_key(&owner)?;
        let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
            owner: owner.clone(),
            records: Vec::new(),
        });
        entry.upsert_rr(rr.rtype, rr.ttl, rr.rdata.clone());
        zone.store.insert_data(key, entry)?;
        commit_redb_batch(zone.store.as_mut(), &mut inserted)?;
        Ok(())
    })?;

    let apex_key = zone.apex_key()?;
    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .context("AXFR missing apex")?;
    entry.records.retain(|r| {
        !types::is_apex_dnssec_material(r.rtype)
            && r.rtype != types::T_ZONEMD
            && !types::is_dnssec_meta(r.rtype)
    });
    let serial = read_soa_serial(&entry)?;
    let published_to = published_serial_after_upstream(published_before, serial);
    if published_to != serial {
        if let Some(soa) = entry.records.iter_mut().find(|r| r.rtype == types::T_SOA) {
            soa.rdata = crate::inline::client::patch_soa_serial(&soa.rdata, published_to)?;
        }
    }
    crate::inline::apex_txt::inject_into_owner_data(&mut entry, apex_txt, serial)?;
    zone.store.insert_data(apex_key.clone(), entry)?;
    if zone.ns_merge {
        let _ = crate::inline::peer_ns::ensure_local_seeded(zone)?;
        crate::inline::peer_ns::strip_upstream_apex_ns(zone)?;
    }
    if backend_version_rr {
        crate::inline::backend_version::inject_into_zone(zone, serial)?;
    }

    zone.set_soa_serial(published_to)?;
    zone.set_unsigned_soa_serial(serial)?;
    // Unsign: no local keys / denial / RRSIGs (clear_all already wiped tables).
    zone.keys.clear();
    zone.plan = crate::sign::rrsig::SigningPlan::empty_unsigned(&zone.cfg.apex)?;
    crate::inline::sign_queue::clear(zone);

    if zone.store.data_is_empty()? {
        bail!("AXFR produced empty zone");
    }
    zone.commit_write()?;
    if stripped > 0 {
        crate::inline::observe::emit_lifecycle(
            "zone.xfr_in",
            &[
                ("zone", serde_json::json!(zone.cfg.apex.as_str())),
                ("warning", serde_json::json!("stripped_inbound_dnssec")),
                ("stripped_rr_count", serde_json::json!(stripped)),
                ("dnssec", serde_json::json!(dnssec.as_str())),
            ],
        );
    }
    if !apex_txt.is_empty() {
        crate::inline::apex_txt::note_inject(zone.cfg.apex.as_str(), serial);
    }
    if backend_version_rr {
        crate::inline::backend_version::note_inject(zone.cfg.apex.as_str(), serial);
    }
    Ok(())
}

fn patch_published_soa(zone: &mut InlineZone, published_to: u32) -> Result<()> {
    zone.begin_write()?;
    let apex_key = zone.apex_key()?;
    let mut entry = zone
        .store
        .get_data(&apex_key)?
        .context("apex missing after bulk AXFR")?;
    if let Some(soa) = entry.records.iter_mut().find(|r| r.rtype == types::T_SOA) {
        soa.rdata = crate::inline::client::patch_soa_serial(&soa.rdata, published_to)?;
    }
    zone.store.insert_data(apex_key, entry)?;
    zone.set_soa_serial(published_to)?;
    let mut diff = crate::inline::diff::SignedDiff {
        from_serial: published_to,
        to_serial: published_to,
        changes: Vec::new(),
    };
    let apex = zone.cfg.apex.clone();
    crate::inline::nsec_incr::resign_owner_data(zone, &mut diff, &apex)?;
    crate::inline::sign_queue::flush_signatures(zone, &mut diff)?;
    zone.commit_write()?;
    Ok(())
}

/// Clear local DNSSEC material and leave the zone unsigned (go-insecure strip).
pub fn strip_local_dnssec(zone: &mut InlineZone) -> Result<()> {
    zone.begin_write()?;
    zone.store.clear_rrsigs()?;
    zone.store.clear_nsecs()?;
    zone.store.clear_nsec3s()?;
    let apex_key = zone.apex_key()?;
    if let Some(mut entry) = zone.store.get_data(&apex_key)? {
        entry.records.retain(|r| {
            !types::is_apex_dnssec_material(r.rtype)
                && r.rtype != types::T_NSEC3PARAM
                && r.rtype != types::T_ZONEMD
                && !types::is_dnssec_meta(r.rtype)
        });
        zone.store.insert_data(apex_key, entry)?;
    }
    zone.keys.clear();
    zone.plan = crate::sign::rrsig::SigningPlan::empty_unsigned(&zone.cfg.apex)?;
    crate::inline::sign_queue::clear(zone);
    zone.commit_write()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::apply::UnsignedDelta;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::state::DenialMode;
    use crate::inline::state::InlineConfig;
    use crate::rr::types::T_A;
    use std::fs;
    use tempfile::TempDir;

    fn zone_with_example() -> (TempDir, InlineZone) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let zonefile = dir.path().join("example.com.zone");
        fs::write(
            &zonefile,
            "example.com. 3600 IN SOA ns.example.com. a.example.com. 1 7200 3600 1209600 3600\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n\
             www.example.com. 300 IN A 192.0.2.80\n",
        )
        .unwrap();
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
            expiration: (now + 14 * 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        bootstrap_from_zonefile(&mut zone, &zonefile, now, 3600).unwrap();
        (dir, zone)
    }

    #[test]
    fn upstream_ixfr_diff_spans_local_to_remote_serial() {
        let (_dir, mut zone) = zone_with_example();
        assert_eq!(zone.soa_serial(), 1);
        let diff = apply_upstream_ixfr(
            &mut zone,
            &[UnsignedDelta::add(
                "demo.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 1],
            )],
            5,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(diff.from_serial, 1);
        assert_eq!(diff.to_serial, 5);
        assert_eq!(zone.soa_serial(), 5);
        assert!(!diff.changes.is_empty());
        assert!(diff
            .changes
            .iter()
            .any(|c| c.owner == "demo.example.com." && c.add));
        assert!(diff
            .changes
            .iter()
            .any(|c| c.rtype == types::T_SOA && c.add));
    }

    #[test]
    fn ixfr_updates_owned_apex_txt_serial() {
        let (_dir, mut zone) = zone_with_example();
        let rules = vec![crate::apex_txt::ApexTxtRule::new(
            "^#Unsigned_Serial:",
            "#Unsigned_Serial: {serial}",
            None,
        )
        .unwrap()];
        let diff = apply_upstream_ixfr(
            &mut zone,
            &[UnsignedDelta::add(
                "demo.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 1],
            )],
            5,
            &rules,
            false,
        )
        .unwrap();
        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        let texts: Vec<_> = apex
            .rrset(types::T_TXT)
            .iter()
            .map(|r| crate::apex_txt::decode_txt(&r.rdata).unwrap())
            .collect();
        assert!(texts.iter().any(|t| t == "#Unsigned_Serial: 5"));
        assert!(diff.changes.iter().any(|c| {
            c.rtype == types::T_TXT
                && c.add
                && crate::apex_txt::decode_txt(&c.rdata).ok().as_deref()
                    == Some("#Unsigned_Serial: 5")
        }));
        let sigs = zone
            .store
            .get_rrsigs(&zone.apex_key().unwrap(), types::T_TXT)
            .unwrap();
        assert!(sigs.map(|s| !s.is_empty()).unwrap_or(false));
        assert_eq!(zone.unsigned_soa_serial(), 5);

        // Local resign-style SOA bump must not change unsigned serial.
        zone.begin_write().unwrap();
        zone.set_soa_serial(50).unwrap();
        zone.commit_write().unwrap();
        assert_eq!(zone.soa_serial(), 50);
        assert_eq!(zone.unsigned_soa_serial(), 5);
        assert_eq!(ingress_serial(&zone), 5);

        let diff = apply_upstream_ixfr(
            &mut zone,
            &[UnsignedDelta::add(
                "more.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 2],
            )],
            6,
            &[],
            false,
        )
        .unwrap();
        assert_eq!(diff.from_serial, 50);
        assert_eq!(diff.to_serial, 51);
        assert_eq!(zone.soa_serial(), 51);
        assert_eq!(zone.unsigned_soa_serial(), 6);
    }

    #[test]
    fn ixfr_apex_txt_rewrite_is_bind_applicable() {
        use crate::denial::nsec3::Nsec3Record;
        use crate::inline::bootstrap::bootstrap_from_zonefile_with;
        use crate::inline::diff::{coalesce_changes, RrChange};
        use crate::rr::types::{T_NSEC3, T_RRSIG, T_SOA};
        use std::collections::HashSet;

        type RrKey = (String, u16, u32, Vec<u8>);

        fn key(owner: &str, rtype: u16, ttl: u32, rdata: &[u8]) -> RrKey {
            (owner.to_string(), rtype, ttl, rdata.to_vec())
        }

        fn snapshot(zone: &InlineZone) -> HashSet<RrKey> {
            let mut out = HashSet::new();
            for (_k, data) in zone.store.iter_data().unwrap() {
                for r in &data.records {
                    out.insert(key(&data.owner, r.rtype, r.ttl, &r.rdata));
                }
            }
            for (_k, sigs) in zone.store.iter_rrsigs().unwrap() {
                for s in sigs {
                    out.insert(key(&s.owner, T_RRSIG, s.ttl, &s.rdata));
                }
            }
            if let Some(params) = zone.cfg.nsec3.as_ref() {
                for (_h, node) in zone.store.iter_nsec3s().unwrap() {
                    let rdata = Nsec3Record {
                        owner: node.owner.clone(),
                        params: params.clone(),
                        next_hash: node.next_hash,
                        bitmap: node.bitmap.clone(),
                    }
                    .rdata_wire();
                    out.insert(key(&node.owner, T_NSEC3, node.ttl, &rdata));
                }
            }
            out
        }

        fn bind_apply(
            start: &HashSet<RrKey>,
            changes: &[RrChange],
        ) -> Result<HashSet<RrKey>, String> {
            let mut cur = start.clone();
            for ch in changes.iter().filter(|c| !c.add && c.rtype != T_SOA) {
                let k = key(&ch.owner, ch.rtype, ch.ttl, &ch.rdata);
                if !cur.remove(&k) {
                    return Err(format!(
                        "del not exact owner={} type={} ttl={}",
                        ch.owner, ch.rtype, ch.ttl
                    ));
                }
            }
            for ch in changes.iter().filter(|c| c.add && c.rtype != T_SOA) {
                cur.insert(key(&ch.owner, ch.rtype, ch.ttl, &ch.rdata));
            }
            Ok(cur)
        }

        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "example.com.").unwrap();
        let zonefile = dir.path().join("example.com.zone");
        fs::write(
            &zonefile,
            "example.com. 3600 IN SOA ns.example.com. a.example.com. 1 7200 3600 1209600 3600\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n\
             www.example.com. 300 IN A 192.0.2.80\n",
        )
        .unwrap();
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
            expiration: (now + 14 * 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let rules = vec![crate::apex_txt::ApexTxtRule::new(
            "^#Unsigned_Serial:",
            "#Unsigned_Serial: {serial}",
            None,
        )
        .unwrap()];
        bootstrap_from_zonefile_with(&mut zone, &zonefile, now, 3600, &rules).unwrap();
        let start = snapshot(&zone);

        let diff = apply_upstream_ixfr(
            &mut zone,
            &[UnsignedDelta::add(
                "demo.example.com.",
                T_A,
                300,
                vec![198, 51, 100, 1],
            )],
            2,
            &rules,
            false,
        )
        .unwrap();

        assert!(
            bind_apply(&start, &diff.changes).is_err(),
            "raw same-serial rewrite must not be BIND-applicable"
        );
        let coalesced = coalesce_changes(&diff.changes);
        let applied = bind_apply(&start, &coalesced).expect("coalesced IXFR must apply");
        let end = snapshot(&zone);
        let without_soa = |set: HashSet<RrKey>| {
            set.into_iter()
                .filter(|(_, rtype, _, _)| *rtype != T_SOA)
                .collect::<HashSet<_>>()
        };
        assert_eq!(without_soa(applied), without_soa(end));
    }

    #[test]
    fn ixfr_ignores_ns_merge_owned_apex_ns() {
        use crate::inline::peer_ns::{PeerNs, PeerNsOrigin, LOCAL_PROVIDER};
        use crate::name::wire::to_wire_name;
        use crate::rr::types::T_NS;

        let (_dir, mut zone) = zone_with_example();
        zone.ns_merge = true;
        zone.peer_ns = vec![PeerNs {
            name: "ns.example.com.".into(),
            provider: LOCAL_PROVIDER.into(),
            a: vec!["192.0.2.1".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        }];
        let rogue = to_wire_name("ns-rogue.example.com.").unwrap();
        let before_ns: Vec<_> = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap()
            .records
            .iter()
            .filter(|r| r.rtype == T_NS)
            .map(|r| r.rdata.clone())
            .collect();
        assert_eq!(before_ns.len(), 1);

        apply_upstream_ixfr(
            &mut zone,
            &[
                UnsignedDelta::add("example.com.", T_NS, 3600, rogue.clone()),
                UnsignedDelta::add("demo2.example.com.", T_A, 300, vec![198, 51, 100, 2]),
            ],
            7,
            &[],
            false,
        )
        .unwrap();

        let after_ns: Vec<_> = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap()
            .records
            .iter()
            .filter(|r| r.rtype == T_NS)
            .map(|r| r.rdata.clone())
            .collect();
        assert_eq!(after_ns, before_ns);
        assert!(!after_ns.contains(&rogue));
        assert!(zone
            .store
            .get_data(&zone.owner_key("demo2.example.com.").unwrap())
            .unwrap()
            .is_some());
    }

    #[test]
    fn axfr_strips_upstream_ns_when_ns_merge() {
        use crate::inline::peer_ns::{PeerNs, PeerNsOrigin, LOCAL_PROVIDER};
        use crate::inline::view::WireRr;
        use crate::name::wire::to_wire_name;
        use crate::rr::types::{T_NS, T_SOA};

        let (_dir, mut zone) = zone_with_example();
        zone.ns_merge = true;
        zone.peer_ns = vec![PeerNs {
            name: "ns.example.com.".into(),
            provider: LOCAL_PROVIDER.into(),
            a: vec!["192.0.2.1".into()],
            aaaa: vec![],
            ttl: 3600,
            origin: PeerNsOrigin::Api,
        }];
        let ns_local = to_wire_name("ns.example.com.").unwrap();
        let ns_rogue = to_wire_name("ns-rogue.example.com.").unwrap();
        let mut soa = Vec::new();
        soa.extend_from_slice(&ns_local);
        soa.extend_from_slice(b"\x01a\x07example\x03com\x00");
        soa.extend_from_slice(&9u32.to_be_bytes());
        soa.extend_from_slice(&7200u32.to_be_bytes());
        soa.extend_from_slice(&3600u32.to_be_bytes());
        soa.extend_from_slice(&1_209_600u32.to_be_bytes());
        soa.extend_from_slice(&3600u32.to_be_bytes());
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let rrs = vec![
            WireRr {
                owner: "example.com.".into(),
                rtype: T_SOA,
                ttl: 3600,
                rdata: soa,
            },
            WireRr {
                owner: "example.com.".into(),
                rtype: T_NS,
                ttl: 3600,
                rdata: ns_rogue.clone(),
            },
            WireRr {
                owner: "example.com.".into(),
                rtype: T_NS,
                ttl: 3600,
                rdata: ns_local.clone(),
            },
            WireRr {
                owner: "ns.example.com.".into(),
                rtype: T_A,
                ttl: 3600,
                rdata: vec![192, 0, 2, 1],
            },
            WireRr {
                owner: "ns-rogue.example.com.".into(),
                rtype: T_A,
                ttl: 3600,
                rdata: vec![192, 0, 2, 99],
            },
        ];
        load_axfr_into_zone(&mut zone, &rrs, now, &[], false).unwrap();
        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        let ns: Vec<_> = apex
            .records
            .iter()
            .filter(|r| r.rtype == T_NS)
            .map(|r| r.rdata.clone())
            .collect();
        assert_eq!(ns, vec![ns_local]);
        assert!(!ns.contains(&ns_rogue));
        assert!(zone
            .store
            .get_data(&zone.owner_key("ns-rogue.example.com.").unwrap())
            .unwrap()
            .is_none());
    }

    #[test]
    fn axfr_unsign_strips_dnssec_and_skips_local_sign() {
        use crate::inline::dnssec_mode::DnssecMode;
        use crate::inline::view::WireRr;
        use crate::name::wire::to_wire_name;
        use crate::rr::types::{T_DNSKEY, T_RRSIG};

        let (_dir, mut zone) = zone_with_example();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let soa = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap()
            .rrset(types::T_SOA)
            .into_iter()
            .next()
            .unwrap()
            .clone();
        let ns = to_wire_name("ns.example.com.").unwrap();
        let rrs = vec![
            WireRr {
                owner: "example.com.".into(),
                rtype: types::T_SOA,
                ttl: 3600,
                rdata: soa.rdata.clone(),
            },
            WireRr {
                owner: "example.com.".into(),
                rtype: types::T_NS,
                ttl: 3600,
                rdata: ns,
            },
            WireRr {
                owner: "example.com.".into(),
                rtype: T_DNSKEY,
                ttl: 3600,
                rdata: vec![0, 3, 8, 1, 2, 3, 4],
            },
            WireRr {
                owner: "example.com.".into(),
                rtype: T_RRSIG,
                ttl: 3600,
                rdata: vec![0, 48, 0, 0],
            },
            WireRr {
                owner: "www.example.com.".into(),
                rtype: T_A,
                ttl: 300,
                rdata: vec![192, 0, 2, 80],
            },
        ];
        load_axfr_into_zone_with(&mut zone, &rrs, now, &[], false, DnssecMode::Unsign, false)
            .unwrap();
        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        assert!(!apex.records.iter().any(|r| r.rtype == T_DNSKEY));
        assert!(!apex.records.iter().any(|r| types::is_dnssec_meta(r.rtype)));
        assert!(zone.keys.is_empty());
        // Unsign path must not invent local DNSKEY/NSEC material.
        assert!(zone
            .store
            .rrsig_keys_for_owner(&zone.apex_key().unwrap())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn strip_local_dnssec_clears_apex_keys() {
        let (_dir, mut zone) = zone_with_example();
        assert!(!zone.keys.is_empty());
        let apex_before = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        assert!(apex_before
            .records
            .iter()
            .any(|r| r.rtype == types::T_DNSKEY));
        strip_local_dnssec(&mut zone).unwrap();
        assert!(zone.keys.is_empty());
        let apex = zone
            .store
            .get_data(&zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        assert!(!apex
            .records
            .iter()
            .any(|r| types::is_apex_dnssec_material(r.rtype)));
        assert!(zone
            .store
            .rrsig_keys_for_owner(&zone.apex_key().unwrap())
            .unwrap()
            .is_empty());
    }

    fn axfr_with_zonemd(serial: u32, corrupt: bool) -> Vec<WireRr> {
        use crate::cli::ZonemdHash;
        use crate::inline::import_zonemd::{simple_digest_for_test, zonemd_rdata};
        use crate::name::wire::to_wire_name;
        use crate::rr::types::{T_A, T_NS, T_SOA, T_ZONEMD};

        let mut soa = Vec::new();
        soa.extend(to_wire_name("ns.example.com.").unwrap());
        soa.extend(to_wire_name("a.example.com.").unwrap());
        soa.extend_from_slice(&serial.to_be_bytes());
        soa.extend_from_slice(&7200u32.to_be_bytes());
        soa.extend_from_slice(&3600u32.to_be_bytes());
        soa.extend_from_slice(&1_209_600u32.to_be_bytes());
        soa.extend_from_slice(&3600u32.to_be_bytes());
        let mut rrs = vec![
            WireRr {
                owner: "example.com.".into(),
                rtype: T_SOA,
                ttl: 3600,
                rdata: soa.clone(),
            },
            WireRr {
                owner: "example.com.".into(),
                rtype: T_NS,
                ttl: 3600,
                rdata: to_wire_name("ns.example.com.").unwrap(),
            },
            WireRr {
                owner: "www.example.com.".into(),
                rtype: T_A,
                ttl: 300,
                rdata: vec![192, 0, 2, 80],
            },
        ];
        let digest = simple_digest_for_test("example.com.", ZonemdHash::Sha384, &rrs).unwrap();
        let mut zd = zonemd_rdata(serial, 1, 1, &digest);
        if corrupt {
            zd[6] ^= 0xff;
        }
        rrs.push(WireRr {
            owner: "example.com.".into(),
            rtype: T_ZONEMD,
            ttl: 3600,
            rdata: zd,
        });
        rrs.push(WireRr {
            owner: "example.com.".into(),
            rtype: T_SOA,
            ttl: 3600,
            rdata: soa,
        });
        rrs
    }

    #[test]
    fn axfr_accepts_matching_import_zonemd() {
        let (_dir, mut zone) = zone_with_example();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        load_axfr_into_zone(&mut zone, &axfr_with_zonemd(9, false), now, &[], false).unwrap();
        assert_eq!(zone.unsigned_soa_serial(), 9);
    }

    #[test]
    fn axfr_rejects_bad_import_zonemd() {
        let (_dir, mut zone) = zone_with_example();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let err = load_axfr_into_zone(&mut zone, &axfr_with_zonemd(9, true), now, &[], false)
            .unwrap_err();
        assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
    }

    #[test]
    fn axfr_ignore_bad_import_zonemd_accepts_mismatch() {
        let (_dir, mut zone) = zone_with_example();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        load_axfr_into_zone_with(
            &mut zone,
            &axfr_with_zonemd(9, true),
            now,
            &[],
            false,
            crate::inline::dnssec_mode::DnssecMode::StripResign,
            true,
        )
        .unwrap();
        assert_eq!(zone.unsigned_soa_serial(), 9);
    }
}
