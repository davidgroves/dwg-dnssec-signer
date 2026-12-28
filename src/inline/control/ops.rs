//! Sync operations against [`ServeState`] (called from `spawn_blocking`).

use crate::crypto::keyfile::parse_private_file;
use crate::crypto::rollover::{load_roll_state, RolloverStrategyPatch};
use crate::crypto::rollover::{StartRolloverOpts, TimingPolicy};
use crate::crypto::Algorithm;
use crate::inline::observe::{self, get_log_level, set_log_level, LogLevel};
use crate::inline::reload::{reload_from_context, ReloadContext};
use crate::inline::rollover_api::{
    ds_suggest_payload, list_keys_with_strategy, parse_ack, parse_method, rollover_abort,
    rollover_ack, rollover_advance, rollover_reconcile, rollover_rollback, rollover_safe_abort,
    rollover_start, strategy_clear_override, strategy_set_override, strategy_view,
};
use crate::inline::serve::{
    lock_state, lock_zone, CatalogRuntime, RefreshRequest, ServeState, ZoneRole, ZoneRuntime,
};
use crate::inline::state::InlineZone;
use crate::mem::current_rss;
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::types::{
    CsyncMutateResponse, CsyncSetBody, CsyncStatusResponse, KeysMintBody, KeysReloadResponse,
    LogLevelResponse, MetricsSnapshot, MultiSignerAdvanceBody, MultiSignerJoinBody,
    MultiSignerLeaveBody, MultiSignerRecipeSummary, MultiSignerStatusResponse, NotifyResponse,
    PeerDnskeyAddBody, PeerDnskeyListResponse, PeerDnskeyMutateResponse, PeerDnskeySummary,
    PeerNsAddBody, PeerNsMutateResponse, PeerNsSummary, PublishResponse, RefreshQueued,
    ReloadResponse, ReloadSkipped, ResignToggleResponse, ReviewDecisionResponse, ReviewSummary,
    RolloverAckBody, RolloverAdvanceBody, RolloverStartBody, RolloverStrategyPutBody, ShutdownBody,
    ShutdownResponse, SkrImportBody, SkrImportResponse, SkrStatusResponse, StatusResponse,
    ZoneGateResponse, ZoneKeySummary, ZoneMetricSnap, ZoneSummary,
};

pub fn normalize_apex(apex: &str) -> String {
    InlineZone::normalize_owner(apex)
}

fn zone_arc(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Option<Arc<Mutex<crate::inline::serve::ZoneRuntime>>> {
    lock_state(state).zone_arc(apex)
}

pub fn status(state: &Arc<Mutex<ServeState>>, listen: &str) -> StatusResponse {
    let st = lock_state(state);
    let rss_limit = st.memory_limit.map(|n| n as u64);
    StatusResponse {
        listen: listen.to_string(),
        zones: st.zones.len(),
        log_level: get_log_level()
            .unwrap_or(LogLevel::Info)
            .as_str()
            .to_string(),
        rss_bytes: Some(current_rss() as u64),
        rss_limit_bytes: rss_limit,
    }
}

pub fn list_zones(state: &Arc<Mutex<ServeState>>) -> Vec<ZoneSummary> {
    let (arcs, catalogs) = {
        let st = lock_state(state);
        (
            st.zones.values().map(Arc::clone).collect::<Vec<_>>(),
            st.catalogs.clone(),
        )
    };
    arcs.iter()
        .map(|z| zone_summary(&lock_zone(z), &catalogs))
        .collect()
}

pub fn get_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Option<ZoneSummary> {
    let apex = normalize_apex(apex);
    let (arc, catalogs) = {
        let st = lock_state(state);
        (st.zone_arc(&apex), st.catalogs.clone())
    };
    let arc = arc?;
    let rt = lock_zone(&arc);
    Some(zone_summary(&rt, &catalogs))
}

fn zone_summary(rt: &ZoneRuntime, catalogs: &BTreeMap<String, CatalogRuntime>) -> ZoneSummary {
    let resign_enabled = rt.resign.enabled;
    let (roll_phase, roll_method, roll_strategy, strategy_overridden) = roll_summary(rt);
    let (membership, catalog, template, settings_source) = membership_and_settings(rt, catalogs);
    let periodic = rt.publish.is_periodic();
    let interval = rt.publish.interval_secs;
    let (dirty_for_secs, next_publish_secs) = if rt.pending.dirty {
        let dirty_for = rt
            .pending
            .dirty_since
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        // No countdown while blocked/frozen — auto publish will not fire.
        let next = if periodic && !rt.blocked && !rt.frozen {
            Some(interval.saturating_sub(dirty_for))
        } else {
            None
        };
        (Some(dirty_for), next)
    } else {
        (None, None)
    };
    ZoneSummary {
        apex: rt.apex().to_string(),
        role: match &rt.role {
            ZoneRole::Static => "static".into(),
            ZoneRole::Catalog => "catalog".into(),
            ZoneRole::CatalogMember { .. } => "catalog_member".into(),
        },
        published_serial: rt.published_serial(),
        working_serial: rt.zone.soa_serial(),
        unsigned_serial: rt.zone.unsigned_soa_serial(),
        dirty: rt.pending.dirty,
        publish_mode: if periodic {
            "periodic".into()
        } else {
            "stream".into()
        },
        publish_interval_secs: if periodic { interval } else { 0 },
        dirty_for_secs,
        next_publish_secs,
        has_upstream: rt.has_upstream(),
        primaries: rt.upstreams.iter().map(|u| u.addr.clone()).collect(),
        notify_peers: rt.notify_peers.len(),
        journal_depth: rt.serve_journal_len(),
        resign_enabled,
        resign_paused: !resign_enabled,
        dnssec_mode: rt.dnssec_mode.as_str().to_string(),
        blocked: rt.blocked,
        frozen: rt.frozen,
        membership,
        catalog,
        template,
        settings_source,
        key_dir: rt.key_dir.display().to_string(),
        keys: zone_keys(rt),
        roll_phase,
        roll_method,
        roll_strategy,
        strategy_overridden,
        review_pending: rt.pending_review.is_some(),
    }
}

/// (phase, method, effective strategy name, overridden) from live state / sidecars.
fn roll_summary(rt: &ZoneRuntime) -> (Option<String>, Option<String>, Option<String>, bool) {
    if rt.key_dir.as_os_str().is_empty() {
        return (
            None,
            None,
            Some(rt.configured_strategy.display_name()),
            false,
        );
    }
    rt.with_live(|| {
        let roll = load_roll_state(&rt.key_dir).ok().flatten();
        let (strategy, overridden) = match strategy_view(&rt.configured_strategy, &rt.key_dir) {
            Ok(v) => (v.effective.display_name(), v.overridden),
            Err(_) => (rt.configured_strategy.display_name(), false),
        };
        let active = roll.as_ref().filter(|r| !r.phase.is_terminal());
        (
            active.map(|r| r.phase.as_str().to_string()),
            active.map(|r| r.method.as_str().to_string()),
            Some(strategy),
            overridden,
        )
    })
}

fn membership_and_settings(
    rt: &ZoneRuntime,
    catalogs: &BTreeMap<String, CatalogRuntime>,
) -> (String, Option<String>, Option<String>, String) {
    match &rt.role {
        ZoneRole::Static => ("config".into(), None, None, "config".into()),
        ZoneRole::Catalog => (
            "config".into(),
            Some(rt.apex().to_string()),
            None,
            "config".into(),
        ),
        ZoneRole::CatalogMember { catalog } => {
            let info = catalogs.get(catalog).and_then(|c| c.members.get(rt.apex()));
            let template = info.map(|i| i.template.clone());
            let settings_source = if info.map(|i| i.props_fingerprint != 0).unwrap_or(false) {
                "template_with_catalog_props".into()
            } else {
                "template".into()
            };
            (
                "catalog".into(),
                Some(catalog.clone()),
                template,
                settings_source,
            )
        }
    }
}

fn zone_keys(rt: &ZoneRuntime) -> Vec<ZoneKeySummary> {
    // Match rollover heuristic: with no dedicated ZSK, SEP keys are CSKs
    // (single-key or CSK roll). SEP + ZSK ⇒ classic KSK/ZSK split.
    let has_zsk = rt.zone.keys.iter().any(|k| {
        let revoked = k.flags & 0x80 != 0;
        let sep = k.flags & 0x01 != 0;
        !revoked && !sep
    });
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    rt.zone
        .keys
        .iter()
        .map(|k| {
            let (storage, hsm_server) = key_storage(&k.private_file);
            let role = key_role_label(k.flags, has_zsk);
            let state = crate::crypto::rollover::infer_key_effective_state(k, now).as_str();
            ZoneKeySummary {
                key_tag: k.key_tag,
                algorithm: k.algorithm.number(),
                algorithm_name: k.algorithm.mnemonic().to_string(),
                flags: k.flags,
                role,
                state: state.to_string(),
                publish: k.publish,
                activate: k.activate,
                inactive: k.inactive,
                delete: k.delete,
                storage,
                hsm_server,
                key_file: k.key_file.display().to_string(),
                origin: "local".into(),
                provider: None,
            }
        })
        .chain(rt.zone.peer_dnskeys.iter().map(|p| {
            let alg_name = Algorithm::from_number(p.algorithm)
                .map(|a| a.mnemonic().to_string())
                .unwrap_or_else(|_| format!("ALG{}", p.algorithm));
            ZoneKeySummary {
                key_tag: p.key_tag,
                algorithm: p.algorithm,
                algorithm_name: alg_name,
                flags: p.flags,
                role: "zsk".into(),
                state: "published".into(),
                publish: None,
                activate: None,
                inactive: None,
                delete: None,
                storage: "external".into(),
                hsm_server: None,
                key_file: p
                    .source
                    .as_ref()
                    .map(|s| s.display().to_string())
                    .unwrap_or_default(),
                origin: "peer".into(),
                provider: p.provider.clone(),
            }
        }))
        .collect()
}

fn key_role_label(flags: u16, has_zsk: bool) -> String {
    let revoked = flags & 0x80 != 0;
    let sep = flags & 0x01 != 0;
    let base = if !sep {
        "zsk"
    } else if has_zsk {
        "ksk"
    } else {
        "csk"
    };
    if revoked {
        format!("revoked_{base}")
    } else {
        base.into()
    }
}

fn key_storage(private_path: &std::path::Path) -> (String, Option<String>) {
    let Ok(txt) = std::fs::read_to_string(private_path) else {
        return ("unknown".into(), None);
    };
    let Ok(fields) = parse_private_file(&txt) else {
        return ("unknown".into(), None);
    };
    match fields
        .get("Engine")
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("pkcs11") => ("pkcs11".into(), fields.get("Server").cloned()),
        Some("kmip") => ("kmip".into(), fields.get("Server").cloned()),
        Some("tpm") => ("tpm".into(), fields.get("Server").cloned()),
        Some("pkcs8") => ("pkcs8".into(), None),
        Some(_) => ("unknown".into(), fields.get("Server").cloned()),
        None => ("disk".into(), None),
    }
}

pub fn set_blocked(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    blocked: bool,
) -> Result<ZoneGateResponse> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let egress = {
        let mut rt = lock_zone(&arc);
        rt.blocked = blocked;
        let _ = rt.persist_publish_gates();
        if !blocked {
            // Unblock: publish if dirty and due (unless still frozen), then NOTIFY.
            let mut plan = crate::inline::serve::EgressPlan::none();
            if !rt.frozen && rt.publish.is_periodic() && rt.pending.dirty {
                let interval = std::time::Duration::from_secs(rt.publish.interval_secs.max(1));
                if rt.pending.publish_due(interval) {
                    if let Ok((true, eg)) = rt.publish_now() {
                        plan = eg;
                    }
                }
            }
            if plan.is_empty() && !rt.frozen {
                plan = rt.notify_plan();
            }
            plan
        } else {
            crate::inline::serve::EgressPlan::none()
        }
    };
    egress.execute();
    observe::emit_lifecycle(
        if blocked {
            "zone.block"
        } else {
            "zone.unblock"
        },
        &[
            ("zone", serde_json::json!(apex)),
            ("source", serde_json::json!("control")),
        ],
    );
    let (blocked, frozen) = {
        let rt = lock_zone(&arc);
        (rt.blocked, rt.frozen)
    };
    Ok(ZoneGateResponse {
        apex,
        blocked,
        frozen,
    })
}

pub fn set_frozen(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    frozen: bool,
) -> Result<ZoneGateResponse> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    {
        let mut rt = lock_zone(&arc);
        rt.frozen = frozen;
        let _ = rt.persist_publish_gates();
        // Unfreeze: do not auto-publish; timer / manual publish decides.
    }
    observe::emit_lifecycle(
        if frozen {
            "zone.freeze"
        } else {
            "zone.unfreeze"
        },
        &[
            ("zone", serde_json::json!(apex)),
            ("source", serde_json::json!("control")),
        ],
    );
    let (blocked, frozen) = {
        let rt = lock_zone(&arc);
        (rt.blocked, rt.frozen)
    };
    Ok(ZoneGateResponse {
        apex,
        blocked,
        frozen,
    })
}

pub fn set_resign_enabled(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    enabled: bool,
) -> Result<ResignToggleResponse> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    {
        let mut rt = lock_zone(&arc);
        rt.resign.enabled = enabled;
    }
    observe::emit_lifecycle(
        if enabled {
            "zone.resign_resume"
        } else {
            "zone.resign_pause"
        },
        &[
            ("zone", serde_json::json!(apex)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(ResignToggleResponse {
        apex,
        resign_enabled: enabled,
        resign_paused: !enabled,
    })
}

pub fn set_resign_enabled_all(
    state: &Arc<Mutex<ServeState>>,
    enabled: bool,
) -> Result<Vec<ResignToggleResponse>> {
    let arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    let mut out = Vec::with_capacity(arcs.len());
    for arc in arcs {
        let apex = {
            let mut rt = lock_zone(&arc);
            rt.resign.enabled = enabled;
            rt.apex().to_string()
        };
        out.push(ResignToggleResponse {
            apex,
            resign_enabled: enabled,
            resign_paused: !enabled,
        });
    }
    observe::emit_lifecycle(
        if enabled {
            "daemon.resign_resume"
        } else {
            "daemon.resign_pause"
        },
        &[
            ("zones", serde_json::json!(out.len())),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(out)
}

pub fn metrics_snapshot(state: &Arc<Mutex<ServeState>>) -> MetricsSnapshot {
    let (rss_limit_bytes, zones, arcs): (Option<u64>, usize, Vec<_>) = {
        let st = lock_state(state);
        let rss_limit = st.memory_limit.map(|n| n as u64);
        let zones = st.zones.len();
        (
            rss_limit,
            zones,
            st.zones.values().map(Arc::clone).collect(),
        )
    };
    let mut dirty_zones = 0usize;
    let mut per_zone = Vec::with_capacity(arcs.len());
    for arc in &arcs {
        let rt = lock_zone(arc);
        if rt.pending.dirty {
            dirty_zones += 1;
        }
        per_zone.push(ZoneMetricSnap {
            apex: rt.apex().to_string(),
            published_serial: rt.published_serial(),
            working_serial: rt.zone.soa_serial(),
            dirty: rt.pending.dirty,
            journal_depth: rt.serve_journal_len(),
            resign_enabled: rt.resign.enabled,
        });
    }
    let (
        dns_requests_total,
        xfr_out_total,
        xfr_in_total,
        resign_examined_total,
        resign_resigned_total,
    ) = counter_totals();
    MetricsSnapshot {
        rss_bytes: Some(current_rss() as u64),
        rss_limit_bytes,
        zones,
        dirty_zones,
        dns_requests_total,
        xfr_out_total,
        xfr_in_total,
        resign_examined_total,
        resign_resigned_total,
        per_zone,
    }
}

fn counter_totals() -> (u64, u64, u64, u64, u64) {
    let Some(m) = observe::metrics() else {
        return (0, 0, 0, 0, 0);
    };
    let mut dns = 0u64;
    let mut xfr_out = 0u64;
    let mut xfr_in = 0u64;
    let mut examined = 0u64;
    let mut resigned = 0u64;
    for fam in m.registry.gather() {
        let name = fam.name();
        let sum: u64 = fam
            .get_metric()
            .iter()
            .map(|metric| {
                metric
                    .get_counter()
                    .as_ref()
                    .map(|c| c.value() as u64)
                    .unwrap_or(0)
            })
            .sum();
        match name {
            "inline_dns_requests_total" => dns = sum,
            "inline_xfr_out_total" => xfr_out = sum,
            "inline_xfr_in_total" => xfr_in = sum,
            "inline_resign_examined" => examined = sum,
            "inline_resign_resigned" => resigned = sum,
            _ => {}
        }
    }
    (dns, xfr_out, xfr_in, examined, resigned)
}

pub fn list_transfers(
    state: &Arc<Mutex<ServeState>>,
    filter: crate::inline::xfr_session::TransferFilter,
) -> crate::inline::xfr_session::TransferList {
    let (xfr, connections, axfr_inflight) = {
        let st = lock_state(state);
        (
            Arc::clone(&st.xfr),
            st.conn_count(),
            st.axfr_inflight.load(std::sync::atomic::Ordering::Relaxed),
        )
    };
    let mut list = xfr.list(&filter);
    list.connections = connections;
    list.axfr_inflight = axfr_inflight;
    let zones: Vec<(String, Arc<Mutex<ZoneRuntime>>)> = {
        let st = lock_state(state);
        st.zones
            .iter()
            .map(|(apex, arc)| (apex.clone(), Arc::clone(arc)))
            .collect()
    };
    let serials: Vec<(String, u32, usize)> = zones
        .into_iter()
        .map(|(apex, arc)| {
            let rt = lock_zone(&arc);
            (apex, rt.published_serial(), rt.serve_journal_len())
        })
        .collect();
    for z in &mut list.zones {
        if let Some((_, serial, depth)) = serials.iter().find(|(apex, _, _)| {
            apex.trim_end_matches('.')
                .eq_ignore_ascii_case(z.zone.trim_end_matches('.'))
        }) {
            z.journal_depth = *depth;
            for p in &mut z.peers {
                p.published_serial = *serial;
            }
        }
    }
    list
}

pub fn get_transfer(
    state: &Arc<Mutex<ServeState>>,
    id: &str,
) -> Option<crate::inline::xfr_session::TransferDetail> {
    let id = crate::inline::xfr_session::parse_id(id)?;
    let xfr = lock_state(state).xfr.clone();
    xfr.get(id)
}

pub fn live_transfer_zone_direction(
    state: &Arc<Mutex<ServeState>>,
    id: &str,
) -> Option<(String, crate::inline::xfr_session::XfrDirection)> {
    let id = crate::inline::xfr_session::parse_id(id)?;
    let xfr = lock_state(state).xfr.clone();
    xfr.live_zone_direction(id)
}

pub fn cancel_transfer(
    state: &Arc<Mutex<ServeState>>,
    id: &str,
) -> crate::inline::xfr_session::CancelTransfer {
    let Some(id) = crate::inline::xfr_session::parse_id(id) else {
        return crate::inline::xfr_session::CancelTransfer::NotFound;
    };
    let xfr = lock_state(state).xfr.clone();
    xfr.cancel_outbound(id)
}

pub fn zone_transfers(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    mut filter: crate::inline::xfr_session::TransferFilter,
) -> Option<(
    crate::inline::xfr_session::TransferList,
    crate::inline::xfr_session::ZoneTransferFacts,
)> {
    let (xfr, arc, connections, axfr_inflight) = {
        let st = lock_state(state);
        let arc = st.get(apex)?;
        (
            Arc::clone(&st.xfr),
            arc,
            st.conn_count(),
            st.axfr_inflight.load(std::sync::atomic::Ordering::Relaxed),
        )
    };
    let (serial, journal_depth) = {
        let rt = lock_zone(&arc);
        (rt.published_serial(), rt.serve_journal_len())
    };
    filter.zone = Some(apex.to_string());
    let mut list = xfr.list(&filter);
    list.connections = connections;
    list.axfr_inflight = axfr_inflight;
    let mut facts = xfr.zone_facts(apex, serial);
    facts.journal_depth = journal_depth;
    if let Some(z) = list.zones.iter_mut().find(|z| {
        z.zone.eq_ignore_ascii_case(apex)
            || z.zone
                .trim_end_matches('.')
                .eq_ignore_ascii_case(apex.trim_end_matches('.'))
    }) {
        z.journal_depth = journal_depth;
        for p in &mut z.peers {
            p.published_serial = serial;
        }
    } else {
        list.zones.push(facts.clone());
    }
    Some((list, facts))
}

pub fn request_shutdown(
    state: &Arc<Mutex<ServeState>>,
    body: ShutdownBody,
) -> Result<ShutdownResponse> {
    let st = lock_state(state);
    if !st.request_shutdown() {
        bail!("not_serving");
    }
    if !body.wait {
        return Ok(ShutdownResponse {
            shutting_down: true,
            complete: st.shutdown_complete(),
            connections_remaining: st.conn_count(),
            waited_ms: None,
            detail: Some("accept stopped; drain continues in the serve thread".into()),
        });
    }
    drop(st);
    let timeout = std::time::Duration::from_secs(body.timeout_secs.max(1));
    let start = std::time::Instant::now();
    loop {
        {
            let st = lock_state(state);
            if st.shutdown_complete() {
                return Ok(ShutdownResponse {
                    shutting_down: true,
                    complete: true,
                    connections_remaining: st.conn_count(),
                    waited_ms: Some(start.elapsed().as_millis() as u64),
                    detail: None,
                });
            }
            if start.elapsed() >= timeout {
                return Ok(ShutdownResponse {
                    shutting_down: true,
                    complete: false,
                    connections_remaining: st.conn_count(),
                    waited_ms: Some(start.elapsed().as_millis() as u64),
                    detail: Some("timeout waiting for drain; process may still be flushing".into()),
                });
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

pub fn queue_refresh(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    force: bool,
    axfr: bool,
) -> Result<RefreshQueued> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    if !rt.has_upstream() {
        bail!("no_upstream");
    }
    if rt.refresh_tx.is_none() {
        bail!("refresh_not_armed");
    }
    rt.queue_refresh(RefreshRequest { force, axfr });
    observe::emit_lifecycle(
        "zone.refresh_queued",
        &[
            ("zone", serde_json::json!(apex)),
            ("force", serde_json::json!(force)),
            ("axfr", serde_json::json!(axfr)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(RefreshQueued {
        queued: true,
        force,
        axfr,
    })
}

pub fn notify_now(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<NotifyResponse> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let (peers, plan) = {
        let rt = lock_zone(&arc);
        (rt.notify_peers.len(), rt.notify_plan_manual())
    };
    let sent = !plan.is_empty();
    plan.execute();
    observe::emit_lifecycle(
        "notify.out",
        &[
            ("zone", serde_json::json!(apex)),
            ("peers", serde_json::json!(peers)),
            ("source", serde_json::json!("control")),
            ("sent", serde_json::json!(sent)),
        ],
    );
    Ok(NotifyResponse { sent, peers })
}

pub fn publish_now(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<PublishResponse> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let (published, egress) = {
        let mut rt = lock_zone(&arc);
        rt.publish_now_manual()?
    };
    egress.execute();
    Ok(PublishResponse { published })
}

pub fn read_log_level() -> LogLevelResponse {
    LogLevelResponse {
        level: get_log_level()
            .unwrap_or(LogLevel::Info)
            .as_str()
            .to_string(),
    }
}

pub fn write_log_level(level: &str) -> Result<LogLevelResponse> {
    let Some(parsed) = LogLevel::try_parse(level) else {
        bail!("bad_level");
    };
    set_log_level(parsed);
    observe::emit_lifecycle(
        "daemon.log_level",
        &[("level", serde_json::json!(parsed.as_str()))],
    );
    Ok(LogLevelResponse {
        level: parsed.as_str().to_string(),
    })
}

pub fn reload_config(
    reload: &Option<Arc<ReloadContext>>,
    state: &Arc<Mutex<ServeState>>,
) -> Result<ReloadResponse> {
    let Some(ctx) = reload else {
        bail!("reload_unavailable");
    };
    let report = reload_from_context(ctx, state)?;
    Ok(ReloadResponse {
        added: report.added,
        removed: report.removed,
        updated: report.updated,
        skipped: report
            .skipped
            .into_iter()
            .map(|s| ReloadSkipped {
                class: s.class.as_str().to_string(),
                setting: s.setting,
                zone: s.zone,
                action: s.action,
            })
            .collect(),
    })
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// Overlay request timing fields onto the zone strategy baseline (or defaults).
fn timing_from_body(body: &RolloverStartBody, base: TimingPolicy) -> TimingPolicy {
    let mut t = base;
    if let Some(v) = body.timing_ttl_dnskey {
        t.ttl_dnskey = v;
    }
    if let Some(v) = body.timing_ttl_ds {
        t.ttl_ds = v;
    }
    if let Some(v) = body.timing_ttl_data {
        t.ttl_data = v;
    }
    if let Some(v) = body.timing_signature_validity {
        t.signature_validity = v;
    }
    if let Some(v) = body.timing_propagation_delay {
        t.propagation_delay = v;
    }
    if let Some(v) = body.timing_publish_safety {
        t.publish_safety = v;
    }
    if let Some(v) = body.timing_retire_safety {
        t.retire_safety = v;
    }
    if let Some(v) = body.timing_parent_registration_delay {
        t.parent_registration_delay = v;
    }
    t
}

/// Reload BIND keys from the zone's key_dir and sync apex DNSKEY.
pub fn keys_reload(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<KeysReloadResponse> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let (status, diff) = rt.reload_keys_for_roll(now)?;
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => crate::inline::serve::EgressPlan::none(),
    };
    let phase = status.roll.as_ref().map(|r| r.phase.clone());
    let key_count = status.keys.len();
    drop(rt);
    egress.execute();
    observe::emit_lifecycle(
        "zone.keys_reload",
        &[
            ("zone", serde_json::json!(apex)),
            ("key_count", serde_json::json!(key_count)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(KeysReloadResponse {
        ok: true,
        zone: apex,
        key_count,
        phase,
    })
}

/// Min seconds between automatic parent-DS / DNSKEY probes (SSE / status polls).
fn evidence_probe_min_secs() -> i64 {
    crate::tune::parent_evidence_probe_min_secs() as i64
}

struct CachedParentEvidence {
    probed_at: i64,
    ack_kind: String,
    report: crate::crypto::rollover::ParentEvidenceReport,
}

struct CachedDnskeyEvidence {
    probed_at: i64,
    phase: String,
    tags: Vec<u16>,
    report: crate::crypto::rollover::DnskeyEvidenceReport,
}

fn parent_evidence_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, CachedParentEvidence>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, CachedParentEvidence>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn dnskey_evidence_cache(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, CachedDnskeyEvidence>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, CachedDnskeyEvidence>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn refresh_evidence_countdown(
    report: &crate::crypto::rollover::ParentEvidenceReport,
    now: i64,
) -> crate::crypto::rollover::ParentEvidenceReport {
    use crate::crypto::rollover::ParentEvidenceReport;
    if !report.content_ok {
        return report.clone();
    }
    let (Some(ttl_ds), Some(seen_at)) = (report.ttl_ds, report.seen_at) else {
        return report.clone();
    };
    let eligible_at = seen_at.saturating_add(i64::from(ttl_ds));
    if now < eligible_at {
        ParentEvidenceReport::pending_ttl(now, ttl_ds, seen_at)
    } else {
        ParentEvidenceReport::passed(now, ttl_ds, seen_at)
    }
}

/// Project key + roll status for a zone (reads key_dir + in-memory keys after optional freshness).
///
/// When `force_refresh_ds` / `force_refresh_dnskey` is true, bypass the matching probe throttle.
pub fn rollover_get(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<serde_json::Value> {
    rollover_get_opts(state, apex, false, false)
}

pub fn rollover_get_opts(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    force_refresh_ds: bool,
    force_refresh_dnskey: bool,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let (key_dir, parent_ds, dnskey_evidence) = {
        let rt = lock_zone(&arc);
        if rt.key_dir.as_os_str().is_empty() {
            bail!("no_key_dir");
        }
        (
            rt.key_dir.clone(),
            rt.parent_ds.clone(),
            rt.dnskey_evidence.clone(),
        )
    };
    let mut status = {
        let rt = lock_zone(&arc);
        let strategy = rt.effective_strategy();
        rt.with_live(|| list_keys_with_strategy(&apex, &key_dir, now, Some(&strategy)))?
    };
    // Attach live parent DS evidence when waiting on parent and evidence is required.
    // Must run under `with_live` so roll state (and TTL soak timestamps) are visible.
    if let Some(ref mut roll) = status.roll {
        if let Some(ref mut wop) = roll.waiting_on_parent {
            if let Some(ref cfg) = parent_ds {
                if cfg.require_parent_evidence {
                    let kind = crate::crypto::rollover::AckKind::parse(&wop.ack_kind)
                        .unwrap_or(crate::crypto::rollover::AckKind::ParentDsSeen);
                    let ack_kind = wop.ack_kind.clone();
                    let tsig = {
                        let st = lock_state(state);
                        cfg.resolve_tsig(&st.tsig).ok().flatten()
                    };
                    let cached = (!force_refresh_ds)
                        .then(|| {
                            parent_evidence_cache().lock().ok().and_then(|c| {
                                c.get(&apex).and_then(|e| {
                                    if e.ack_kind == ack_kind
                                        && now.saturating_sub(e.probed_at)
                                            < evidence_probe_min_secs()
                                    {
                                        Some(e.report.clone())
                                    } else {
                                        None
                                    }
                                })
                            })
                        })
                        .flatten();
                    let report = if let Some(cached) = cached {
                        refresh_evidence_countdown(&cached, now)
                    } else {
                        let rt = lock_zone(&arc);
                        let report = rt.with_live(|| {
                            crate::inline::parent_ds::evaluate_parent_evidence(
                                cfg,
                                &apex,
                                kind,
                                &key_dir,
                                tsig.as_ref(),
                            )
                        });
                        if let Ok(mut cache) = parent_evidence_cache().lock() {
                            cache.insert(
                                apex.clone(),
                                CachedParentEvidence {
                                    probed_at: now,
                                    ack_kind,
                                    report: report.clone(),
                                },
                            );
                        }
                        report
                    };
                    if !report.ok {
                        // Surface in advance_blocked_reason for older UI clients.
                        roll.advance_blocked_reason = Some(report.display_message());
                    } else {
                        // Clear stale fail text once evidence is ready.
                        if roll
                            .advance_blocked_reason
                            .as_deref()
                            .is_some_and(|s| s.starts_with("DS parent checks"))
                        {
                            roll.advance_blocked_reason = None;
                        }
                    }
                    // Refresh wait_explain once soak timestamps are known.
                    if report.content_ok && !report.ok {
                        if let Some(at) = report.eligible_at {
                            let ttl = report.ttl_ds.unwrap_or(0);
                            roll.wait_explain =
                                Some(crate::crypto::rollover::explain_ds_ttl_soak(ttl, at, now));
                        }
                    }
                    wop.evidence = Some(report);
                }
            }
        }

        // Live DNSKEY evidence for publish phases (in addition to ipublish timer).
        if dnskey_evidence.require_dnskey_evidence
            && crate::inline::dnskey_evidence::phase_needs_dnskey_evidence(&roll.phase)
        {
            let phase = roll.phase.clone();
            let tags = roll.new_key_tags.clone();
            let tsig = {
                let st = lock_state(state);
                dnskey_evidence.resolve_tsig(&st.tsig).ok().flatten()
            };
            let cached = (!force_refresh_dnskey)
                .then(|| {
                    dnskey_evidence_cache().lock().ok().and_then(|c| {
                        c.get(&apex).and_then(|e| {
                            if e.phase == phase
                                && e.tags == tags
                                && now.saturating_sub(e.probed_at) < evidence_probe_min_secs()
                            {
                                Some(e.report.clone())
                            } else {
                                None
                            }
                        })
                    })
                })
                .flatten();
            let report = if let Some(cached) = cached {
                cached
            } else {
                let report = crate::inline::dnskey_evidence::evaluate_dnskey_evidence(
                    &dnskey_evidence,
                    &apex,
                    &tags,
                    tsig.as_ref(),
                );
                if let Ok(mut cache) = dnskey_evidence_cache().lock() {
                    cache.insert(
                        apex.clone(),
                        CachedDnskeyEvidence {
                            probed_at: now,
                            phase,
                            tags,
                            report: report.clone(),
                        },
                    );
                }
                report
            };
            if !report.content_ok {
                // Timer/resign may already be clear; still block until DNSKEY is live.
                roll.can_advance = false;
                roll.advance_blocked_reason = Some(report.display_message());
            }
            roll.dnskey_evidence = Some(report);
        }
    }
    Ok(serde_json::to_value(status)?)
}

/// Active (non-terminal) rolls across all zones — payload for `GET /v1/rollover/stream`.
pub fn rollover_active_index(state: &Arc<Mutex<ServeState>>) -> serde_json::Value {
    let zones: Vec<serde_json::Value> = list_zones(state)
        .into_iter()
        .filter(|z| z.roll_phase.is_some())
        .map(|z| {
            serde_json::json!({
                "apex": z.apex,
                "roll_phase": z.roll_phase,
                "roll_method": z.roll_method,
                "roll_strategy": z.roll_strategy,
                "strategy_overridden": z.strategy_overridden,
            })
        })
        .collect();
    serde_json::json!({
        "ts": now_unix(),
        "zones": zones,
    })
}

pub fn rollover_start_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: RolloverStartBody,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.is_unsign() {
        bail!("zone is unsigned (dnssec_mode=unsign); cannot start a key rollover");
    }
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let strategy = rt.effective_strategy();
    if body.method.trim().is_empty() {
        bail!("method is required (pick an explicit rollover method)");
    }
    let method = Some(
        parse_method(&body.method).with_context(|| format!("unknown method {}", body.method))?,
    );
    // Use zone strategy timing (demo/manual short waits); body fields override.
    let timing = timing_from_body(&body, strategy.timing.clone().unwrap_or_default());
    let successor = body.successor.map(PathBuf::from);
    let algorithm = body
        .algorithm
        .as_deref()
        .map(Algorithm::parse_cli)
        .transpose()
        .context("parsing algorithm")?;
    let opts = StartRolloverOpts {
        method,
        successor,
        algorithm,
        timing: Some(timing),
        algorithm_csk: body.algorithm_csk.unwrap_or(false),
        bits: body.bits,
        purge_deleted_keys: Some(strategy.purge_deleted_keys),
        history_max: Some(strategy.history_max),
        prefer_method_zsk: strategy.method_zsk,
        prefer_method_ksk: strategy.method_ksk,
        mint_policy: strategy.mint_policy,
    };
    let hooks = rt.hooks.clone();
    let roll = rt.with_live(|| rollover_start(&apex, &key_dir, now, opts, hooks.as_ref()))?;
    let (_, diff) = rt.reload_keys_for_roll(now)?;
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => crate::inline::serve::EgressPlan::none(),
    };
    drop(rt);
    egress.execute();
    observe::emit_lifecycle(
        "zone.rollover_start",
        &[
            ("zone", serde_json::json!(apex)),
            ("phase", serde_json::json!(roll.phase.as_str())),
            ("method", serde_json::json!(roll.method.as_str())),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::to_value(roll)?)
}

/// Advance one phase. Pass `jfdi_reason` from the `X-DWG-JFDI` header to force past gates.
pub fn rollover_advance_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: RolloverAdvanceBody,
    jfdi_reason: Option<String>,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let (key_dir, hooks, dnskey_evidence) = {
        let rt = lock_zone(&arc);
        if rt.key_dir.as_os_str().is_empty() {
            bail!("no_key_dir");
        }
        if rt.pending_candidate.is_some() {
            bail!("candidate_pending: commit or discard the proposed candidate first");
        }
        (
            rt.key_dir.clone(),
            rt.hooks.clone(),
            rt.dnskey_evidence.clone(),
        )
    };
    if jfdi_reason.is_none() && dnskey_evidence.require_dnskey_evidence {
        let phase_tags = {
            let rt = lock_zone(&arc);
            rt.with_live(|| -> Result<Option<(String, Vec<u16>)>> {
                let roll = crate::crypto::rollover::load_roll_state(&key_dir)?;
                Ok(roll.map(|r| (r.phase.as_str().to_owned(), r.new_key_tags.clone())))
            })?
        };
        if let Some((phase, tags)) = phase_tags {
            let tsig = {
                let st = lock_state(state);
                dnskey_evidence.resolve_tsig(&st.tsig)?
            };
            crate::inline::dnskey_evidence::require_for_advance(
                &dnskey_evidence,
                &apex,
                &phase,
                &tags,
                tsig.as_ref(),
            )?;
        }
    }
    let mut rt = lock_zone(&arc);
    if let Some(ref reason) = jfdi_reason {
        observe::emit_lifecycle(
            "rollover.jfdi",
            &[
                ("zone", serde_json::json!(apex)),
                ("reason", serde_json::json!(reason)),
                ("source", serde_json::json!("control")),
            ],
        );
        eprintln!("*** JFDI *** control advance for zone {apex}: {reason}");
    }
    let roll = rt.with_live(|| {
        rollover_advance(
            &key_dir,
            now,
            body.resign_percent,
            hooks.as_ref(),
            jfdi_reason.as_deref(),
        )
    })?;
    if let Ok(mut cache) = dnskey_evidence_cache().lock() {
        cache.remove(&apex);
    }
    let stripped = crate::inline::go_insecure::maybe_apply_go_insecure_strip(&mut rt, &roll)?;
    let egress = if stripped {
        rt.after_mutation(crate::inline::publish::MutationKind::IngressReplace)?
    } else if rt.is_unsign() {
        crate::inline::serve::EgressPlan::none()
    } else {
        let (_, diff) = rt.reload_keys_for_roll(now)?;
        match diff {
            Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
            None => crate::inline::serve::EgressPlan::none(),
        }
    };
    drop(rt);
    egress.execute();
    observe::emit_lifecycle(
        "zone.rollover_advance",
        &[
            ("zone", serde_json::json!(apex)),
            ("phase", serde_json::json!(roll.phase.as_str())),
            ("jfdi_used", serde_json::json!(roll.jfdi_used)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::to_value(roll)?)
}

/// Propose the next roll step into a reviewable candidate (no key-file writes).
pub fn rollover_propose_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: RolloverAdvanceBody,
    jfdi_reason: Option<String>,
) -> Result<serde_json::Value> {
    use crate::inline::candidate::build_roll_candidate;
    use crate::inline::config::PublishMode;

    let apex = normalize_apex(apex);
    let now = now_unix();
    let memory_limited = {
        let st = lock_state(state);
        st.memory_limit.is_some()
    };
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    if !matches!(rt.publish.mode, PublishMode::Periodic) {
        bail!("candidate_requires_periodic_publish");
    }
    if rt.pending_candidate.is_some() {
        bail!("candidate_already_pending");
    }
    let key_dir = rt.key_dir.clone();
    let data_dir = rt.data_dir.clone();
    let policy = rt.apex_dnssec_policy();
    let resign = rt.resign.clone();
    let working_gen = rt.working_gen;
    let cand = rt.with_live(|| {
        build_roll_candidate(
            &rt.zone,
            &key_dir,
            data_dir.as_deref(),
            memory_limited,
            policy,
            working_gen,
            &resign,
            now,
            body.resign_percent,
            jfdi_reason.as_deref(),
        )
    })?;
    let summary = serde_json::json!({
        "id": cand.id,
        "serial": cand.serial,
        "from_phase": cand.proposed.from.as_str(),
        "next_phase": cand.proposed.next.as_str(),
        "roll_id": cand.proposed.proposed_state.id,
        "created_at": cand.created_at,
        "redb": cand.redb_path.as_ref().map(|p| p.display().to_string()),
    });
    rt.pending_candidate = Some(cand);
    observe::emit_lifecycle(
        "zone.rollover_propose",
        &[
            ("zone", serde_json::json!(apex)),
            ("source", serde_json::json!("control")),
            (
                "candidate",
                summary
                    .get("id")
                    .cloned()
                    .unwrap_or(serde_json::json!(null)),
            ),
        ],
    );
    Ok(summary)
}

/// Status of the parked roll candidate, if any.
pub fn rollover_candidate_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    let Some(cand) = rt.pending_candidate.as_ref() else {
        bail!("candidate_not_found");
    };
    Ok(serde_json::json!({
        "id": cand.id,
        "serial": cand.serial,
        "from_phase": cand.proposed.from.as_str(),
        "next_phase": cand.proposed.next.as_str(),
        "roll_id": cand.proposed.proposed_state.id,
        "created_at": cand.created_at,
        "working_gen": cand.fingerprint.working_gen,
        "base_serial": cand.fingerprint.base_serial,
        "redb": cand.redb_path.as_ref().map(|p| p.display().to_string()),
    }))
}

/// Commit a proposed candidate: write key timings and promote exact zone bytes.
pub fn rollover_commit_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<serde_json::Value> {
    use crate::crypto::rollover::load_roll_state;
    use crate::inline::candidate::{commit_candidate, fingerprint_matches};

    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let Some(mut cand) = rt.pending_candidate.take() else {
        bail!("candidate_not_found");
    };
    let key_dir = rt.key_dir.clone();
    let roll = rt.with_live(|| load_roll_state(&key_dir))?;
    let base_serial = rt.zone.soa_serial();
    if !fingerprint_matches(&cand, roll.as_ref(), base_serial, rt.working_gen) {
        crate::inline::candidate::discard_candidate(&mut cand);
        bail!("candidate_stale");
    }
    let hooks = rt.hooks.clone();
    let policy = rt.apex_dnssec_policy();
    let live = rt.zone_live();
    let state_roll = {
        let ZoneRuntime {
            zone, published, ..
        } = &mut *rt;
        crate::crypto::rollover::with_zone_live_state(live, || {
            commit_candidate(
                zone,
                published,
                &key_dir,
                &mut cand,
                hooks.as_ref(),
                policy,
                now,
            )
        })?
    };
    // Candidate became the published view; clear dirty publish accounting.
    rt.pending.dirty = false;
    rt.working_gen = rt.working_gen.wrapping_add(1);
    observe::emit_lifecycle(
        "zone.rollover_commit",
        &[
            ("zone", serde_json::json!(apex)),
            ("phase", serde_json::json!(state_roll.phase.as_str())),
            ("serial", serde_json::json!(rt.published_serial())),
            ("source", serde_json::json!("control")),
        ],
    );
    rt.notify_now();
    Ok(serde_json::to_value(state_roll)?)
}

/// Discard a parked roll candidate without mutating key files.
pub fn rollover_discard_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    let Some(mut cand) = rt.pending_candidate.take() else {
        bail!("candidate_not_found");
    };
    let id = cand.id.clone();
    crate::inline::candidate::discard_candidate(&mut cand);
    observe::emit_lifecycle(
        "zone.rollover_discard",
        &[
            ("zone", serde_json::json!(apex)),
            ("candidate", serde_json::json!(id)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::json!({ "id": id, "discarded": true }))
}

pub fn rollover_ack_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: RolloverAckBody,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let (key_dir, hooks, parent_ds) = {
        let rt = lock_zone(&arc);
        if rt.key_dir.as_os_str().is_empty() {
            bail!("no_key_dir");
        }
        (rt.key_dir.clone(), rt.hooks.clone(), rt.parent_ds.clone())
    };
    let kind = parse_ack(&body.kind).with_context(|| format!("unknown ack kind {}", body.kind))?;
    let tsig = if parent_ds
        .as_ref()
        .is_some_and(|c| c.require_parent_evidence)
    {
        let st = lock_state(state);
        parent_ds
            .as_ref()
            .expect("parent_ds present")
            .resolve_tsig(&st.tsig)?
    } else {
        None
    };
    let mut rt = lock_zone(&arc);
    if let Some(ref parent_ds) = parent_ds {
        if parent_ds.require_parent_evidence {
            // Evidence (and TTL soak) need live roll state, same as status probes.
            rt.with_live(|| {
                crate::inline::parent_ds::require_evidence_for_ack(
                    &apex,
                    parent_ds,
                    kind,
                    &key_dir,
                    tsig.as_ref(),
                )
            })?;
        }
    }
    let roll = rt.with_live(|| rollover_ack(&key_dir, kind, now, hooks.as_ref()))?;
    if let Ok(mut cache) = parent_evidence_cache().lock() {
        cache.remove(&apex);
    }
    let _ = rt.reload_keys_for_roll(now)?;
    observe::emit_lifecycle(
        "zone.rollover_ack",
        &[
            ("zone", serde_json::json!(apex)),
            ("kind", serde_json::json!(body.kind)),
            ("phase", serde_json::json!(roll.phase.as_str())),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::to_value(roll)?)
}

pub fn rollover_abort_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    rt.invalidate_candidate("rollover_abort");
    let key_dir = rt.key_dir.clone();
    let hooks = rt.hooks.clone();
    let roll = rt.with_live(|| rollover_abort(&key_dir, now, hooks.as_ref()))?;
    let _ = rt.reload_keys_for_roll(now)?;
    Ok(serde_json::to_value(roll)?)
}

pub fn rollover_rollback_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    jfdi_reason: Option<String>,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    rt.invalidate_candidate("rollover_rollback");
    let key_dir = rt.key_dir.clone();
    let hooks = rt.hooks.clone();
    if let Some(ref reason) = jfdi_reason {
        eprintln!("*** JFDI *** control rollback for zone {apex}: {reason}");
    }
    let roll =
        rt.with_live(|| rollover_rollback(&key_dir, now, hooks.as_ref(), jfdi_reason.as_deref()))?;
    let _ = rt.reload_keys_for_roll(now)?;
    observe::emit_lifecycle(
        "zone.rollover_rollback",
        &[
            ("zone", serde_json::json!(apex)),
            ("phase", serde_json::json!(roll.phase.as_str())),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::to_value(roll)?)
}

pub fn rollover_safe_abort_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let hooks = rt.hooks.clone();
    let roll = rt.with_live(|| rollover_safe_abort(&key_dir, now, hooks.as_ref()))?;
    let _ = rt.reload_keys_for_roll(now)?;
    observe::emit_lifecycle(
        "zone.rollover_safe_abort",
        &[
            ("zone", serde_json::json!(apex)),
            ("phase", serde_json::json!(roll.phase.as_str())),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::to_value(roll)?)
}

/// Reconcile roll state (drop a terminal roll, convert a diverge marker) and reload keys.
pub fn rollover_reconcile_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let roll = rt.with_live(|| rollover_reconcile(&key_dir, now))?;
    let _ = rt.reload_keys_for_roll(now)?;
    observe::emit_lifecycle(
        "zone.rollover_reconcile",
        &[
            ("zone", serde_json::json!(apex)),
            (
                "phase",
                serde_json::json!(roll.as_ref().map(|r| r.phase.as_str())),
            ),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::json!({ "ok": true, "zone": apex, "roll": roll }))
}

/// Effective + configured rollover strategy and override metadata.
pub fn strategy_get(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    Ok(serde_json::to_value(rt.with_live(|| {
        strategy_view(&rt.configured_strategy, &rt.key_dir)
    })?)?)
}

/// Write the sidecar strategy override. `set_by` is the authenticated user id, if any.
pub fn strategy_put(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: RolloverStrategyPutBody,
    set_by: Option<&str>,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let patch = RolloverStrategyPatch {
        preset: body.preset.clone().filter(|p| !p.trim().is_empty()),
        auto_advance: body.auto_advance,
        zsk_interval_secs: body.zsk_interval_secs,
        ksk_interval_secs: body.ksk_interval_secs,
        ..Default::default()
    };
    let view = rt.with_live(|| {
        strategy_set_override(
            &rt.configured_strategy,
            &rt.key_dir,
            &patch,
            &body.reason,
            set_by,
            now,
        )
    })?;
    observe::emit_lifecycle(
        "zone.rollover_strategy_set",
        &[
            ("zone", serde_json::json!(apex)),
            ("preset", serde_json::json!(body.preset)),
            ("reason", serde_json::json!(body.reason.trim())),
            ("set_by", serde_json::json!(set_by)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::to_value(view)?)
}

/// Remove the sidecar override, falling back to the configured strategy.
pub fn strategy_delete(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let view = rt.with_live(|| strategy_clear_override(&rt.configured_strategy, &rt.key_dir))?;
    observe::emit_lifecycle(
        "zone.rollover_strategy_clear",
        &[
            ("zone", serde_json::json!(apex)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::to_value(view)?)
}

/// Mint a new key into the zone's `key_dir` (disk or HSM) and reload keys.
pub fn keys_mint_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: KeysMintBody,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let role = body.role.trim().to_ascii_lowercase();
    if !matches!(role.as_str(), "zsk" | "ksk" | "csk") {
        bail!("role must be zsk, ksk, or csk");
    }
    let alg = Algorithm::parse_cli(body.algorithm.trim()).context("parsing algorithm")?;
    let engine = body
        .engine
        .as_deref()
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    if let Some(e) = engine.as_deref() {
        if !matches!(e, "disk" | "pkcs11" | "kmip" | "tpm") {
            bail!("engine must be disk, pkcs11, kmip, or tpm");
        }
    }
    let hsm_server = body
        .hsm_server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let base = crate::inline::rollover_api::mint_zone_key_spare(
        &apex,
        &key_dir,
        alg,
        &role,
        body.size.unwrap_or(2048),
        engine.as_deref(),
        hsm_server,
        body.spare,
    )?;
    if let Ok(k) = crate::crypto::keyfile::load_key_pair(&base) {
        if let Some(hooks) = rt.hooks.as_ref() {
            let infos = vec![crate::crypto::rollover::HookKeyInfo {
                key_tag: k.key_tag,
                algorithm: k.algorithm.number(),
                role: role.clone(),
                dnskey: k.to_presentation(),
            }];
            let payload = crate::crypto::rollover::hook_payload(
                crate::crypto::rollover::HookEvent::KeyGenerated,
                &apex,
                None,
                &infos,
                &[],
                &[],
                None,
                now,
                serde_json::json!({
                    "key_base": base.display().to_string(),
                    "spare": body.spare,
                }),
            );
            let _ = crate::crypto::rollover::dispatch_hooks(
                hooks,
                crate::crypto::rollover::HookEvent::KeyGenerated,
                &payload,
            );
        }
    }
    let strategy = rt.effective_strategy();
    // Spare mints stay out of DNSKEY; still reload so inventory/status see them.
    let (status, diff) = rt.reload_keys_for_roll(now)?;
    if let Some(m) = observe::metrics() {
        let (zsk, ksk) = status
            .spares
            .as_ref()
            .map(|s| (s.zsk, s.ksk))
            .unwrap_or((0, 0));
        let under = (strategy.min_spare_zsk > 0 && zsk < strategy.min_spare_zsk)
            || (strategy.min_spare_ksk > 0 && ksk < strategy.min_spare_ksk);
        m.set_spare_keys(&apex, zsk, ksk, under);
    }
    let egress = if body.spare {
        // Spares must not publish; skip egress even if reload reported a no-op.
        let _ = diff;
        crate::inline::serve::EgressPlan::none()
    } else {
        match diff {
            Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
            None => crate::inline::serve::EgressPlan::none(),
        }
    };
    let key_count = status.keys.len();
    drop(rt);
    egress.execute();
    observe::emit_lifecycle(
        "zone.key_mint",
        &[
            ("zone", serde_json::json!(apex)),
            ("role", serde_json::json!(role)),
            ("algorithm", serde_json::json!(alg.number())),
            ("spare", serde_json::json!(body.spare)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(serde_json::json!({
        "ok": true,
        "zone": apex,
        "key_base": base.display().to_string(),
        "key_count": key_count,
        "spare": body.spare,
    }))
}

fn zone_file_store(rt: &ZoneRuntime) -> Result<crate::crypto::store::FileKeyStore> {
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    crate::crypto::store::FileKeyStore::open(&rt.key_dir)
}

/// Import BIND pairs into the zone key_dir (refuses keytag clashes).
pub fn keys_import_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: crate::inline::control::types::KeysImportBody,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    let store = zone_file_store(&rt)?;
    let policy = if body.replace {
        crate::crypto::store::ConflictPolicy::Replace
    } else {
        crate::crypto::store::ConflictPolicy::Error
    };
    let report = crate::crypto::store::import_keys_from_dir(
        &store,
        Path::new(&body.from_dir),
        &apex,
        policy,
    )?;
    let now = now_unix();
    let (status, _) = rt.reload_keys_for_roll(now)?;
    Ok(serde_json::json!({
        "ok": true,
        "zone": apex,
        "imported": report.imported,
        "replaced": report.replaced,
        "skipped": report.skipped,
        "key_count": status.keys.len(),
    }))
}

pub fn keys_export_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: crate::inline::control::types::KeysExportBody,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    let store = zone_file_store(&rt)?;
    let n = crate::crypto::store::export_keys_to_dir(&store, &apex, Path::new(&body.out_dir))?;
    Ok(serde_json::json!({
        "ok": true,
        "zone": apex,
        "exported": n,
        "out_dir": body.out_dir,
    }))
}

pub fn keys_backup_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: crate::inline::control::types::KeysBackupBody,
) -> Result<serde_json::Value> {
    use crate::crypto::store::{backup_keys, SealCredentials, X25519Public};
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    let store = zone_file_store(&rt)?;
    let mode = body.mode.trim().to_ascii_lowercase();
    let creds = match mode.as_str() {
        "a1" | "split" | "split-a1" => {
            let a = std::fs::read_to_string(
                body.operator_a_pub
                    .as_ref()
                    .context("operator_a_pub required")?,
            )?;
            let b = std::fs::read_to_string(
                body.operator_b_pub
                    .as_ref()
                    .context("operator_b_pub required")?,
            )?;
            SealCredentials::SplitA1 {
                operator_a: X25519Public {
                    public_b64: a.trim().into(),
                },
                operator_b: X25519Public {
                    public_b64: b.trim().into(),
                },
            }
        }
        "b1" | "dest" | "dest-b1" => {
            let d = std::fs::read_to_string(body.dest_pub.as_ref().context("dest_pub required")?)?;
            SealCredentials::DestB1 {
                destination: X25519Public {
                    public_b64: d.trim().into(),
                },
                passphrase: body.passphrase.clone().context("passphrase required")?,
            }
        }
        other => bail!("unknown mode {other}"),
    };
    let bundle = backup_keys(&store, &[&apex], &creds)?;
    let json = serde_json::to_string_pretty(&bundle)?;
    std::fs::write(&body.output, json).with_context(|| format!("writing {}", body.output))?;
    Ok(serde_json::json!({
        "ok": true,
        "zone": apex,
        "output": body.output,
        "mode": mode,
        "keys": bundle.zones.len(),
    }))
}

pub fn keys_restore_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: crate::inline::control::types::KeysRestoreBody,
) -> Result<serde_json::Value> {
    use crate::crypto::store::{
        load_x25519_private, restore_keys, ConflictPolicy, KeyBundle, OpenCredentials,
    };
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    let store = zone_file_store(&rt)?;
    let txt = std::fs::read_to_string(&body.bundle)
        .with_context(|| format!("reading {}", body.bundle))?;
    let bundle: KeyBundle = serde_json::from_str(&txt)?;
    let mode = body.mode.trim().to_ascii_lowercase();
    let creds = match mode.as_str() {
        "a1" | "split" | "split-a1" => OpenCredentials::SplitA1 {
            operator_a: load_x25519_private(Path::new(
                body.operator_a_priv
                    .as_ref()
                    .context("operator_a_priv required")?,
            ))?,
            operator_b: load_x25519_private(Path::new(
                body.operator_b_priv
                    .as_ref()
                    .context("operator_b_priv required")?,
            ))?,
        },
        "b1" | "dest" | "dest-b1" => OpenCredentials::DestB1 {
            destination: load_x25519_private(Path::new(
                body.dest_priv.as_ref().context("dest_priv required")?,
            ))?,
            passphrase: body.passphrase.clone().context("passphrase required")?,
        },
        other => bail!("unknown mode {other}"),
    };
    let policy = if body.replace {
        ConflictPolicy::Replace
    } else {
        ConflictPolicy::Error
    };
    let report = restore_keys(&store, &bundle, &creds, policy)?;
    let now = now_unix();
    let (status, _) = rt.reload_keys_for_roll(now)?;
    Ok(serde_json::json!({
        "ok": true,
        "zone": apex,
        "imported": report.imported,
        "replaced": report.replaced,
        "skipped": report.skipped,
        "key_count": status.keys.len(),
    }))
}

/// All held publish candidates across zones (`review.mode = "hold"`).
pub fn list_reviews(state: &Arc<Mutex<ServeState>>) -> Vec<ReviewSummary> {
    let arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    let mut out = Vec::new();
    for arc in arcs {
        let rt = lock_zone(&arc);
        if let Some(p) = &rt.pending_review {
            out.push(ReviewSummary {
                id: p.id.clone(),
                zone: rt.apex().to_string(),
                serial: p.serial,
                path: p.path.display().to_string(),
                created_at: p.created_at,
            });
        }
    }
    out
}

fn find_review_zone(state: &Arc<Mutex<ServeState>>, id: &str) -> Option<Arc<Mutex<ZoneRuntime>>> {
    let arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    arcs.into_iter().find(|arc| {
        lock_zone(arc)
            .pending_review
            .as_ref()
            .map(|p| p.id == id)
            .unwrap_or(false)
    })
}

/// Approve a held publish: clear the hold, then publish once with the review
/// gate bypassed (`review_bypass_once`). The zone is re-signed from its current
/// dirty state, so the published serial may differ from the held candidate.
pub fn review_approve(state: &Arc<Mutex<ServeState>>, id: &str) -> Result<ReviewDecisionResponse> {
    let Some(arc) = find_review_zone(state, id) else {
        bail!("review_not_found");
    };
    let (zone, published, egress) = {
        let mut rt = lock_zone(&arc);
        let Some(p) = rt.pending_review.take() else {
            bail!("review_not_found");
        };
        let _ = std::fs::remove_file(&p.path);
        rt.review_bypass_once = true;
        let res = rt.publish_now_manual();
        // Never leave the bypass armed if the publish was a no-op or failed.
        rt.review_bypass_once = false;
        let (published, egress) = res?;
        (rt.apex().to_string(), published, egress)
    };
    egress.execute();
    observe::emit_lifecycle(
        "zone.review_approved",
        &[
            ("zone", serde_json::json!(zone)),
            ("review", serde_json::json!(id)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(ReviewDecisionResponse {
        id: id.to_string(),
        zone,
        decision: "approved".into(),
        published,
    })
}

/// Reject a held publish: drop the dump and clear the hold without publishing.
/// Changes stay dirty, so the next publish tick parks a fresh candidate.
pub fn review_reject(state: &Arc<Mutex<ServeState>>, id: &str) -> Result<ReviewDecisionResponse> {
    let Some(arc) = find_review_zone(state, id) else {
        bail!("review_not_found");
    };
    let zone = {
        let mut rt = lock_zone(&arc);
        let Some(p) = rt.pending_review.take() else {
            bail!("review_not_found");
        };
        let _ = std::fs::remove_file(&p.path);
        rt.apex().to_string()
    };
    observe::emit_lifecycle(
        "zone.review_rejected",
        &[
            ("zone", serde_json::json!(zone)),
            ("review", serde_json::json!(id)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(ReviewDecisionResponse {
        id: id.to_string(),
        zone,
        decision: "rejected".into(),
        published: false,
    })
}

pub fn rollover_ds_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let Some(arc) = zone_arc(state, &apex) else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let payload = rt.with_live(|| ds_suggest_payload(&rt.key_dir))?;
    Ok(serde_json::to_value(payload)?)
}

/// Manual `key-rollover` event: reload keys and return current roll/key status.
pub fn key_rollover_event(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<serde_json::Value> {
    let reload = keys_reload(state, apex)?;
    let status = rollover_get(state, apex)?;
    Ok(serde_json::json!({
        "reload": reload,
        "status": status,
    }))
}

pub fn zonefile_capture(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    view: crate::inline::zonefile_export::ZonefileView,
    compress: crate::inline::zonefile_export::ZonefileCompress,
) -> Result<crate::inline::zonefile_export::ZonefileExport> {
    crate::inline::zonefile_export::capture_zone(state, apex, view, compress)
}

pub fn zonefiles_capture_all(
    state: &Arc<Mutex<ServeState>>,
    view: crate::inline::zonefile_export::ZonefileView,
    compress: crate::inline::zonefile_export::ZonefileCompress,
) -> Result<crate::inline::zonefile_export::ZonefileExport> {
    crate::inline::zonefile_export::capture_all_zones(state, view, compress)
}

pub fn zonefiles_capture_all_filtered(
    state: &Arc<Mutex<ServeState>>,
    view: crate::inline::zonefile_export::ZonefileView,
    compress: crate::inline::zonefile_export::ZonefileCompress,
    allow: &dyn Fn(&str) -> bool,
) -> Result<crate::inline::zonefile_export::ZonefileExport> {
    crate::inline::zonefile_export::capture_all_zones_filtered(state, view, compress, Some(allow))
}

pub fn review_zone_apex(state: &Arc<Mutex<ServeState>>, id: &str) -> Option<String> {
    let arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    for arc in arcs {
        let rt = lock_zone(&arc);
        if rt
            .pending_review
            .as_ref()
            .map(|p| p.id == id)
            .unwrap_or(false)
        {
            return Some(rt.apex().to_string());
        }
    }
    None
}

pub fn backup_create(
    state: &Arc<Mutex<ServeState>>,
    include_toml: bool,
    redact_secrets: bool,
    toml_path: Option<PathBuf>,
) -> Result<crate::inline::backup::SignerDump> {
    crate::inline::backup::create_dump(
        state,
        &crate::inline::backup::BackupOpts {
            include_toml,
            redact_secrets,
            toml_path,
        },
    )
}

pub fn backup_restore(
    state: &Arc<Mutex<ServeState>>,
    dump: &crate::inline::backup::SignerDump,
    apply_toml: bool,
    toml_dest: Option<PathBuf>,
    force: bool,
) -> Result<crate::inline::backup::RestoreReport> {
    crate::inline::backup::restore_dump(
        state,
        dump,
        &crate::inline::backup::RestoreOpts {
            apply_toml,
            toml_dest,
            force,
        },
    )
}

pub fn live_config_get(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<crate::inline::backup::LiveConfigView> {
    crate::inline::backup::get_live_config(state, apex)
}

pub fn live_config_put(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: crate::inline::backup::LiveConfigPut,
) -> Result<crate::inline::backup::LiveConfigView> {
    crate::inline::backup::put_live_config(state, apex, body)
}

pub fn config_summary(state: &Arc<Mutex<ServeState>>) -> serde_json::Value {
    crate::inline::backup::effective_config_summary(state)
}

pub fn config_loaded(reload: &Option<Arc<ReloadContext>>) -> Result<String, &'static str> {
    let Some(ctx) = reload.as_ref() else {
        return Err("config_unavailable");
    };
    let raw = ctx.loaded_snapshot();
    crate::inline::config_dump::loaded_config_toml(&raw).map_err(|_| "config_serialize_failed")
}

pub fn config_effective_toml(reload: &Option<Arc<ReloadContext>>) -> Result<String, &'static str> {
    let Some(ctx) = reload.as_ref() else {
        return Err("config_unavailable");
    };
    let raw = ctx.loaded_snapshot();
    crate::inline::config_dump::effective_config_toml(&raw, &ctx.overrides, &ctx.boot)
        .map_err(|_| "config_serialize_failed")
}

fn peer_summary(p: &crate::crypto::peer_dnskey::PeerDnskey) -> PeerDnskeySummary {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&p.public_key);
    let origin = match p.origin {
        crate::crypto::peer_dnskey::PeerDnskeyOrigin::Toml => "toml",
        crate::crypto::peer_dnskey::PeerDnskeyOrigin::Api => "api",
    };
    PeerDnskeySummary {
        key_tag: p.key_tag,
        algorithm: p.algorithm,
        flags: p.flags,
        role: if p.is_sep() {
            "sep".into()
        } else {
            "zsk".into()
        },
        origin: origin.into(),
        provider: p.provider.clone(),
        source: p.source.as_ref().map(|s| s.display().to_string()),
        presentation: format!("{} {} {} {}", p.flags, p.protocol, p.algorithm, b64),
        publish_cds: p.publish_cds,
    }
}

pub fn peer_dnskeys_list(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<PeerDnskeyListResponse> {
    let arc = zone_arc(state, apex).context("zone not found")?;
    let rt = lock_zone(&arc);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    Ok(PeerDnskeyListResponse {
        apex: rt.apex().to_string(),
        multi_signer_enabled: rt.multi_signer.is_active() || !rt.zone.peer_dnskeys.is_empty(),
        owned_sep_key_tags: crate::inline::keys::local_owned_sep_tags(&rt.zone.keys, now),
        peers: rt.zone.peer_dnskeys.iter().map(peer_summary).collect(),
    })
}

pub fn peer_dnskey_add(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: PeerDnskeyAddBody,
) -> Result<PeerDnskeyMutateResponse> {
    use crate::crypto::peer_dnskey::{
        save_peer_dnskeys_sidecar, validate_peers_against_local, PeerDnskey, PeerDnskeyOrigin,
    };
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    let mut peer = match (&body.path, &body.presentation) {
        (Some(path), None) => PeerDnskey::from_key_file(
            PathBuf::from(path).as_path(),
            body.provider.clone(),
            PeerDnskeyOrigin::Api,
        )?,
        (None, Some(pres)) => {
            PeerDnskey::from_rdata_presentation(pres, body.provider.clone(), PeerDnskeyOrigin::Api)?
        }
        (Some(_), Some(_)) => bail!("set path or presentation, not both"),
        (None, None) => bail!("need path or presentation"),
    };
    if let Some(publish_cds) = body.publish_cds {
        peer.publish_cds = publish_cds;
    }
    let key_tag = peer.key_tag;
    if rt.zone.keys.iter().any(|k| k.key_tag == key_tag) {
        bail!("keytag {key_tag} already present as local or peer DNSKEY");
    }
    let mut next = rt.zone.peer_dnskeys.clone();
    if let Some(existing) = next.iter_mut().find(|p| p.key_tag == key_tag) {
        if existing.origin == PeerDnskeyOrigin::Toml {
            bail!("keytag {key_tag} already present as local or peer DNSKEY");
        }
        // Re-add updates CDS advertisement for an API peer (KSK withdraw).
        existing.publish_cds = peer.publish_cds;
        if peer.provider.is_some() {
            existing.provider = peer.provider;
        }
    } else {
        next.push(peer);
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    validate_peers_against_local(&rt.zone.keys, &next, now, &rt.zone.cfg.sign_alg)?;
    rt.zone.peer_dnskeys = next;
    save_peer_dnskeys_sidecar(&rt.key_dir, &rt.zone.peer_dnskeys)?;
    rt.multi_signer.enabled = true;
    let (_, diff) = rt.reload_keys_for_roll(now)?;
    let apex_changed = diff.is_some();
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => crate::inline::serve::EgressPlan::none(),
    };
    let resp = PeerDnskeyMutateResponse {
        apex: rt.apex().to_string(),
        key_tag,
        peers: rt.zone.peer_dnskeys.iter().map(peer_summary).collect(),
        apex_changed,
    };
    drop(rt);
    egress.execute();
    Ok(resp)
}

pub fn csync_get(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<CsyncStatusResponse> {
    let arc = zone_arc(state, apex).context("zone not found")?;
    let rt = lock_zone(&arc);
    match &rt.zone.csync {
        None => Ok(CsyncStatusResponse {
            apex: rt.apex().to_string(),
            present: false,
            flags: None,
            types: None,
            ttl: None,
            soa_serial: None,
            presentation: None,
        }),
        Some(d) => {
            let serial = rt.zone.soa_serial();
            Ok(CsyncStatusResponse {
                apex: rt.apex().to_string(),
                present: true,
                flags: Some(d.flags),
                types: Some(
                    d.types
                        .iter()
                        .map(|&t| crate::rr::types::rr_type_to_str(t))
                        .collect(),
                ),
                ttl: Some(d.ttl),
                soa_serial: Some(serial),
                presentation: d.to_presentation(serial).ok(),
            })
        }
    }
}

pub fn csync_set(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: CsyncSetBody,
) -> Result<CsyncMutateResponse> {
    use crate::inline::csync::{parse_type_list, save_csync_sidecar, CsyncDesire};
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    let mut flags = body.flags.unwrap_or(0);
    if body.flags.is_none() {
        if body.immediate {
            flags |= 0x0001;
        }
        if body.soaminimum {
            flags |= 0x0002;
        }
        if flags == 0 {
            flags = 0x0001;
        }
    } else if body.soaminimum {
        flags |= 0x0002;
    }
    let types = match &body.types {
        Some(t) => parse_type_list(t)?,
        None => vec![crate::rr::types::T_NS],
    };
    let desire = CsyncDesire {
        flags,
        types,
        ttl: body.ttl.unwrap_or(3600),
    };
    desire.validate()?;
    rt.zone.csync = Some(desire.clone());
    save_csync_sidecar(&rt.key_dir, Some(&desire))?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (_, diff) = rt.reload_keys_for_roll(now)?;
    let apex_changed = diff.is_some();
    let serial = rt.zone.soa_serial();
    let presentation = desire.to_presentation(serial).ok();
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => crate::inline::serve::EgressPlan::none(),
    };
    let resp = CsyncMutateResponse {
        apex: rt.apex().to_string(),
        present: true,
        apex_changed,
        presentation,
    };
    drop(rt);
    egress.execute();
    Ok(resp)
}

pub fn signals_get(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<crate::inline::control::types::SignalsStatusResponse> {
    let arc = zone_arc(state, apex).context("zone not found")?;
    let rt = lock_zone(&arc);
    Ok(crate::inline::control::types::SignalsStatusResponse {
        apex: rt.apex().to_string(),
        children: rt.zone.signals.children.clone(),
        sources: rt.zone.signals.sources.clone(),
        owners: rt.zone.signal_owners.clone(),
    })
}

pub fn signals_set(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: crate::inline::control::types::SignalsSetBody,
) -> Result<crate::inline::control::types::SignalsStatusResponse> {
    let cfg = crate::inline::signals::SignalsConfig {
        children: body.children,
        sources: body.sources,
        interval_secs: 30,
        ttl: 3600,
    }
    .normalize();
    let arc = zone_arc(state, apex).context("zone not found")?;
    {
        let mut rt = lock_zone(&arc);
        crate::inline::signals::save_signals_sidecar(&rt.key_dir, &cfg)?;
        rt.zone.signals = cfg.clone();
        rt.signals_last_tick = None;
    }
    // Refresh immediately so the operator sees published owners.
    crate::inline::serve::refresh_signals_now(state, apex)?;
    signals_get(state, apex)
}

pub fn csync_clear(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<CsyncMutateResponse> {
    use crate::inline::csync::save_csync_sidecar;
    use crate::inline::keys::clear_apex_csync;
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    rt.zone.csync = None;
    save_csync_sidecar(&rt.key_dir, None)?;
    rt.zone.begin_write()?;
    let sync = (|| {
        let mut diff = clear_apex_csync(&mut rt.zone)?;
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
    let apex_changed = !diff.is_empty();
    let egress = if apex_changed {
        rt.after_mutation(crate::inline::publish::MutationKind::Diff(diff))?
    } else {
        crate::inline::serve::EgressPlan::none()
    };
    let resp = CsyncMutateResponse {
        apex: rt.apex().to_string(),
        present: false,
        apex_changed,
        presentation: None,
    };
    drop(rt);
    egress.execute();
    Ok(resp)
}

pub fn peer_dnskey_remove(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    key_tag: u16,
) -> Result<PeerDnskeyMutateResponse> {
    use crate::crypto::peer_dnskey::{save_peer_dnskeys_sidecar, PeerDnskeyOrigin};
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    let Some(idx) = rt
        .zone
        .peer_dnskeys
        .iter()
        .position(|p| p.key_tag == key_tag)
    else {
        bail!("peer DNSKEY keytag {key_tag} not found");
    };
    if rt.zone.peer_dnskeys[idx].origin == PeerDnskeyOrigin::Toml {
        bail!(
            "peer DNSKEY {key_tag} comes from TOML; remove it from [zones.multi_signer.peer_dnskeys]"
        );
    }
    rt.zone.peer_dnskeys.remove(idx);
    save_peer_dnskeys_sidecar(&rt.key_dir, &rt.zone.peer_dnskeys)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (_, diff) = rt.reload_keys_for_roll(now)?;
    let apex_changed = diff.is_some();
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => crate::inline::serve::EgressPlan::none(),
    };
    let resp = PeerDnskeyMutateResponse {
        apex: rt.apex().to_string(),
        key_tag,
        peers: rt.zone.peer_dnskeys.iter().map(peer_summary).collect(),
        apex_changed,
    };
    drop(rt);
    egress.execute();
    Ok(resp)
}

pub fn skr_status(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<SkrStatusResponse> {
    use crate::crypto::offline_ksk::coverage_remaining;
    let arc = zone_arc(state, apex).context("zone not found")?;
    let rt = lock_zone(&arc);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let enabled = rt.offline_ksk.enabled;
    let Some(skr) = rt.zone.skr.as_ref() else {
        return Ok(SkrStatusResponse {
            apex: rt.apex().to_string(),
            offline_ksk_enabled: enabled,
            present: false,
            skr_id: None,
            coverage_remaining_secs: None,
            bundle_count: None,
            warn: if enabled {
                Some("offline_ksk enabled but no SKR loaded".into())
            } else {
                None
            },
        });
    };
    let rem = coverage_remaining(skr, now);
    let warn = if !enabled {
        Some("SKR loaded but offline_ksk.enabled is false".into())
    } else if rem <= 0 {
        Some("SKR has no covering bundle for now".into())
    } else if rem < rt.offline_ksk.warn_before_secs as i64 {
        Some(format!(
            "SKR coverage {rem}s below warn_before_secs={}",
            rt.offline_ksk.warn_before_secs
        ))
    } else {
        None
    };
    Ok(SkrStatusResponse {
        apex: rt.apex().to_string(),
        offline_ksk_enabled: enabled,
        present: true,
        skr_id: Some(skr.id.clone()),
        coverage_remaining_secs: Some(rem),
        bundle_count: Some(skr.bundles.len()),
        warn,
    })
}

pub fn skr_import(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: SkrImportBody,
) -> Result<SkrImportResponse> {
    use crate::crypto::offline_ksk::{
        coverage_remaining, parse_skr, save_skr_store, verify_skr_against_keys, SkrStore,
    };
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    if !rt.offline_ksk.enabled {
        bail!("offline_ksk.enabled is false — refuse SKR import (strict opt-in)");
    }
    if rt.multi_signer.is_active() || !rt.zone.peer_dnskeys.is_empty() {
        bail!("offline KSK mode cannot be combined with multi-signer peer DNSKEYs (v1)");
    }
    let text = match (&body.path, &body.text) {
        (Some(path), None) => {
            std::fs::read_to_string(path).with_context(|| format!("reading SKR path {path}"))?
        }
        (None, Some(t)) => t.clone(),
        (Some(_), Some(_)) => bail!("set path or text, not both"),
        (None, None) => bail!("need path or text"),
    };
    let parsed = parse_skr(&text)?;
    let pinned: Vec<_> = rt
        .zone
        .keys
        .iter()
        .filter(|k| k.signer.is_offline())
        .cloned()
        .collect();
    if pinned.is_empty() {
        bail!("no Engine: offline KSK stubs in key_dir");
    }
    verify_skr_against_keys(&parsed, &pinned)?;
    let prev_hash = crate::crypto::offline_ksk::load_skr_store(&rt.key_dir)?
        .map(|s| s.previous_hash)
        .unwrap_or_default();
    let store = SkrStore::from_skr(&parsed, &prev_hash)?;
    save_skr_store(&rt.key_dir, &store)?;
    let skr_copy = rt.key_dir.join(format!("{}.skr", parsed.id));
    std::fs::write(&skr_copy, &store.skr_text)
        .with_context(|| format!("writing {}", skr_copy.display()))?;
    rt.zone.skr = Some(parsed.clone());
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let rem = coverage_remaining(&parsed, now);
    if rem < rt.offline_ksk.min_coverage_secs as i64 {
        bail!(
            "imported SKR coverage {rem}s is below min_coverage_secs={}",
            rt.offline_ksk.min_coverage_secs
        );
    }
    let (_, diff) = rt.reload_keys_for_roll(now)?;
    let apex_changed = diff.is_some();
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => crate::inline::serve::EgressPlan::none(),
    };
    let resp = SkrImportResponse {
        apex: rt.apex().to_string(),
        skr_id: parsed.id.clone(),
        coverage_remaining_secs: rem,
        apex_changed,
    };
    drop(rt);
    egress.execute();
    Ok(resp)
}

fn peer_ns_summary(n: &crate::inline::peer_ns::PeerNs) -> PeerNsSummary {
    PeerNsSummary {
        name: n.name.clone(),
        provider: n.provider.clone(),
        a: n.a.clone(),
        aaaa: n.aaaa.clone(),
        ttl: n.ttl,
        origin: match n.origin {
            crate::inline::peer_ns::PeerNsOrigin::Toml => "toml".into(),
            crate::inline::peer_ns::PeerNsOrigin::Api => "api".into(),
        },
    }
}

fn recipe_summary(
    r: &crate::inline::multi_signer_recipe::MultiSignerRecipe,
) -> MultiSignerRecipeSummary {
    MultiSignerRecipeSummary {
        kind: match r.kind {
            crate::inline::multi_signer_recipe::RecipeKind::Join => "join".into(),
            crate::inline::multi_signer_recipe::RecipeKind::Leave => "leave".into(),
        },
        provider: r.provider.clone(),
        phase: r.phase.as_str().into(),
        next_action: r.next_action.clone(),
        nameservers: r.nameservers.iter().map(peer_ns_summary).collect(),
        updated_at: r.updated_at,
        last_error: r.last_error.clone(),
        stalled: r.stalled,
    }
}

/// Apex NS names from the ownership set and the published zone.
fn recipe_csync_desire(
    rt: &crate::inline::serve::ZoneRuntime,
) -> Result<crate::inline::csync::CsyncDesire> {
    let apex = rt.apex().to_string();
    let mut names: Vec<String> = rt.zone.peer_ns.iter().map(|n| n.name.clone()).collect();
    if let Some(entry) = rt.zone.store.get_data(&rt.zone.apex_key()?)? {
        for r in entry
            .records
            .iter()
            .filter(|r| r.rtype == crate::rr::types::T_NS)
        {
            if let Ok((name, _)) = crate::name::wire::from_wire_name(&r.rdata) {
                names.push(InlineZone::normalize_owner(&name));
            }
        }
    }
    names.sort();
    names.dedup();
    Ok(crate::inline::csync::desire_for_ns_ttl(
        &apex,
        &names,
        rt.multi_signer.csync_ttl,
    ))
}

fn apply_ns_and_reload(
    rt: &mut crate::inline::serve::ZoneRuntime,
) -> Result<(bool, crate::inline::serve::EgressPlan)> {
    use crate::inline::peer_ns::{ensure_local_seeded, save_peer_ns_sidecar};
    if rt.zone.ns_merge {
        let _ = ensure_local_seeded(&mut rt.zone)?;
    }
    save_peer_ns_sidecar(&rt.key_dir, &rt.zone.peer_ns)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (_, diff) = rt.reload_keys_for_roll(now)?;
    let apex_changed = diff.is_some();
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => crate::inline::serve::EgressPlan::none(),
    };
    Ok((apex_changed, egress))
}

pub fn multi_signer_status(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<MultiSignerStatusResponse> {
    use crate::inline::multi_signer_recipe::load_recipe;
    let arc = zone_arc(state, apex).context("zone not found")?;
    let rt = lock_zone(&arc);
    let recipe = load_recipe(&rt.key_dir)?.map(|r| recipe_summary(&r));
    Ok(MultiSignerStatusResponse {
        apex: rt.apex().to_string(),
        enabled: rt.multi_signer.is_active() || !rt.zone.peer_dnskeys.is_empty(),
        ns_merge: rt.zone.ns_merge,
        nameservers: rt.zone.peer_ns.iter().map(peer_ns_summary).collect(),
        recipe,
    })
}

pub fn peer_ns_add(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: PeerNsAddBody,
) -> Result<PeerNsMutateResponse> {
    use crate::inline::peer_ns::{PeerNs, PeerNsOrigin};
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    ensure!(
        rt.zone.ns_merge || rt.multi_signer.ns_merge,
        "enable [zones.multi_signer] ns_merge = true (or configure local_ns/peer_ns) first"
    );
    rt.zone.ns_merge = true;
    rt.multi_signer.ns_merge = true;
    let ns = PeerNs {
        name: body.name,
        provider: body.provider,
        a: body.a,
        aaaa: body.aaaa,
        ttl: body.ttl.unwrap_or(3600),
        origin: PeerNsOrigin::Api,
    }
    .normalize()?;
    if let Some(existing) = rt
        .zone
        .peer_ns
        .iter_mut()
        .find(|e| e.provider == ns.provider && e.name == ns.name)
    {
        *existing = ns;
    } else {
        rt.zone.peer_ns.push(ns);
    }
    let (apex_changed, egress) = apply_ns_and_reload(&mut rt)?;
    let resp = PeerNsMutateResponse {
        apex: rt.apex().to_string(),
        nameservers: rt.zone.peer_ns.iter().map(peer_ns_summary).collect(),
        apex_changed,
    };
    drop(rt);
    egress.execute();
    Ok(resp)
}

pub fn peer_ns_remove(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    name: &str,
    provider: Option<&str>,
) -> Result<PeerNsMutateResponse> {
    use crate::inline::peer_ns::PeerNsOrigin;
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    let name = crate::inline::state::InlineZone::normalize_owner(name);
    let before = rt.zone.peer_ns.len();
    rt.zone.peer_ns.retain(|e| {
        if e.name != name {
            return true;
        }
        if let Some(p) = provider {
            if e.provider != p {
                return true;
            }
        }
        if e.origin == PeerNsOrigin::Toml {
            return true; // keep; caller must edit TOML
        }
        false
    });
    ensure!(
        rt.zone.peer_ns.len() < before,
        "NS {name} not found as an API-managed entry (TOML entries must be edited in config)"
    );
    let (apex_changed, egress) = apply_ns_and_reload(&mut rt)?;
    let resp = PeerNsMutateResponse {
        apex: rt.apex().to_string(),
        nameservers: rt.zone.peer_ns.iter().map(peer_ns_summary).collect(),
        apex_changed,
    };
    drop(rt);
    egress.execute();
    Ok(resp)
}

pub fn multi_signer_join_start(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: MultiSignerJoinBody,
) -> Result<MultiSignerStatusResponse> {
    use crate::inline::multi_signer_recipe::{load_recipe, save_recipe, MultiSignerRecipe};
    use crate::inline::peer_ns::{PeerNs, PeerNsOrigin};
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    if load_recipe(&rt.key_dir)?.is_some() {
        bail!("a multi-signer recipe is already active; abort it first");
    }
    rt.zone.ns_merge = true;
    rt.multi_signer.ns_merge = true;
    let _ = crate::inline::peer_ns::ensure_local_seeded(&mut rt.zone)?;
    crate::inline::peer_ns::save_peer_ns_sidecar(&rt.key_dir, &rt.zone.peer_ns)?;
    let mut nameservers = Vec::new();
    for n in body.nameservers {
        nameservers.push(
            PeerNs {
                name: n.name,
                provider: body.provider.clone(),
                a: n.a,
                aaaa: n.aaaa,
                ttl: n.ttl.unwrap_or(3600),
                origin: PeerNsOrigin::Api,
            }
            .normalize()?,
        );
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut recipe = MultiSignerRecipe::start_join(&body.provider, nameservers, now)?;
    recipe.refresh_next_action();
    save_recipe(&rt.key_dir, Some(&recipe))?;
    drop(rt);
    multi_signer_status(state, apex)
}

pub fn multi_signer_leave_start(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: MultiSignerLeaveBody,
) -> Result<MultiSignerStatusResponse> {
    use crate::inline::multi_signer_recipe::{load_recipe, save_recipe, MultiSignerRecipe};
    let arc = zone_arc(state, apex).context("zone not found")?;
    let rt = lock_zone(&arc);
    if load_recipe(&rt.key_dir)?.is_some() {
        bail!("a multi-signer recipe is already active; abort it first");
    }
    ensure!(rt.zone.ns_merge, "ns_merge is not enabled for this zone");
    let owned: Vec<_> = rt
        .zone
        .peer_ns
        .iter()
        .filter(|n| n.provider == body.provider)
        .cloned()
        .collect();
    ensure!(
        !owned.is_empty(),
        "no NS entries owned by provider {}",
        body.provider
    );
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut recipe = MultiSignerRecipe::start_leave(&body.provider, owned, now)?;
    recipe.refresh_next_action();
    save_recipe(&rt.key_dir, Some(&recipe))?;
    drop(rt);
    multi_signer_status(state, apex)
}

pub fn multi_signer_advance(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: MultiSignerAdvanceBody,
) -> Result<MultiSignerStatusResponse> {
    use crate::inline::multi_signer_recipe::{load_recipe, RecipeAck};
    let ack = RecipeAck::parse(body.ack.as_deref())?;
    let arc = zone_arc(state, apex).context("zone not found")?;
    let mut rt = lock_zone(&arc);
    let mut recipe = load_recipe(&rt.key_dir)?.context("no active multi-signer recipe")?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let egress = apply_recipe_advance(&mut rt, &mut recipe, ack, None, now, true)?;
    drop(rt);
    egress.execute();
    multi_signer_status(state, apex)
}

/// Apply one recipe step. `require_ack` is the manual path; auto passes
/// observations and `require_ack = false`.
pub(crate) fn apply_recipe_advance(
    rt: &mut crate::inline::serve::ZoneRuntime,
    recipe: &mut crate::inline::multi_signer_recipe::MultiSignerRecipe,
    ack: crate::inline::multi_signer_recipe::RecipeAck,
    obs: Option<&crate::inline::multi_signer_recipe::RecipeObservations>,
    now: i64,
    require_ack: bool,
) -> Result<crate::inline::serve::EgressPlan> {
    use crate::crypto::peer_dnskey::{save_peer_dnskeys_sidecar, PeerDnskeyOrigin};
    use crate::inline::csync::save_csync_sidecar;
    use crate::inline::multi_signer_recipe::{
        save_recipe, soak_secs_for, RecipeAck, RecipeKind, RecipePhase,
    };
    use crate::inline::peer_ns::remove_provider;

    if recipe.stalled && require_ack && matches!(ack, RecipeAck::None) {
        bail!(
            "recipe stalled ({}); advance with ack=keys|ds|parent_ns or abort",
            recipe.last_error.as_deref().unwrap_or("timeout")
        );
    }
    if recipe.stalled {
        recipe.stalled = false;
        recipe.last_error = None;
    }

    let mut observed = obs.cloned().unwrap_or_default();
    if obs.is_none() {
        observed.peer_keys_present = rt.zone.peer_dnskeys.iter().any(|p| {
            p.provider
                .as_deref()
                .is_some_and(|pr| pr == recipe.provider)
        });
    }
    let mut egress = crate::inline::serve::EgressPlan::none();

    match recipe.kind {
        RecipeKind::Join => match recipe.phase {
            RecipePhase::Started => {
                let has_peer = rt.zone.peer_dnskeys.iter().any(|p| {
                    p.provider
                        .as_deref()
                        .is_some_and(|pr| pr == recipe.provider)
                });
                let observed_keys = observed.peer_keys_present;
                ensure!(
                    has_peer || observed_keys || matches!(ack, RecipeAck::Keys),
                    "import peer DNSKEYs for provider {} (or advance with ack=keys)",
                    recipe.provider
                );
                recipe.phase = RecipePhase::KeysReady;
                recipe.wait_started_at = Some(now);
                recipe.soak_until = None;
            }
            RecipePhase::KeysReady => {
                let seen = observed.parent_ds_covers_cds;
                if require_ack {
                    ensure!(
                        matches!(ack, RecipeAck::Ds) || seen,
                        "ack parent DS evidence with ack=ds before merging NS"
                    );
                } else {
                    ensure!(seen, "parent DS does not yet cover the combined CDS set");
                }
                recipe.phase = RecipePhase::DsAcked;
                recipe.wait_started_at = None;
                let soak = soak_secs_for(recipe, &observed).unwrap_or(0);
                recipe.soak_until = Some(now.saturating_add(soak as i64));
            }
            RecipePhase::DsAcked => {
                if !require_ack {
                    ensure!(
                        recipe.soak_until.is_some_and(|t| now >= t),
                        "DS/DNSKEY wait has not elapsed"
                    );
                }
                for ns in &recipe.nameservers {
                    if let Some(existing) = rt
                        .zone
                        .peer_ns
                        .iter_mut()
                        .find(|e| e.provider == ns.provider && e.name == ns.name)
                    {
                        *existing = ns.clone();
                    } else {
                        rt.zone.peer_ns.push(ns.clone());
                    }
                }
                let (changed, eg) = apply_ns_and_reload(rt)?;
                let _ = changed;
                egress = eg;
                recipe.phase = RecipePhase::NsMerged;
                recipe.soak_until = None;
            }
            RecipePhase::NsMerged => {
                let desire = recipe_csync_desire(rt)?;
                rt.zone.csync = Some(desire.clone());
                save_csync_sidecar(&rt.key_dir, Some(&desire))?;
                let (_, eg) = apply_ns_and_reload(rt)?;
                egress = eg;
                recipe.phase = RecipePhase::CsyncPublished;
                recipe.wait_started_at = Some(now);
            }
            RecipePhase::CsyncPublished => {
                let seen = observed.parent_ns_matches_child;
                if require_ack {
                    ensure!(
                        matches!(ack, RecipeAck::ParentNs) || seen,
                        "ack parent NS with ack=parent_ns"
                    );
                } else {
                    ensure!(seen, "parent NS does not yet match the child");
                }
                recipe.phase = RecipePhase::Done;
            }
            RecipePhase::ParentNsAcked | RecipePhase::KeysDropped | RecipePhase::Done => {
                recipe.phase = RecipePhase::Done;
            }
        },
        RecipeKind::Leave => match recipe.phase {
            RecipePhase::Started => {
                remove_provider(&mut rt.zone.peer_ns, &recipe.provider);
                let (_, eg) = apply_ns_and_reload(rt)?;
                egress = eg;
                recipe.phase = RecipePhase::NsMerged;
            }
            RecipePhase::NsMerged => {
                let desire = recipe_csync_desire(rt)?;
                rt.zone.csync = Some(desire.clone());
                save_csync_sidecar(&rt.key_dir, Some(&desire))?;
                let (_, eg) = apply_ns_and_reload(rt)?;
                egress = eg;
                recipe.phase = RecipePhase::CsyncPublished;
                recipe.wait_started_at = Some(now);
            }
            RecipePhase::CsyncPublished => {
                let seen = observed.parent_ns_matches_child;
                if require_ack {
                    ensure!(
                        matches!(ack, RecipeAck::ParentNs) || seen,
                        "ack parent NS with ack=parent_ns"
                    );
                } else {
                    ensure!(seen, "parent NS does not yet match the child");
                }
                recipe.phase = RecipePhase::ParentNsAcked;
                recipe.wait_started_at = None;
                let soak = soak_secs_for(recipe, &observed).unwrap_or(0);
                recipe.soak_until = Some(now.saturating_add(soak as i64));
            }
            RecipePhase::ParentNsAcked => {
                if !require_ack {
                    ensure!(
                        recipe.soak_until.is_some_and(|t| now >= t),
                        "NS/RRSIG wait has not elapsed"
                    );
                }
                let mut removed_seps = Vec::new();
                let before = rt.zone.peer_dnskeys.len();
                rt.zone.peer_dnskeys.retain(|p| {
                    let mine = p
                        .provider
                        .as_deref()
                        .is_some_and(|pr| pr == recipe.provider);
                    if mine && p.origin == PeerDnskeyOrigin::Api {
                        if p.is_sep() && p.publish_cds {
                            removed_seps.push(p.key_tag);
                        }
                        false
                    } else {
                        true
                    }
                });
                if rt.zone.peer_dnskeys.len() != before {
                    save_peer_dnskeys_sidecar(&rt.key_dir, &rt.zone.peer_dnskeys)?;
                    let (_, eg) = apply_ns_and_reload(rt)?;
                    egress = eg;
                }
                recipe.removed_sep_tags = removed_seps;
                recipe.soak_until = None;
                if recipe.removed_sep_tags.is_empty() {
                    recipe.phase = RecipePhase::Done;
                } else {
                    recipe.phase = RecipePhase::KeysDropped;
                    recipe.wait_started_at = Some(now);
                }
            }
            RecipePhase::KeysDropped => {
                let seen = observed.parent_ds_missing_removed_seps;
                if require_ack {
                    ensure!(
                        matches!(ack, RecipeAck::Ds) || seen,
                        "ack parent DS removal with ack=ds"
                    );
                } else {
                    ensure!(seen, "parent DS still publishes the leaving SEP");
                }
                recipe.phase = RecipePhase::Done;
            }
            RecipePhase::KeysReady | RecipePhase::DsAcked | RecipePhase::Done => {
                bail!("leave recipe in unexpected phase {}", recipe.phase.as_str())
            }
        },
    }

    recipe.updated_at = now;
    if !recipe.stalled {
        recipe.last_error = None;
    }
    recipe.refresh_next_action();
    if recipe.phase == RecipePhase::Done {
        save_recipe(&rt.key_dir, None)?;
    } else {
        save_recipe(&rt.key_dir, Some(recipe))?;
    }
    Ok(egress)
}

pub fn multi_signer_abort(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<MultiSignerStatusResponse> {
    use crate::inline::multi_signer_recipe::save_recipe;
    let arc = zone_arc(state, apex).context("zone not found")?;
    let rt = lock_zone(&arc);
    save_recipe(&rt.key_dir, None)?;
    drop(rt);
    multi_signer_status(state, apex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::tsig::TsigKeyStore;

    fn poison_serve() -> Arc<Mutex<ServeState>> {
        let state = Arc::new(Mutex::new(ServeState::empty(TsigKeyStore::new())));
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = state.lock().unwrap();
            panic!("poison serve mutex");
        }));
        assert!(
            state.lock().is_err(),
            "mutex should be poisoned after panic"
        );
        state
    }

    #[test]
    fn status_survives_poisoned_serve_mutex() {
        let state = poison_serve();
        let snap = status(&state, "127.0.0.1:0");
        assert_eq!(snap.zones, 0);
        assert_eq!(snap.listen, "127.0.0.1:0");
    }

    #[test]
    fn zone_lookup_survives_poisoned_serve_mutex() {
        let state = poison_serve();
        assert!(zone_arc(&state, "example.com.").is_none());
    }

    #[test]
    fn key_role_and_storage_labels() {
        // Sole SEP → CSK; SEP alongside a ZSK → KSK.
        assert_eq!(key_role_label(256, false), "zsk");
        assert_eq!(key_role_label(257, false), "csk");
        assert_eq!(key_role_label(257, true), "ksk");
        assert_eq!(key_role_label(385, false), "revoked_csk");
        assert_eq!(key_role_label(385, true), "revoked_ksk");
        assert_eq!(
            key_storage(std::path::Path::new("/no/such.private")).0,
            "unknown"
        );
    }
}
