//! Sync operations against [`ServeState`] (called from `spawn_blocking`).

use crate::crypto::Algorithm;
use crate::crypto::rollover::{
    StartRolloverOpts, TimingPolicy,
};
use crate::inline::keys::ApexDnssecPolicy;
use crate::inline::observe::{self, get_log_level, set_log_level, LogLevel};
use crate::inline::reload::{reload_from_context, ReloadContext};
use crate::inline::rollover_api::{
    ds_suggest_payload, list_keys, parse_ack, parse_method, rollover_abort, rollover_ack,
    rollover_advance, rollover_start, zone_reload_keys,
};
use crate::inline::serve::{RefreshRequest, ServeState, ZoneRole};
use crate::inline::state::InlineZone;
use crate::mem::current_rss;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::types::{
    KeysReloadResponse, LogLevelResponse, NotifyResponse, PublishResponse, RefreshQueued,
    ReloadResponse, ReloadSkipped, RolloverAckBody, RolloverAdvanceBody, RolloverStartBody,
    StatusResponse, ZoneSummary,
};

pub fn normalize_apex(apex: &str) -> String {
    InlineZone::normalize_owner(apex)
}

pub fn status(state: &Arc<Mutex<ServeState>>, listen: &str) -> StatusResponse {
    let st = state.lock().expect("poison");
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
    let st = state.lock().expect("poison");
    st.zones.values().map(zone_summary).collect()
}

pub fn get_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Option<ZoneSummary> {
    let apex = normalize_apex(apex);
    let st = state.lock().expect("poison");
    st.zones.get(&apex).map(zone_summary)
}

fn zone_summary(rt: &crate::inline::serve::ZoneRuntime) -> ZoneSummary {
    ZoneSummary {
        apex: rt.apex().to_string(),
        role: match &rt.role {
            ZoneRole::Static => "static".into(),
            ZoneRole::Catalog => "catalog".into(),
            ZoneRole::CatalogMember { .. } => "catalog_member".into(),
        },
        published_serial: rt.published_serial(),
        working_serial: rt.zone.soa_serial(),
        dirty: rt.pending.dirty,
        has_upstream: rt.has_upstream(),
        notify_peers: rt.notify_peers.len(),
        journal_depth: rt.serve_journal_len(),
    }
}

pub fn queue_refresh(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    force: bool,
    axfr: bool,
) -> Result<RefreshQueued> {
    let apex = normalize_apex(apex);
    let st = state.lock().expect("poison");
    let Some(rt) = st.zones.get(&apex) else {
        bail!("zone_not_found");
    };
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
    let st = state.lock().expect("poison");
    let Some(rt) = st.zones.get(&apex) else {
        bail!("zone_not_found");
    };
    let peers = rt.notify_peers.len();
    rt.notify_now();
    observe::emit_lifecycle(
        "notify.out",
        &[
            ("zone", serde_json::json!(apex)),
            ("peers", serde_json::json!(peers)),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(NotifyResponse {
        sent: peers > 0,
        peers,
    })
}

pub fn publish_now(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<PublishResponse> {
    let apex = normalize_apex(apex);
    let mut st = state.lock().expect("poison");
    let Some(rt) = st.zones.get_mut(&apex) else {
        bail!("zone_not_found");
    };
    let published = rt.publish_now()?;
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

fn timing_from_body(body: &RolloverStartBody) -> TimingPolicy {
    let mut t = TimingPolicy::default();
    if let Some(v) = body.timing_ttl_dnskey {
        t.ttl_dnskey = v;
    }
    if let Some(v) = body.timing_ttl_ds {
        t.ttl_ds = v;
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
    let mut st = state.lock().expect("poison");
    let Some(rt) = st.zones.get_mut(&apex) else {
        bail!("zone_not_found");
    };
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let status = zone_reload_keys(&mut rt.zone, &key_dir, now, ApexDnssecPolicy::default())?;
    let phase = status.roll.as_ref().map(|r| r.phase.clone());
    observe::emit_lifecycle(
        "zone.keys_reload",
        &[
            ("zone", serde_json::json!(apex)),
            ("key_count", serde_json::json!(status.keys.len())),
            ("source", serde_json::json!("control")),
        ],
    );
    Ok(KeysReloadResponse {
        ok: true,
        zone: apex,
        key_count: status.keys.len(),
        phase,
    })
}

/// Project key + roll status for a zone (reads key_dir + in-memory keys after optional freshness).
pub fn rollover_get(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let st = state.lock().expect("poison");
    let Some(rt) = st.zones.get(&apex) else {
        bail!("zone_not_found");
    };
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let status = list_keys(&apex, &rt.key_dir, now)?;
    Ok(serde_json::to_value(status)?)
}

pub fn rollover_start_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: RolloverStartBody,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let mut st = state.lock().expect("poison");
    let Some(rt) = st.zones.get_mut(&apex) else {
        bail!("zone_not_found");
    };
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let method = match body.method.as_deref() {
        None => None,
        Some(s) => Some(
            parse_method(s).with_context(|| format!("unknown method {s}"))?,
        ),
    };
    let timing = timing_from_body(&body);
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
        algorithm_csk: true,
    };
    let hooks = rt.hooks.clone();
    let roll = rollover_start(&apex, &key_dir, now, opts, hooks.as_ref())?;
    let _ = zone_reload_keys(&mut rt.zone, &key_dir, now, ApexDnssecPolicy::default())?;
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
    let mut st = state.lock().expect("poison");
    let Some(rt) = st.zones.get_mut(&apex) else {
        bail!("zone_not_found");
    };
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let hooks = rt.hooks.clone();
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
    let roll = rollover_advance(
        &key_dir,
        now,
        body.resign_percent,
        hooks.as_ref(),
        jfdi_reason.as_deref(),
    )?;
    let _ = zone_reload_keys(&mut rt.zone, &key_dir, now, ApexDnssecPolicy::default())?;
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

pub fn rollover_ack_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: RolloverAckBody,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let now = now_unix();
    let mut st = state.lock().expect("poison");
    let (key_dir, hooks, parent_ds) = {
        let Some(rt) = st.zones.get(&apex) else {
            bail!("zone_not_found");
        };
        if rt.key_dir.as_os_str().is_empty() {
            bail!("no_key_dir");
        }
        (rt.key_dir.clone(), rt.hooks.clone(), rt.parent_ds.clone())
    };
    let kind = parse_ack(&body.kind).with_context(|| format!("unknown ack kind {}", body.kind))?;
    if let Some(ref parent_ds) = parent_ds {
        if parent_ds.require_parent_evidence {
            let tsig = parent_ds.resolve_tsig(&st.tsig)?;
            crate::inline::parent_ds::require_evidence_for_ack(
                &apex,
                parent_ds,
                kind,
                &key_dir,
                tsig.as_ref(),
            )?;
        }
    }
    let Some(rt) = st.zones.get_mut(&apex) else {
        bail!("zone_not_found");
    };
    let roll = rollover_ack(&key_dir, kind, now, hooks.as_ref())?;
    let _ = zone_reload_keys(&mut rt.zone, &key_dir, now, ApexDnssecPolicy::default())?;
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
    let mut st = state.lock().expect("poison");
    let Some(rt) = st.zones.get_mut(&apex) else {
        bail!("zone_not_found");
    };
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let key_dir = rt.key_dir.clone();
    let hooks = rt.hooks.clone();
    let roll = rollover_abort(&key_dir, now, hooks.as_ref())?;
    let _ = zone_reload_keys(&mut rt.zone, &key_dir, now, ApexDnssecPolicy::default())?;
    Ok(serde_json::to_value(roll)?)
}

pub fn rollover_ds_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
) -> Result<serde_json::Value> {
    let apex = normalize_apex(apex);
    let st = state.lock().expect("poison");
    let Some(rt) = st.zones.get(&apex) else {
        bail!("zone_not_found");
    };
    if rt.key_dir.as_os_str().is_empty() {
        bail!("no_key_dir");
    }
    let payload = ds_suggest_payload(&rt.key_dir)?;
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
