//! SSE streams for live rollover progress (poll-and-diff).

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::stream::{self, Stream, StreamExt};
use serde_json::Value;

use crate::inline::serve::ServeState;

use super::ops;

const DEFAULT_INTERVAL_MS: u64 = 250;
const MIN_INTERVAL_MS: u64 = 100;
const MAX_INTERVAL_MS: u64 = 5000;

pub fn clamp_interval_ms(raw: Option<u64>) -> u64 {
    raw.unwrap_or(DEFAULT_INTERVAL_MS)
        .clamp(MIN_INTERVAL_MS, MAX_INTERVAL_MS)
}

/// Compact change detector for a zone rollover snapshot.
pub fn zone_fingerprint(v: &Value) -> String {
    let roll = &v["roll"];
    if roll.is_null() {
        return format!("noroll:{}", v["now"].as_i64().unwrap_or(0));
    }
    let ev = &roll["waiting_on_parent"]["evidence"];
    let dkev = &roll["dnskey_evidence"];
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{:?}|{:?}|{}|{}|{}|{}|{}|{}|{}",
        roll["id"].as_str().unwrap_or(""),
        roll["phase"].as_str().unwrap_or(""),
        roll["phase_since"].as_i64().unwrap_or(0),
        roll["resign_percent"].as_u64().unwrap_or(0),
        roll["next_eligible_at"].as_i64().unwrap_or(0),
        roll["parent_ds_acked"].as_bool().unwrap_or(false),
        roll["parent_ds_remove_acked"].as_bool().unwrap_or(false),
        roll["blockers"],
        roll["new_key_tags"],
        ev["ok"].as_bool().unwrap_or(false),
        ev["content_ok"].as_bool().unwrap_or(false),
        ev["eligible_at"].as_i64().unwrap_or(0),
        ev["summary"].as_str().unwrap_or(""),
        dkev["ok"].as_bool().unwrap_or(false),
        dkev["content_ok"].as_bool().unwrap_or(false),
        dkev["summary"].as_str().unwrap_or(""),
    )
}

/// Compact change detector for the active-rolls index payload.
pub fn index_fingerprint(v: &Value) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(zones) = v["zones"].as_array() {
        for z in zones {
            parts.push(format!(
                "{}:{}:{}",
                z["apex"].as_str().unwrap_or(""),
                z["roll_phase"].as_str().unwrap_or(""),
                z["roll_method"].as_str().unwrap_or(""),
            ));
        }
    }
    parts.sort();
    parts.join("|")
}

/// Compact change detector for a zone detail snapshot (keys + gates + serials).
pub fn zone_detail_fingerprint(v: &Value) -> String {
    let mut key_parts: Vec<String> = Vec::new();
    if let Some(keys) = v["keys"].as_array() {
        for k in keys {
            key_parts.push(format!(
                "{}:{}:{}:{}:{}:{}:{}",
                k["key_tag"].as_u64().unwrap_or(0),
                k["state"].as_str().unwrap_or(""),
                k["role"].as_str().unwrap_or(""),
                k["publish"].as_i64().unwrap_or(0),
                k["activate"].as_i64().unwrap_or(0),
                k["inactive"].as_i64().unwrap_or(0),
                k["delete"].as_i64().unwrap_or(0),
            ));
        }
    }
    key_parts.sort();
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        v["published_serial"].as_u64().unwrap_or(0),
        v["working_serial"].as_u64().unwrap_or(0),
        v["unsigned_serial"].as_u64().unwrap_or(0),
        v["dirty"].as_bool().unwrap_or(false),
        v["blocked"].as_bool().unwrap_or(false),
        v["frozen"].as_bool().unwrap_or(false),
        v["roll_phase"].as_str().unwrap_or(""),
        v["review_pending"].as_bool().unwrap_or(false),
        v["resign_paused"].as_bool().unwrap_or(false),
        key_parts.join(";"),
    )
}

fn sse_data(event: &str, payload: &Value) -> Result<Event, Infallible> {
    Ok(Event::default().event(event).data(payload.to_string()))
}

/// Live `GET /v1/zones/{apex}/rollover/stream`.
pub fn zone_rollover_sse(
    serve: Arc<Mutex<ServeState>>,
    apex: String,
    interval_ms: u64,
) -> Sse<impl Stream<Item = Result<Event, Infallible>> + Send> {
    let stream = stream::unfold(
        (serve, apex, None::<String>, true),
        move |(serve, apex, mut last, first)| async move {
            if !first {
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
            loop {
                let serve_c = serve.clone();
                let apex_c = apex.clone();
                let snap =
                    match tokio::task::spawn_blocking(move || ops::rollover_get(&serve_c, &apex_c))
                        .await
                    {
                        Ok(Ok(v)) => v,
                        Ok(Err(_)) | Err(_) => return None,
                    };
                let fp = zone_fingerprint(&snap);
                if last.as_ref() != Some(&fp) {
                    last = Some(fp);
                    return Some((sse_data("rollover", &snap), (serve, apex, last, false)));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        },
    );
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

fn index_change_stream(
    serve: Arc<Mutex<ServeState>>,
    interval_ms: u64,
    user: Option<super::auth::AuthUser>,
) -> impl Stream<Item = Value> + Send {
    stream::unfold(
        (serve, None::<String>, true, user),
        move |(serve, mut last, first, user)| async move {
            if !first {
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
            loop {
                let mut snap = ops::rollover_active_index(&serve);
                if let Some(user) = &user {
                    if !user.is_platform_read() {
                        if let Some(zones) = snap.get_mut("zones").and_then(|z| z.as_array_mut()) {
                            zones.retain(|z| {
                                z.get("apex")
                                    .and_then(|a| a.as_str())
                                    .map(|a| user.can_see_zone(&serve, a))
                                    .unwrap_or(false)
                            });
                        }
                    }
                }
                let fp = index_fingerprint(&snap);
                if last.as_ref() != Some(&fp) {
                    last = Some(fp);
                    return Some((snap, (serve, last, false, user)));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        },
    )
}

/// Live `GET /v1/transfers/stream`.
pub fn transfers_sse(
    serve: Arc<Mutex<ServeState>>,
    interval_ms: u64,
    filter: crate::inline::xfr_session::TransferFilter,
    user: super::auth::AuthUser,
) -> Sse<impl Stream<Item = Result<Event, Infallible>> + Send> {
    let stream = stream::unfold(
        (serve, filter, user, None::<String>, true),
        move |(serve, filter, user, mut last, first)| async move {
            if !first {
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
            loop {
                let serve_c = serve.clone();
                let filter_c = filter.clone();
                let mut list = match tokio::task::spawn_blocking(move || {
                    ops::list_transfers(&serve_c, filter_c)
                })
                .await
                {
                    Ok(v) => v,
                    Err(_) => return None,
                };
                if !user.is_platform_read() {
                    list.transfers
                        .retain(|t| user.can_see_zone(&serve, &t.zone));
                    list.zones.retain(|z| user.can_see_zone(&serve, &z.zone));
                    list.live_in = list
                        .transfers
                        .iter()
                        .filter(|t| {
                            t.live && t.direction == crate::inline::xfr_session::XfrDirection::In
                        })
                        .count();
                    list.live_out = list
                        .transfers
                        .iter()
                        .filter(|t| {
                            t.live && t.direction == crate::inline::xfr_session::XfrDirection::Out
                        })
                        .count();
                    list.stalled = list
                        .transfers
                        .iter()
                        .filter(|t| t.live && t.stalled)
                        .count();
                }
                let snap = serde_json::to_value(&list).unwrap_or(Value::Null);
                let fp = format!(
                    "{}:{}:{}:{}",
                    list.live_in,
                    list.live_out,
                    list.stalled,
                    list.transfers
                        .iter()
                        .map(|t| format!("{}:{}:{}:{}", t.id, t.records, t.bytes, t.phase.as_str()))
                        .collect::<Vec<_>>()
                        .join(",")
                );
                if last.as_ref() != Some(&fp) {
                    last = Some(fp);
                    return Some((
                        sse_data("transfers", &snap),
                        (serve, filter, user, last, false),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        },
    );
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

/// Live `GET /v1/rollover/stream` (active non-terminal rolls).
pub fn index_rollover_sse_for(
    serve: Arc<Mutex<ServeState>>,
    interval_ms: u64,
    user: Option<super::auth::AuthUser>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>> + Send> {
    let stream =
        index_change_stream(serve, interval_ms, user).map(|snap| sse_data("rollover_index", &snap));
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

/// Live `GET /v1/zones/{apex}/stream` (zone detail including key states).
pub fn zone_detail_sse(
    serve: Arc<Mutex<ServeState>>,
    apex: String,
    interval_ms: u64,
) -> Sse<impl Stream<Item = Result<Event, Infallible>> + Send> {
    let stream = stream::unfold(
        (serve, apex, None::<String>, true),
        move |(serve, apex, mut last, first)| async move {
            if !first {
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
            loop {
                let serve_c = serve.clone();
                let apex_c = apex.clone();
                let snap = match tokio::task::spawn_blocking(move || {
                    ops::get_zone(&serve_c, &apex_c)
                        .map(|z| serde_json::to_value(z).unwrap_or(Value::Null))
                })
                .await
                {
                    Ok(Some(v)) if !v.is_null() => v,
                    Ok(None) | Ok(Some(_)) | Err(_) => return None,
                };
                let fp = zone_detail_fingerprint(&snap);
                if last.as_ref() != Some(&fp) {
                    last = Some(fp);
                    return Some((sse_data("zone", &snap), (serve, apex, last, false)));
                }
                tokio::time::sleep(Duration::from_millis(interval_ms)).await;
            }
        },
    );
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn zone_fp_changes_on_phase() {
        let a = json!({
            "now": 1,
            "roll": {
                "id": "r1",
                "phase": "prepublish",
                "phase_since": 10,
                "resign_percent": 0,
                "next_eligible_at": 20,
                "parent_ds_acked": false,
                "parent_ds_remove_acked": false,
                "blockers": [],
                "new_key_tags": [1]
            }
        });
        let mut b = a.clone();
        b["roll"]["phase"] = json!("activate_new");
        assert_ne!(zone_fingerprint(&a), zone_fingerprint(&b));
    }

    #[test]
    fn zone_fp_changes_on_parent_evidence() {
        let a = json!({
            "now": 1,
            "roll": {
                "id": "r1",
                "phase": "wait_parent_ds",
                "phase_since": 10,
                "resign_percent": 100,
                "next_eligible_at": 0,
                "parent_ds_acked": false,
                "parent_ds_remove_acked": false,
                "blockers": ["waiting_parent_ds"],
                "new_key_tags": [1],
                "waiting_on_parent": {
                    "evidence": {
                        "ok": false,
                        "content_ok": false,
                        "eligible_at": null,
                        "summary": "DS parent checks fail."
                    }
                }
            }
        });
        let mut b = a.clone();
        b["roll"]["waiting_on_parent"]["evidence"] = json!({
            "ok": false,
            "content_ok": true,
            "eligible_at": 100,
            "summary": "DS parent checks pending DS TTL."
        });
        assert_ne!(zone_fingerprint(&a), zone_fingerprint(&b));
        let mut c = b.clone();
        c["roll"]["waiting_on_parent"]["evidence"]["ok"] = json!(true);
        c["roll"]["waiting_on_parent"]["evidence"]["summary"] = json!("DS parent checks passed.");
        assert_ne!(zone_fingerprint(&b), zone_fingerprint(&c));
    }

    #[test]
    fn index_fp_stable_order() {
        let a = json!({
            "zones": [
                {"apex": "b.example.", "roll_phase": "prepublish", "roll_method": "zsk"},
                {"apex": "a.example.", "roll_phase": "wait_parent_ds", "roll_method": "ksk"}
            ]
        });
        let b = json!({
            "zones": [
                {"apex": "a.example.", "roll_phase": "wait_parent_ds", "roll_method": "ksk"},
                {"apex": "b.example.", "roll_phase": "prepublish", "roll_method": "zsk"}
            ]
        });
        assert_eq!(index_fingerprint(&a), index_fingerprint(&b));
    }

    #[test]
    fn clamp_interval() {
        assert_eq!(clamp_interval_ms(None), 250);
        assert_eq!(clamp_interval_ms(Some(1)), 100);
        assert_eq!(clamp_interval_ms(Some(99999)), 5000);
    }

    #[test]
    fn zone_detail_fp_changes_on_key_state() {
        let a = json!({
            "published_serial": 1,
            "working_serial": 1,
            "unsigned_serial": 1,
            "dirty": false,
            "blocked": false,
            "frozen": false,
            "roll_phase": null,
            "review_pending": false,
            "resign_paused": false,
            "keys": [
                {"key_tag": 1, "state": "active", "role": "zsk",
                 "publish": 1, "activate": 1, "inactive": null, "delete": null}
            ]
        });
        let mut b = a.clone();
        b["keys"][0]["state"] = json!("retired");
        b["keys"][0]["inactive"] = json!(99);
        assert_ne!(zone_detail_fingerprint(&a), zone_detail_fingerprint(&b));
    }

    #[tokio::test]
    async fn index_change_stream_emits_snapshot() {
        use crate::inline::observe::{init_observe, LogFormat, LogLevel, ObserveConfig};
        use crate::inline::tsig::TsigKeyStore;
        let _ = init_observe(ObserveConfig {
            level: LogLevel::Info,
            format: LogFormat::Json,
            service: "test".into(),
            version: "0".into(),
            otlp_endpoint: None,
            otlp_service_name: None,
        });
        let serve = Arc::new(Mutex::new(ServeState::empty(TsigKeyStore::new())));
        let mut stream = Box::pin(index_change_stream(serve, 50, None));
        let snap = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timeout waiting for index snapshot")
            .expect("stream ended");
        assert!(snap["zones"].is_array());
        assert!(snap["ts"].as_i64().is_some());
    }
}
