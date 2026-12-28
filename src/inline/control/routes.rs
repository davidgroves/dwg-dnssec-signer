//! Axum route handlers + OpenAPI path annotations.

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use utoipa::OpenApi;
use utoipa_redoc::{Redoc, Servable};
use utoipa_swagger_ui::SwaggerUi;

use super::apikeys::{self, CreateApiKeyBody};
use super::auth::{AuthRejected, AuthType, AuthUserExtractor, ZoneNeed};
use super::events::{EventRegistry, EventStatus};
use super::groups::{self, AuthzGroup};
use super::openapi::ApiDoc;
use super::ops;
use super::rollover_stream;
use super::types::{
    CsyncMutateResponse, CsyncSetBody, CsyncStatusResponse, ErrorBody, EventOkResponse,
    EventsResponse, HealthResponse, KeysMintBody, KeysReloadResponse, LogLevelBody,
    LogLevelResponse, MetricsSnapshot, MultiSignerAdvanceBody, MultiSignerJoinBody,
    MultiSignerLeaveBody, MultiSignerStatusResponse, NotifyResponse, PeerDnskeyAddBody,
    PeerDnskeyListResponse, PeerDnskeyMutateResponse, PeerNsAddBody, PeerNsMutateResponse,
    PublishResponse, RefreshBody, RefreshQueued, ReloadResponse, ResignToggleResponse,
    ReviewDecisionResponse, ReviewListResponse, RolloverAckBody, RolloverAdvanceBody,
    RolloverStartBody, RolloverStrategyPutBody, ShutdownBody, ShutdownResponse, SignalsSetBody,
    SignalsStatusResponse, SkrImportBody, SkrImportResponse, SkrStatusResponse, StatusResponse,
    TransferDetail, TransferList, UiConfigResponse, UiFeatures, UiUser, ZoneGateResponse,
    ZoneListResponse, ZoneSummary,
};
use super::{ui, ControlState};

#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    /// Poll interval in milliseconds (clamped 100–5000; default 250).
    pub interval_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct TransferQuery {
    /// `true` live only, `false` completed only.
    pub live: Option<bool>,
    /// `in` or `out`.
    pub direction: Option<String>,
    pub zone: Option<String>,
    pub outcome: Option<String>,
    /// `axfr` or `ixfr`. AXFR includes IXFR fallbacks.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub interval_ms: Option<u64>,
}

fn transfer_filter(q: &TransferQuery) -> crate::inline::xfr_session::TransferFilter {
    crate::inline::xfr_session::TransferFilter {
        live: q.live,
        direction: match q.direction.as_deref() {
            Some("in") => Some(crate::inline::xfr_session::XfrDirection::In),
            Some("out") => Some(crate::inline::xfr_session::XfrDirection::Out),
            _ => None,
        },
        zone: q.zone.clone(),
        outcome: q.outcome.clone(),
        kind: q
            .kind
            .as_deref()
            .and_then(crate::inline::xfr_session::XfrKind::parse),
    }
}

fn scope_transfers(
    user: &super::auth::AuthUser,
    serve: &std::sync::Arc<std::sync::Mutex<crate::inline::serve::ServeState>>,
    mut list: TransferList,
) -> TransferList {
    if user.is_platform_read() {
        return list;
    }
    list.transfers.retain(|t| user.can_see_zone(serve, &t.zone));
    list.zones.retain(|z| user.can_see_zone(serve, &z.zone));
    list.live_in = list
        .transfers
        .iter()
        .filter(|t| t.live && t.direction == crate::inline::xfr_session::XfrDirection::In)
        .count();
    list.live_out = list
        .transfers
        .iter()
        .filter(|t| t.live && t.direction == crate::inline::xfr_session::XfrDirection::Out)
        .count();
    list.stalled = list
        .transfers
        .iter()
        .filter(|t| t.live && t.stalled)
        .count();
    list
}

#[derive(Debug, Deserialize)]
pub struct RolloverStatusQuery {
    /// Bypass parent-DS evidence probe throttle and re-query now.
    pub refresh_ds: Option<bool>,
    /// Bypass DNSKEY evidence probe throttle and re-query now.
    pub refresh_dnskey: Option<bool>,
}

pub fn router(state: ControlState) -> Router {
    let openapi = ApiDoc::openapi();
    Router::new()
        .route("/health", get(health))
        .route("/ui/config", get(ui_config))
        .route("/v1/status", get(status))
        .route("/v1/metrics/snapshot", get(metrics_snapshot))
        .route("/v1/reload", post(reload))
        .route("/v1/shutdown", post(shutdown))
        .route("/v1/backup", get(backup_get))
        .route("/v1/restore", post(restore_post))
        .route("/v1/config", get(config_loaded))
        .route("/v1/config/effective", get(config_effective))
        .route("/v1/config/summary", get(config_summary))
        .route(
            "/v1/zones/{apex}/live-config",
            get(live_config_get).put(live_config_put),
        )
        .route("/v1/resign/pause", post(resign_pause_all))
        .route("/v1/resign/resume", post(resign_resume_all))
        .route("/v1/api-keys", get(list_api_keys).post(create_api_key))
        .route("/v1/api-keys/{id}", delete(revoke_api_key))
        .route("/v1/authz/me", get(authz_me))
        .route(
            "/v1/authz/groups",
            get(list_authz_groups).post(create_authz_group),
        )
        .route(
            "/v1/authz/groups/{name}",
            get(get_authz_group)
                .put(put_authz_group)
                .delete(delete_authz_group),
        )
        .route("/v1/zones", get(list_zones))
        .route("/v1/transfers", get(list_transfers))
        .route("/v1/transfers/stream", get(transfers_stream))
        .route("/v1/transfers/{id}", get(get_transfer))
        .route("/v1/transfers/{id}/cancel", post(cancel_transfer))
        .route("/v1/zones/{apex}/transfers", get(zone_transfers))
        .route("/v1/zonefiles", get(zonefiles_all))
        .route("/v1/zones/{apex}/zonefile", get(zonefile_get))
        .route("/v1/zones/{apex}", get(get_zone))
        .route("/v1/zones/{apex}/refresh", post(refresh))
        .route("/v1/zones/{apex}/notify", post(notify))
        .route("/v1/zones/{apex}/publish", post(publish))
        .route("/v1/zones/{apex}/block", post(zone_block))
        .route("/v1/zones/{apex}/unblock", post(zone_unblock))
        .route("/v1/zones/{apex}/freeze", post(zone_freeze))
        .route("/v1/zones/{apex}/unfreeze", post(zone_unfreeze))
        .route("/v1/zones/{apex}/resign/pause", post(resign_pause))
        .route("/v1/zones/{apex}/resign/resume", post(resign_resume))
        .route("/v1/zones/{apex}/keys/reload", post(keys_reload))
        .route(
            "/v1/zones/{apex}/rollover",
            get(rollover_status).post(rollover_start),
        )
        .route(
            "/v1/zones/{apex}/rollover/stream",
            get(rollover_stream_zone),
        )
        .route("/v1/zones/{apex}/stream", get(zone_detail_stream))
        .route("/v1/rollover/stream", get(rollover_stream_index))
        .route("/v1/zones/{apex}/rollover/advance", post(rollover_advance))
        .route("/v1/zones/{apex}/rollover/propose", post(rollover_propose))
        .route(
            "/v1/zones/{apex}/rollover/candidate",
            get(rollover_candidate)
                .post(rollover_commit)
                .delete(rollover_discard),
        )
        .route("/v1/zones/{apex}/rollover/ack", post(rollover_ack))
        .route("/v1/zones/{apex}/rollover/abort", post(rollover_abort))
        .route(
            "/v1/zones/{apex}/rollover/rollback",
            post(rollover_rollback),
        )
        .route(
            "/v1/zones/{apex}/rollover/safe-abort",
            post(rollover_safe_abort),
        )
        .route("/v1/zones/{apex}/rollover/ds", get(rollover_ds))
        .route(
            "/v1/zones/{apex}/rollover/reconcile",
            post(rollover_reconcile),
        )
        .route(
            "/v1/zones/{apex}/rollover/strategy",
            get(strategy_get).put(strategy_put).delete(strategy_delete),
        )
        .route("/v1/zones/{apex}/keys", post(keys_mint))
        .route("/v1/zones/{apex}/keys/import", post(keys_import))
        .route("/v1/zones/{apex}/keys/export", post(keys_export))
        .route("/v1/zones/{apex}/keys/backup", post(keys_backup))
        .route("/v1/zones/{apex}/keys/restore", post(keys_restore))
        .route(
            "/v1/zones/{apex}/peer-dnskeys",
            get(peer_dnskeys_list).post(peer_dnskey_add),
        )
        .route(
            "/v1/zones/{apex}/peer-dnskeys/{key_tag}",
            delete(peer_dnskey_remove),
        )
        .route(
            "/v1/zones/{apex}/csync",
            get(csync_get).put(csync_set).delete(csync_clear),
        )
        .route(
            "/v1/zones/{apex}/signals",
            get(signals_get).put(signals_set),
        )
        .route("/v1/zones/{apex}/multi-signer", get(multi_signer_status))
        .route(
            "/v1/zones/{apex}/multi-signer/ns",
            get(multi_signer_status).post(peer_ns_add),
        )
        .route(
            "/v1/zones/{apex}/multi-signer/ns/{name}",
            delete(peer_ns_remove),
        )
        .route(
            "/v1/zones/{apex}/multi-signer/join",
            post(multi_signer_join),
        )
        .route(
            "/v1/zones/{apex}/multi-signer/join/advance",
            post(multi_signer_advance),
        )
        .route(
            "/v1/zones/{apex}/multi-signer/leave",
            post(multi_signer_leave),
        )
        .route(
            "/v1/zones/{apex}/multi-signer/leave/advance",
            post(multi_signer_advance),
        )
        .route(
            "/v1/zones/{apex}/multi-signer/recipe",
            delete(multi_signer_abort),
        )
        .route("/v1/zones/{apex}/skr", get(skr_status).post(skr_import))
        .route("/v1/reviews", get(list_reviews))
        .route("/v1/reviews/{id}/approve", post(review_approve))
        .route("/v1/reviews/{id}/reject", post(review_reject))
        .route("/v1/log-level", get(get_log_level).put(put_log_level))
        .route("/v1/events", get(list_events))
        .route("/v1/zones/{apex}/events/{name}", post(trigger_event))
        .merge(SwaggerUi::new("/docs").url("/openapi.json", openapi.clone()))
        .merge(Redoc::with_url("/redoc", openapi))
        .fallback(ui_fallback)
        .with_state(state)
}

async fn ui_fallback(State(state): State<ControlState>, uri: Uri) -> Response {
    if let Some(res) = ui::try_serve(&uri, state.ui_dir.as_ref()) {
        return res;
    }
    // Avoid swallowing API 404s
    if uri.path().starts_with("/v1/")
        || uri.path().starts_with("/docs")
        || uri.path().starts_with("/redoc")
        || uri.path().starts_with("/openapi")
        || uri.path() == "/health"
        || uri.path() == "/ui/config"
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    ui::missing_ui()
}

#[derive(Debug, Deserialize)]
pub struct ApiKeyListQuery {
    #[serde(default)]
    pub all: bool,
}

#[utoipa::path(
    get,
    path = "/ui/config",
    tag = "ui",
    responses((status = 200, description = "Public UI bootstrap", body = UiConfigResponse))
)]
pub async fn ui_config(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Json<UiConfigResponse> {
    // Optional auth for embedding user in config
    let parts = {
        let mut req = axum::http::Request::new(());
        *req.headers_mut() = headers;
        let (parts, _) = req.into_parts();
        parts
    };
    let user = super::auth::authenticate(&parts, &state).ok();
    let privileges = user
        .as_ref()
        .map(|u| {
            let mut p: Vec<String> = u
                .privs
                .as_strings()
                .into_iter()
                .map(str::to_string)
                .collect();
            for g in &u.tenant_grants {
                for s in g.privileges.as_strings() {
                    if !p.iter().any(|x| x == s) {
                        p.push(s.to_string());
                    }
                }
            }
            p
        })
        .unwrap_or_default();
    let tenant_groups = user
        .as_ref()
        .map(|u| u.tenant_grants.clone())
        .unwrap_or_default();
    let tenant_mode = user.as_ref().map(|u| u.tenant_mode).unwrap_or(false);
    let ui_user = user.map(|u| UiUser {
        id: u.id,
        name: u.name,
        email: u.email,
        auth_type: match u.auth_type {
            AuthType::BreakGlass => "break_glass".into(),
            AuthType::Proxy => "proxy".into(),
            AuthType::ApiKey => "api_key".into(),
        },
    });
    Json(UiConfigResponse {
        proxy_auth_enabled: {
            let st = crate::inline::serve::lock_state(&state.serve);
            st.live_auth
                .read()
                .map(|g| g.proxy.enabled)
                .unwrap_or(state.auth.proxy.enabled)
        },
        control_store_enabled: state.api_keys.is_some(),
        version: env!("DWG_DNSSEC_SIGNER_VERSION").to_string(),
        control_docs_url: "/docs".into(),
        control_token_file: state
            .control_token_path
            .as_ref()
            .map(|p| p.display().to_string()),
        control_token_auto_minted: state.control_token_auto_minted,
        user: ui_user,
        privileges,
        tenant_groups,
        tenant_mode,
        features: UiFeatures {
            api_keys: state.api_keys.is_some(),
            pause_resign: true,
            zone_block: true,
            zone_freeze: true,
            key_rollover: true,
            key_mint: true,
            review_hold: true,
            multi_signer: true,
        },
    })
}

#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    responses(
        (status = 200, description = "Daemon control listener is up", body = HealthResponse)
    )
)]
pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { ok: true })
}

#[utoipa::path(
    get,
    path = "/v1/status",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Daemon summary", body = StatusResponse),
        (status = 401, description = "Missing or invalid Bearer token", body = ErrorBody),
        (status = 500, description = "Control worker failed", body = ErrorBody)
    )
)]
pub async fn status(State(state): State<ControlState>, auth: AuthUserExtractor) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let listen = state.listen.clone();
    let serve = state.serve.clone();
    let user = auth.0.clone();
    let mut body = match tokio::task::spawn_blocking(move || ops::status(&serve, &listen)).await {
        Ok(body) => body,
        Err(_) => return internal("join error"),
    };
    if !user.is_platform_read() {
        let serve = state.serve.clone();
        let zones = tokio::task::spawn_blocking({
            let serve = serve.clone();
            move || ops::list_zones(&serve)
        })
        .await
        .unwrap_or_default();
        body.zones = zones
            .iter()
            .filter(|z| user.can_see_zone(&serve, &z.apex))
            .count();
    }
    Json(body).into_response()
}

#[utoipa::path(
    get,
    path = "/v1/metrics/snapshot",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "JSON metrics subset", body = MetricsSnapshot),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 500, description = "Control worker failed", body = ErrorBody)
    )
)]
pub async fn metrics_snapshot(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let user = auth.0.clone();
    let mut body = match tokio::task::spawn_blocking({
        let serve = serve.clone();
        move || ops::metrics_snapshot(&serve)
    })
    .await
    {
        Ok(body) => body,
        Err(_) => return internal("join error"),
    };
    if !user.is_platform_read() {
        body.per_zone.retain(|z| user.can_see_zone(&serve, &z.apex));
        body.zones = body.per_zone.len();
        body.dirty_zones = body.per_zone.iter().filter(|z| z.dirty).count();
    }
    Json(body).into_response()
}

#[utoipa::path(
    post,
    path = "/v1/shutdown",
    tag = "daemon",
    security(("bearer_auth" = [])),
    request_body = ShutdownBody,
    responses(
        (status = 200, description = "Shutdown requested (and optionally awaited)", body = ShutdownResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 409, description = "Accept loop not running", body = ErrorBody)
    )
)]
pub async fn shutdown(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    body: Bytes,
) -> Response {
    if let Err(e) = auth.0.require_platform_admin_or_compat_operator() {
        return e.into_response();
    }
    let body: ShutdownBody = if body.is_empty() {
        ShutdownBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "bad_json".into(),
                        event: None,
                        detail: Some("expected {\"wait\":bool,\"timeout_secs\":u64}".into()),
                    }),
                )
                    .into_response();
            }
        }
    };
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || ops::request_shutdown(&serve, body)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) if e.to_string().contains("not_serving") => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "not_serving".into(),
                event: None,
                detail: Some("DNS accept loop is not running yet".into()),
            }),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(_) => internal("join error"),
    }
}

pub async fn resign_pause_all(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Response {
    if let Err(e) = auth.0.require_platform_operator() {
        return e.into_response();
    }
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || ops::set_resign_enabled_all(&serve, false)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(_) => internal("join error"),
    }
}

pub async fn resign_resume_all(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Response {
    if let Err(e) = auth.0.require_platform_operator() {
        return e.into_response();
    }
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || ops::set_resign_enabled_all(&serve, true)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(_) => internal("join error"),
    }
}

pub async fn resign_pause(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::set_resign_enabled(&serve, &apex_c, false)).await
    {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

pub async fn resign_resume(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::set_resign_enabled(&serve, &apex_c, true)).await
    {
        Ok(Ok(r)) => (StatusCode::OK, Json::<ResignToggleResponse>(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

pub async fn create_api_key(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Json(body): Json<CreateApiKeyBody>,
) -> Response {
    let Some(store) = state.api_keys.clone() else {
        let (c, b) = apikeys::err_status("control_store_unavailable");
        return (c, Json(b)).into_response();
    };
    match apikeys::mint(&store, &auth.0, body) {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(e) => {
            let (c, b) = apikeys::err_status(&e.to_string());
            (c, Json(b)).into_response()
        }
    }
}

pub async fn list_api_keys(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Query(q): Query<ApiKeyListQuery>,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let Some(store) = state.api_keys.clone() else {
        let (c, b) = apikeys::err_status("control_store_unavailable");
        return (c, Json(b)).into_response();
    };
    match apikeys::list(&store, &auth.0, q.all) {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(e) => {
            let (c, b) = apikeys::err_status(&e.to_string());
            (c, Json(b)).into_response()
        }
    }
}

pub async fn revoke_api_key(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(id): Path<String>,
) -> Response {
    let Some(store) = state.api_keys.clone() else {
        let (c, b) = apikeys::err_status("control_store_unavailable");
        return (c, Json(b)).into_response();
    };
    match apikeys::revoke(&store, &auth.0, &id) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => {
            let (c, b) = apikeys::err_status(&e.to_string());
            (c, Json(b)).into_response()
        }
    }
}

#[utoipa::path(
    post,
    path = "/v1/reload",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Soft config reload applied", body = ReloadResponse),
        (status = 400, description = "Config parse/load failed (running state unchanged)", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 409, description = "Daemon started without --config", body = ErrorBody)
    )
)]
pub async fn reload(State(state): State<ControlState>, auth: AuthUserExtractor) -> Response {
    if let Err(e) = auth.0.require_platform_admin_or_compat_operator() {
        return e.into_response();
    }
    let reload = state.reload.clone();
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || ops::reload_config(&reload, &serve)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_reload_err(&e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones",
    tag = "zones",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Loaded zones", body = ZoneListResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn list_zones(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Result<Json<ZoneListResponse>, AuthRejected> {
    auth.0.require_read()?;
    let serve = state.serve.clone();
    let user = auth.0.clone();
    let mut zones = tokio::task::spawn_blocking({
        let serve = serve.clone();
        move || ops::list_zones(&serve)
    })
    .await
    .unwrap_or_default();
    if !user.is_platform_read() {
        zones.retain(|z| user.can_see_zone(&serve, &z.apex));
    }
    Ok(Json(ZoneListResponse { zones }))
}

#[utoipa::path(
    get,
    path = "/v1/transfers",
    tag = "transfers",
    security(("bearer_auth" = [])),
    params(
        ("live" = Option<bool>, Query, description = "true = in-flight only; false = completed only"),
        ("direction" = Option<String>, Query, description = "in or out"),
        ("zone" = Option<String>, Query, description = "Zone apex"),
        ("outcome" = Option<String>, Query, description = "ok, refused, busy, error, unchanged"),
        ("type" = Option<String>, Query, description = "axfr or ixfr")
    ),
    responses(
        (status = 200, description = "Live and recent AXFR/IXFR sessions", body = TransferList),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn list_transfers(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Query(q): Query<TransferQuery>,
) -> Result<Json<TransferList>, AuthRejected> {
    auth.0.require_read()?;
    let serve = state.serve.clone();
    let user = auth.0.clone();
    let filter = transfer_filter(&q);
    let list = tokio::task::spawn_blocking({
        let serve = serve.clone();
        move || ops::list_transfers(&serve, filter)
    })
    .await
    .unwrap_or_else(|_| TransferList::default());
    Ok(Json(scope_transfers(&user, &serve, list)))
}

#[utoipa::path(
    get,
    path = "/v1/transfers/{id}",
    tag = "transfers",
    security(("bearer_auth" = [])),
    params(("id" = String, Path, description = "Transfer session id")),
    responses(
        (status = 200, description = "One transfer session with samples", body = TransferDetail),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown transfer", body = ErrorBody)
    )
)]
pub async fn get_transfer(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let user = auth.0.clone();
    let id_c = id.clone();
    match tokio::task::spawn_blocking(move || ops::get_transfer(&serve, &id_c)).await {
        Ok(Some(detail)) => {
            if !user.can_see_zone(&state.serve, &detail.summary.zone) {
                return (
                    StatusCode::NOT_FOUND,
                    Json(ErrorBody {
                        error: "not_found".into(),
                        event: None,
                        detail: Some(format!("unknown transfer {id}")),
                    }),
                )
                    .into_response();
            }
            Json(detail).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "not_found".into(),
                event: None,
                detail: Some(format!("unknown transfer {id}")),
            }),
        )
            .into_response(),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/transfers/{id}/cancel",
    tag = "transfers",
    security(("bearer_auth" = [])),
    params(("id" = String, Path, description = "Transfer session id")),
    responses(
        (status = 200, description = "Cancelled a live outbound transfer"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Forbidden", body = ErrorBody),
        (status = 404, description = "Unknown transfer", body = ErrorBody),
        (status = 409, description = "Transfer is not a live outbound session", body = ErrorBody)
    )
)]
pub async fn cancel_transfer(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let user = auth.0.clone();
    let id_c = id.clone();
    let live = match tokio::task::spawn_blocking({
        let serve = serve.clone();
        let id_c = id_c.clone();
        move || ops::live_transfer_zone_direction(&serve, &id_c)
    })
    .await
    {
        Ok(v) => v,
        Err(_) => return internal("join error"),
    };
    let Some((zone, direction)) = live else {
        let finished = {
            let serve = serve.clone();
            let id_c = id_c.clone();
            tokio::task::spawn_blocking(move || ops::get_transfer(&serve, &id_c).is_some())
                .await
                .unwrap_or(false)
        };
        if finished {
            return (
                StatusCode::CONFLICT,
                Json(ErrorBody {
                    error: "not_live".into(),
                    event: None,
                    detail: Some(format!("transfer {id} is not live")),
                }),
            )
                .into_response();
        }
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "not_found".into(),
                event: None,
                detail: Some(format!("unknown transfer {id}")),
            }),
        )
            .into_response();
    };
    if !user.can_see_zone(&serve, &zone) {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "not_found".into(),
                event: None,
                detail: Some(format!("unknown transfer {id}")),
            }),
        )
            .into_response();
    }
    if let Err(e) = user.require_zone(&serve, &zone, ZoneNeed::Operate) {
        return e.into_response();
    }
    if direction != crate::inline::xfr_session::XfrDirection::Out {
        return (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "inbound".into(),
                event: None,
                detail: Some("only outbound transfers can be cancelled".into()),
            }),
        )
            .into_response();
    }
    match tokio::task::spawn_blocking(move || ops::cancel_transfer(&serve, &id_c)).await {
        Ok(crate::inline::xfr_session::CancelTransfer::Cancelled) => Json(serde_json::json!({
            "ok": true,
            "id": id,
            "outcome": "cancelled"
        }))
        .into_response(),
        Ok(crate::inline::xfr_session::CancelTransfer::NotLive) => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "not_live".into(),
                event: None,
                detail: Some(format!("transfer {id} is not live")),
            }),
        )
            .into_response(),
        Ok(crate::inline::xfr_session::CancelTransfer::Inbound) => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "inbound".into(),
                event: None,
                detail: Some("only outbound transfers can be cancelled".into()),
            }),
        )
            .into_response(),
        Ok(crate::inline::xfr_session::CancelTransfer::NotFound) => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "not_found".into(),
                event: None,
                detail: Some(format!("unknown transfer {id}")),
            }),
        )
            .into_response(),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/transfers",
    tag = "transfers",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("type" = Option<String>, Query, description = "axfr or ixfr")
    ),
    responses(
        (status = 200, description = "Transfers for one zone", body = TransferList),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn zone_transfers(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    Query(q): Query<TransferQuery>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let filter = transfer_filter(&q);
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::zone_transfers(&serve, &apex_c, filter)).await {
        Ok(Some((list, _facts))) => Json(list).into_response(),
        Ok(None) => not_found_zone(&apex),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/transfers/stream",
    tag = "transfers",
    security(("bearer_auth" = [])),
    params(
        ("interval_ms" = Option<u64>, Query, description = "Poll interval ms (100–5000, default 250)"),
        ("type" = Option<String>, Query, description = "axfr or ixfr")
    ),
    responses(
        (status = 200, description = "SSE stream of TransferList (`event: transfers`)"),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn transfers_stream(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Query(q): Query<TransferQuery>,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let interval = rollover_stream::clamp_interval_ms(q.interval_ms);
    rollover_stream::transfers_sse(
        state.serve.clone(),
        interval,
        transfer_filter(&q),
        auth.0.clone(),
    )
    .into_response()
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex (trailing dot optional)")),
    responses(
        (status = 200, description = "Zone detail", body = ZoneSummary),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn get_zone(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::get_zone(&serve, &apex_c)).await {
        Ok(Some(z)) => Json(z).into_response(),
        Ok(None) => not_found_zone(&apex),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/refresh",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body(content = RefreshBody, description = "Optional; empty body = defaults", content_type = "application/json"),
    responses(
        (status = 200, description = "Refresh queued", body = RefreshQueued),
        (status = 400, description = "Bad JSON", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody),
        (status = 409, description = "No upstream or refresh not armed", body = ErrorBody)
    )
)]
pub async fn refresh(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body: RefreshBody = if body.is_empty() {
        RefreshBody::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrorBody {
                        error: "bad_json".into(),
                        event: None,
                        detail: Some("expected {\"force\":bool,\"axfr\":bool}".into()),
                    }),
                )
                    .into_response();
            }
        }
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || {
        ops::queue_refresh(&serve, &apex_c, body.force, body.axfr)
    })
    .await
    {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/notify",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "NOTIFY attempted", body = NotifyResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn notify(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::notify_now(&serve, &apex_c)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/publish",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Periodic publish flush result", body = PublishResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn publish(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::publish_now(&serve, &apex_c)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/block",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Zone blocked", body = ZoneGateResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn zone_block(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::set_blocked(&serve, &apex_c, true)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/unblock",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Zone unblocked", body = ZoneGateResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn zone_unblock(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::set_blocked(&serve, &apex_c, false)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/freeze",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Zone frozen", body = ZoneGateResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn zone_freeze(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::set_frozen(&serve, &apex_c, true)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/unfreeze",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Zone unfrozen", body = ZoneGateResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn zone_unfreeze(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::set_frozen(&serve, &apex_c, false)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_ops_err(&apex, &e.to_string()),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/log-level",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Current log level", body = LogLevelResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn get_log_level(
    State(_state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Result<Json<LogLevelResponse>, AuthRejected> {
    auth.0.require_read()?;
    Ok(Json(ops::read_log_level()))
}

#[utoipa::path(
    put,
    path = "/v1/log-level",
    tag = "daemon",
    security(("bearer_auth" = [])),
    request_body = LogLevelBody,
    responses(
        (status = 200, description = "Updated log level", body = LogLevelResponse),
        (status = 400, description = "Invalid level", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn put_log_level(
    State(_state): State<ControlState>,
    auth: AuthUserExtractor,
    Json(body): Json<LogLevelBody>,
) -> Response {
    if let Err(e) = auth.0.require_platform_operator() {
        return e.into_response();
    }
    match ops::write_log_level(&body.level) {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "bad_level".into(),
                event: None,
                detail: Some("expected error|warn|info|debug".into()),
            }),
        )
            .into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/events",
    tag = "events",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Registered manual events", body = EventsResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn list_events(
    State(_state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Result<Json<EventsResponse>, AuthRejected> {
    auth.0.require_read()?;
    Ok(Json(EventsResponse {
        events: EventRegistry::list(),
    }))
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/events/{name}",
    tag = "events",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("name" = String, Path, description = "Event name (e.g. key-rollover)")
    ),
    responses(
        (status = 200, description = "Event handled", body = EventOkResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone or event", body = ErrorBody),
        (status = 501, description = "Registered stub (not implemented yet)", body = ErrorBody)
    )
)]
pub async fn trigger_event(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path((apex, name)): Path<(String, String)>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    match EventRegistry::lookup(&name) {
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "unknown_event".into(),
                event: Some(name),
                detail: None,
            }),
        )
            .into_response(),
        Some(EventStatus::Implemented) if name == "key-rollover" => {
            let serve = state.serve.clone();
            let apex_c = apex.clone();
            match tokio::task::spawn_blocking(move || ops::key_rollover_event(&serve, &apex_c))
                .await
            {
                Ok(Ok(detail)) => (
                    StatusCode::OK,
                    Json(EventOkResponse {
                        ok: true,
                        event: name,
                        zone: apex,
                        detail: Some(detail),
                    }),
                )
                    .into_response(),
                Ok(Err(e)) => map_anyhow_err(&apex, &e),
                Err(_) => internal("join error"),
            }
        }
        Some(EventStatus::Implemented) => (
            StatusCode::OK,
            Json(EventOkResponse {
                ok: true,
                event: name,
                zone: apex,
                detail: None,
            }),
        )
            .into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/keys/reload",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Keys reloaded", body = KeysReloadResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody),
        (status = 409, description = "Zone has no key_dir", body = ErrorBody)
    )
)]
pub async fn keys_reload(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::keys_reload(&serve, &apex_c)).await {
        Ok(Ok(r)) => (StatusCode::OK, Json(r)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/stream",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("interval_ms" = Option<u64>, Query, description = "Poll interval ms (100–5000, default 250)")
    ),
    responses(
        (status = 200, description = "SSE stream of ZoneSummary (`event: zone`) including key states"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn zone_detail_stream(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    Query(q): Query<StreamQuery>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::get_zone(&serve, &apex_c)).await {
        Ok(Some(_)) => {}
        Ok(None) => return map_anyhow_err(&apex, &anyhow::anyhow!("zone_not_found")),
        Err(_) => return internal("join error"),
    }
    let interval = rollover_stream::clamp_interval_ms(q.interval_ms);
    rollover_stream::zone_detail_sse(state.serve.clone(), apex, interval).into_response()
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/rollover/stream",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("interval_ms" = Option<u64>, Query, description = "Poll interval ms (100–5000, default 250)")
    ),
    responses(
        (status = 200, description = "SSE stream of ZoneKeyStatus (`event: rollover`)"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_stream_zone(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    Query(q): Query<StreamQuery>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_get(&serve, &apex_c)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return map_anyhow_err(&apex, &e),
        Err(_) => return internal("join error"),
    }
    let interval = rollover_stream::clamp_interval_ms(q.interval_ms);
    rollover_stream::zone_rollover_sse(state.serve.clone(), apex, interval).into_response()
}

#[utoipa::path(
    get,
    path = "/v1/rollover/stream",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("interval_ms" = Option<u64>, Query, description = "Poll interval ms (100–5000, default 250)")
    ),
    responses(
        (status = 200, description = "SSE stream of active rolls (`event: rollover_index`)"),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn rollover_stream_index(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Query(q): Query<StreamQuery>,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let interval = rollover_stream::clamp_interval_ms(q.interval_ms);
    rollover_stream::index_rollover_sse_for(state.serve.clone(), interval, Some(auth.0.clone()))
        .into_response()
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/rollover",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("refresh_ds" = Option<bool>, Query, description = "Force a fresh parent-DS evidence probe"),
        ("refresh_dnskey" = Option<bool>, Query, description = "Force a fresh DNSKEY evidence probe")
    ),
    responses(
        (status = 200, description = "Key + roll status"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_status(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    Query(q): Query<RolloverStatusQuery>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    let force_ds = q.refresh_ds.unwrap_or(false);
    let force_dnskey = q.refresh_dnskey.unwrap_or(false);
    match tokio::task::spawn_blocking(move || {
        ops::rollover_get_opts(&serve, &apex_c, force_ds, force_dnskey)
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = RolloverStartBody,
    responses(
        (status = 200, description = "Rollover started"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_start(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<Json<RolloverStartBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(_) => RolloverStartBody::default(),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_start_zone(&serve, &apex_c, body)).await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/advance",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("X-DWG-JFDI" = Option<String>, Header, description = "Non-empty reason forces the advance past safety gates (JFDI)")
    ),
    request_body = RolloverAdvanceBody,
    responses(
        (status = 200, description = "Rollover advanced one phase"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_advance(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    headers: HeaderMap,
    body: Result<Json<RolloverAdvanceBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(_) => RolloverAdvanceBody::default(),
    };
    let jfdi_reason = headers
        .get("x-dwg-jfdi")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || {
        ops::rollover_advance_zone(&serve, &apex_c, body, jfdi_reason)
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/propose",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("X-DWG-JFDI" = Option<String>, Header, description = "Non-empty reason forces past safety gates")
    ),
    request_body = RolloverAdvanceBody,
    responses(
        (status = 200, description = "Candidate built for review/AXFR"),
        (status = 400, description = "Cannot propose", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_propose(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    headers: HeaderMap,
    body: Result<Json<RolloverAdvanceBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(_) => RolloverAdvanceBody::default(),
    };
    let jfdi_reason = headers
        .get("x-dwg-jfdi")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || {
        ops::rollover_propose_zone(&serve, &apex_c, body, jfdi_reason)
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/rollover/candidate",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Pending roll candidate"),
        (status = 404, description = "No candidate", body = ErrorBody)
    )
)]
pub async fn rollover_candidate(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_candidate_zone(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/candidate",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Candidate committed"),
        (status = 400, description = "Stale or missing candidate", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_commit(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_commit_zone(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/zones/{apex}/rollover/candidate",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Candidate discarded"),
        (status = 404, description = "No candidate", body = ErrorBody)
    )
)]
pub async fn rollover_discard(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_discard_zone(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/ack",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = RolloverAckBody,
    responses(
        (status = 200, description = "Parent / trust-anchor acknowledgement recorded"),
        (status = 400, description = "Bad kind or missing parent evidence", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_ack(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<Json<RolloverAckBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_request".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response()
        }
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_ack_zone(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/abort",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Rollover aborted"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_abort(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_abort_zone(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/rollback",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Rolled back one step (or entered parent reverse wait)"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_rollback(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let jfdi = headers
        .get("x-dwg-jfdi")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_rollback_zone(&serve, &apex_c, jfdi))
        .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/safe-abort",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Safe abort / rewind as far as possible"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_safe_abort(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_safe_abort_zone(&serve, &apex_c)).await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/rollover/ds",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "DS / CDS candidates for the parent"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn rollover_ds(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_ds_zone(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

fn bad_request(detail: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorBody {
            error: "bad_request".into(),
            event: None,
            detail: Some(detail),
        }),
    )
        .into_response()
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/rollover/reconcile",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Roll state reconciled and keys reloaded"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody),
        (status = 409, description = "Zone has no key_dir", body = ErrorBody)
    )
)]
pub async fn rollover_reconcile(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_reconcile_zone(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/rollover/strategy",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Configured + effective strategy and override metadata"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody),
        (status = 409, description = "Zone has no key_dir", body = ErrorBody)
    )
)]
pub async fn strategy_get(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::strategy_get(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    put,
    path = "/v1/zones/{apex}/rollover/strategy",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = RolloverStrategyPutBody,
    responses(
        (status = 200, description = "Override written; returns the new strategy view"),
        (status = 400, description = "Bad body, unknown preset, or empty reason", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn strategy_put(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<Json<RolloverStrategyPutBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let set_by = auth.0.id.clone();
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || {
        ops::strategy_put(&serve, &apex_c, body, Some(set_by.as_str()))
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/zones/{apex}/rollover/strategy",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Override cleared; returns the strategy view"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn strategy_delete(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::strategy_delete(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/keys",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = KeysMintBody,
    responses(
        (status = 200, description = "Key minted into key_dir and keys reloaded"),
        (status = 400, description = "Bad algorithm/role/engine or keygen failure", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody),
        (status = 409, description = "Zone has no key_dir", body = ErrorBody)
    )
)]
pub async fn keys_mint(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<Json<KeysMintBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keys) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::keys_mint_zone(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

pub async fn keys_import(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::KeysImportBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::keys_import_zone(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

pub async fn keys_export(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::KeysExportBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keys) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::keys_export_zone(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

pub async fn keys_backup(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::KeysBackupBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::keys_backup_zone(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

pub async fn keys_restore(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::KeysRestoreBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::keys_restore_zone(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/peer-dnskeys",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Peer DNSKEYs (RFC 8901 Model 2)", body = PeerDnskeyListResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn peer_dnskeys_list(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::peer_dnskeys_list(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/peer-dnskeys",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = PeerDnskeyAddBody,
    responses(
        (status = 200, description = "Peer DNSKEY added and apex synced", body = PeerDnskeyMutateResponse),
        (status = 400, description = "Invalid key / collision / algorithm", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn peer_dnskey_add(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<Json<PeerDnskeyAddBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::peer_dnskey_add(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/zones/{apex}/peer-dnskeys/{key_tag}",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("key_tag" = u16, Path, description = "Peer DNSKEY key tag")
    ),
    responses(
        (status = 200, description = "Peer DNSKEY removed", body = PeerDnskeyMutateResponse),
        (status = 400, description = "TOML-owned peer or missing", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn peer_dnskey_remove(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path((apex, key_tag)): Path<(String, u16)>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::peer_dnskey_remove(&serve, &apex_c, key_tag))
        .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/signals",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "RFC 9615 signal children", body = SignalsStatusResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn signals_get(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::signals_get(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    put,
    path = "/v1/zones/{apex}/signals",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = SignalsSetBody,
    responses(
        (status = 200, description = "Signal children updated", body = SignalsStatusResponse),
        (status = 400, description = "Invalid signals", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn signals_set(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<Json<SignalsSetBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::signals_set(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/csync",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Signer-owned apex CSYNC (RFC 7477)", body = CsyncStatusResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn csync_get(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::csync_get(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    put,
    path = "/v1/zones/{apex}/csync",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = CsyncSetBody,
    responses(
        (status = 200, description = "CSYNC published", body = CsyncMutateResponse),
        (status = 400, description = "Invalid CSYNC", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn csync_set(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<Json<CsyncSetBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => return bad_request(e.to_string()),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::csync_set(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/zones/{apex}/csync",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "CSYNC cleared", body = CsyncMutateResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn csync_clear(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::csync_clear(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/multi-signer",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Multi-signer NS merge + recipe status", body = MultiSignerStatusResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn multi_signer_status(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::multi_signer_status(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/multi-signer/ns",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = PeerNsAddBody,
    responses(
        (status = 200, description = "Peer/local NS added or updated", body = PeerNsMutateResponse),
        (status = 400, description = "ns_merge off or bad body", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn peer_ns_add(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::PeerNsAddBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_json".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response();
        }
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::peer_ns_add(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/zones/{apex}/multi-signer/ns/{name}",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("name" = String, Path, description = "NS hostname"),
        ("provider" = Option<String>, Query, description = "Ownership label filter")
    ),
    responses(
        (status = 200, description = "API-managed NS removed", body = PeerNsMutateResponse),
        (status = 400, description = "Missing or TOML-owned", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn peer_ns_remove(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path((apex, name)): Path<(String, String)>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let provider = q.get("provider").map(|s| s.as_str());
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    let name_c = name.clone();
    let provider_owned = provider.map(|s| s.to_owned());
    match tokio::task::spawn_blocking(move || {
        ops::peer_ns_remove(&serve, &apex_c, &name_c, provider_owned.as_deref())
    })
    .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/multi-signer/join",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = MultiSignerJoinBody,
    responses(
        (status = 200, description = "Join recipe started", body = MultiSignerStatusResponse),
        (status = 400, description = "Recipe already active or bad body", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn multi_signer_join(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::MultiSignerJoinBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_json".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response();
        }
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::multi_signer_join_start(&serve, &apex_c, body))
        .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/multi-signer/leave",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = MultiSignerLeaveBody,
    responses(
        (status = 200, description = "Leave recipe started", body = MultiSignerStatusResponse),
        (status = 400, description = "ns_merge off or recipe active", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn multi_signer_leave(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::MultiSignerLeaveBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_json".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response();
        }
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::multi_signer_leave_start(&serve, &apex_c, body))
        .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/multi-signer/join/advance",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = MultiSignerAdvanceBody,
    responses(
        (status = 200, description = "Recipe advanced one phase", body = MultiSignerStatusResponse),
        (status = 400, description = "Missing ack or wrong phase", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone / no recipe", body = ErrorBody)
    )
)]
pub async fn multi_signer_advance(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Result<
        Json<crate::inline::control::types::MultiSignerAdvanceBody>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let body = match body {
        Ok(Json(b)) => b,
        Err(_) => crate::inline::control::types::MultiSignerAdvanceBody::default(),
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::multi_signer_advance(&serve, &apex_c, body))
        .await
    {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/zones/{apex}/multi-signer/recipe",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Active recipe aborted", body = MultiSignerStatusResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn multi_signer_abort(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::multi_signer_abort(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/skr",
    tag = "offline-ksk",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    responses(
        (status = 200, description = "Offline-KSK SKR status", body = SkrStatusResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn skr_status(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::skr_status(&serve, &apex_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/zones/{apex}/skr",
    tag = "offline-ksk",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
    request_body = SkrImportBody,
    responses(
        (status = 200, description = "SKR imported into key_dir store", body = SkrImportResponse),
        (status = 400, description = "Bad request", body = ErrorBody),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone", body = ErrorBody)
    )
)]
pub async fn skr_import(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    Json(body): Json<crate::inline::control::types::SkrImportBody>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Keyroll) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::skr_import(&serve, &apex_c, body)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&apex, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    get,
    path = "/v1/reviews",
    tag = "reviews",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Held publish candidates across all zones", body = ReviewListResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn list_reviews(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Result<Json<ReviewListResponse>, AuthRejected> {
    auth.0.require_read()?;
    let serve = state.serve.clone();
    let user = auth.0.clone();
    let mut reviews = tokio::task::spawn_blocking({
        let serve = serve.clone();
        move || ops::list_reviews(&serve)
    })
    .await
    .unwrap_or_default();
    if !user.is_platform_read() {
        reviews.retain(|r| user.can_see_zone(&serve, &r.zone));
    }
    Ok(Json(ReviewListResponse { reviews }))
}

#[utoipa::path(
    post,
    path = "/v1/reviews/{id}/approve",
    tag = "reviews",
    security(("bearer_auth" = [])),
    params(("id" = String, Path, description = "Review id from GET /v1/reviews")),
    responses(
        (status = 200, description = "Hold cleared and publish re-run with review bypassed", body = ReviewDecisionResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown review", body = ErrorBody)
    )
)]
pub async fn review_approve(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(id): Path<String>,
) -> Response {
    if !auth.0.has_any_operate() {
        return AuthRejected::Forbidden.into_response();
    }
    let serve = state.serve.clone();
    let id_c = id.clone();
    let apex = tokio::task::spawn_blocking({
        let serve = serve.clone();
        let id_c = id_c.clone();
        move || ops::review_zone_apex(&serve, &id_c)
    })
    .await
    .ok()
    .flatten();
    let Some(apex) = apex else {
        return map_anyhow_err(&id, &anyhow::anyhow!("review_not_found"));
    };
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    match tokio::task::spawn_blocking(move || ops::review_approve(&serve, &id_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&id, &e),
        Err(_) => internal("join error"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/reviews/{id}/reject",
    tag = "reviews",
    security(("bearer_auth" = [])),
    params(("id" = String, Path, description = "Review id from GET /v1/reviews")),
    responses(
        (status = 200, description = "Hold cleared; candidate discarded", body = ReviewDecisionResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown review", body = ErrorBody)
    )
)]
pub async fn review_reject(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(id): Path<String>,
) -> Response {
    if !auth.0.has_any_operate() {
        return AuthRejected::Forbidden.into_response();
    }
    let serve = state.serve.clone();
    let id_c = id.clone();
    let apex = tokio::task::spawn_blocking({
        let serve = serve.clone();
        let id_c = id_c.clone();
        move || ops::review_zone_apex(&serve, &id_c)
    })
    .await
    .ok()
    .flatten();
    let Some(apex) = apex else {
        return map_anyhow_err(&id, &anyhow::anyhow!("review_not_found"));
    };
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::Operate) {
        return e.into_response();
    }
    match tokio::task::spawn_blocking(move || ops::review_reject(&serve, &id_c)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) => map_anyhow_err(&id, &e),
        Err(_) => internal("join error"),
    }
}

fn not_found_zone(apex: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorBody {
            error: "zone_not_found".into(),
            event: None,
            detail: Some(apex.to_string()),
        }),
    )
        .into_response()
}

fn map_ops_err(apex: &str, err: &str) -> Response {
    match err {
        "zone_not_found" => not_found_zone(apex),
        "no_upstream" => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "no_upstream".into(),
                event: None,
                detail: Some("zone has no ingress.upstream".into()),
            }),
        )
            .into_response(),
        "refresh_not_armed" => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "refresh_not_armed".into(),
                event: None,
                detail: Some("refresh thread not running yet".into()),
            }),
        )
            .into_response(),
        "no_key_dir" => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "no_key_dir".into(),
                event: None,
                detail: Some("zone has no key_dir configured".into()),
            }),
        )
            .into_response(),
        other => (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "failed".into(),
                event: None,
                detail: Some(other.to_string()),
            }),
        )
            .into_response(),
    }
}

fn map_anyhow_err(apex: &str, err: &anyhow::Error) -> Response {
    let msg = format!("{err:#}");
    if msg.contains("zone_not_found") {
        return not_found_zone(apex);
    }
    if msg.contains("review_not_found") {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "review_not_found".into(),
                event: None,
                detail: Some(apex.to_string()),
            }),
        )
            .into_response();
    }
    if msg.contains("candidate_not_found") {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "candidate_not_found".into(),
                event: None,
                detail: Some(apex.to_string()),
            }),
        )
            .into_response();
    }
    if msg.contains("no_key_dir") {
        return map_ops_err(apex, "no_key_dir");
    }
    if msg.contains("DS parent checks fail") {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "parent_ds_evidence_failed".into(),
                event: None,
                detail: Some(msg),
            }),
        )
            .into_response();
    }
    if msg.contains("DNSKEY live checks fail") {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "dnskey_evidence_failed".into(),
                event: None,
                detail: Some(msg),
            }),
        )
            .into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorBody {
            error: "failed".into(),
            event: None,
            detail: Some(msg),
        }),
    )
        .into_response()
}

fn map_reload_err(err: &anyhow::Error) -> Response {
    let msg = format!("{err:#}");
    if msg.contains("reload_unavailable") {
        return (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "reload_unavailable".into(),
                event: None,
                detail: Some(
                    "daemon was started without --config; soft reload requires a TOML config path"
                        .into(),
                ),
            }),
        )
            .into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorBody {
            error: "reload_invalid".into(),
            event: None,
            detail: Some(msg),
        }),
    )
        .into_response()
}

fn internal(detail: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorBody {
            error: "internal".into(),
            event: None,
            detail: Some(detail.into()),
        }),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ZonefileQuery {
    /// `published` (default) | `working` | `candidate`
    pub view: Option<String>,
    /// `none` (default) | `gzip` | `zstd`
    pub compress: Option<String>,
}

fn parse_zonefile_query(
    q: &ZonefileQuery,
) -> Result<
    (
        crate::inline::zonefile_export::ZonefileView,
        crate::inline::zonefile_export::ZonefileCompress,
    ),
    Response,
> {
    let view = match q.view.as_deref() {
        None => crate::inline::zonefile_export::ZonefileView::Published,
        Some(s) => s.parse().map_err(|e: anyhow::Error| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_view".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response()
        })?,
    };
    let compress = match q.compress.as_deref() {
        None => crate::inline::zonefile_export::ZonefileCompress::None,
        Some(s) => s.parse().map_err(|e: anyhow::Error| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_compress".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response()
        })?,
    };
    Ok((view, compress))
}

const ZONEFILE_CHUNK: usize = 64 * 1024;

struct ZonefileChunkSink {
    tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    buf: Vec<u8>,
}

impl ZonefileChunkSink {
    fn new(tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(ZONEFILE_CHUNK),
        }
    }

    fn flush_chunk(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::take(&mut self.buf));
        self.tx
            .blocking_send(Ok(chunk))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client gone"))
    }
}

impl std::io::Write for ZonefileChunkSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= ZONEFILE_CHUNK {
            self.flush_chunk()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_chunk()
    }
}

fn zonefile_stream_response(
    meta: crate::inline::zonefile_export::ZonefileMeta,
    export: crate::inline::zonefile_export::ZonefileExport,
) -> Response {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    tokio::task::spawn_blocking(move || {
        let mut sink = ZonefileChunkSink::new(tx.clone());
        let result = export.write_to(&mut sink).and_then(|_| {
            use std::io::Write;
            sink.flush().map_err(Into::into)
        });
        if let Err(e) = result {
            let _ = tx.blocking_send(Err(std::io::Error::other(e.to_string())));
        }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(meta.content_type) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    let disp = format!("attachment; filename=\"{}\"", meta.filename);
    if let Ok(v) = HeaderValue::from_str(&disp) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
}

fn map_zonefile_err(apex: Option<&str>, err: &anyhow::Error) -> Response {
    let msg = err.to_string();
    if msg.contains("zone_not_found") {
        return not_found_zone(apex.unwrap_or(""));
    }
    if msg.contains("candidate_not_found") {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "candidate_not_found".into(),
                event: None,
                detail: apex.map(|a| a.to_string()),
            }),
        )
            .into_response();
    }
    if msg.contains("no_candidates") {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "no_candidates".into(),
                event: None,
                detail: Some("no zones have a pending rollover candidate".into()),
            }),
        )
            .into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorBody {
            error: msg,
            event: None,
            detail: None,
        }),
    )
        .into_response()
}

#[utoipa::path(
    get,
    path = "/v1/zones/{apex}/zonefile",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("apex" = String, Path, description = "Zone apex"),
        ("view" = Option<String>, Query, description = "published | working | candidate"),
        ("compress" = Option<String>, Query, description = "none | gzip | zstd")
    ),
    responses(
        (status = 200, description = "RFC 1035 presentation zonefile (optionally compressed)"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "Unknown zone or missing candidate", body = ErrorBody)
    )
)]
pub async fn zonefile_get(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    Query(q): Query<ZonefileQuery>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let (view, compress) = match parse_zonefile_query(&q) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || {
        ops::zonefile_capture(&serve, &apex_c, view, compress)
    })
    .await
    {
        Ok(Ok(export)) => zonefile_stream_response(export.meta.clone(), export),
        Ok(Err(e)) => map_zonefile_err(Some(&apex), &e),
        Err(e) => internal(&e.to_string()),
    }
}

#[utoipa::path(
    get,
    path = "/v1/zonefiles",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(
        ("view" = Option<String>, Query, description = "published | working | candidate"),
        ("compress" = Option<String>, Query, description = "none | gzip | zstd (wraps the tar)")
    ),
    responses(
        (status = 200, description = "ustar of per-zone .zone members (optionally compressed)"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 404, description = "No candidates when view=candidate", body = ErrorBody)
    )
)]
pub async fn zonefiles_all(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Query(q): Query<ZonefileQuery>,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let (view, compress) = match parse_zonefile_query(&q) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let serve = state.serve.clone();
    let user = auth.0.clone();
    match tokio::task::spawn_blocking(move || {
        if user.is_platform_read() {
            ops::zonefiles_capture_all(&serve, view, compress)
        } else {
            ops::zonefiles_capture_all_filtered(&serve, view, compress, &|apex| {
                user.can_see_zone(&serve, apex)
            })
        }
    })
    .await
    {
        Ok(Ok(export)) => zonefile_stream_response(export.meta.clone(), export),
        Ok(Err(e)) => map_zonefile_err(None, &e),
        Err(e) => internal(&e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
pub struct BackupQuery {
    pub include_toml: Option<bool>,
    pub redact_secrets: Option<bool>,
}

pub async fn backup_get(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Query(q): Query<BackupQuery>,
) -> Response {
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let include_toml = q.include_toml.unwrap_or(true);
    let redact_secrets = q.redact_secrets.unwrap_or(true);
    let toml_path = state.reload.as_ref().map(|r| r.config_path.clone());
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || {
        ops::backup_create(&serve, include_toml, redact_secrets, toml_path)
    })
    .await
    {
        Ok(Ok(dump)) => (StatusCode::OK, Json(dump)).into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(e) => internal(&e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
pub struct RestoreQuery {
    pub apply_toml: Option<bool>,
    pub force: Option<bool>,
}

pub async fn restore_post(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Query(q): Query<RestoreQuery>,
    body: Bytes,
) -> Response {
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let dump: crate::inline::backup::SignerDump = match serde_json::from_slice(&body) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_json".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response();
        }
    };
    let apply_toml = q.apply_toml.unwrap_or(false);
    let force = q.force.unwrap_or(false);
    let toml_dest = state.reload.as_ref().map(|r| r.config_path.clone());
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || {
        ops::backup_restore(&serve, &dump, apply_toml, toml_dest, force)
    })
    .await
    {
        Ok(Ok(report)) => (StatusCode::OK, Json(report)).into_response(),
        Ok(Err(e)) => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(e) => internal(&e.to_string()),
    }
}

#[utoipa::path(
    get,
    path = "/v1/config",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (
            status = 200,
            description = "Loaded TOML with secrets redacted",
            content_type = "text/plain"
        ),
        (status = 401, description = "Missing or invalid Bearer token", body = ErrorBody),
        (status = 403, description = "Insufficient privilege", body = ErrorBody),
        (status = 503, description = "No --config snapshot (CLI-only mode)", body = ErrorBody)
    )
)]
pub async fn config_loaded(State(state): State<ControlState>, auth: AuthUserExtractor) -> Response {
    if let Err(e) = auth.0.require_platform_operator() {
        return e.into_response();
    }
    let reload = state.reload.clone();
    match tokio::task::spawn_blocking(move || ops::config_loaded(&reload)).await {
        Ok(Ok(toml)) => (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            )],
            toml,
        )
            .into_response(),
        Ok(Err("config_unavailable")) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "config_unavailable".into(),
                event: None,
                detail: Some(
                    "config dump requires serve --config (CLI-only mode has no TOML snapshot)"
                        .into(),
                ),
            }),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.into(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(e) => internal(&e.to_string()),
    }
}

#[utoipa::path(
    get,
    path = "/v1/config/effective",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (
            status = 200,
            description = "Effective TOML with CLI/boot overrides crystallised; secrets redacted",
            content_type = "text/plain"
        ),
        (status = 401, description = "Missing or invalid Bearer token", body = ErrorBody),
        (status = 403, description = "Insufficient privilege", body = ErrorBody),
        (status = 503, description = "No --config snapshot (CLI-only mode)", body = ErrorBody)
    )
)]
pub async fn config_effective(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Response {
    if let Err(e) = auth.0.require_platform_operator() {
        return e.into_response();
    }
    let reload = state.reload.clone();
    match tokio::task::spawn_blocking(move || ops::config_effective_toml(&reload)).await {
        Ok(Ok(toml)) => (
            StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/plain; charset=utf-8",
            )],
            toml,
        )
            .into_response(),
        Ok(Err("config_unavailable")) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "config_unavailable".into(),
                event: None,
                detail: Some(
                    "effective config requires serve --config (CLI-only mode has no TOML snapshot)"
                        .into(),
                ),
            }),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.into(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(e) => internal(&e.to_string()),
    }
}

#[utoipa::path(
    get,
    path = "/v1/config/summary",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Shallow runtime summary (zones / paths / templates)"),
        (status = 401, description = "Missing or invalid Bearer token", body = ErrorBody)
    )
)]
pub async fn config_summary(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let user = auth.0.clone();
    match tokio::task::spawn_blocking(move || {
        let mut v = ops::config_summary(&serve);
        if !user.is_platform_read() {
            if let Some(zones) = v.get_mut("zones").and_then(|z| z.as_array_mut()) {
                zones.retain(|z| {
                    z.as_str()
                        .map(|a| user.can_see_zone(&serve, a))
                        .unwrap_or(false)
                });
                v["zone_count"] = serde_json::json!(zones.len());
            }
            if let Some(cats) = v.get_mut("catalogs").and_then(|z| z.as_array_mut()) {
                cats.retain(|z| {
                    z.as_str()
                        .map(|a| user.can_see_zone(&serve, a))
                        .unwrap_or(false)
                });
            }
        }
        v
    })
    .await
    {
        Ok(v) => (StatusCode::OK, Json(v)).into_response(),
        Err(e) => internal(&e.to_string()),
    }
}

pub async fn live_config_get(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || ops::live_config_get(&serve, &apex)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) if e.to_string().contains("zone_not_found") => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "zone_not_found".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(e) => internal(&e.to_string()),
    }
}

pub async fn live_config_put(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(apex): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(e) = auth.0.require_zone(&state.serve, &apex, ZoneNeed::View) {
        return e.into_response();
    }
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let put: crate::inline::backup::LiveConfigPut = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "bad_json".into(),
                    event: None,
                    detail: Some(e.to_string()),
                }),
            )
                .into_response();
        }
    };
    let serve = state.serve.clone();
    match tokio::task::spawn_blocking(move || ops::live_config_put(&serve, &apex, put)).await {
        Ok(Ok(v)) => (StatusCode::OK, Json(v)).into_response(),
        Ok(Err(e)) if e.to_string().contains("zone_not_found") => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "zone_not_found".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(e) => internal(&e.to_string()),
    }
}

#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct AuthzMeResponse {
    pub id: String,
    pub privileges: Vec<String>,
    pub tenant_mode: bool,
    pub groups: Vec<super::groups::TenantGrant>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
pub struct AuthzGroupListResponse {
    pub groups: Vec<AuthzGroup>,
}

fn merged_groups(state: &ControlState) -> Vec<AuthzGroup> {
    let toml = {
        let st = crate::inline::serve::lock_state(&state.serve);
        st.live_auth
            .read()
            .map(|g| g.toml_groups.clone())
            .unwrap_or_default()
    };
    let stored = state
        .api_keys
        .as_ref()
        .and_then(|s| s.list_authz_groups().ok())
        .unwrap_or_default();
    groups::merge_groups(&toml, &stored)
}

#[utoipa::path(
    get,
    path = "/v1/authz/me",
    tag = "authz",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Caller's platform privileges and tenant grants", body = AuthzMeResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Insufficient privilege", body = ErrorBody)
    )
)]
pub async fn authz_me(auth: AuthUserExtractor) -> Result<Json<AuthzMeResponse>, AuthRejected> {
    auth.0.require_read()?;
    let mut privileges: Vec<String> = auth
        .0
        .privs
        .as_strings()
        .into_iter()
        .map(str::to_string)
        .collect();
    for g in &auth.0.tenant_grants {
        for s in g.privileges.as_strings() {
            if !privileges.iter().any(|x| x == s) {
                privileges.push(s.to_string());
            }
        }
    }
    Ok(Json(AuthzMeResponse {
        id: auth.0.id.clone(),
        privileges,
        tenant_mode: auth.0.tenant_mode,
        groups: auth.0.tenant_grants.clone(),
    }))
}

#[utoipa::path(
    get,
    path = "/v1/authz/groups",
    tag = "authz",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Merged TOML and API tenant groups (platform admin)", body = AuthzGroupListResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Platform admin required", body = ErrorBody)
    )
)]
pub async fn list_authz_groups(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Response {
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    Json(AuthzGroupListResponse {
        groups: merged_groups(&state),
    })
    .into_response()
}

#[utoipa::path(
    get,
    path = "/v1/authz/groups/{name}",
    tag = "authz",
    security(("bearer_auth" = [])),
    params(("name" = String, Path, description = "Tenant group name")),
    responses(
        (status = 200, description = "One tenant group", body = AuthzGroup),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Platform admin required", body = ErrorBody),
        (status = 404, description = "Unknown group", body = ErrorBody)
    )
)]
pub async fn get_authz_group(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(name): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    match groups::find_group(&merged_groups(&state), &name) {
        Some(g) => Json(g.clone()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "group_not_found".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/authz/groups",
    tag = "authz",
    security(("bearer_auth" = [])),
    request_body = AuthzGroup,
    responses(
        (status = 200, description = "API-created tenant group", body = AuthzGroup),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Platform admin required", body = ErrorBody),
        (status = 409, description = "Group exists or is declared in TOML", body = ErrorBody)
    )
)]
pub async fn create_authz_group(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Json(body): Json<AuthzGroup>,
) -> Response {
    put_authz_group_inner(state, auth, body, true).await
}

#[utoipa::path(
    put,
    path = "/v1/authz/groups/{name}",
    tag = "authz",
    security(("bearer_auth" = [])),
    params(("name" = String, Path, description = "Tenant group name")),
    request_body = AuthzGroup,
    responses(
        (status = 200, description = "Updated API tenant group", body = AuthzGroup),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Platform admin required", body = ErrorBody),
        (status = 404, description = "Unknown group", body = ErrorBody),
        (status = 409, description = "TOML groups cannot be edited via API", body = ErrorBody)
    )
)]
pub async fn put_authz_group(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(name): Path<String>,
    Json(mut body): Json<AuthzGroup>,
) -> Response {
    if body.name.trim().is_empty() {
        body.name = name;
    }
    put_authz_group_inner(state, auth, body, false).await
}

async fn put_authz_group_inner(
    state: ControlState,
    auth: AuthUserExtractor,
    body: AuthzGroup,
    create: bool,
) -> Response {
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let Some(store) = state.api_keys.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "control_store_unavailable".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response();
    };
    let mut group = body.normalize();
    if group.name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "name_required".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response();
    }
    let merged = merged_groups(&state);
    if let Some(existing) = groups::find_group(&merged, &group.name) {
        if existing.source == "toml" {
            return (
                StatusCode::CONFLICT,
                Json(ErrorBody {
                    error: "toml_group".into(),
                    event: None,
                    detail: Some("TOML [[authz.groups]] wins; edit config and reload".into()),
                }),
            )
                .into_response();
        }
        if create {
            return (
                StatusCode::CONFLICT,
                Json(ErrorBody {
                    error: "group_exists".into(),
                    event: None,
                    detail: None,
                }),
            )
                .into_response();
        }
    } else if !create {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "group_not_found".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response();
    }
    group.source = "api".into();
    match store.put_authz_group(&group) {
        Ok(()) => (StatusCode::OK, Json(group)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/authz/groups/{name}",
    tag = "authz",
    security(("bearer_auth" = [])),
    params(("name" = String, Path, description = "Tenant group name")),
    responses(
        (status = 204, description = "API tenant group deleted"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Platform admin required", body = ErrorBody),
        (status = 404, description = "Unknown group", body = ErrorBody),
        (status = 409, description = "TOML groups cannot be deleted via API", body = ErrorBody)
    )
)]
pub async fn delete_authz_group(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
    Path(name): Path<String>,
) -> Response {
    if let Err(e) = auth.0.require_admin() {
        return e.into_response();
    }
    let merged = merged_groups(&state);
    if let Some(existing) = groups::find_group(&merged, &name) {
        if existing.source == "toml" {
            return (
                StatusCode::CONFLICT,
                Json(ErrorBody {
                    error: "toml_group".into(),
                    event: None,
                    detail: Some("TOML [[authz.groups]] cannot be deleted via API".into()),
                }),
            )
                .into_response();
        }
    }
    let Some(store) = state.api_keys.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorBody {
                error: "control_store_unavailable".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response();
    };
    match store.delete_authz_group(&name) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "group_not_found".into(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.to_string(),
                event: None,
                detail: None,
            }),
        )
            .into_response(),
    }
}
