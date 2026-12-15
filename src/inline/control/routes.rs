//! Axum route handlers + OpenAPI path annotations.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use utoipa::OpenApi;
use utoipa_redoc::{Redoc, Servable};
use utoipa_swagger_ui::SwaggerUi;

use super::apikeys::{self, CreateApiKeyBody};
use super::auth::{AuthRejected, AuthType, AuthUserExtractor};
use super::events::{EventRegistry, EventStatus};
use super::openapi::ApiDoc;
use super::ops;
use super::types::{
    ErrorBody, EventOkResponse, EventsResponse, HealthResponse, KeysReloadResponse, LogLevelBody,
    LogLevelResponse, MetricsSnapshot, NotifyResponse, PublishResponse, RefreshBody, RefreshQueued,
    ReloadResponse, ResignToggleResponse, RolloverAckBody, RolloverAdvanceBody, RolloverStartBody,
    ShutdownBody, ShutdownResponse, StatusResponse, UiConfigResponse, UiFeatures, UiUser,
    ZoneListResponse, ZoneSummary,
};
use super::{ui, ControlState};

pub fn router(state: ControlState) -> Router {
    let openapi = ApiDoc::openapi();
    Router::new()
        .route("/health", get(health))
        .route("/ui/config", get(ui_config))
        .route("/v1/status", get(status))
        .route("/v1/metrics/snapshot", get(metrics_snapshot))
        .route("/v1/reload", post(reload))
        .route("/v1/shutdown", post(shutdown))
        .route("/v1/resign/pause", post(resign_pause_all))
        .route("/v1/resign/resume", post(resign_resume_all))
        .route("/v1/api-keys", get(list_api_keys).post(create_api_key))
        .route("/v1/api-keys/{id}", delete(revoke_api_key))
        .route("/v1/zones", get(list_zones))
        .route("/v1/zones/{apex}", get(get_zone))
        .route("/v1/zones/{apex}/refresh", post(refresh))
        .route("/v1/zones/{apex}/notify", post(notify))
        .route("/v1/zones/{apex}/publish", post(publish))
        .route("/v1/zones/{apex}/resign/pause", post(resign_pause))
        .route("/v1/zones/{apex}/resign/resume", post(resign_resume))
        .route("/v1/zones/{apex}/keys/reload", post(keys_reload))
        .route(
            "/v1/zones/{apex}/rollover",
            get(rollover_status).post(rollover_start),
        )
        .route("/v1/zones/{apex}/rollover/advance", post(rollover_advance))
        .route("/v1/zones/{apex}/rollover/ack", post(rollover_ack))
        .route("/v1/zones/{apex}/rollover/abort", post(rollover_abort))
        .route("/v1/zones/{apex}/rollover/ds", get(rollover_ds))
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
    if uri.path().starts_with("/v1/") || uri.path().starts_with("/docs") || uri.path().starts_with("/redoc")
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
            u.privs
                .as_strings()
                .into_iter()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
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
        proxy_auth_enabled: state.auth.proxy.enabled,
        control_store_enabled: state.api_keys.is_some(),
        version: env!("DWG_DNSSEC_SIGNER_VERSION").to_string(),
        control_docs_url: "/docs".into(),
        user: ui_user,
        privileges,
        features: UiFeatures {
            api_keys: state.api_keys.is_some(),
            pause_resign: true,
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
        (status = 401, description = "Missing or invalid Bearer token", body = ErrorBody)
    )
)]
pub async fn status(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Result<Json<StatusResponse>, AuthRejected> {
    auth.0.require_read()?;
    let listen = state.listen.clone();
    let serve = state.serve.clone();
    let body = tokio::task::spawn_blocking(move || ops::status(&serve, &listen))
        .await
        .expect("spawn_blocking");
    Ok(Json(body))
}

#[utoipa::path(
    get,
    path = "/v1/metrics/snapshot",
    tag = "daemon",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "JSON metrics subset", body = MetricsSnapshot),
        (status = 401, description = "Unauthorized", body = ErrorBody)
    )
)]
pub async fn metrics_snapshot(
    State(state): State<ControlState>,
    auth: AuthUserExtractor,
) -> Result<Json<MetricsSnapshot>, AuthRejected> {
    auth.0.require_read()?;
    let serve = state.serve.clone();
    let body = tokio::task::spawn_blocking(move || ops::metrics_snapshot(&serve))
        .await
        .expect("spawn_blocking");
    Ok(Json(body))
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    let zones = tokio::task::spawn_blocking(move || ops::list_zones(&serve))
        .await
        .unwrap_or_default();
    Ok(Json(ZoneListResponse { zones }))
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
    if let Err(e) = auth.0.require_read() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
        Some(EventStatus::Stub) => (
            StatusCode::NOT_IMPLEMENTED,
            Json(ErrorBody {
                error: "not_implemented".into(),
                event: Some(name),
                detail: None,
            }),
        )
            .into_response(),
        Some(EventStatus::Implemented) if name == "key-rollover" => {
            let serve = state.serve.clone();
            let apex_c = apex.clone();
            match tokio::task::spawn_blocking(move || ops::key_rollover_event(&serve, &apex_c)).await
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
    if let Err(e) = auth.0.require_operator() {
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
    path = "/v1/zones/{apex}/rollover",
    tag = "zones",
    security(("bearer_auth" = [])),
    params(("apex" = String, Path, description = "Zone apex")),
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
) -> Response {
    if let Err(e) = auth.0.require_read() {
        return e.into_response();
    }
    let serve = state.serve.clone();
    let apex_c = apex.clone();
    match tokio::task::spawn_blocking(move || ops::rollover_get(&serve, &apex_c)).await {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_operator() {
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
    if let Err(e) = auth.0.require_read() {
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
    if msg.contains("no_key_dir") {
        return map_ops_err(apex, "no_key_dir");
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
