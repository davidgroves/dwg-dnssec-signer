//! OpenAPI document + interactive docs (Swagger UI / ReDoc via utoipa).

use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use super::apikeys::{ApiKeyListResponse, ApiKeyView, CreateApiKeyBody, MintedApiKey};
use super::routes;
use super::types::{
    ErrorBody, EventInfo, EventOkResponse, EventsResponse, HealthResponse, KeysReloadResponse,
    LogLevelBody, LogLevelResponse, MetricsSnapshot, NotifyResponse, PublishResponse, RefreshBody,
    RefreshQueued, ReloadResponse, ReloadSkipped, ResignToggleResponse, RolloverAckBody,
    RolloverAdvanceBody, RolloverStartBody, ShutdownBody, ShutdownResponse, StatusResponse,
    UiConfigResponse, UiFeatures, UiUser, ZoneListResponse, ZoneMetricSnap, ZoneSummary,
};

/// Compiled OpenAPI 3 document for the control plane.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "dwg-dnssec-signer-inline control API",
        description = "rndc-style management plane for the incremental DNSSEC signer daemon.\n\n\
            Authenticate `/v1/*` with (1) reverse-proxy identity headers when \
            `[daemon.proxy_auth].enabled`, (2) minted `X-API-Key` / Bearer `dwg_…`, \
            or (3) shared break-glass Bearer (`[daemon].control_token`).\n\n\
            Interactive docs: `/docs` (Swagger UI), `/redoc` (ReDoc). Web UI: `/`.",
        version = "1.0.0"
    ),
    paths(
        routes::health,
        routes::ui_config,
        routes::status,
        routes::metrics_snapshot,
        routes::reload,
        routes::shutdown,
        routes::list_zones,
        routes::get_zone,
        routes::refresh,
        routes::notify,
        routes::publish,
        routes::get_log_level,
        routes::put_log_level,
        routes::list_events,
        routes::trigger_event,
        routes::keys_reload,
        routes::rollover_status,
        routes::rollover_start,
        routes::rollover_advance,
        routes::rollover_ack,
        routes::rollover_abort,
        routes::rollover_ds,
    ),
    components(
        schemas(
            HealthResponse,
            StatusResponse,
            MetricsSnapshot,
            ZoneMetricSnap,
            ResignToggleResponse,
            ShutdownBody,
            ShutdownResponse,
            ReloadResponse,
            ReloadSkipped,
            ZoneSummary,
            ZoneListResponse,
            RefreshBody,
            RefreshQueued,
            NotifyResponse,
            PublishResponse,
            KeysReloadResponse,
            RolloverStartBody,
            RolloverAdvanceBody,
            RolloverAckBody,
            LogLevelBody,
            LogLevelResponse,
            EventInfo,
            EventsResponse,
            EventOkResponse,
            ErrorBody,
            UiConfigResponse,
            UiUser,
            UiFeatures,
            CreateApiKeyBody,
            ApiKeyView,
            MintedApiKey,
            ApiKeyListResponse,
        )
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "health", description = "Liveness (no auth)"),
        (name = "ui", description = "Web UI bootstrap"),
        (name = "daemon", description = "Daemon status and logging"),
        (name = "zones", description = "Per-zone operations"),
        (name = "events", description = "Manual operational events"),
    ),
    security(("bearer_auth" = []))
)]
pub struct ApiDoc;

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("token")
                        .description(Some(
                            "Break-glass control_token, or minted dwg_… API key",
                        ))
                        .build(),
                ),
            );
        }
    }
}
