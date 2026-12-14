//! OpenAPI document + interactive docs (Swagger UI / ReDoc via utoipa).

use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use super::routes;
use super::types::{
    ErrorBody, EventInfo, EventOkResponse, EventsResponse, HealthResponse, KeysReloadResponse,
    LogLevelBody, LogLevelResponse, NotifyResponse, PublishResponse, RefreshBody, RefreshQueued,
    ReloadResponse, ReloadSkipped, RolloverAckBody, RolloverAdvanceBody, RolloverStartBody, StatusResponse,
    ZoneListResponse, ZoneSummary,
};

/// Compiled OpenAPI 3 document for the control plane.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "dwg-dnssec-signer-inline control API",
        description = "rndc-style management plane for the incremental DNSSEC signer daemon.\n\n\
            Authenticate `/v1/*` with `Authorization: Bearer <token>` \
            (`[daemon].control_token` / `DWG_CONTROL_TOKEN`).\n\n\
            Interactive docs: `/docs` (Swagger UI), `/redoc` (ReDoc).",
        version = "1.0.0"
    ),
    paths(
        routes::health,
        routes::status,
        routes::reload,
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
        )
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "health", description = "Liveness (no auth)"),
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
                            "Shared secret from control_token / control_token_file / DWG_CONTROL_TOKEN",
                        ))
                        .build(),
                ),
            );
        }
    }
}
