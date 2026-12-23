//! OpenAPI document + interactive docs (Swagger UI / ReDoc via utoipa).

use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use super::apikeys::{ApiKeyListResponse, ApiKeyView, CreateApiKeyBody, MintedApiKey};
use super::routes;
use super::types::{
    CsyncMutateResponse, CsyncSetBody, CsyncStatusResponse, ErrorBody, EventInfo, EventOkResponse,
    EventsResponse, HealthResponse, KeysMintBody, KeysReloadResponse, LogLevelBody,
    LogLevelResponse, MetricsSnapshot, MultiSignerAdvanceBody, MultiSignerJoinBody,
    MultiSignerJoinNs, MultiSignerLeaveBody, MultiSignerRecipeSummary, MultiSignerStatusResponse,
    NotifyResponse, PeerDnskeyAddBody, PeerDnskeyListResponse, PeerDnskeyMutateResponse,
    PeerDnskeySummary, PeerNsAddBody, PeerNsMutateResponse, PeerNsSummary, PublishResponse,
    RefreshBody, RefreshQueued, ReloadResponse, ReloadSkipped, ResignToggleResponse,
    ReviewDecisionResponse, ReviewListResponse, ReviewSummary, RolloverAckBody,
    RolloverAdvanceBody, RolloverStartBody, RolloverStrategyPutBody, ShutdownBody,
    ShutdownResponse, SignalsSetBody, SignalsStatusResponse, SkrImportBody, SkrImportResponse,
    SkrStatusResponse, StatusResponse, TransferDetail, TransferList, TransferSummary,
    UiConfigResponse, UiFeatures, UiUser, ZoneGateResponse, ZoneKeySummary, ZoneListResponse,
    ZoneMetricSnap, ZoneSummary, ZoneTransferFacts,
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
            Platform `[daemon.authz]` bits (`read` / `operator` / `admin`) are \
            daemon-wide. When `[[authz.groups]]` (or API-created groups) exist, \
            tenant identities are scoped to bound catalogs and zones with \
            `view` / `operate` / `keyroll` / `keys` / `tenant_admin`. Out-of-scope \
            zones return 404; a visible zone with insufficient privilege returns 403. \
            DNS AXFR ACLs and Prometheus scrapes stay unscoped.\n\n\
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
        routes::config_loaded,
        routes::config_effective,
        routes::config_summary,
        routes::list_zones,
        routes::list_transfers,
        routes::get_transfer,
        routes::cancel_transfer,
        routes::zone_transfers,
        routes::transfers_stream,
        routes::get_zone,
        routes::zonefile_get,
        routes::zonefiles_all,
        routes::refresh,
        routes::notify,
        routes::publish,
        routes::zone_block,
        routes::zone_unblock,
        routes::zone_freeze,
        routes::zone_unfreeze,
        routes::get_log_level,
        routes::put_log_level,
        routes::list_events,
        routes::trigger_event,
        routes::keys_reload,
        routes::rollover_status,
        routes::zone_detail_stream,
        routes::rollover_stream_zone,
        routes::rollover_stream_index,
        routes::rollover_start,
        routes::rollover_advance,
        routes::rollover_propose,
        routes::rollover_candidate,
        routes::rollover_commit,
        routes::rollover_discard,
        routes::rollover_ack,
        routes::rollover_abort,
        routes::rollover_rollback,
        routes::rollover_safe_abort,
        routes::rollover_ds,
        routes::rollover_reconcile,
        routes::strategy_get,
        routes::strategy_put,
        routes::strategy_delete,
        routes::keys_mint,
        routes::peer_dnskeys_list,
        routes::peer_dnskey_add,
        routes::peer_dnskey_remove,
        routes::csync_get,
        routes::csync_set,
        routes::csync_clear,
        routes::signals_get,
        routes::signals_set,
        routes::multi_signer_status,
        routes::peer_ns_add,
        routes::peer_ns_remove,
        routes::multi_signer_join,
        routes::multi_signer_leave,
        routes::multi_signer_advance,
        routes::multi_signer_abort,
        routes::skr_status,
        routes::skr_import,
        routes::list_reviews,
        routes::review_approve,
        routes::review_reject,
        routes::authz_me,
        routes::list_authz_groups,
        routes::get_authz_group,
        routes::create_authz_group,
        routes::put_authz_group,
        routes::delete_authz_group,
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
            ZoneKeySummary,
            ZoneListResponse,
            TransferList,
            TransferSummary,
            TransferDetail,
            ZoneTransferFacts,
            crate::inline::xfr_session::PathStats,
            crate::inline::xfr_session::XfrSample,
            crate::inline::xfr_session::PeerServeLag,
            RefreshBody,
            RefreshQueued,
            NotifyResponse,
            ZoneGateResponse,
            PublishResponse,
            KeysReloadResponse,
            RolloverStartBody,
            RolloverAdvanceBody,
            RolloverAckBody,
            RolloverStrategyPutBody,
            KeysMintBody,
            PeerDnskeyAddBody,
            PeerDnskeyListResponse,
            PeerDnskeyMutateResponse,
            PeerDnskeySummary,
            CsyncSetBody,
            CsyncStatusResponse,
            SignalsStatusResponse,
            SignalsSetBody,
            CsyncMutateResponse,
            MultiSignerStatusResponse,
            MultiSignerRecipeSummary,
            MultiSignerJoinBody,
            MultiSignerJoinNs,
            MultiSignerLeaveBody,
            MultiSignerAdvanceBody,
            PeerNsSummary,
            PeerNsAddBody,
            PeerNsMutateResponse,
            SkrImportBody,
            SkrImportResponse,
            SkrStatusResponse,
            ReviewSummary,
            ReviewListResponse,
            ReviewDecisionResponse,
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
            super::groups::AuthzGroup,
            super::groups::AuthzGrant,
            super::groups::TenantGrant,
            super::groups::TenantPrivs,
            super::groups::ApiKeyGroupGrant,
            routes::AuthzMeResponse,
            routes::AuthzGroupListResponse,
        )
    ),
    modifiers(&SecurityAddon),
    tags(
        (name = "health", description = "Liveness (no auth)"),
        (name = "ui", description = "Web UI bootstrap"),
        (name = "daemon", description = "Daemon status and logging"),
        (name = "zones", description = "Per-zone operations"),
        (name = "transfers", description = "Live and recent AXFR/IXFR sessions"),
        (name = "events", description = "Manual operational events"),
        (name = "reviews", description = "Held signed-publish review (review.mode = hold)"),
        (name = "authz", description = "Tenant groups and caller grants (Experimental control-plane scoping)"),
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
                        .description(Some("Break-glass control_token, or minted dwg_… API key"))
                        .build(),
                ),
            );
        }
    }
}
