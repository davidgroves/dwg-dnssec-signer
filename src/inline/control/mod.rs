//! REST control plane for the inline daemon (axum / tokio island).
//!
//! DNS serve, refresh workers, and Prometheus metrics remain synchronous.
//! This module runs a dedicated multi-thread tokio runtime on one OS thread.

mod apikeys;
mod auth;
mod events;
pub mod groups;
mod openapi;
pub(crate) mod ops;
mod privs;
mod rollover_stream;
mod routes;
mod store;
mod types;
mod ui;

pub use auth::LiveControlAuth;
pub use auth::{AuthType, AuthUser, AuthzConfig, ControlAuthSettings, ProxyAuthConfig};
pub use groups::{AuthzGroup, TenantGrant, TenantPrivs};
pub use privs::Privs;
pub use store::ControlStore;

use crate::inline::observe::emit_lifecycle;
use crate::inline::reload::ReloadContext;
use crate::inline::serve::ServeState;
use anyhow::{Context, Result};
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

/// Shared state for axum handlers.
#[derive(Clone)]
pub struct ControlState {
    pub token: String,
    pub listen: String,
    /// On-disk break-glass path for UI/ctl discovery hints (never the secret).
    pub control_token_path: Option<PathBuf>,
    /// True when this process auto-minted `control_token_path`.
    pub control_token_auto_minted: bool,
    pub serve: Arc<Mutex<ServeState>>,
    /// Present when the daemon was started with `--config`.
    pub reload: Option<Arc<ReloadContext>>,
    pub auth: ControlAuthSettings,
    pub api_keys: Option<Arc<ControlStore>>,
    /// Optional unpacked UI root (`--ui-dir` / `DWG_UI_DIR`).
    pub ui_dir: Option<PathBuf>,
}

/// Options for [`serve_control`].
#[derive(Clone, Default)]
pub struct ServeControlOpts {
    pub auth: ControlAuthSettings,
    pub api_keys: Option<Arc<ControlStore>>,
    pub ui_dir: Option<PathBuf>,
    pub control_token_path: Option<PathBuf>,
    pub control_token_auto_minted: bool,
}

impl ControlState {
    #[cfg(test)]
    pub(crate) fn test_stub(token: &str) -> Self {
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
        Self {
            token: token.into(),
            listen: "127.0.0.1:5353".into(),
            control_token_path: None,
            control_token_auto_minted: false,
            serve: Arc::new(Mutex::new(ServeState::empty(TsigKeyStore::new()))),
            reload: None,
            auth: ControlAuthSettings::default(),
            api_keys: None,
            ui_dir: None,
        }
    }
}

/// Handle for a running control HTTP server (graceful stop + join).
pub struct ControlHandle {
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

impl ControlHandle {
    /// Signal graceful shutdown and join the control thread (best-effort).
    pub fn shutdown_and_join(mut self, timeout: std::time::Duration) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join.take() {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            thread::spawn(move || {
                let _ = handle.join();
                let _ = done_tx.send(());
            });
            let _ = done_rx.recv_timeout(timeout);
        }
    }
}

/// Spawn the control HTTP server on a background thread.
///
/// Call [`ControlHandle::shutdown_and_join`] after DNS serve returns so
/// in-flight `/v1/shutdown?wait=true` responses can flush before process exit.
pub fn serve_control(
    listen: &str,
    token: &str,
    dns_listen: &str,
    serve: Arc<Mutex<ServeState>>,
    reload: Option<Arc<ReloadContext>>,
    opts: ServeControlOpts,
) -> Result<ControlHandle> {
    let addr: SocketAddr = listen
        .parse()
        .with_context(|| format!("parse control_listen {listen}"))?;
    let state = ControlState {
        token: token.to_string(),
        listen: dns_listen.to_string(),
        control_token_path: opts.control_token_path,
        control_token_auto_minted: opts.control_token_auto_minted,
        serve,
        reload,
        auth: opts.auth,
        api_keys: opts.api_keys,
        ui_dir: opts.ui_dir,
    };
    let bind = listen.to_string();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let join = thread::Builder::new()
        .name("control-api".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .thread_name("control-tokio")
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    emit_lifecycle(
                        "daemon.control_error",
                        &[("error", json!(format!("tokio runtime: {e}")))],
                    );
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match tokio::net::TcpListener::bind(addr).await {
                    Ok(l) => l,
                    Err(e) => {
                        emit_lifecycle(
                            "daemon.control_error",
                            &[("error", json!(format!("bind {bind}: {e}")))],
                        );
                        return;
                    }
                };
                let local = listener
                    .local_addr()
                    .map(|a| a.to_string())
                    .unwrap_or(bind.clone());
                emit_lifecycle(
                    "daemon.control_listen",
                    &[
                        ("listen", json!(local)),
                        ("docs", json!("/docs")),
                        ("redoc", json!("/redoc")),
                        ("openapi", json!("/openapi.json")),
                    ],
                );
                let app = routes::router(state);
                if let Err(e) = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = shutdown_rx.await;
                    })
                    .await
                {
                    emit_lifecycle(
                        "daemon.control_error",
                        &[("error", json!(format!("serve: {e}")))],
                    );
                }
            });
        })
        .context("spawn control-api thread")?;
    Ok(ControlHandle {
        shutdown: Some(shutdown_tx),
        join: Some(join),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::observe::{set_log_level, LogLevel};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn test_state(token: &str) -> ControlState {
        ControlState::test_stub(token)
    }

    #[tokio::test]
    async fn health_no_auth() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn config_dump_unavailable_without_reload_ctx() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/config")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);

        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/config/effective")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn status_requires_bearer() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn status_with_token() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/status")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn log_level_roundtrip() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/v1/log-level")
                    .header("Authorization", "Bearer secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"level":"debug"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        set_log_level(LogLevel::Info);
    }

    #[tokio::test]
    async fn key_rollover_listed_as_implemented() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/events")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let ev = &v["events"][0];
        assert_eq!(ev["name"], "key-rollover");
        assert_eq!(ev["status"], "implemented");
    }

    #[tokio::test]
    async fn zonefile_requires_bearer_and_missing_zone() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/zones/example.com./zonefile")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/zones/example.com./zonefile")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/zonefiles?view=candidate")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn openapi_and_docs_no_auth() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["openapi"].as_str().unwrap().chars().next(), Some('3'));
        assert!(v["paths"]["/v1/status"].is_object());
        assert!(v["paths"]["/v1/reload"].is_object());

        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/docs/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // Swagger UI serves HTML (or redirect) without auth.
        assert!(
            res.status().is_success() || res.status().is_redirection(),
            "docs status {}",
            res.status()
        );
    }

    #[tokio::test]
    async fn reload_requires_bearer() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/reload")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn reload_without_config_is_conflict() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/reload")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn ui_config_public() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/ui/config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v["features"]["pause_resign"].as_bool().unwrap());
        assert!(v["features"]["zone_block"].as_bool().unwrap());
        assert!(v["features"]["zone_freeze"].as_bool().unwrap());
    }

    #[tokio::test]
    async fn metrics_snapshot_ok() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/metrics/snapshot")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn shutdown_requires_operator_and_serving() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/shutdown")
                    .header("Authorization", "Bearer secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"wait":false}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        // Accept loop not started in unit stub → 409 not_serving.
        assert_eq!(res.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn spa_index_served() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let html = String::from_utf8_lossy(&bytes);
        assert!(html.contains("dwg-dnssec-signer"));
    }

    #[tokio::test]
    async fn rollover_index_stream_headers() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/rollover/stream?interval_ms=100")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let ctype = res
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ctype.starts_with("text/event-stream"),
            "content-type={ctype}"
        );
        // Drop without reading forever-stream body (payload covered by
        // rollover_stream::tests::index_change_stream_emits_snapshot).
    }

    #[tokio::test]
    async fn rollover_zone_stream_requires_auth() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/zones/example.com./rollover/stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rollover_zone_stream_unknown_zone() {
        let app = routes::router(test_state("secret"));
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/v1/zones/missing.example./rollover/stream")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
}
