//! Agent HTTP: `POST /hook` (pusher only), `GET /health`, `GET /status`,
//! `GET /metrics` (Prometheus).

use super::{AgentMode, HookDisposition, ParentAgent};
use crate::crypto::rollover::{verify_hook_signature, HookPayload, HOOK_SIGNATURE_HEADER};
use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::oneshot;

fn max_skew_secs() -> i64 {
    crate::tune::parent_agent_hook_skew_secs()
}

async fn hook(State(agent): State<Arc<ParentAgent>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(secret) = agent.cfg.hook_secret.as_deref() {
        let Some(sig) = headers
            .get(HOOK_SIGNATURE_HEADER)
            .and_then(|v| v.to_str().ok())
        else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "missing X-DWG-Signature"})),
            )
                .into_response();
        };
        if !verify_hook_signature(secret, &body, sig) {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({"error": "bad X-DWG-Signature"})),
            )
                .into_response();
        }
    }

    let p: HookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("json: {e}")})),
            )
                .into_response();
        }
    };

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if (p.ts - now).abs() > max_skew_secs() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("hook ts outside ±{}s skew window", max_skew_secs())
            })),
        )
            .into_response();
    }

    // Accepting a hook only means "work started"; the signer waits for the ack call.
    match agent.accept_hook(&p) {
        Ok(HookDisposition::Accepted) => {
            (StatusCode::OK, Json(serde_json::json!({"accepted": true}))).into_response()
        }
        Ok(HookDisposition::AlreadyRunning) => (
            StatusCode::OK,
            Json(serde_json::json!({"accepted": true, "duplicate": true})),
        )
            .into_response(),
        Ok(HookDisposition::Ignored) => {
            (StatusCode::OK, Json(serde_json::json!({"ignored": true}))).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": format!("{e:#}")})),
        )
            .into_response(),
    }
}

async fn health() -> &'static str {
    "ok"
}

async fn metrics() -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        super::metrics::metrics().encode(),
    )
        .into_response()
}

async fn status(State(agent): State<Arc<ParentAgent>>) -> Response {
    let outcomes: Vec<serde_json::Value> = agent
        .outcomes()
        .iter()
        .map(|o| {
            serde_json::json!({
                "zone": o.zone,
                "action": o.action.as_str(),
                "idempotency_key": o.idempotency_key,
                "acked": o.acked,
                "error": o.error,
            })
        })
        .collect();
    Json(serde_json::json!({
        "mode": agent.cfg.mode.as_str(),
        "parent_zone": agent.cfg.parent_zone,
        "children": agent.child_status(),
        "tasks": outcomes,
    }))
    .into_response()
}

fn router(agent: Arc<ParentAgent>) -> Router {
    let mut r = Router::new()
        .route("/health", get(health))
        .route("/status", get(status))
        .route("/metrics", get(metrics));
    if agent.cfg.mode == AgentMode::Pusher {
        r = r.route("/hook", post(hook));
    }
    r.with_state(agent)
}

fn serve_on(
    agent: Arc<ParentAgent>,
    listener: TcpListener,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("tokio runtime")?;
    rt.block_on(async move {
        let l = tokio::net::TcpListener::from_std(listener)?;
        let app = router(agent);
        let serve = axum::serve(l, app);
        match shutdown {
            Some(rx) => {
                serve
                    .with_graceful_shutdown(async move {
                        let _ = rx.await;
                    })
                    .await
            }
            None => serve.await,
        }
        .context("hook server")
    })
}

/// Background hook server handle; dropping it stops the listener.
pub struct HookServer {
    pub local_addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl HookServer {
    pub fn url(&self) -> String {
        format!("http://{}/hook", self.local_addr)
    }
}

impl Drop for HookServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Parental mode serves no hook, so it needs no hook secret.
fn hook_auth_ok(agent: &ParentAgent) -> bool {
    agent.cfg.mode == AgentMode::Parental || agent.cfg.hook_secret.is_some()
}

fn require_secret_for_listen(listen: &str, has_secret: bool) -> Result<()> {
    let addr: SocketAddr = listen
        .parse()
        .with_context(|| format!("parse listen {listen}"))?;
    let loopback = match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    };
    if !loopback && !has_secret {
        anyhow::bail!(
            "non-loopback --listen {listen} requires --hook-secret-file or DWG_HOOK_SECRET"
        );
    }
    Ok(())
}

/// Bind `listen` (use port 0 for ephemeral) and serve in a background thread.
pub fn spawn_hook_server(agent: Arc<ParentAgent>, listen: &str) -> Result<HookServer> {
    require_secret_for_listen(listen, hook_auth_ok(&agent))?;
    let listener = TcpListener::bind(listen).with_context(|| format!("bind {listen}"))?;
    let local_addr = listener.local_addr()?;
    let (tx, rx) = oneshot::channel();
    let thread = std::thread::Builder::new()
        .name("parent-agent-http".into())
        .spawn(move || {
            if let Err(e) = serve_on(agent, listener, Some(rx)) {
                eprintln!("[parent-agent] hook server: {e:#}");
            }
        })
        .context("spawn hook server")?;
    Ok(HookServer {
        local_addr,
        shutdown: Some(tx),
        thread: Some(thread),
    })
}

/// Serve hooks on the calling thread until the process exits.
pub fn run_hook_server(agent: Arc<ParentAgent>, listen: &str) -> Result<()> {
    require_secret_for_listen(listen, hook_auth_ok(&agent))?;
    let listener = TcpListener::bind(listen).with_context(|| format!("bind {listen}"))?;
    let addr = listener.local_addr()?;
    match agent.cfg.mode {
        AgentMode::Pusher => {
            eprintln!("[parent-agent] hook server listening on http://{addr}/hook")
        }
        AgentMode::Parental => {
            eprintln!("[parent-agent] status server listening on http://{addr}/status")
        }
    }
    serve_on(agent, listener, None)
}
