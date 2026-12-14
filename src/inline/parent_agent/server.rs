//! Hook HTTP receiver (`POST /hook`, `GET /health`).

use super::{HookDisposition, ParentAgent};
use crate::crypto::rollover::{
    verify_hook_signature, HookPayload, HOOK_SIGNATURE_HEADER,
};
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

const MAX_SKEW_SECS: i64 = 300;

async fn hook(
    State(agent): State<Arc<ParentAgent>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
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
    if (p.ts - now).abs() > MAX_SKEW_SECS {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "hook ts outside ±300s skew window"})),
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

fn router(agent: Arc<ParentAgent>) -> Router {
    Router::new()
        .route("/hook", post(hook))
        .route("/health", get(health))
        .with_state(agent)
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
    require_secret_for_listen(listen, agent.cfg.hook_secret.is_some())?;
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
    require_secret_for_listen(listen, agent.cfg.hook_secret.is_some())?;
    let listener = TcpListener::bind(listen).with_context(|| format!("bind {listen}"))?;
    eprintln!(
        "[parent-agent] hook server listening on http://{}/hook",
        listener.local_addr()?
    );
    serve_on(agent, listener, None)
}
