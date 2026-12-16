//! Embedded Alpine SPA assets (`ui/dist`) and optional `--ui-dir` override.

use axum::body::Body;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;
use std::path::PathBuf;

#[derive(Embed)]
#[folder = "ui/dist/"]
#[prefix = ""]
struct Assets;

pub fn try_serve(uri: &Uri, ui_dir: Option<&PathBuf>) -> Option<Response> {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };

    if let Some(dir) = ui_dir {
        let file = dir.join(path);
        if file.is_file() {
            return Some(file_response(&file, path));
        }
        // SPA fallback
        let index = dir.join("index.html");
        if index.is_file() && !path.contains('.') {
            return Some(file_response(&index, "index.html"));
        }
        return None;
    }

    if let Some(content) = Assets::get(path) {
        return Some(embedded_response(path, content.data.as_ref()));
    }
    // SPA fallback for client routes
    if !path.contains('.') {
        if let Some(content) = Assets::get("index.html") {
            return Some(embedded_response("index.html", content.data.as_ref()));
        }
    }
    None
}

pub fn missing_ui() -> Response {
    (
        StatusCode::NOT_FOUND,
        "Web UI not built. Run `npm ci && npm run build` in ui/, or pass --ui-dir.",
    )
        .into_response()
}

fn file_response(path: &std::path::Path, logical: &str) -> Response {
    match std::fs::read(path) {
        Ok(bytes) => {
            let mut res = Response::new(Body::from(bytes));
            if let Some(ct) = content_type(logical) {
                res.headers_mut()
                    .insert(header::CONTENT_TYPE, ct.parse().unwrap());
            }
            res
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn embedded_response(path: &str, data: &[u8]) -> Response {
    let mut res = Response::new(Body::from(data.to_vec()));
    if let Some(ct) = content_type(path) {
        res.headers_mut()
            .insert(header::CONTENT_TYPE, ct.parse().unwrap());
    }
    res
}

fn content_type(path: &str) -> Option<&'static str> {
    if path.ends_with(".html") {
        Some("text/html; charset=utf-8")
    } else if path.ends_with(".js") {
        Some("application/javascript")
    } else if path.ends_with(".css") {
        Some("text/css")
    } else if path.ends_with(".svg") {
        Some("image/svg+xml")
    } else if path.ends_with(".json") {
        Some("application/json")
    } else if path.ends_with(".ico") {
        Some("image/x-icon")
    } else if path.ends_with(".woff2") {
        Some("font/woff2")
    } else {
        None
    }
}
