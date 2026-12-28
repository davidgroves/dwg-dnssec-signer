//! Embedded Alpine SPA assets (`ui/dist`) and optional `--ui-dir` override.

use axum::body::Body;
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;
use std::path::{Component, Path, PathBuf};

#[derive(Embed)]
#[folder = "ui/dist/"]
#[prefix = ""]
struct Assets;

pub fn try_serve(uri: &Uri, ui_dir: Option<&PathBuf>) -> Option<Response> {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };

    if let Some(dir) = ui_dir {
        if let Some(file) = jailed_file(dir, path) {
            return Some(file_response(&file, path));
        }
        // SPA fallback
        if !path.contains('.') {
            if let Some(index) = jailed_file(dir, "index.html") {
                return Some(file_response(&index, "index.html"));
            }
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

/// Resolve `rel` under `dir`, rejecting `..`, absolute paths, and symlink escapes.
fn jailed_file(dir: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') {
        return None;
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return None;
    }
    for component in rel_path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            _ => return None,
        }
    }
    let joined = dir.join(rel_path);
    let root = dir.canonicalize().ok()?;
    let canon = joined.canonicalize().ok()?;
    if canon.starts_with(&root) && canon.is_file() {
        Some(canon)
    } else {
        None
    }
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
                    .insert(header::CONTENT_TYPE, ct.parse().expect("static MIME type"));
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
            .insert(header::CONTENT_TYPE, ct.parse().expect("static MIME type"));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn ui_dir_serves_file_inside_root() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("index.html"), b"ok").unwrap();
        let uri: Uri = "/index.html".parse().unwrap();
        let res = try_serve(&uri, Some(&dir.path().to_path_buf())).expect("served");
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[test]
    fn ui_dir_rejects_parent_escape() {
        let dir = TempDir::new().unwrap();
        let ui = dir.path().join("ui");
        fs::create_dir(&ui).unwrap();
        fs::write(ui.join("index.html"), b"ok").unwrap();
        fs::write(dir.path().join("secret.txt"), b"nope").unwrap();
        let uri: Uri = "/../secret.txt".parse().unwrap();
        assert!(try_serve(&uri, Some(&ui)).is_none());
        let encoded: Uri = "/%2e%2e/secret.txt".parse().unwrap();
        assert!(try_serve(&encoded, Some(&ui)).is_none());
    }
}
