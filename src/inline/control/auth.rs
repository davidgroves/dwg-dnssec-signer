//! Bearer token authentication for `/v1/*` routes.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use super::types::ErrorBody;
use super::ControlState;

pub struct AuthRejected;

impl IntoResponse for AuthRejected {
    fn into_response(self) -> Response {
        (
            StatusCode::UNAUTHORIZED,
            Json(ErrorBody {
                error: "unauthorized".into(),
                event: None,
                detail: Some("missing or invalid Bearer token".into()),
            }),
        )
            .into_response()
    }
}

/// Extractor that requires a valid Bearer token.
pub struct BearerAuth;

impl FromRequestParts<ControlState> for BearerAuth {
    type Rejection = AuthRejected;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ControlState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or(AuthRejected)?;
        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .ok_or(AuthRejected)?;
        if !constant_time_eq(token.as_bytes(), state.token.as_bytes()) {
            return Err(AuthRejected);
        }
        Ok(BearerAuth)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
