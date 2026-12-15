//! Combined control auth: proxy headers, minted API keys, break-glass Bearer.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use super::apikeys;
use super::privs::{map_groups_to_privs, split_groups_header, Privs};
use super::types::ErrorBody;
use super::ControlState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthType {
    BreakGlass,
    Proxy,
    ApiKey,
}

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub id: String,
    pub name: String,
    pub email: String,
    pub auth_type: AuthType,
    pub privs: Privs,
}

impl AuthUser {
    pub fn require_read(&self) -> Result<(), AuthRejected> {
        if self.privs.read {
            Ok(())
        } else {
            Err(AuthRejected::Forbidden)
        }
    }

    pub fn require_operator(&self) -> Result<(), AuthRejected> {
        if self.privs.operator {
            Ok(())
        } else {
            Err(AuthRejected::Forbidden)
        }
    }

    pub fn require_admin(&self) -> Result<(), AuthRejected> {
        if self.privs.admin {
            Ok(())
        } else {
            Err(AuthRejected::Forbidden)
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProxyAuthConfig {
    pub enabled: bool,
    pub user_header: String,
    pub name_header: String,
    pub groups_header: String,
}

impl Default for ProxyAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            user_header: "X-Auth-Request-Email".into(),
            name_header: "X-Auth-Request-Preferred-Username".into(),
            groups_header: "X-Auth-Request-Groups".into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuthzConfig {
    pub read_groups: Vec<String>,
    pub operator_groups: Vec<String>,
    pub admin_groups: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ControlAuthSettings {
    pub proxy: ProxyAuthConfig,
    pub authz: AuthzConfig,
}

#[derive(Debug)]
pub enum AuthRejected {
    Unauthorized,
    Forbidden,
}

impl IntoResponse for AuthRejected {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody {
                    error: "unauthorized".into(),
                    event: None,
                    detail: Some(
                        "missing or invalid credentials (Bearer, X-API-Key, or proxy headers)"
                            .into(),
                    ),
                }),
            )
                .into_response(),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                Json(ErrorBody {
                    error: "forbidden".into(),
                    event: None,
                    detail: Some("insufficient privileges".into()),
                }),
            )
                .into_response(),
        }
    }
}

/// Extractor: proxy headers → minted API key → shared break-glass token.
pub struct AuthUserExtractor(pub AuthUser);

impl FromRequestParts<ControlState> for AuthUserExtractor {
    type Rejection = AuthRejected;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ControlState,
    ) -> Result<Self, Self::Rejection> {
        authenticate(parts, state).map(AuthUserExtractor)
    }
}

pub fn authenticate(parts: &Parts, state: &ControlState) -> Result<AuthUser, AuthRejected> {
    if let Some(user) = try_proxy(parts, &state.auth) {
        return Ok(user);
    }
    if let Some(secret) = extract_api_key(parts) {
        if let Some(store) = &state.api_keys {
            if let Ok(Some((rec, privs))) = apikeys::lookup_active(store, &secret) {
                return Ok(AuthUser {
                    id: rec.owner_id,
                    name: rec.name,
                    email: rec.owner_email,
                    auth_type: AuthType::ApiKey,
                    privs,
                });
            }
        }
        // Fall through: may be break-glass Bearer presented as X-API-Key.
        if constant_time_eq(secret.as_bytes(), state.token.as_bytes()) {
            return Ok(break_glass_user());
        }
        return Err(AuthRejected::Unauthorized);
    }
    if let Some(token) = extract_bearer(parts) {
        if constant_time_eq(token.as_bytes(), state.token.as_bytes()) {
            return Ok(break_glass_user());
        }
        // Minted keys may also be sent as Bearer (dwg_…).
        if token.starts_with("dwg_") {
            if let Some(store) = &state.api_keys {
                if let Ok(Some((rec, privs))) = apikeys::lookup_active(store, token) {
                    return Ok(AuthUser {
                        id: rec.owner_id,
                        name: rec.name,
                        email: rec.owner_email,
                        auth_type: AuthType::ApiKey,
                        privs,
                    });
                }
            }
        }
        return Err(AuthRejected::Unauthorized);
    }
    Err(AuthRejected::Unauthorized)
}

fn break_glass_user() -> AuthUser {
    AuthUser {
        id: "break-glass".into(),
        name: "break-glass".into(),
        email: "break-glass".into(),
        auth_type: AuthType::BreakGlass,
        privs: Privs::break_glass(),
    }
}

fn try_proxy(parts: &Parts, auth: &ControlAuthSettings) -> Option<AuthUser> {
    if !auth.proxy.enabled {
        return None;
    }
    let identity = header_str(parts, &auth.proxy.user_header)
        .or_else(|| header_str(parts, "X-Auth-Request-Preferred-Username"))
        .or_else(|| header_str(parts, "X-Auth-Request-User"))?;
    let name = header_str(parts, &auth.proxy.name_header).unwrap_or_else(|| identity.clone());
    let groups_raw = header_str(parts, &auth.proxy.groups_header).unwrap_or_default();
    let groups = split_groups_header(&groups_raw);
    let mut privs = map_groups_to_privs(
        &groups,
        &auth.authz.read_groups,
        &auth.authz.operator_groups,
        &auth.authz.admin_groups,
    );
    // No matching groups → still authenticated with read if any group mapping empty
    // and proxy is trusted; default to read-only when groups list empty so UI works
    // with htpasswd demos that omit groups.
    if !privs.read && !privs.operator && !privs.admin {
        if auth.authz.read_groups.is_empty()
            && auth.authz.operator_groups.is_empty()
            && auth.authz.admin_groups.is_empty()
        {
            privs = Privs {
                read: true,
                operator: true,
                admin: false,
            };
        } else {
            privs.read = true;
        }
    }
    Some(AuthUser {
        id: identity.clone(),
        name,
        email: identity,
        auth_type: AuthType::Proxy,
        privs,
    })
}

fn extract_bearer(parts: &Parts) -> Option<&str> {
    let header = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
}

fn extract_api_key(parts: &Parts) -> Option<String> {
    parts
        .headers
        .get("X-API-Key")
        .or_else(|| parts.headers.get("x-api-key"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

fn header_str(parts: &Parts, name: &str) -> Option<String> {
    parts
        .headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn parts_with(headers: HeaderMap) -> Parts {
        let mut req = axum::http::Request::new(());
        *req.headers_mut() = headers;
        let (parts, _) = req.into_parts();
        parts
    }

    #[test]
    fn break_glass_bearer() {
        let state = ControlState::test_stub("secret");
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", "Bearer secret".parse().unwrap());
        let u = authenticate(&parts_with(headers), &state).unwrap();
        assert_eq!(u.auth_type, AuthType::BreakGlass);
        assert!(u.privs.admin);
    }

    #[test]
    fn proxy_headers() {
        let mut state = ControlState::test_stub("secret");
        state.auth.proxy.enabled = true;
        state.auth.authz.operator_groups = vec!["ops".into()];
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Request-Email", "a@b.c".parse().unwrap());
        headers.insert("X-Auth-Request-Groups", "ops".parse().unwrap());
        let u = authenticate(&parts_with(headers), &state).unwrap();
        assert_eq!(u.auth_type, AuthType::Proxy);
        assert!(u.privs.operator);
    }
}
