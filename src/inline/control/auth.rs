//! Combined control auth: proxy headers, minted API keys, break-glass Bearer.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use super::apikeys;
use super::groups::{
    grants_from_api_key, grants_from_idp, merge_groups, union_grant_privs, zone_privs_for,
    AuthzGroup, TenantGrant, TenantPrivs,
};
use super::privs::{map_groups_to_privs, split_groups_header, Privs};
use super::types::ErrorBody;
use super::ControlState;
use crate::inline::serve::{lock_state, lock_zone, ServeState, ZoneRole};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthType {
    BreakGlass,
    Proxy,
    ApiKey,
}

/// Zone-scoped action required by a handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneNeed {
    View,
    Operate,
    Keyroll,
    Keys,
}

#[derive(Clone, Debug)]
pub struct AuthUser {
    pub id: String,
    pub name: String,
    pub email: String,
    pub auth_type: AuthType,
    pub privs: Privs,
    /// True when any tenant group is configured (TOML or store).
    pub tenant_mode: bool,
    pub tenant_grants: Vec<TenantGrant>,
    pub tenant_groups: Vec<AuthzGroup>,
}

impl AuthUser {
    pub fn require_read(&self) -> Result<(), AuthRejected> {
        if self.privs.read || self.has_any_view() {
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

    pub fn has_any_view(&self) -> bool {
        self.privs.read || union_grant_privs(&self.tenant_grants).view
    }

    pub fn has_any_operate(&self) -> bool {
        self.privs.operator || union_grant_privs(&self.tenant_grants).operate
    }

    pub fn is_platform_read(&self) -> bool {
        self.privs.read
    }

    pub fn is_platform_operator(&self) -> bool {
        self.privs.operator
    }

    pub fn is_platform_admin(&self) -> bool {
        self.privs.admin
    }

    /// Daemon-wide operator routes. When tenant groups exist, reload/shutdown
    /// require platform admin; other operator routes stay platform operator.
    pub fn require_platform_operator(&self) -> Result<(), AuthRejected> {
        if self.privs.operator {
            Ok(())
        } else {
            Err(AuthRejected::Forbidden)
        }
    }

    pub fn require_platform_admin_or_compat_operator(&self) -> Result<(), AuthRejected> {
        if self.tenant_mode {
            self.require_admin()
        } else {
            self.require_operator()
        }
    }

    pub fn require_tenant_admin_any(&self) -> Result<(), AuthRejected> {
        if self.privs.admin || union_grant_privs(&self.tenant_grants).tenant_admin {
            Ok(())
        } else {
            Err(AuthRejected::Forbidden)
        }
    }

    pub fn grant_for_group(&self, name: &str) -> Option<TenantPrivs> {
        self.tenant_grants
            .iter()
            .find(|g| g.group.eq_ignore_ascii_case(name))
            .map(|g| g.privileges)
    }

    pub fn zone_privileges(
        &self,
        serve: &std::sync::Arc<std::sync::Mutex<crate::inline::serve::ServeState>>,
        apex: &str,
    ) -> TenantPrivs {
        if self.privs.admin {
            return TenantPrivs {
                view: true,
                operate: true,
                keyroll: true,
                keys: true,
                tenant_admin: true,
            };
        }
        if self.privs.operator {
            return TenantPrivs {
                view: true,
                operate: true,
                keyroll: true,
                keys: true,
                tenant_admin: false,
            };
        }
        if self.privs.read {
            return TenantPrivs::view_only();
        }
        zone_privs(serve, apex, &self.tenant_grants, &self.tenant_groups)
    }

    pub fn require_zone(
        &self,
        serve: &std::sync::Arc<std::sync::Mutex<crate::inline::serve::ServeState>>,
        apex: &str,
        need: ZoneNeed,
    ) -> Result<(), AuthRejected> {
        if zone_catalog(serve, apex).is_none() {
            return Err(AuthRejected::NotFound);
        }
        if self.privs.admin {
            return Ok(());
        }
        if self.privs.operator {
            return Ok(());
        }
        if self.privs.read {
            return if need == ZoneNeed::View {
                Ok(())
            } else {
                Err(AuthRejected::Forbidden)
            };
        }
        let privs = zone_privs(serve, apex, &self.tenant_grants, &self.tenant_groups);
        if !privs.view {
            return Err(AuthRejected::NotFound);
        }
        let ok = match need {
            ZoneNeed::View => privs.view,
            ZoneNeed::Operate => privs.operate,
            ZoneNeed::Keyroll => privs.keyroll,
            ZoneNeed::Keys => privs.keys,
        };
        if ok {
            Ok(())
        } else {
            Err(AuthRejected::Forbidden)
        }
    }

    pub fn can_see_zone(
        &self,
        serve: &std::sync::Arc<std::sync::Mutex<crate::inline::serve::ServeState>>,
        apex: &str,
    ) -> bool {
        self.require_zone(serve, apex, ZoneNeed::View).is_ok()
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

/// Live platform + TOML tenant authz (store groups merged at request time).
#[derive(Clone, Debug, Default)]
pub struct LiveControlAuth {
    pub proxy: ProxyAuthConfig,
    pub platform: AuthzConfig,
    pub toml_groups: Vec<AuthzGroup>,
}

impl LiveControlAuth {
    pub fn tenant_mode(&self, store_groups: &[AuthzGroup]) -> bool {
        !self.toml_groups.is_empty() || !store_groups.is_empty()
    }
}

fn zone_catalog(
    serve: &std::sync::Arc<std::sync::Mutex<ServeState>>,
    apex: &str,
) -> Option<(String, Option<String>)> {
    let apex = crate::inline::state::InlineZone::normalize_owner(apex);
    let st = lock_state(serve);
    let arc = st.zone_arc(&apex)?;
    drop(st);
    let rt = lock_zone(&arc);
    let catalog = match &rt.role {
        ZoneRole::Catalog => Some(apex.clone()),
        ZoneRole::CatalogMember { catalog } => Some(catalog.clone()),
        ZoneRole::Static => None,
    };
    Some((apex, catalog))
}

fn zone_privs(
    serve: &std::sync::Arc<std::sync::Mutex<ServeState>>,
    apex: &str,
    grants: &[TenantGrant],
    groups: &[AuthzGroup],
) -> TenantPrivs {
    let Some((apex, catalog)) = zone_catalog(serve, apex) else {
        return TenantPrivs::empty();
    };
    zone_privs_for(&apex, catalog.as_deref(), grants, groups)
}

#[derive(Debug)]
pub enum AuthRejected {
    Unauthorized,
    Forbidden,
    NotFound,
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
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                Json(ErrorBody {
                    error: "zone_not_found".into(),
                    event: None,
                    detail: None,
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

fn live_snapshot(state: &ControlState) -> (LiveControlAuth, Vec<AuthzGroup>) {
    let live = {
        let st = lock_state(&state.serve);
        st.live_auth
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| LiveControlAuth {
                proxy: state.auth.proxy.clone(),
                platform: state.auth.authz.clone(),
                toml_groups: Vec::new(),
            })
    };
    let stored = state
        .api_keys
        .as_ref()
        .and_then(|s| s.list_authz_groups().ok())
        .unwrap_or_default();
    let merged = merge_groups(&live.toml_groups, &stored);
    (live, merged)
}

pub fn authenticate(parts: &Parts, state: &ControlState) -> Result<AuthUser, AuthRejected> {
    let (live, groups) = live_snapshot(state);
    let tenant_mode = !groups.is_empty();

    if let Some(user) = try_proxy(parts, &live, &groups, tenant_mode) {
        return Ok(user);
    }
    if let Some(secret) = extract_api_key(parts) {
        if let Some(store) = &state.api_keys {
            if let Ok(Some((rec, privs))) = apikeys::lookup_active(store, &secret) {
                return Ok(api_key_user(rec, privs, &groups, tenant_mode));
            }
        }
        if constant_time_eq(secret.as_bytes(), state.token.as_bytes()) {
            return Ok(break_glass_user(tenant_mode, groups));
        }
        return Err(AuthRejected::Unauthorized);
    }
    if let Some(token) = extract_bearer(parts) {
        if constant_time_eq(token.as_bytes(), state.token.as_bytes()) {
            return Ok(break_glass_user(tenant_mode, groups));
        }
        if token.starts_with("dwg_") {
            if let Some(store) = &state.api_keys {
                if let Ok(Some((rec, privs))) = apikeys::lookup_active(store, token) {
                    return Ok(api_key_user(rec, privs, &groups, tenant_mode));
                }
            }
        }
        return Err(AuthRejected::Unauthorized);
    }
    Err(AuthRejected::Unauthorized)
}

fn api_key_user(
    rec: super::store::ApiKeyRecord,
    privs: Privs,
    groups: &[AuthzGroup],
    tenant_mode: bool,
) -> AuthUser {
    let scoped = !rec.groups.is_empty();
    let tenant_grants = if scoped {
        grants_from_api_key(&rec.groups, groups)
    } else {
        Vec::new()
    };
    AuthUser {
        id: rec.owner_id,
        name: rec.name,
        email: rec.owner_email,
        auth_type: AuthType::ApiKey,
        privs: if scoped { Privs::empty() } else { privs },
        tenant_mode: tenant_mode || scoped,
        tenant_grants,
        tenant_groups: groups.to_vec(),
    }
}

fn break_glass_user(tenant_mode: bool, groups: Vec<AuthzGroup>) -> AuthUser {
    AuthUser {
        id: "break-glass".into(),
        name: "break-glass".into(),
        email: "break-glass".into(),
        auth_type: AuthType::BreakGlass,
        privs: Privs::break_glass(),
        tenant_mode,
        tenant_grants: Vec::new(),
        tenant_groups: groups,
    }
}

fn try_proxy(
    parts: &Parts,
    live: &LiveControlAuth,
    groups: &[AuthzGroup],
    tenant_mode: bool,
) -> Option<AuthUser> {
    if !live.proxy.enabled {
        return None;
    }
    let identity = header_str(parts, &live.proxy.user_header)
        .or_else(|| header_str(parts, "X-Auth-Request-Preferred-Username"))
        .or_else(|| header_str(parts, "X-Auth-Request-User"))?;
    let name = header_str(parts, &live.proxy.name_header).unwrap_or_else(|| identity.clone());
    let groups_raw = header_str(parts, &live.proxy.groups_header).unwrap_or_default();
    let idp = split_groups_header(&groups_raw);
    let mut privs = map_groups_to_privs(
        &idp,
        &live.platform.read_groups,
        &live.platform.operator_groups,
        &live.platform.admin_groups,
    );
    let tenant_grants = grants_from_idp(&idp, groups);
    if !tenant_mode && !privs.read && !privs.operator && !privs.admin {
        if live.platform.read_groups.is_empty()
            && live.platform.operator_groups.is_empty()
            && live.platform.admin_groups.is_empty()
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
        tenant_mode,
        tenant_grants,
        tenant_groups: groups.to_vec(),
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
        let state = ControlState::test_stub("secret");
        {
            let st = lock_state(&state.serve);
            let mut live = st.live_auth.write().unwrap();
            live.proxy.enabled = true;
            live.platform.operator_groups = vec!["ops".into()];
        }
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Request-Email", "a@b.c".parse().unwrap());
        headers.insert("X-Auth-Request-Groups", "ops".parse().unwrap());
        let u = authenticate(&parts_with(headers), &state).unwrap();
        assert_eq!(u.auth_type, AuthType::Proxy);
        assert!(u.privs.operator);
    }

    #[test]
    fn proxy_unmatched_keeps_read_without_tenant_groups() {
        let state = ControlState::test_stub("secret");
        {
            let st = lock_state(&state.serve);
            let mut live = st.live_auth.write().unwrap();
            live.proxy.enabled = true;
            live.platform.operator_groups = vec!["ops".into()];
        }
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Request-Email", "a@b.c".parse().unwrap());
        headers.insert("X-Auth-Request-Groups", "other".parse().unwrap());
        let u = authenticate(&parts_with(headers), &state).unwrap();
        assert!(u.privs.read);
        assert!(!u.privs.operator);
        assert!(u.tenant_grants.is_empty());
    }

    #[test]
    fn proxy_unmatched_has_no_read_when_tenant_groups_exist() {
        let state = ControlState::test_stub("secret");
        {
            let st = lock_state(&state.serve);
            let mut live = st.live_auth.write().unwrap();
            live.proxy.enabled = true;
            live.platform.operator_groups = vec!["ops".into()];
            live.toml_groups = vec![crate::inline::control::groups::AuthzGroup {
                name: "alpha".into(),
                idp_groups: vec!["alpha-ops".into()],
                catalogs: vec!["alpha.catalog.".into()],
                zones: vec![],
                grants: vec![],
                source: "toml".into(),
            }];
        }
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Request-Email", "a@b.c".parse().unwrap());
        headers.insert("X-Auth-Request-Groups", "other".parse().unwrap());
        let u = authenticate(&parts_with(headers), &state).unwrap();
        assert!(!u.privs.read);
        assert!(u.tenant_mode);
        assert!(u.tenant_grants.is_empty());
        assert!(u.require_read().is_err());
    }

    #[test]
    fn proxy_idp_maps_tenant_grant() {
        let state = ControlState::test_stub("secret");
        {
            let st = lock_state(&state.serve);
            let mut live = st.live_auth.write().unwrap();
            live.proxy.enabled = true;
            live.toml_groups = vec![crate::inline::control::groups::AuthzGroup {
                name: "alpha".into(),
                idp_groups: vec![],
                catalogs: vec!["alpha.catalog.".into()],
                zones: vec![],
                grants: vec![crate::inline::control::groups::AuthzGrant {
                    idp_group: "alpha-ops".into(),
                    privileges: vec!["view".into(), "operate".into(), "keyroll".into()],
                }],
                source: "toml".into(),
            }];
        }
        let mut headers = HeaderMap::new();
        headers.insert("X-Auth-Request-Email", "cust@alpha.test".parse().unwrap());
        headers.insert("X-Auth-Request-Groups", "alpha-ops".parse().unwrap());
        let u = authenticate(&parts_with(headers), &state).unwrap();
        assert!(!u.privs.read);
        assert_eq!(u.tenant_grants.len(), 1);
        assert!(u.tenant_grants[0].privileges.keyroll);
        assert!(u.require_read().is_ok());
    }
}
