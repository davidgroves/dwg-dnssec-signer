//! Mint / list / revoke per-user API keys.

use anyhow::{bail, Context, Result};
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

use super::auth::{AuthType, AuthUser};
use super::groups::{find_group, union_grant_privs, ApiKeyGroupGrant, TenantPrivs};
use super::privs::Privs;
use super::store::{ApiKeyRecord, ControlStore};
use super::types::ErrorBody;

const KEY_PREFIX: &str = "dwg_";

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateApiKeyBody {
    pub name: String,
    /// Privilege names ⊆ caller's privs. Empty = caller's privs (minus admin unless requested).
    #[serde(default)]
    pub privileges: Vec<String>,
    /// Tenant group bindings. Empty = daemon-wide privileges (compat / platform keys).
    #[serde(default)]
    pub groups: Vec<ApiKeyGroupGrant>,
    #[serde(default)]
    pub retire_at: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiKeyView {
    pub id: String,
    pub name: String,
    pub key_prefix: String,
    pub owner_id: String,
    pub owner_email: String,
    pub privileges: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<ApiKeyGroupGrant>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub retire_at: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MintedApiKey {
    pub key: ApiKeyView,
    /// Raw secret — shown once.
    pub secret: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiKeyListResponse {
    pub keys: Vec<ApiKeyView>,
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn hash_secret(secret: &str) -> String {
    let d = digest(&SHA256, secret.as_bytes());
    hex::encode(d.as_ref())
}

fn generate_secret() -> Result<String> {
    let mut raw = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| anyhow::anyhow!("rng_failed"))?;
    Ok(format!("{KEY_PREFIX}{}", hex::encode(raw)))
}

fn view(rec: &ApiKeyRecord) -> ApiKeyView {
    ApiKeyView {
        id: rec.id.clone(),
        name: rec.name.clone(),
        key_prefix: rec.key_prefix.clone(),
        owner_id: rec.owner_id.clone(),
        owner_email: rec.owner_email.clone(),
        privileges: rec
            .privs
            .as_strings()
            .into_iter()
            .map(str::to_string)
            .collect(),
        groups: rec.groups.clone(),
        created_at: rec.created_at,
        revoked_at: rec.revoked_at,
        retire_at: rec.retire_at,
    }
}

fn active(rec: &ApiKeyRecord, now: i64) -> bool {
    if rec.revoked_at.is_some() {
        return false;
    }
    if let Some(retire) = rec.retire_at {
        if retire <= now {
            return false;
        }
    }
    true
}

pub fn lookup_active(store: &ControlStore, secret: &str) -> Result<Option<(ApiKeyRecord, Privs)>> {
    let hash = hash_secret(secret);
    let Some(rec) = store.get_by_hash(&hash)? else {
        return Ok(None);
    };
    let now = now_unix();
    if !active(&rec, now) {
        return Ok(None);
    }
    Ok(Some((rec.clone(), rec.privs)))
}

pub fn mint(
    store: &Arc<ControlStore>,
    user: &AuthUser,
    body: CreateApiKeyBody,
) -> Result<MintedApiKey> {
    if matches!(user.auth_type, AuthType::ApiKey) {
        bail!("api_key_cannot_mint");
    }
    let name = body.name.trim().to_string();
    if name.is_empty() {
        bail!("name_required");
    }
    let mut groups = body.groups.clone();
    for g in &mut groups {
        g.name = g.name.trim().to_string();
    }
    groups.retain(|g| !g.name.is_empty());

    let tenant_caller = !user.privs.admin && !user.privs.operator && !user.tenant_grants.is_empty();
    if tenant_caller && !union_grant_privs(&user.tenant_grants).tenant_admin {
        bail!("forbidden");
    }
    if tenant_caller && groups.is_empty() {
        // Default scoped mint: copy caller grants without keys/tenant_admin.
        groups = user
            .tenant_grants
            .iter()
            .map(|g| ApiKeyGroupGrant {
                name: g.group.clone(),
                privileges: g
                    .privileges
                    .without_sensitive_defaults()
                    .as_strings()
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            })
            .collect();
    }

    let requested = if !groups.is_empty() {
        Privs::empty()
    } else if body.privileges.is_empty() {
        Privs {
            read: user.privs.read,
            operator: user.privs.operator,
            admin: false,
        }
    } else {
        Privs::from_names(&body.privileges)
    };
    if groups.is_empty() {
        if !requested.is_subset_of(user.privs) {
            bail!("privilege_escalation");
        }
        if !requested.read && !requested.operator && !requested.admin {
            bail!("privileges_empty");
        }
        if tenant_caller {
            bail!("groups_required");
        }
    } else {
        for g in &groups {
            if find_group(&user.tenant_groups, &g.name).is_none() && !user.privs.admin {
                bail!("unknown_group");
            }
            let want = TenantPrivs::from_names(&g.privileges);
            if !want.any() {
                bail!("privileges_empty");
            }
            if user.privs.admin {
                continue;
            }
            let have = user
                .grant_for_group(&g.name)
                .unwrap_or_else(TenantPrivs::empty);
            if !want.is_subset_of(have) {
                bail!("privilege_escalation");
            }
        }
    }
    let secret = generate_secret()?;
    let prefix: String = secret.chars().take(12).collect();
    let id = {
        let mut b = [0u8; 16];
        SystemRandom::new()
            .fill(&mut b)
            .map_err(|_| anyhow::anyhow!("rng_failed"))?;
        hex::encode(b)
    };
    let rec = ApiKeyRecord {
        id,
        name,
        key_prefix: prefix,
        key_hash: hash_secret(&secret),
        owner_id: user.id.clone(),
        owner_email: user.email.clone(),
        privs: requested,
        groups,
        created_at: now_unix(),
        revoked_at: None,
        retire_at: body.retire_at,
    };
    store.insert_api_key(&rec).context("persist api key")?;
    Ok(MintedApiKey {
        key: view(&rec),
        secret,
    })
}

pub fn list(store: &ControlStore, user: &AuthUser, all: bool) -> Result<ApiKeyListResponse> {
    let keys = if all {
        if !user.privs.admin {
            bail!("admin_required");
        }
        store.list_all()?
    } else if user.privs.admin || user.privs.read {
        store.list_for_owner(&user.id)?
    } else {
        let mine = union_grant_privs(&user.tenant_grants);
        if !mine.tenant_admin && !mine.view {
            bail!("forbidden");
        }
        store
            .list_all()?
            .into_iter()
            .filter(|k| {
                k.owner_id == user.id
                    || (mine.tenant_admin
                        && k.groups
                            .iter()
                            .any(|g| user.grant_for_group(&g.name).is_some()))
            })
            .collect()
    };
    Ok(ApiKeyListResponse {
        keys: keys.iter().map(view).collect(),
    })
}

pub fn revoke(store: &ControlStore, user: &AuthUser, id: &str) -> Result<()> {
    let Some(rec) = store.get_by_id(id)? else {
        bail!("not_found");
    };
    let tenant_ok = union_grant_privs(&user.tenant_grants).tenant_admin
        && rec.groups.iter().any(|g| {
            user.grant_for_group(&g.name)
                .map(|p| p.tenant_admin)
                .unwrap_or(false)
        });
    if rec.owner_id != user.id && !user.privs.admin && !tenant_ok {
        bail!("forbidden");
    }
    if !store.revoke(id, now_unix())? {
        // already revoked
    }
    Ok(())
}

pub fn err_status(err: &str) -> (axum::http::StatusCode, ErrorBody) {
    use axum::http::StatusCode;
    let (code, detail) = match err {
        "not_found" => (StatusCode::NOT_FOUND, "api key not found"),
        "forbidden" | "admin_required" => (StatusCode::FORBIDDEN, err),
        "api_key_cannot_mint" => (StatusCode::FORBIDDEN, "minted API keys cannot create keys"),
        "privilege_escalation" => (StatusCode::BAD_REQUEST, "privileges exceed caller"),
        "name_required" | "privileges_empty" | "groups_required" | "unknown_group" => {
            (StatusCode::BAD_REQUEST, err)
        }
        "control_store_unavailable" => (StatusCode::SERVICE_UNAVAILABLE, err),
        _ => (StatusCode::BAD_REQUEST, err),
    };
    (
        code,
        ErrorBody {
            error: err.into(),
            event: None,
            detail: Some(detail.into()),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::control::auth::AuthType;
    use tempfile::tempdir;

    fn user(privs: Privs) -> AuthUser {
        AuthUser {
            id: "alice@example.com".into(),
            name: "alice".into(),
            email: "alice@example.com".into(),
            auth_type: AuthType::Proxy,
            privs,
            tenant_mode: false,
            tenant_grants: Vec::new(),
            tenant_groups: Vec::new(),
        }
    }

    #[test]
    fn mint_hash_only_and_auth() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(dir.path()).unwrap());
        let minted = mint(
            &store,
            &user(Privs {
                read: true,
                operator: true,
                admin: false,
            }),
            CreateApiKeyBody {
                name: "ci".into(),
                privileges: vec!["read".into()],
                groups: Vec::new(),
                retire_at: None,
            },
        )
        .unwrap();
        assert!(minted.secret.starts_with("dwg_"));
        let found = lookup_active(&store, &minted.secret).unwrap().unwrap();
        assert_eq!(found.0.id, minted.key.id);
        assert!(found.1.read && !found.1.operator);
        // plaintext not in store
        let raw = std::fs::read(store.path()).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains(&minted.secret));
    }

    #[test]
    fn cannot_escalate() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(dir.path()).unwrap());
        let err = mint(
            &store,
            &user(Privs {
                read: true,
                operator: false,
                admin: false,
            }),
            CreateApiKeyBody {
                name: "x".into(),
                privileges: vec!["operator".into()],
                groups: Vec::new(),
                retire_at: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("privilege_escalation"));
    }
}
