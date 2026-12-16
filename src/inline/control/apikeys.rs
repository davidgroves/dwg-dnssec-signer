//! Mint / list / revoke per-user API keys.

use anyhow::{bail, Context, Result};
use aws_lc_rs::digest::{digest, SHA256};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

use super::auth::{AuthType, AuthUser};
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
    let requested = if body.privileges.is_empty() {
        // Default: caller's privs without admin (admin must be explicit).
        Privs {
            read: user.privs.read,
            operator: user.privs.operator,
            admin: false,
        }
    } else {
        Privs::from_names(&body.privileges)
    };
    if !requested.is_subset_of(user.privs) {
        bail!("privilege_escalation");
    }
    if !requested.read && !requested.operator && !requested.admin {
        bail!("privileges_empty");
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
    } else {
        store.list_for_owner(&user.id)?
    };
    Ok(ApiKeyListResponse {
        keys: keys.iter().map(view).collect(),
    })
}

pub fn revoke(store: &ControlStore, user: &AuthUser, id: &str) -> Result<()> {
    let Some(rec) = store.get_by_id(id)? else {
        bail!("not_found");
    };
    if rec.owner_id != user.id && !user.privs.admin {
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
        "name_required" | "privileges_empty" => (StatusCode::BAD_REQUEST, err),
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
                retire_at: None,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("privilege_escalation"));
    }
}
