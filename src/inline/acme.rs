//! Optional Let's Encrypt (ACME HTTP-01) for inbound XoT certificates.

use crate::inline::observe::{emit_lifecycle, WideEvent};
use crate::inline::tls::{cert_not_after_unix, TlsMaterial, TlsServerState};
use anyhow::{bail, Context, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use instant_acme::{
    Account, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const ACCOUNT_FILE: &str = "account.json";
fn renew_before_secs() -> i64 {
    crate::tune::acme_renew_before_secs() as i64
}

/// Runtime ACME settings (resolved from TOML).
#[derive(Clone, Debug)]
pub struct AcmeConfig {
    pub domain: String,
    pub email: Option<String>,
    pub directory: String,
    pub listen: String,
    pub storage_dir: PathBuf,
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

#[derive(Clone, Default)]
struct ChallengeStore(Arc<Mutex<HashMap<String, String>>>);

impl ChallengeStore {
    fn put(&self, token: String, key_auth: String) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(token, key_auth);
    }

    fn get(&self, token: &str) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(token)
            .cloned()
    }
}

/// Spawn HTTP-01 challenge listener + renew loop. Reloads `tls` after each issue.
pub fn spawn_acme(cfg: AcmeConfig, tls: TlsServerState) {
    thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("dwg-acme")
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let mut ev = WideEvent::new("daemon.acme_error");
                ev.error(format!("runtime: {e:#}"));
                return;
            }
        };
        if let Err(e) = rt.block_on(acme_main(cfg, tls)) {
            let mut ev = WideEvent::new("daemon.acme_error");
            ev.error(format!("{e:#}"));
        }
    });
}

async fn acme_main(cfg: AcmeConfig, tls: TlsServerState) -> Result<()> {
    fs::create_dir_all(&cfg.storage_dir)
        .with_context(|| format!("create ACME storage {}", cfg.storage_dir.display()))?;

    let challenges = ChallengeStore::default();
    let app = Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(challenge_handler),
        )
        .with_state(challenges.clone());

    let addr: SocketAddr = cfg
        .listen
        .parse()
        .with_context(|| format!("parse daemon.tls.acme.listen {}", cfg.listen))?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind ACME HTTP-01 {}", cfg.listen))?;
    emit_lifecycle(
        "daemon.acme_listen",
        &[
            ("listen", serde_json::json!(cfg.listen)),
            ("domain", serde_json::json!(cfg.domain)),
            ("directory", serde_json::json!(cfg.directory)),
        ],
    );

    let serve = axum::serve(listener, app);
    tokio::spawn(async move {
        if let Err(e) = serve.await {
            let mut ev = WideEvent::new("daemon.acme_http_error");
            ev.error(format!("{e:#}"));
        }
    });

    // Initial issue if cert missing / expired soon; then poll daily.
    loop {
        match ensure_certificate(&cfg, &challenges).await {
            Ok(issued) => {
                if issued {
                    if let Err(e) = tls.reload() {
                        let mut ev = WideEvent::new("daemon.acme_reload_error");
                        ev.error(format!("{e:#}"));
                    } else {
                        emit_lifecycle(
                            "daemon.acme_renewed",
                            &[
                                ("domain", serde_json::json!(cfg.domain)),
                                (
                                    "cert_file",
                                    serde_json::json!(cfg.cert_file.display().to_string()),
                                ),
                            ],
                        );
                    }
                }
            }
            Err(e) => {
                let mut ev = WideEvent::new("daemon.acme_error");
                ev.error(format!("{e:#}"));
            }
        }
        tokio::time::sleep(Duration::from_secs(crate::tune::acme_renew_poll_secs())).await;
    }
}

async fn challenge_handler(
    State(store): State<ChallengeStore>,
    Path(token): Path<String>,
) -> impl IntoResponse {
    match store.get(&token) {
        Some(body) => (StatusCode::OK, body).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Returns true if a new certificate was written.
async fn ensure_certificate(cfg: &AcmeConfig, challenges: &ChallengeStore) -> Result<bool> {
    if !needs_issue(cfg)? {
        return Ok(false);
    }
    issue_certificate(cfg, challenges).await?;
    Ok(true)
}

fn needs_issue(cfg: &AcmeConfig) -> Result<bool> {
    if !cfg.cert_file.is_file() || !cfg.key_file.is_file() {
        return Ok(true);
    }
    let not_after = match cert_not_after_unix(&cfg.cert_file) {
        Ok(t) => t,
        Err(_) => return Ok(true),
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    Ok(now + renew_before_secs() >= not_after)
}

async fn issue_certificate(cfg: &AcmeConfig, challenges: &ChallengeStore) -> Result<()> {
    let account = load_or_create_account(cfg).await?;
    let identifiers = vec![Identifier::Dns(cfg.domain.clone())];
    let mut order = account
        .new_order(&NewOrder::new(identifiers.as_slice()))
        .await
        .context("ACME new_order")?;

    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result.context("ACME authorization")?;
        match authz.status {
            instant_acme::AuthorizationStatus::Pending => {}
            instant_acme::AuthorizationStatus::Valid => continue,
            other => bail!("ACME authorization status {other:?}"),
        }
        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .context("no HTTP-01 challenge")?;
        let token = challenge.token.clone();
        let key_auth = challenge.key_authorization().as_str().to_string();
        challenges.put(token.clone(), key_auth);
        challenge.set_ready().await.context("ACME set_ready")?;
        // Keep token until order completes; drop after.
        let _ = token;
    }

    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .context("ACME poll_ready")?;
    if status != OrderStatus::Ready {
        bail!("ACME order not ready: {status:?}");
    }

    let private_key_pem = order.finalize().await.context("ACME finalize")?;
    let cert_chain_pem = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .context("ACME certificate")?;

    if let Some(parent) = cfg.cert_file.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = cfg.key_file.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&cfg.cert_file, cert_chain_pem.as_bytes())
        .with_context(|| format!("write {}", cfg.cert_file.display()))?;
    fs::write(&cfg.key_file, private_key_pem.as_bytes())
        .with_context(|| format!("write {}", cfg.key_file.display()))?;

    // Clear challenges
    let _ = challenges;
    Ok(())
}

async fn load_or_create_account(cfg: &AcmeConfig) -> Result<Account> {
    let path = cfg.storage_dir.join(ACCOUNT_FILE);
    if path.is_file() {
        let raw = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let creds: instant_acme::AccountCredentials =
            serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))?;
        let account = Account::builder()?
            .from_credentials(creds)
            .await
            .context("ACME from_credentials")?;
        return Ok(account);
    }

    let contact: Vec<String> = cfg
        .email
        .as_ref()
        .map(|e| {
            if e.starts_with("mailto:") {
                e.clone()
            } else {
                format!("mailto:{e}")
            }
        })
        .into_iter()
        .collect();
    let contact_refs: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();

    let (account, credentials) = Account::builder()?
        .create(
            &NewAccount {
                contact: &contact_refs,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            cfg.directory.clone(),
            None,
        )
        .await
        .context("ACME create account")?;

    let json = serde_json::to_string_pretty(&credentials).context("serialize ACME credentials")?;
    fs::write(&path, json).with_context(|| format!("write {}", path.display()))?;
    Ok(account)
}

/// Validate ACME needs separate cert/key paths (not combined pem_file).
pub fn require_separate_material(material: &TlsMaterial) -> Result<(PathBuf, PathBuf)> {
    match material {
        TlsMaterial::Separate {
            cert_file,
            key_file,
        } => Ok((cert_file.clone(), key_file.clone())),
        TlsMaterial::Combined { .. } => {
            bail!("daemon.tls.acme requires cert_file+key_file (not pem_file)")
        }
    }
}

/// Unit-testable: HTTP-01 path shape.
pub fn challenge_path(token: &str) -> String {
    format!("/.well-known/acme-challenge/{token}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_path_format() {
        assert_eq!(challenge_path("abc"), "/.well-known/acme-challenge/abc");
    }

    #[test]
    fn acme_rejects_combined_pem() {
        let m = TlsMaterial::Combined {
            pem_file: PathBuf::from("x.pem"),
        };
        assert!(require_separate_material(&m).is_err());
    }
}
