//! Parental-agent and lifecycle hooks.

use super::state::RollState;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    KeyGenerated,
    KeyClaimedSpare,
    KeySettime,
    RolloverStarted,
    RolloverPhase,
    RolloverBlocked,
    RolloverParentDsNeeded,
    RolloverParentDsRemoveNeeded,
    /// Compensating: remove new DS during rollback.
    RolloverParentDsRollbackNeeded,
    /// Compensating: restore old DS during rollback.
    RolloverParentDsRemoveRollbackNeeded,
    RolloverCompleted,
    RolloverAborted,
    RolloverRolledBack,
    KeysReloaded,
    KeysSweepProgress,
}

impl HookEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyGenerated => "key.generated",
            Self::KeyClaimedSpare => "key.claimed_spare",
            Self::KeySettime => "key.settime",
            Self::RolloverStarted => "rollover.started",
            Self::RolloverPhase => "rollover.phase",
            Self::RolloverBlocked => "rollover.blocked",
            Self::RolloverParentDsNeeded => "rollover.parent_ds_needed",
            Self::RolloverParentDsRemoveNeeded => "rollover.parent_ds_remove_needed",
            Self::RolloverParentDsRollbackNeeded => "rollover.parent_ds_rollback_needed",
            Self::RolloverParentDsRemoveRollbackNeeded => {
                "rollover.parent_ds_remove_rollback_needed"
            }
            Self::RolloverCompleted => "rollover.completed",
            Self::RolloverAborted => "rollover.aborted",
            Self::RolloverRolledBack => "rollover.rolled_back",
            Self::KeysReloaded => "keys.reloaded",
            Self::KeysSweepProgress => "keys.sweep_progress",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "key.generated" => Self::KeyGenerated,
            "key.claimed_spare" => Self::KeyClaimedSpare,
            "key.settime" => Self::KeySettime,
            "rollover.started" => Self::RolloverStarted,
            "rollover.phase" => Self::RolloverPhase,
            "rollover.blocked" => Self::RolloverBlocked,
            "rollover.parent_ds_needed" => Self::RolloverParentDsNeeded,
            "rollover.parent_ds_remove_needed" => Self::RolloverParentDsRemoveNeeded,
            "rollover.parent_ds_rollback_needed" => Self::RolloverParentDsRollbackNeeded,
            "rollover.parent_ds_remove_rollback_needed" => {
                Self::RolloverParentDsRemoveRollbackNeeded
            }
            "rollover.completed" => Self::RolloverCompleted,
            "rollover.aborted" => Self::RolloverAborted,
            "rollover.rolled_back" => Self::RolloverRolledBack,
            "keys.reloaded" => Self::KeysReloaded,
            "keys.sweep_progress" => Self::KeysSweepProgress,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckKind {
    ParentDsSeen,
    ParentDsRemoveSeen,
    TrustAnchorSeen,
    ParentDsRollbackSeen,
    ParentDsRemoveRollbackSeen,
}

impl AckKind {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "parent_ds_seen" | "parent-ds-seen" => Self::ParentDsSeen,
            "parent_ds_remove_seen" | "parent-ds-remove-seen" => Self::ParentDsRemoveSeen,
            "trust_anchor_seen" | "trust-anchor-seen" => Self::TrustAnchorSeen,
            "parent_ds_rollback_seen" | "parent-ds-rollback-seen" => Self::ParentDsRollbackSeen,
            "parent_ds_remove_rollback_seen" | "parent-ds-remove-rollback-seen" => {
                Self::ParentDsRemoveRollbackSeen
            }
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HookEndpoint {
    Http {
        url: String,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
        #[serde(default)]
        events: Vec<String>,
        /// Optional HMAC-SHA256 secret file for `X-DWG-Signature` on POST bodies.
        #[serde(default)]
        secret_file: Option<String>,
    },
    Exec {
        argv: Vec<String>,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
        #[serde(default)]
        events: Vec<String>,
    },
}

/// HTTP header carrying `sha256=<hex>` HMAC of the raw JSON body.
pub const HOOK_SIGNATURE_HEADER: &str = "x-dwg-signature";

/// Compute `sha256=<hex>` HMAC-SHA256 of `body` with `secret`.
pub fn hook_signature_hex(secret: &[u8], body: &[u8]) -> String {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, body);
    let mut hex = String::with_capacity(2 + tag.as_ref().len() * 2);
    hex.push_str("sha256=");
    for b in tag.as_ref() {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Constant-time verify of an `X-DWG-Signature` value against `body`.
pub fn verify_hook_signature(secret: &[u8], body: &[u8], header: &str) -> bool {
    let expect = hook_signature_hex(secret, body);
    let a = expect.as_bytes();
    let b = header.trim().as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn default_timeout_ms() -> u64 {
    10_000
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HookConfig {
    pub endpoints: Vec<HookEndpoint>,
    #[serde(default = "default_retries")]
    pub retries: u32,
}

fn default_retries() -> u32 {
    2
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HookPayload {
    pub event: String,
    pub zone: String,
    pub roll_id: Option<String>,
    pub phase: Option<String>,
    pub method: Option<String>,
    pub keys: Vec<HookKeyInfo>,
    pub ds_candidates: Vec<String>,
    pub cds_candidates: Vec<String>,
    pub serial: Option<u32>,
    pub ts: i64,
    pub idempotency_key: String,
    pub extra: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HookKeyInfo {
    pub key_tag: u16,
    pub algorithm: u8,
    pub role: String,
    pub dnskey: String,
}

#[derive(Clone, Debug)]
pub struct HookDelivery {
    pub endpoint: String,
    pub ok: bool,
    pub detail: String,
}

pub fn hook_payload(
    event: HookEvent,
    zone: &str,
    roll: Option<&RollState>,
    keys: &[HookKeyInfo],
    ds_candidates: &[String],
    cds_candidates: &[String],
    serial: Option<u32>,
    now: i64,
    extra: Value,
) -> HookPayload {
    let roll_id = roll.map(|r| r.id.clone());
    let phase = roll.map(|r| r.phase.as_str().to_owned());
    let method = roll.map(|r| r.method.as_str().to_owned());
    let idem = format!(
        "{}:{}:{}:{}",
        event.as_str(),
        zone,
        roll_id.as_deref().unwrap_or("-"),
        phase.as_deref().unwrap_or("-"),
    );
    HookPayload {
        event: event.as_str().into(),
        zone: zone.to_owned(),
        roll_id,
        phase,
        method,
        keys: keys.to_vec(),
        ds_candidates: ds_candidates.to_vec(),
        cds_candidates: cds_candidates.to_vec(),
        serial,
        ts: now,
        idempotency_key: idem,
        extra,
    }
}

fn endpoint_matches(ep: &HookEndpoint, event: HookEvent) -> bool {
    let filter = match ep {
        HookEndpoint::Http { events, .. } | HookEndpoint::Exec { events, .. } => events,
    };
    filter.is_empty() || filter.iter().any(|e| e == event.as_str())
}

fn endpoint_label(ep: &HookEndpoint) -> String {
    match ep {
        HookEndpoint::Http { url, .. } => format!("http:{url}"),
        HookEndpoint::Exec { argv, .. } => format!("exec:{}", argv.join(" ")),
    }
}

/// Best-effort delivery. Failures are returned per endpoint; callers must not
/// treat HTTP 200 as a parent-DS acknowledgement.
pub fn dispatch_hooks(
    cfg: &HookConfig,
    event: HookEvent,
    payload: &HookPayload,
) -> Vec<HookDelivery> {
    let body = match serde_json::to_vec(payload) {
        Ok(b) => b,
        Err(e) => {
            return vec![HookDelivery {
                endpoint: "*".into(),
                ok: false,
                detail: format!("serialize: {e}"),
            }];
        }
    };
    let mut out = Vec::new();
    for ep in &cfg.endpoints {
        if !endpoint_matches(ep, event) {
            continue;
        }
        let label = endpoint_label(ep);
        let mut last_err = String::new();
        let mut ok = false;
        for attempt in 0..=cfg.retries {
            match deliver_one(ep, &body) {
                Ok(()) => {
                    ok = true;
                    out.push(HookDelivery {
                        endpoint: label.clone(),
                        ok: true,
                        detail: if attempt == 0 {
                            "ok".into()
                        } else {
                            format!("ok after {attempt} retries")
                        },
                    });
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        if !ok {
            out.push(HookDelivery {
                endpoint: label,
                ok: false,
                detail: last_err,
            });
        }
    }
    out
}

fn deliver_one(ep: &HookEndpoint, body: &[u8]) -> Result<()> {
    match ep {
        HookEndpoint::Http {
            url,
            timeout_ms,
            secret_file,
            ..
        } => {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_millis(*timeout_ms)))
                .build()
                .into();
            let mut req = agent
                .post(url.as_str())
                .header("content-type", "application/json");
            if let Some(path) = secret_file {
                let secret = std::fs::read(path.trim())
                    .with_context(|| format!("reading hook secret_file {path}"))?;
                let secret = trim_secret(&secret);
                if !secret.is_empty() {
                    req = req.header(HOOK_SIGNATURE_HEADER, hook_signature_hex(&secret, body));
                }
            }
            let resp = req.send(body).with_context(|| format!("POST {url}"))?;
            let status = resp.status();
            if !status.is_success() {
                bail!("HTTP {status}");
            }
            Ok(())
        }
        HookEndpoint::Exec {
            argv, timeout_ms, ..
        } => {
            if argv.is_empty() {
                bail!("empty exec argv");
            }
            let mut cmd = Command::new(&argv[0]);
            if argv.len() > 1 {
                cmd.args(&argv[1..]);
            }
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().context("spawn hook")?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(body)?;
            }
            let timeout = Duration::from_millis((*timeout_ms).max(1));
            let deadline = Instant::now() + timeout;
            loop {
                match child.try_wait().context("wait hook")? {
                    Some(status) => {
                        if !status.success() {
                            bail!("exit {status}");
                        }
                        return Ok(());
                    }
                    None if Instant::now() >= deadline => {
                        let _ = child.kill();
                        let _ = child.wait();
                        bail!("exec hook timed out after {timeout_ms}ms");
                    }
                    None => thread::sleep(Duration::from_millis(10)),
                }
            }
        }
    }
}

fn trim_secret(raw: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(raw);
    s.trim().as_bytes().to_vec()
}

/// Build DS/CDS presentation lines for SEP keys in a roll (SHA-256).
pub fn ds_cds_for_keys(
    zone: &str,
    keys: &[&crate::crypto::DnssecKey],
) -> Result<(Vec<HookKeyInfo>, Vec<String>, Vec<String>)> {
    use crate::crypto::ds::{compute_ds, DigestType};
    let mut infos = Vec::new();
    let mut ds = Vec::new();
    let mut cds = Vec::new();
    for k in keys {
        let role = if k.signer.is_sep() {
            if keys
                .iter()
                .any(|o| !o.signer.is_sep() && o.algorithm == k.algorithm)
            {
                "ksk"
            } else {
                "csk_or_ksk"
            }
        } else {
            "zsk"
        };
        infos.push(HookKeyInfo {
            key_tag: k.key_tag,
            algorithm: k.algorithm.number(),
            role: role.into(),
            dnskey: k.to_presentation(),
        });
        if k.signer.is_sep() {
            let rec = compute_ds(k, DigestType::Sha256)?;
            ds.push(rec.to_presentation());
            cds.push(rec.to_cds_presentation());
        }
    }
    let _ = zone;
    Ok((infos, ds, cds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_idempotency_stable() {
        let p = hook_payload(
            HookEvent::RolloverParentDsNeeded,
            "example.com.",
            None,
            &[],
            &[],
            &[],
            Some(1),
            100,
            Value::Object(Default::default()),
        );
        assert_eq!(
            p.idempotency_key,
            "rollover.parent_ds_needed:example.com.:-:-"
        );
    }

    #[test]
    fn hook_hmac_round_trip() {
        let body = br#"{"event":"test"}"#;
        let secret = b"lab-secret";
        let sig = hook_signature_hex(secret, body);
        assert!(verify_hook_signature(secret, body, &sig));
        assert!(!verify_hook_signature(secret, body, "sha256=deadbeef"));
        assert!(!verify_hook_signature(b"other", body, &sig));
    }
}
