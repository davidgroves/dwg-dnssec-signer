//! Signer control-plane client (rollover ack + DS suggest).

use crate::crypto::rollover::{AckKind, HookPayload};
use anyhow::{bail, Context, Result};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct SignerClient {
    pub base_url: String,
    pub token: String,
    pub timeout: Duration,
}

pub fn ack_kind_str(kind: AckKind) -> &'static str {
    match kind {
        AckKind::ParentDsSeen => "parent_ds_seen",
        AckKind::ParentDsRemoveSeen => "parent_ds_remove_seen",
        AckKind::TrustAnchorSeen => "trust_anchor_seen",
        AckKind::ParentDsRollbackSeen => "parent_ds_rollback_seen",
        AckKind::ParentDsRemoveRollbackSeen => "parent_ds_remove_rollback_seen",
    }
}

impl SignerClient {
    pub fn new(base_url: &str, token: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.to_string(),
            timeout: Duration::from_secs(30), // overridden by AgentConfig.io_timeout at start
        }
    }

    fn apex(zone: &str) -> String {
        if zone.ends_with('.') {
            zone.to_string()
        } else {
            format!("{zone}.")
        }
    }

    /// `GET /v1/zones/{apex}/peer-dnskeys` — local published SEP tags for CDS ownership.
    pub fn owned_sep_key_tags(&self, zone: &str) -> Result<Vec<u16>> {
        let apex = Self::apex(zone);
        let url = format!("{}/v1/zones/{apex}/peer-dnskeys", self.base_url);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .http_status_as_error(false)
            .build()
            .into();
        let mut resp = agent
            .get(&url)
            .header("Authorization", format!("Bearer {}", self.token))
            .call()
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if !status.is_success() {
            bail!("peer-dnskeys failed: HTTP {status}: {text}");
        }
        let v: serde_json::Value =
            serde_json::from_str(&text).with_context(|| format!("parse peer-dnskeys: {text}"))?;
        let tags = v
            .get("owned_sep_key_tags")
            .and_then(|t| t.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64().map(|n| n as u16))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Ok(tags)
    }

    /// `GET /v1/zones/{apex}/rollover/ds` — expected DS lines for the active roll.
    pub fn rollover_ds(&self, zone: &str) -> Result<HookPayload> {
        let apex = Self::apex(zone);
        let url = format!("{}/v1/zones/{apex}/rollover/ds", self.base_url);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .http_status_as_error(false)
            .build()
            .into();
        let mut resp = agent
            .get(&url)
            .header("Authorization", format!("Bearer {}", self.token))
            .call()
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if !status.is_success() {
            bail!("rollover/ds failed: HTTP {status}: {text}");
        }
        serde_json::from_str(&text).with_context(|| format!("parse rollover/ds: {text}"))
    }

    /// `POST /v1/zones/{apex}/rollover/ack` with `{"kind": …}`. Any non-2xx is an error.
    pub fn ack(&self, zone: &str, kind: AckKind) -> Result<serde_json::Value> {
        let apex = Self::apex(zone);
        let url = format!("{}/v1/zones/{apex}/rollover/ack", self.base_url);
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .http_status_as_error(false)
            .build()
            .into();
        let body = serde_json::json!({ "kind": ack_kind_str(kind) }).to_string();
        let mut resp = agent
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .send(body.as_str())
            .with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let text = resp.body_mut().read_to_string().unwrap_or_default();
        if !status.is_success() {
            bail!("ack {} failed: HTTP {status}: {text}", ack_kind_str(kind));
        }
        Ok(serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
    }
}
