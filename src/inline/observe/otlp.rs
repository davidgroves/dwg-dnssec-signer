//! Best-effort OTLP/HTTP JSON log export of wide events.

use super::metrics::metrics;
use super::{EventSink, FinishedEvent};
use anyhow::Result;
use serde_json::{json, Value};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const QUEUE_CAP: usize = 1024;

pub struct OtlpSink {
    tx: SyncSender<FinishedEvent>,
}

impl OtlpSink {
    pub fn start(endpoint: String, service_name: String, version: String) -> Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<FinishedEvent>(QUEUE_CAP);
        let url = normalize_logs_url(&endpoint);
        thread::Builder::new()
            .name("inline-otlp".into())
            .spawn(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .timeout_connect(Some(crate::tune::otlp_connect_timeout()))
                    .timeout_global(Some(crate::tune::otlp_timeout()))
                    .build()
                    .into();
                while let Ok(ev) = rx.recv() {
                    let mut batch = vec![ev];
                    while let Ok(more) = rx.try_recv() {
                        batch.push(more);
                        if batch.len() >= 64 {
                            break;
                        }
                    }
                    if let Err(_e) = export_batch(&agent, &url, &service_name, &version, &batch) {
                        if let Some(m) = metrics() {
                            m.otlp_error();
                        }
                    }
                }
            })?;
        Ok(Self { tx })
    }
}

impl EventSink for OtlpSink {
    fn emit(&self, event: &FinishedEvent) {
        match self.tx.try_send(event.clone()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                if let Some(m) = metrics() {
                    m.otlp_drop();
                }
            }
        }
    }
}

fn normalize_logs_url(endpoint: &str) -> String {
    let e = endpoint.trim_end_matches('/');
    if e.ends_with("/v1/logs") {
        e.to_string()
    } else {
        format!("{e}/v1/logs")
    }
}

fn export_batch(
    agent: &ureq::Agent,
    url: &str,
    service_name: &str,
    version: &str,
    batch: &[FinishedEvent],
) -> Result<()> {
    let now_nano = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut log_records = Vec::with_capacity(batch.len());
    for ev in batch {
        let severity = match ev
            .fields
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("info")
        {
            "error" => 17,
            "warn" | "warning" => 13,
            "debug" | "trace" => 5,
            _ => 9, // INFO
        };
        let body = ev
            .fields
            .get("event")
            .cloned()
            .unwrap_or_else(|| json!("event"));
        let mut attrs = Vec::new();
        for (k, v) in &ev.fields {
            attrs.push(json!({
                "key": k,
                "value": otlp_any_value(v),
            }));
        }
        log_records.push(json!({
            "timeUnixNano": now_nano.to_string(),
            "observedTimeUnixNano": now_nano.to_string(),
            "severityNumber": severity,
            "body": { "stringValue": body.as_str().unwrap_or("event") },
            "attributes": attrs,
        }));
    }
    let payload = json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": service_name}},
                    {"key": "service.version", "value": {"stringValue": version}},
                ]
            },
            "scopeLogs": [{
                "scope": {"name": "dwg-dnssec-signer-inline"},
                "logRecords": log_records,
            }]
        }]
    });
    let body = serde_json::to_string(&payload)?;
    let resp = agent
        .post(url)
        .header("Content-Type", "application/json")
        .send(body)?;
    let status = resp.status();
    if status.as_u16() >= 300 {
        anyhow::bail!("OTLP HTTP status {status}");
    }
    Ok(())
}

fn otlp_any_value(v: &Value) -> Value {
    match v {
        Value::String(s) => json!({"stringValue": s}),
        Value::Bool(b) => json!({"boolValue": b}),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!({"intValue": i.to_string()})
            } else if let Some(f) = n.as_f64() {
                json!({"doubleValue": f})
            } else {
                json!({"stringValue": n.to_string()})
            }
        }
        other => json!({"stringValue": other.to_string()}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_appends_v1_logs() {
        assert_eq!(
            normalize_logs_url("http://collector:4318"),
            "http://collector:4318/v1/logs"
        );
        assert_eq!(
            normalize_logs_url("http://collector:4318/v1/logs"),
            "http://collector:4318/v1/logs"
        );
    }
}
