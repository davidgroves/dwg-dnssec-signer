//! Wide-event accumulator and stdout sinks.

use super::{set_global, EventSink, FinishedEvent, LogFormat, LogLevel, ObserveState, GLOBAL};
use serde_json::{json, Map, Value};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const EVENT_DNS_REQUEST: &str = "dns.request";
pub const EVENT_ZONE_REFRESH: &str = "zone.refresh";
pub const EVENT_ZONE_RESIGN: &str = "zone.resign";
pub const EVENT_ZONE_PUBLISH: &str = "zone.publish";
pub const EVENT_ZONE_REVIEW_REJECTED: &str = "zone.review_rejected";
pub const EVENT_CATALOG_SYNC: &str = "catalog.sync";
pub const EVENT_CATALOG_MEMBER_CLASH: &str = "catalog.member_clash";
pub const EVENT_DAEMON_START: &str = "daemon.start";
pub const EVENT_KEYS_RELOADED: &str = "keys.reloaded";
pub const EVENT_KEYS_SWEEP: &str = "keys.sweep_progress";
pub const EVENT_ROLLOVER: &str = "rollover.phase";

#[derive(Clone, Debug)]
pub struct ObserveConfig {
    pub level: LogLevel,
    pub format: LogFormat,
    pub service: String,
    pub version: String,
    pub otlp_endpoint: Option<String>,
    pub otlp_service_name: Option<String>,
}

/// Initialize global observe state (stdout + optional OTLP). Idempotent first-wins.
pub fn init_observe(cfg: ObserveConfig) -> anyhow::Result<()> {
    let mut sinks: Vec<Box<dyn EventSink>> = Vec::new();
    match cfg.format {
        LogFormat::Json => sinks.push(Box::new(StdoutJsonSink)),
        LogFormat::Text => sinks.push(Box::new(StdoutTextSink)),
    }
    if let Some(endpoint) = cfg.otlp_endpoint.filter(|s| !s.is_empty()) {
        let service = cfg
            .otlp_service_name
            .clone()
            .unwrap_or_else(|| cfg.service.clone());
        sinks.push(Box::new(super::otlp::OtlpSink::start(
            endpoint,
            service,
            cfg.version.clone(),
        )?));
    }
    set_global(Arc::new(ObserveState {
        level: std::sync::atomic::AtomicU8::new(cfg.level as u8),
        service: cfg.service,
        version: cfg.version,
        sinks: Mutex::new(sinks),
    }));
    Ok(())
}

pub fn level_allows(level: LogLevel) -> bool {
    match global_level() {
        Some(min) => level <= min,
        None => true,
    }
}

fn global_level() -> Option<LogLevel> {
    GLOBAL
        .get()
        .map(|s| LogLevel::from_u8(s.level.load(std::sync::atomic::Ordering::Relaxed)))
}

fn emit_finished(event: FinishedEvent) {
    if let Some(state) = GLOBAL.get() {
        let min = LogLevel::from_u8(state.level.load(std::sync::atomic::Ordering::Relaxed));
        if event.level > min {
            return;
        }
        if let Ok(sinks) = state.sinks.lock() {
            for sink in sinks.iter() {
                sink.emit(&event);
            }
        }
    } else {
        // Pre-init fallback: JSON line to stdout.
        let _ = writeln!(io::stdout(), "{}", Value::Object(event.fields));
    }
}

pub fn emit_lifecycle(event_name: &str, fields: &[(&str, Value)]) {
    let mut ev = WideEvent::new(event_name);
    for (k, v) in fields {
        ev.set(k, v.clone());
    }
    ev.finish();
}

/// One wide/canonical event for a unit of work.
pub struct WideEvent {
    level: LogLevel,
    fields: Map<String, Value>,
    start: Instant,
    finished: bool,
}

impl WideEvent {
    pub fn new(event: &str) -> Self {
        let mut fields = Map::new();
        let now = OffsetDateTime::now_utc();
        let ts = now.format(&Rfc3339).unwrap_or_else(|_| now.to_string());
        fields.insert("ts".into(), json!(ts));
        fields.insert("level".into(), json!("info"));
        fields.insert("event".into(), json!(event));
        fields.insert("main".into(), json!(true));
        fields.insert("outcome".into(), json!("ok"));
        if let Some(state) = GLOBAL.get() {
            fields.insert("service".into(), json!(state.service));
            fields.insert("service_version".into(), json!(state.version));
        }
        Self {
            level: LogLevel::Info,
            fields,
            start: Instant::now(),
            finished: false,
        }
    }

    pub fn set_level(&mut self, level: LogLevel) {
        self.level = level;
        self.fields.insert("level".into(), json!(level.as_str()));
    }

    pub fn set(&mut self, key: &str, value: Value) {
        self.fields.insert(key.to_string(), value);
    }

    pub fn set_str(&mut self, key: &str, value: impl AsRef<str>) {
        self.set(key, json!(value.as_ref()));
    }

    pub fn set_u64(&mut self, key: &str, value: u64) {
        self.set(key, json!(value));
    }

    pub fn set_i64(&mut self, key: &str, value: i64) {
        self.set(key, json!(value));
    }

    pub fn set_f64(&mut self, key: &str, value: f64) {
        self.set(key, json!(value));
    }

    pub fn set_bool(&mut self, key: &str, value: bool) {
        self.set(key, json!(value));
    }

    pub fn error(&mut self, msg: impl AsRef<str>) {
        self.set_level(LogLevel::Error);
        self.set_str("outcome", "error");
        self.set_str("error.message", msg);
    }

    pub fn warn(&mut self, msg: impl AsRef<str>) {
        self.set_level(LogLevel::Warn);
        self.set_str("outcome", "ok");
        self.set_str("warning", msg);
    }

    /// Duration since construction in milliseconds.
    pub fn duration_ms(&self) -> f64 {
        self.start.elapsed().as_secs_f64() * 1000.0
    }

    pub fn finish(mut self) {
        self.finish_mut();
    }

    fn finish_mut(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if !self.fields.contains_key("duration_ms") {
            self.fields
                .insert("duration_ms".into(), json!(self.duration_ms()));
        }
        emit_finished(FinishedEvent {
            level: self.level,
            fields: self.fields.clone(),
        });
    }

    /// Borrow fields after ensuring duration is set (for metrics dual-write).
    pub fn fields(&self) -> &Map<String, Value> {
        &self.fields
    }

    pub fn outcome(&self) -> &str {
        self.fields
            .get("outcome")
            .and_then(|v| v.as_str())
            .unwrap_or("ok")
    }
}

impl Drop for WideEvent {
    fn drop(&mut self) {
        if !self.finished {
            self.finish_mut();
        }
    }
}

struct StdoutJsonSink;

impl EventSink for StdoutJsonSink {
    fn emit(&self, event: &FinishedEvent) {
        if let Ok(line) = serde_json::to_string(&event.fields) {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
    }
}

struct StdoutTextSink;

impl EventSink for StdoutTextSink {
    fn emit(&self, event: &FinishedEvent) {
        let level = event
            .fields
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("info");
        let name = event
            .fields
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or("event");
        let mut out = io::stdout().lock();
        let _ = write!(out, "inline: [{level}] {name}");
        for (k, v) in &event.fields {
            if matches!(
                k.as_str(),
                "ts" | "level" | "event" | "main" | "service" | "service_version"
            ) {
                continue;
            }
            let _ = write!(out, " {k}={v}");
        }
        let _ = writeln!(out);
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_event_has_required_keys() {
        let mut ev = WideEvent::new(EVENT_DNS_REQUEST);
        ev.set_str("zone", "example.com.");
        ev.set_str("opcode", "UPDATE");
        // Prevent Drop from writing during test noise — finish explicitly into capture.
        ev.finished = true; // suppress drop emit
        assert_eq!(ev.fields.get("event").unwrap(), "dns.request");
        assert_eq!(ev.fields.get("main").unwrap(), true);
        assert!(ev.fields.contains_key("ts"));
    }

    #[test]
    fn error_sets_outcome() {
        let mut ev = WideEvent::new("test");
        ev.error("boom");
        ev.finished = true;
        assert_eq!(ev.outcome(), "error");
        assert_eq!(ev.level, LogLevel::Error);
    }
}
