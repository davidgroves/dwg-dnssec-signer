//! Wide-event logging, Prometheus metrics, and optional OTLP export.

mod metrics;
mod otlp;
mod wide;

pub use metrics::{install_metrics, metrics, serve_metrics, MetricsHandle};
pub use otlp::OtlpSink;
pub use wide::{
    emit_lifecycle, init_observe, level_allows, ObserveConfig, WideEvent, EVENT_CATALOG_SYNC,
    EVENT_DAEMON_START, EVENT_DNS_REQUEST, EVENT_ZONE_REFRESH, EVENT_ZONE_RESIGN,
};

use std::sync::{Arc, Mutex, OnceLock};

static GLOBAL: OnceLock<Arc<ObserveState>> = OnceLock::new();

pub(crate) struct ObserveState {
    pub level: LogLevel,
    pub service: String,
    pub version: String,
    pub sinks: Mutex<Vec<Box<dyn EventSink>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Self::Error,
            "warn" | "warning" => Self::Warn,
            "debug" | "trace" => Self::Debug,
            _ => Self::Info,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Text,
}

impl LogFormat {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" | "plain" => Self::Text,
            _ => Self::Json,
        }
    }
}

/// Finished wide-event payload handed to sinks.
#[derive(Clone, Debug)]
pub struct FinishedEvent {
    pub level: LogLevel,
    pub fields: serde_json::Map<String, serde_json::Value>,
}

pub trait EventSink: Send {
    fn emit(&self, event: &FinishedEvent);
}

pub(crate) fn set_global(state: Arc<ObserveState>) {
    let _ = GLOBAL.set(state);
}
