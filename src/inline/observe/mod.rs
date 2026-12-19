//! Wide-event logging, Prometheus metrics, and optional OTLP export.

mod metrics;
mod otlp;
mod wide;

pub use metrics::{install_metrics, metrics, serve_metrics, MetricsHandle};
pub use otlp::OtlpSink;
pub use wide::{
    emit_lifecycle, init_observe, level_allows, ObserveConfig, WideEvent,
    EVENT_CATALOG_MEMBER_CLASH, EVENT_CATALOG_SYNC, EVENT_DAEMON_START, EVENT_DNS_REQUEST,
    EVENT_KEYS_RELOADED, EVENT_KEYS_SWEEP, EVENT_ROLLOVER, EVENT_ZONE_PUBLISH, EVENT_ZONE_REFRESH,
    EVENT_ZONE_RESIGN, EVENT_ZONE_REVIEW_REJECTED,
};

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

static GLOBAL: OnceLock<Arc<ObserveState>> = OnceLock::new();

pub(crate) struct ObserveState {
    /// [`LogLevel`] as u8 for runtime updates from the control API.
    pub level: AtomicU8,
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

    /// Parse strictly for control API (rejects unknown names).
    pub fn try_parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" | "trace" => Some(Self::Debug),
            _ => None,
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

    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Error,
            2 => Self::Warn,
            4 => Self::Debug,
            _ => Self::Info,
        }
    }
}

/// Current global log level (after `init_observe`).
pub fn get_log_level() -> Option<LogLevel> {
    GLOBAL
        .get()
        .map(|s| LogLevel::from_u8(s.level.load(Ordering::Relaxed)))
}

/// Update the global log level at runtime. No-op if observe is not initialized.
pub fn set_log_level(level: LogLevel) {
    if let Some(s) = GLOBAL.get() {
        s.level.store(level as u8, Ordering::Relaxed);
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
