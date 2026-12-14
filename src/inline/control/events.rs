//! Manual control events (key rollover, etc.).

use super::types::EventInfo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventStatus {
    Implemented,
    /// Reserved for events registered before their handler lands.
    #[allow(dead_code)]
    Stub,
}

impl EventStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Implemented => "implemented",
            Self::Stub => "stub",
        }
    }
}

pub struct EventRegistry;

impl EventRegistry {
    pub fn list() -> Vec<EventInfo> {
        vec![EventInfo {
            name: "key-rollover".into(),
            status: EventStatus::Implemented.as_str().to_string(),
        }]
    }

    pub fn lookup(name: &str) -> Option<EventStatus> {
        match name {
            "key-rollover" => Some(EventStatus::Implemented),
            _ => None,
        }
    }
}
