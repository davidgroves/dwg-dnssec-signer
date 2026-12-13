//! Incremental / inline signing engine (daemon hot path).
//!
//! Ordered indexes via [`store::ZoneStore`] (memory or redb). ZONEMD is not
//! supported on this path.

pub mod apply;
pub mod bootstrap;
pub mod catalog;
pub mod classify;
pub mod client;
pub mod config;
pub mod diff;
pub mod dnsmsg;
pub mod egress;
pub mod ingress;
pub mod journal;
pub mod loader;
pub mod notify;
pub mod nsec_incr;
pub mod nsec3_incr;
pub mod observe;
pub mod resign;
pub mod serve;
pub mod state;
pub mod store;
pub mod tsig;
pub mod verify_chain;
pub mod view;

#[cfg(test)]
mod oracle_tests;

pub use apply::{apply_rr_delta, UnsignedDelta};
pub use bootstrap::bootstrap_from_zonefile;
pub use catalog::{parse_members, CatalogMember};
pub use config::{
    load_file as load_config, ResolvedCatalog, ResolvedConfig, ResolvedTemplate, ResolvedZone,
};
pub use diff::{RrChange, SignedDiff};
pub use journal::DiffJournal;
pub use loader::serve_state_from_config;
pub use resign::{resign_shard, ResignPolicy};
pub use serve::{serve_tcp, ServeOptions, ServeState, ZoneRole, ZoneRuntime};
pub use state::{DenialMode, InlineConfig, InlineZone};
pub use store::{MemoryStore, RedbStore, ZoneStore};
pub use verify_chain::{assert_matches_rebuild, verify_denial_chain};
