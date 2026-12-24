//! Incremental / inline signing engine (daemon hot path).
//!
//! Ordered indexes via [`store::ZoneStore`] (memory or redb). ZONEMD is
//! computed only at periodic publish (`signing.zonemd` + `publish_mode=periodic`).

pub mod acl;
pub mod acme;
pub mod apex_txt;
pub mod apply;
pub mod axfr_snap;
pub mod backend_version;
pub mod backup;
pub mod bootstrap;
pub mod bulk;
pub mod candidate;
pub mod catalog;
pub mod classify;
pub mod client;
pub mod config;
pub mod config_dump;
pub mod config_fmt;
pub mod control;
pub mod control_token;
pub mod csync;
pub mod diff;
pub mod dns_target;
pub mod dnskey_evidence;
pub mod dnsmsg;
pub mod dnssec_mode;
pub mod dsync;
pub mod egress;
pub mod go_insecure;
pub mod gss_tsig;
pub mod import_zonemd;
pub mod ingress;
pub mod journal;
pub mod keys;
pub mod live_state_store;
pub mod loader;
pub mod multi_signer_auto;
pub mod multi_signer_recipe;
pub mod notify;
pub mod nsec3_incr;
pub mod nsec_incr;
pub mod observe;
pub mod parent_agent;
pub mod parent_ds;
pub mod peer_ns;
pub mod publish;
pub mod quic;
pub mod reload;
pub mod resign;
pub mod review_serve;
pub mod rollover_api;
pub mod serve;
pub mod sig0;
pub mod sign_queue;
pub mod signals;
pub mod state;
pub mod store;
pub mod tkey;
pub mod tls;
pub mod tsig;
pub mod verify_chain;
pub mod view;
pub mod xfr_session;
pub mod xfr_spool;
pub mod zonefile_export;
pub mod zonemd;

#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod mtl_tests;
#[cfg(test)]
mod oracle_tests;

pub use apply::{apply_rr_delta, ApplyOpts, UnsignedDelta};
pub use bootstrap::bootstrap_from_zonefile;
pub use catalog::{parse_members, CatalogMember};
pub use config::{
    load_file as load_config, PublishMode, ResolvedCatalog, ResolvedConfig, ResolvedTemplate,
    ResolvedZone,
};
pub use diff::{RrChange, SignedDiff};
pub use dnssec_mode::DnssecMode;
pub use ingress::RefreshOutcome;
pub use journal::DiffJournal;
pub use keys::{reload_keys, sync_apex_dnssec, ApexDnssecPolicy};
pub use loader::serve_state_from_config;
pub use publish::{PublishPolicy, PublishedView};
pub use reload::{
    apply_cli_overrides, reload_from_context, spawn_sighup_watcher, BootDaemonSnapshot,
    CliOverrides, ReloadContext, ReloadReport, SkipClass, SkippedChange,
};
pub use resign::{resign_shard, resign_shard_for_keyset, ResignPolicy};
pub use serve::{
    lock_state, lock_zone, serve_tcp, with_zone_mut, RuntimeNotifyPeer, RuntimeUpstream,
    ServeOptions, ServeState, ZoneRole, ZoneRuntime,
};
pub use state::{DenialMode, InlineConfig, InlineZone};
pub use store::{MemoryStore, RedbStore, ZoneStore};
pub use verify_chain::{assert_matches_rebuild, verify_denial_chain};
