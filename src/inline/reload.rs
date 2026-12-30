//! Soft config reload for the inline daemon.
//!
//! Re-reads TOML, applies soft deltas in place, and leaves bind-time / zone-disruptive
//! settings unchanged (with WARNING remediation). Parse/apply prefetch failures keep
//! the running state untouched.

use crate::inline::config::{
    load_file_with_raw, FileConfig, PublishMode, ResolvedCatalog, ResolvedConfig, ResolvedZone,
};
use crate::inline::diff::SignedDiff;
use crate::inline::loader::{load_zone_runtime, reload_catalog_members};
use crate::inline::observe::{emit_lifecycle, set_log_level, LogLevel, WideEvent};
use crate::inline::publish::{MutationKind, PublishPolicy};
use crate::inline::resign::ResignPolicy;
use crate::inline::serve::{
    arm_refresh, lock_state, lock_zone, CatalogRuntime, RefreshRequest, RuntimeNotifyPeer,
    RuntimeUpstream, ServeState, ZoneRole, ZoneRuntime,
};
use crate::inline::state::{DenialMode, InlineZone};
use crate::inline::tsig::{TsigKey, TsigKeyStore};
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// CLI flags that override TOML at boot and must be re-applied on every reload.
#[derive(Clone, Debug, Default)]
pub struct CliOverrides {
    pub listen: Option<String>,
    /// When true, force `listen_udp = false`.
    pub no_udp: bool,
    pub metrics_listen: Option<String>,
    pub control_listen: Option<String>,
    pub control_token: Option<String>,
    pub otlp_endpoint: Option<String>,
    pub log_level: Option<String>,
    pub log_format: Option<String>,
    pub memory_limit: Option<usize>,
    pub hostname_target_dnssec: Option<String>,
    /// When true, force `ignore_bad_import_zonemd`.
    pub ignore_bad_import_zonemd: bool,
}

/// Daemon bind / observe settings as they were when the process started.
#[derive(Clone, Debug)]
pub struct BootDaemonSnapshot {
    pub listen: String,
    pub listen_udp: bool,
    pub control_listen: String,
    pub control_token: String,
    pub metrics_listen: String,
    pub memory_limit: Option<usize>,
    pub single_outgoing_xfr: bool,
    pub log_format: String,
    pub otlp_endpoint: Option<String>,
    pub otlp_service_name: Option<String>,
}

/// Shared reload handle for control API + SIGHUP.
pub struct ReloadContext {
    pub config_path: PathBuf,
    pub overrides: CliOverrides,
    pub boot: BootDaemonSnapshot,
    /// Last successfully loaded raw TOML (updated on soft reload).
    pub loaded: Mutex<FileConfig>,
    /// Serializes concurrent reload attempts (API vs SIGHUP).
    lock: Mutex<()>,
}

impl ReloadContext {
    pub fn new(
        config_path: PathBuf,
        overrides: CliOverrides,
        boot: BootDaemonSnapshot,
        loaded: FileConfig,
    ) -> Self {
        Self {
            config_path,
            overrides,
            boot,
            loaded: Mutex::new(loaded),
            lock: Mutex::new(()),
        }
    }

    pub fn loaded_snapshot(&self) -> FileConfig {
        self.loaded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

/// Why a setting was not applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipClass {
    DaemonRestart,
    ZoneDisruptive,
}

impl SkipClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DaemonRestart => "daemon_restart",
            Self::ZoneDisruptive => "zone_disruptive",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SkippedChange {
    pub class: SkipClass,
    pub setting: String,
    pub zone: Option<String>,
    pub action: String,
}

#[derive(Clone, Debug, Default)]
pub struct ReloadReport {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub updated: Vec<String>,
    pub skipped: Vec<SkippedChange>,
}

/// Apply the same CLI overrides `run_serve` uses after `load_file`.
pub fn apply_cli_overrides(cfg: &mut ResolvedConfig, o: &CliOverrides) -> Result<()> {
    if let Some(l) = &o.listen {
        cfg.listen = l.clone();
    }
    if o.no_udp {
        cfg.listen_udp = false;
    }
    if let Some(m) = &o.metrics_listen {
        cfg.metrics_listen = m.clone();
    }
    if let Some(c) = &o.control_listen {
        cfg.control_listen = c.clone();
    }
    if let Some(t) = &o.control_token {
        cfg.control_token = t.clone();
    }
    if let Some(e) = &o.otlp_endpoint {
        cfg.otlp_endpoint = Some(e.clone());
    }
    if let Some(l) = &o.log_level {
        cfg.log_level = l.clone();
    }
    if let Some(f) = &o.log_format {
        cfg.log_format = f.clone();
    }
    if let Some(mode) = &o.hostname_target_dnssec {
        cfg.hostname_target_dnssec = crate::inline::dns_target::parse_hostname_target_dnssec(mode)
            .context("--hostname-target-dnssec")?;
    }
    crate::inline::dns_target::configure_hostname_resolver(cfg.hostname_target_dnssec);
    if o.ignore_bad_import_zonemd {
        cfg.ignore_bad_import_zonemd = true;
    }
    if let Some(lim) = o.memory_limit {
        cfg.memory_limit = Some(lim);
        for z in cfg.zones.iter().chain(cfg.catalogs.iter().map(|c| &c.zone)) {
            if z.data_dir.is_none() && cfg.paths.data_root.is_none() {
                bail!(
                    "--memory-limit requires data_dir (or paths.data_root) for zone {}",
                    z.name
                );
            }
        }
        if !cfg.catalogs.is_empty() && cfg.paths.data_root.is_none() {
            bail!("--memory-limit with catalogs requires paths.data_root");
        }
    }
    if !cfg.control_listen.trim().is_empty() && cfg.control_token.is_empty() {
        let mint_path = crate::inline::control_token::default_token_path(
            cfg.paths.data_root.as_deref(),
            Path::new("."),
        );
        let ensured = crate::inline::control_token::ensure_control_token(
            &cfg.control_listen,
            cfg.control_token_auto,
            crate::inline::control_token::ResolvedControlToken {
                token: String::new(),
                path: cfg.control_token_path.clone(),
                auto_minted: false,
            },
            &mint_path,
        )?;
        cfg.control_token = ensured.token;
        cfg.control_token_path = ensured.path;
        cfg.control_token_auto_minted = ensured.auto_minted;
    }
    Ok(())
}

/// Load TOML, re-apply CLI overrides, soft-apply into `serve`. Keeps live state on failure.
pub fn reload_from_context(
    ctx: &ReloadContext,
    serve: &Arc<Mutex<ServeState>>,
) -> Result<ReloadReport> {
    let _guard = ctx.lock.lock().unwrap_or_else(|p| p.into_inner());
    let (raw, mut cfg) = load_file_with_raw(&ctx.config_path)
        .with_context(|| format!("reload_invalid: reading {}", ctx.config_path.display()))?;
    apply_cli_overrides(&mut cfg, &ctx.overrides).context("reload_invalid")?;
    let report = apply_resolved(cfg, &ctx.boot, serve)?;
    *ctx.loaded.lock().unwrap_or_else(|p| p.into_inner()) = raw;
    Ok(report)
}

fn apply_resolved(
    cfg: ResolvedConfig,
    boot: &BootDaemonSnapshot,
    serve: &Arc<Mutex<ServeState>>,
) -> Result<ReloadReport> {
    let mut report = ReloadReport::default();
    crate::inline::dns_target::configure_hostname_resolver(cfg.hostname_target_dnssec);
    collect_daemon_skips(boot, &cfg, &mut report.skipped);

    {
        let mut st = lock_state(serve);
        st.xfr.set_sample_cap(cfg.transfer_sample_cap);
        st.ignore_bad_import_zonemd = cfg.ignore_bad_import_zonemd;
        let mut live = st.live_auth.write().unwrap_or_else(|p| p.into_inner());
        live.proxy = crate::inline::control::ProxyAuthConfig {
            enabled: cfg.proxy_auth.enabled,
            user_header: cfg.proxy_auth.user_header.clone(),
            name_header: cfg.proxy_auth.name_header.clone(),
            groups_header: cfg.proxy_auth.groups_header.clone(),
        };
        live.platform = crate::inline::control::AuthzConfig {
            read_groups: cfg.authz.read_groups.clone(),
            operator_groups: cfg.authz.operator_groups.clone(),
            admin_groups: cfg.authz.admin_groups.clone(),
        };
        live.toml_groups = cfg.authz_groups.clone();
    }

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    // Snapshot of desired static / catalog apexes.
    let desired_static: HashMap<String, ResolvedZone> = cfg
        .zones
        .iter()
        .map(|z| (InlineZone::normalize_owner(&z.name), z.clone()))
        .collect();
    let desired_catalogs: HashMap<String, ResolvedCatalog> = cfg
        .catalogs
        .iter()
        .map(|c| (InlineZone::normalize_owner(&c.zone.name), c.clone()))
        .collect();

    // Prefetch brand-new zone runtimes outside the serve lock so a stalled
    // upstream bootstrap cannot freeze queries on zones already serving.
    let mut new_static: HashMap<String, ZoneRuntime> = HashMap::new();
    let mut new_catalog_apex: HashMap<String, (ResolvedCatalog, ZoneRuntime)> = HashMap::new();
    let live_store = {
        let st = lock_state(serve);
        st.live_store.clone()
    };
    let mut pending_static: Vec<(String, ResolvedZone)> = Vec::new();
    let mut pending_catalog: Vec<(String, ResolvedCatalog)> = Vec::new();
    {
        let existing: Vec<(String, Arc<Mutex<ZoneRuntime>>)> = {
            let st = lock_state(serve);
            st.zones
                .iter()
                .map(|(apex, arc)| (apex.clone(), Arc::clone(arc)))
                .collect()
        };
        let existing: HashMap<String, Arc<Mutex<ZoneRuntime>>> = existing.into_iter().collect();
        for (apex, z) in &desired_static {
            match existing.get(apex) {
                None => pending_static.push((apex.clone(), z.clone())),
                Some(arc) if matches!(lock_zone(arc).role, ZoneRole::Static) => {
                    collect_zone_skips(&lock_zone(arc), z, &mut report.skipped);
                }
                Some(arc) => {
                    let rt = lock_zone(arc);
                    report.skipped.push(SkippedChange {
                        class: SkipClass::ZoneDisruptive,
                        setting: "role".into(),
                        zone: Some(apex.clone()),
                        action: format!(
                            "zone {apex} is loaded as {:?}; remove the conflicting entry or restart after fixing TOML",
                            role_label(&rt.role)
                        ),
                    });
                }
            }
        }
        for (apex, cat) in &desired_catalogs {
            match existing.get(apex) {
                None => pending_catalog.push((apex.clone(), cat.clone())),
                Some(arc) if matches!(lock_zone(arc).role, ZoneRole::Catalog) => {
                    collect_zone_skips(&lock_zone(arc), &cat.zone, &mut report.skipped);
                }
                Some(arc) => {
                    let rt = lock_zone(arc);
                    report.skipped.push(SkippedChange {
                        class: SkipClass::ZoneDisruptive,
                        setting: "role".into(),
                        zone: Some(apex.clone()),
                        action: format!(
                            "catalog apex {apex} conflicts with existing {:?}; fix TOML or restart",
                            role_label(&rt.role)
                        ),
                    });
                }
            }
        }
    }
    for (apex, z) in pending_static {
        let rt = load_zone_runtime(
            &z,
            &cfg.tsig_keys,
            &cfg.sig0_keys,
            now,
            ZoneRole::Static,
            boot.memory_limit,
            live_store.clone(),
            cfg.ignore_bad_import_zonemd,
        )
        .with_context(|| format!("reload_invalid: loading new zone {apex}"))?;
        new_static.insert(apex, rt);
    }
    for (apex, cat) in pending_catalog {
        let rt = load_zone_runtime(
            &cat.zone,
            &cfg.tsig_keys,
            &cfg.sig0_keys,
            now,
            ZoneRole::Catalog,
            boot.memory_limit,
            live_store.clone(),
            cfg.ignore_bad_import_zonemd,
        )
        .with_context(|| format!("reload_invalid: loading new catalog {apex}"))?;
        new_catalog_apex.insert(apex, (cat, rt));
    }

    let mut arm_after: Vec<String> = Vec::new();

    {
        let mut st = lock_state(serve);

        // Global soft state first so new zones/catalogs resolve TSIG/templates/paths.
        let tsig_changed = !st.tsig.content_eq(&cfg.tsig_keys);
        st.tsig = cfg.tsig_keys.clone();
        st.sig0 = cfg.sig0_keys.clone();
        st.templates = cfg.templates.clone();
        st.paths = cfg.paths.clone();
        st.tsig_required = cfg.zones.iter().any(|z| z.tsig_required)
            || cfg.catalogs.iter().any(|c| c.zone.tsig_required)
            || cfg.templates.values().any(|t| t.tsig_required)
            || !cfg.tsig_keys.is_empty();
        if tsig_changed {
            report.updated.push("tsig".into());
        }

        // Remove static / catalog apexes no longer in TOML.
        let to_remove: Vec<(String, ZoneRole)> = st
            .zones
            .iter()
            .filter_map(|(apex, rt)| match &lock_zone(rt).role {
                ZoneRole::Static if !desired_static.contains_key(apex) => {
                    Some((apex.clone(), ZoneRole::Static))
                }
                ZoneRole::Catalog if !desired_catalogs.contains_key(apex) => {
                    Some((apex.clone(), ZoneRole::Catalog))
                }
                _ => None,
            })
            .collect();
        for (apex, role) in to_remove {
            if matches!(role, ZoneRole::Catalog) {
                st.catalogs.remove(&apex);
            }
            st.remove_zone(&apex);
            report.removed.push(apex);
        }

        // Soft-update existing static zones.
        for (apex, z) in &desired_static {
            if new_static.contains_key(apex) {
                continue;
            }
            let Some(arc) = st.zone_arc(apex) else {
                continue;
            };
            let mut rt = lock_zone(&arc);
            let rt = &mut *rt;
            if !matches!(rt.role, ZoneRole::Static) {
                continue;
            }
            if zone_has_disruptive(rt, z) {
                continue;
            }
            if apply_soft_zone(rt, z, &cfg.tsig_keys, &cfg.sig0_keys) {
                report.updated.push(apex.clone());
                if rt.has_upstream() && rt.refresh_tx.is_none() {
                    arm_after.push(apex.clone());
                }
            }
        }

        // Soft-update existing catalog apexes + catalog policy.
        for (apex, cat) in &desired_catalogs {
            if new_catalog_apex.contains_key(apex) {
                continue;
            }
            if let Some(arc) = st.zone_arc(apex) {
                let mut rt = lock_zone(&arc);
                let rt = &mut *rt;
                if matches!(rt.role, ZoneRole::Catalog)
                    && !zone_has_disruptive(rt, &cat.zone)
                    && apply_soft_zone(rt, &cat.zone, &cfg.tsig_keys, &cfg.sig0_keys)
                {
                    if !report.updated.iter().any(|u| u == apex) {
                        report.updated.push(apex.clone());
                    }
                    if rt.has_upstream() && rt.refresh_tx.is_none() {
                        arm_after.push(apex.clone());
                    }
                }
            }
            if let Some(cr) = st.catalogs.get_mut(apex) {
                let mut cat_updated = false;
                if cr.default_template != cat.default_template {
                    cr.default_template = cat.default_template.clone();
                    cat_updated = true;
                }
                if cr.groups != cat.groups {
                    cr.groups = cat.groups.clone();
                    cat_updated = true;
                }
                if cr.xfr_properties != cat.xfr_properties {
                    cr.xfr_properties = cat.xfr_properties;
                    cat_updated = true;
                }
                if cr.allow_xfr_override != cat.allow_xfr_override {
                    cr.allow_xfr_override = cat.allow_xfr_override;
                    cat_updated = true;
                }
                if cat_updated && !report.updated.iter().any(|u| u == apex) {
                    report.updated.push(apex.clone());
                }
            }
        }

        // Soft-update catalog members from current templates (e.g. apex_txt).
        soft_update_catalog_members(&mut st, &cfg.tsig_keys, &mut report);

        // Insert prefetched new static zones.
        for (apex, rt) in new_static {
            if st.zone_arc(&apex).is_some() {
                report.skipped.push(SkippedChange {
                    class: SkipClass::ZoneDisruptive,
                    setting: "role".into(),
                    zone: Some(apex.clone()),
                    action: format!(
                        "zone {apex} is already loaded; static insert skipped to keep the existing instance"
                    ),
                });
                continue;
            }
            let needs_arm = rt.has_upstream();
            st.insert_zone(rt)
                .with_context(|| format!("inserting zone {apex}"))?;
            report.added.push(apex.clone());
            if needs_arm {
                arm_after.push(apex);
            }
        }

        // Insert new catalog apexes in TOML order; membership is reconciled below.
        for cat_cfg in &cfg.catalogs {
            let apex = InlineZone::normalize_owner(&cat_cfg.zone.name);
            let Some((cat, rt)) = new_catalog_apex.remove(&apex) else {
                continue;
            };
            let needs_arm = rt.has_upstream();
            st.insert_zone(rt)
                .with_context(|| format!("inserting catalog {apex}"))?;
            st.catalogs.insert(
                apex.clone(),
                CatalogRuntime {
                    default_template: cat.default_template.clone(),
                    groups: cat.groups.clone(),
                    members: HashMap::new(),
                    advertised: HashMap::new(),
                    xfr_bundle: Default::default(),
                    parse_ok: false,
                    xfr_properties: cat.xfr_properties,
                    allow_xfr_override: cat.allow_xfr_override,
                },
            );
            report.added.push(apex.clone());
            if needs_arm {
                arm_after.push(apex);
            }
        }

        let before_members: Vec<String> = st
            .zones
            .iter()
            .filter_map(|(apex, rt)| match &lock_zone(rt).role {
                ZoneRole::CatalogMember { .. } => Some(apex.clone()),
                _ => None,
            })
            .collect();
        let added_members = reload_catalog_members(&mut st, now)
            .with_context(|| "reload_invalid: reconciling catalog members")?;
        for apex in &before_members {
            if st.zone_arc(apex).is_none() && !report.removed.iter().any(|r| r == apex) {
                report.removed.push(apex.clone());
            }
        }
        for m in added_members {
            if !report.added.iter().any(|a| a == &m) {
                report.added.push(m.clone());
            }
            if st
                .zone_arc(&m)
                .map(|z| {
                    let z = lock_zone(&z);
                    z.has_upstream() && z.refresh_tx.is_none()
                })
                .unwrap_or(false)
            {
                arm_after.push(m);
            }
        }
    }

    for apex in arm_after {
        arm_refresh(serve, &apex);
        // Kick an immediate refresh for new catalog / upstream zones.
        let arc = lock_state(serve).zone_arc(&apex);
        if let Some(rt) = arc {
            lock_zone(&rt).queue_refresh(RefreshRequest::default());
        }
    }

    // Soft-apply log level from file (CLI override already folded into cfg).
    if let Some(level) = LogLevel::try_parse(&cfg.log_level) {
        set_log_level(level);
    }

    emit_skipped_warnings(&report.skipped);
    emit_lifecycle(
        "daemon.reload",
        &[
            ("added", json!(report.added.len())),
            ("removed", json!(report.removed.len())),
            ("updated", json!(report.updated.len())),
            ("skipped", json!(report.skipped.len())),
            ("config", json!(boot_path_hint(boot))),
        ],
    );

    Ok(report)
}

fn boot_path_hint(_boot: &BootDaemonSnapshot) -> &'static str {
    "toml"
}

fn role_label(role: &ZoneRole) -> &'static str {
    match role {
        ZoneRole::Static => "static",
        ZoneRole::Catalog => "catalog",
        ZoneRole::CatalogMember { .. } => "catalog_member",
    }
}

fn collect_daemon_skips(
    boot: &BootDaemonSnapshot,
    cfg: &ResolvedConfig,
    skipped: &mut Vec<SkippedChange>,
) {
    let restart =
        "Restart the dwg-dnssec-signer-inline serve process with the updated config (and the same CLI overrides you still want). Soft reload cannot rebind sockets or change memory/OTLP/log format.";
    let mut push = |setting: &str, changed: bool| {
        if changed {
            skipped.push(SkippedChange {
                class: SkipClass::DaemonRestart,
                setting: setting.into(),
                zone: None,
                action: restart.into(),
            });
        }
    };
    push("listen", boot.listen != cfg.listen);
    push("listen_udp", boot.listen_udp != cfg.listen_udp);
    push("control_listen", boot.control_listen != cfg.control_listen);
    push("control_token", boot.control_token != cfg.control_token);
    push("metrics_listen", boot.metrics_listen != cfg.metrics_listen);
    push("memory_limit", boot.memory_limit != cfg.memory_limit);
    push(
        "single_outgoing_xfr",
        boot.single_outgoing_xfr != cfg.single_outgoing_xfr,
    );
    push("log_format", boot.log_format != cfg.log_format);
    push("otlp_endpoint", boot.otlp_endpoint != cfg.otlp_endpoint);
    push(
        "otlp_service_name",
        boot.otlp_service_name != cfg.otlp_service_name,
    );
}

fn collect_zone_skips(rt: &ZoneRuntime, z: &ResolvedZone, skipped: &mut Vec<SkippedChange>) {
    let apex = InlineZone::normalize_owner(&z.name);
    let disrupt = "Soft reload will not rebuild this zone in-process. Set rebootstrap=true (or clear the zone data_dir) if a denial/store rebuild is required, then restart the serve process.";
    let mut push = |setting: &str, changed: bool| {
        if changed {
            skipped.push(SkippedChange {
                class: SkipClass::ZoneDisruptive,
                setting: setting.into(),
                zone: Some(apex.clone()),
                action: disrupt.into(),
            });
        }
    };
    push("data_dir", rt.data_dir != z.data_dir);
    push("key_dir", rt.key_dir != z.key_dir);
    push("denial", rt.zone.cfg.denial != z.denial);
    push(
        "nsec3",
        denial_nsec3_differs(&rt.zone.cfg.denial, rt.zone.cfg.nsec3.as_ref(), z),
    );
    push("publish_mode", rt.publish.mode != z.publish_mode);
    if z.rebootstrap {
        if let Ok(empty) = rt.zone.store.backend_is_empty() {
            push("rebootstrap", !empty);
        }
    }
}

fn zone_has_disruptive(rt: &ZoneRuntime, z: &ResolvedZone) -> bool {
    if rt.data_dir != z.data_dir {
        return true;
    }
    if rt.key_dir != z.key_dir {
        return true;
    }
    if rt.zone.cfg.denial != z.denial {
        return true;
    }
    if denial_nsec3_differs(&rt.zone.cfg.denial, rt.zone.cfg.nsec3.as_ref(), z) {
        return true;
    }
    if rt.publish.mode != z.publish_mode {
        return true;
    }
    if z.rebootstrap {
        if let Ok(false) = rt.zone.store.backend_is_empty() {
            return true;
        }
    }
    false
}

fn denial_nsec3_differs(
    live_mode: &DenialMode,
    live_nsec3: Option<&crate::denial::nsec3::Nsec3Params>,
    z: &ResolvedZone,
) -> bool {
    if !live_mode.is_nsec3() || !z.denial.is_nsec3() {
        return false;
    }
    let Some(p) = live_nsec3 else {
        return true;
    };
    let want_opt_out = z.denial.opt_out();
    let live_opt_out = p.flags & 1 != 0;
    if live_opt_out != want_opt_out || p.iterations != z.nsec3_iterations {
        return true;
    }
    let want_salt = if z.nsec3_salt.is_empty() || z.nsec3_salt == "-" {
        Vec::new()
    } else {
        hex::decode(&z.nsec3_salt).unwrap_or_else(|_| vec![0xff])
    };
    p.salt != want_salt
}

/// Apply soft fields; returns true if anything changed.
fn apply_soft_zone(
    rt: &mut ZoneRuntime,
    z: &ResolvedZone,
    keys: &TsigKeyStore,
    sig0_keys: &crate::inline::sig0::Sig0KeyStore,
) -> bool {
    let mut changed = false;

    let upstreams = resolve_upstreams(z, keys, sig0_keys);
    let notify_peers = resolve_notify_peers(z, keys);
    let egress_tsig = resolve_egress_tsig(z, keys, &upstreams);

    if rt.refresh_secs != z.refresh_secs {
        rt.refresh_secs = z.refresh_secs;
        changed = true;
    }
    if !upstreams_eq(&rt.upstreams, &upstreams) {
        rt.upstreams = upstreams;
        changed = true;
    }
    if !notify_eq(&rt.notify_peers, &notify_peers) {
        rt.notify_peers = notify_peers;
        changed = true;
    }
    if rt.notify_opts != z.notify_opts {
        rt.notify_opts = z.notify_opts.clone();
        changed = true;
    }
    if rt.ddns_peers != z.ddns {
        rt.ddns_peers = z.ddns.clone();
        changed = true;
    }
    if !tsig_opt_eq(&rt.egress_tsig, &egress_tsig) {
        rt.egress_tsig = egress_tsig;
        changed = true;
    }
    if rt.allow_transfer != z.allow_transfer {
        rt.allow_transfer = z.allow_transfer.clone();
        changed = true;
    }
    if rt.transfer_auth != z.transfer_auth {
        rt.transfer_auth = z.transfer_auth;
        changed = true;
    }
    if rt.allow_query != z.allow_query {
        rt.allow_query = z.allow_query.clone();
        changed = true;
    }
    if rt.allow_update != z.allow_update {
        rt.allow_update = z.allow_update.clone();
        changed = true;
    }
    if rt.allow_notify != z.allow_notify {
        rt.allow_notify = z.allow_notify.clone();
        changed = true;
    }
    if rt.allow_update_sig0 != z.allow_update_sig0 {
        rt.allow_update_sig0 = z.allow_update_sig0.clone();
        changed = true;
    }
    if rt.transfer_sig0_keys != z.transfer_sig0_keys {
        rt.transfer_sig0_keys = z.transfer_sig0_keys.clone();
        changed = true;
    }
    if rt.allow_gss_principals != z.allow_gss_principals {
        rt.allow_gss_principals = z.allow_gss_principals.clone();
        changed = true;
    }

    // Hooks / review / parent_ds / dnskey_evidence / configured strategy apply
    // without disruptive restart. Operator strategy overrides in key_dir are
    // preserved across reload.
    rt.hooks = z.hooks.clone();
    rt.review = z.review.clone();
    rt.parent_ds = z.parent_ds.clone();
    rt.dnskey_evidence = z.dnskey_evidence.clone();
    rt.dsync = z.dsync.clone();
    rt.configured_strategy = z.rollover_strategy.clone();
    {
        use crate::crypto::peer_dnskey::{
            load_peer_dnskeys_sidecar, merge_peer_dnskeys, validate_peers_against_local,
        };
        let api_peers = load_peer_dnskeys_sidecar(&z.key_dir).unwrap_or_default();
        let peers = merge_peer_dnskeys(&z.multi_signer.toml_peers, &api_peers);
        let now = {
            use std::time::{SystemTime, UNIX_EPOCH};
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        };
        let mut need_reload = false;
        if peers != rt.zone.peer_dnskeys
            && validate_peers_against_local(&rt.zone.keys, &peers, now, &rt.zone.cfg.sign_alg)
                .is_ok()
        {
            rt.zone.peer_dnskeys = peers;
            need_reload = true;
        }
        let api_ns = crate::inline::peer_ns::load_peer_ns_sidecar(&z.key_dir).unwrap_or_default();
        let ns = crate::inline::peer_ns::merge_peer_ns(&z.multi_signer.toml_ns, &api_ns);
        if ns != rt.zone.peer_ns || z.multi_signer.ns_merge != rt.zone.ns_merge {
            rt.zone.peer_ns = ns;
            rt.zone.ns_merge = z.multi_signer.ns_merge;
            need_reload = true;
        }
        if need_reload {
            let _ = rt.reload_keys_for_roll(now);
            changed = true;
        }
        rt.multi_signer = z.multi_signer.clone();
        rt.offline_ksk = z.offline_ksk.clone();
    }

    let resign = ResignPolicy {
        enabled: z.resign_enabled,
        interval_secs: z.resign_interval_secs.max(1),
        window_secs: z.resign_window_secs,
        inception_offset_secs: z.inception_offset_secs,
        expiration_offset_secs: z.expiration_offset_secs,
        examine_budget: z.resign_examine_budget,
        resign_limit: z.resign_limit,
    };
    if rt.resign != resign {
        rt.resign = resign;
        changed = true;
    }
    if rt.zone.mtl_batch != z.mtl_batch {
        rt.zone.mtl_batch = z.mtl_batch;
        changed = true;
    }
    if rt.zone.cfg.jitter != z.jitter
        || rt.zone.cfg.dnskey_ttl != z.dnskey_ttl
        || rt.zone.cfg.cds_ttl != z.cds_ttl
        || rt.zone.cfg.cds_digests != z.cds_digests
    {
        rt.zone.cfg.jitter = z.jitter;
        rt.zone.cfg.dnskey_ttl = z.dnskey_ttl;
        rt.zone.cfg.cds_ttl = z.cds_ttl;
        rt.zone.cfg.cds_digests = z.cds_digests.clone();
        changed = true;
    }
    if rt.zone.signals.ttl != z.signals.ttl {
        rt.zone.signals.ttl = z.signals.ttl;
        changed = true;
    }

    // Soft publish interval only when mode already matches (mode change is disruptive).
    if rt.serial_policy != z.serial_policy {
        rt.serial_policy = z.serial_policy;
        changed = true;
    }

    if rt.publish.mode == z.publish_mode
        && z.publish_mode == PublishMode::Periodic
        && rt.publish.interval_secs != z.publish_interval_secs
    {
        rt.publish = PublishPolicy::periodic(z.publish_interval_secs);
        changed = true;
    }

    if rt.zonemd != z.zonemd {
        rt.zonemd = z.zonemd;
        if let Some(st) = rt.merkle3.as_mut() {
            st.valid = false;
        }
        changed = true;
    }
    if rt.zonemd_scheme != z.zonemd_scheme {
        rt.zonemd_scheme = z.zonemd_scheme;
        if let Some(st) = rt.merkle3.as_mut() {
            st.valid = false;
        }
        changed = true;
    }
    if rt.zonemd_ttl != z.zonemd_ttl {
        rt.zonemd_ttl = z.zonemd_ttl;
        changed = true;
    }
    if !apex_txt_rules_eq(&rt.apex_txt, &z.apex_txt) {
        let old_rules = rt.apex_txt.clone();
        rt.apex_txt = z.apex_txt.clone();
        changed = true;
        if let Err(e) = reapply_apex_txt_after_reload(rt, &old_rules) {
            let mut ev = WideEvent::new("daemon.reload");
            ev.set_str("zone", rt.apex());
            ev.warn(format!("apex_txt reapply failed: {e:#}"));
        }
    }
    if rt.provide_zoneversion != z.provide_zoneversion {
        rt.provide_zoneversion = z.provide_zoneversion;
        changed = true;
    }
    let old_bv_rr = rt.backend_version_rr_enabled();
    if rt.provide_backend_version != z.provide_backend_version
        || rt.backend_version_rr != z.backend_version_rr
    {
        rt.provide_backend_version = z.provide_backend_version;
        rt.backend_version_rr = z.backend_version_rr;
        changed = true;
        if old_bv_rr != rt.backend_version_rr_enabled() {
            if let Err(e) = reapply_backend_version_after_reload(rt, old_bv_rr) {
                let mut ev = WideEvent::new("daemon.reload");
                ev.set_str("zone", rt.apex());
                ev.warn(format!("backend_version reapply failed: {e:#}"));
            }
        }
    }

    if rt.journal.capacity() != z.journal.max(1) {
        rt.journal.set_capacity(z.journal);
        changed = true;
    }

    changed
}

/// Re-render signer-owned apex TXT after soft reload; bump SOA when RDATA changes.
fn reapply_apex_txt_after_reload(
    rt: &mut ZoneRuntime,
    old_rules: &[crate::apex_txt::ApexTxtRule],
) -> Result<()> {
    if rt.zone.store.backend_is_empty()? {
        return Ok(());
    }
    let from = rt.zone.soa_serial();
    let serial = rt.zone.unsigned_soa_serial();
    let mut diff = SignedDiff {
        from_serial: from,
        to_serial: from,
        changes: Vec::new(),
    };
    rt.zone.begin_write()?;
    let changed = match crate::inline::apex_txt::sync_apex_txt_replacing(
        &mut rt.zone,
        &mut diff,
        old_rules,
        &rt.apex_txt,
        serial,
        "reload",
    ) {
        Ok(c) => c,
        Err(e) => {
            rt.zone.abort_write();
            return Err(e);
        }
    };
    if !changed {
        rt.zone.abort_write();
        return Ok(());
    }
    let to = crate::serial::next_serial_now(rt.serial_policy, from);
    match crate::inline::apply::bump_soa_serial(&mut rt.zone, &mut diff, to).and_then(|_| {
        crate::inline::sign_queue::flush_signatures(&mut rt.zone, &mut diff)?;
        rt.zone.set_soa_serial(to)?;
        Ok(())
    }) {
        Ok(()) => rt.zone.commit_write()?,
        Err(e) => {
            rt.zone.abort_write();
            return Err(e);
        }
    }
    diff.from_serial = from;
    diff.to_serial = to;
    rt.after_mutation(MutationKind::Diff(diff))?;
    Ok(())
}

fn apex_txt_rules_eq(
    a: &[crate::apex_txt::ApexTxtRule],
    b: &[crate::apex_txt::ApexTxtRule],
) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(x, y)| {
            x.match_re.as_str() == y.match_re.as_str() && x.template == y.template && x.ttl == y.ttl
        })
}

fn reapply_backend_version_after_reload(rt: &mut ZoneRuntime, was_enabled: bool) -> Result<()> {
    if rt.zone.store.backend_is_empty()? {
        return Ok(());
    }
    let from = rt.zone.soa_serial();
    let serial = rt.zone.unsigned_soa_serial();
    let mut diff = SignedDiff {
        from_serial: from,
        to_serial: from,
        changes: Vec::new(),
    };
    rt.zone.begin_write()?;
    let enabled = rt.backend_version_rr_enabled();
    let changed = match crate::inline::backend_version::sync_backend_version_replacing(
        &mut rt.zone,
        &mut diff,
        was_enabled,
        enabled,
        serial,
        "reload",
    ) {
        Ok(c) => c,
        Err(e) => {
            rt.zone.abort_write();
            return Err(e);
        }
    };
    if !changed {
        rt.zone.abort_write();
        return Ok(());
    }
    let to = crate::serial::next_serial_now(rt.serial_policy, from);
    match crate::inline::apply::bump_soa_serial(&mut rt.zone, &mut diff, to).and_then(|_| {
        crate::inline::sign_queue::flush_signatures(&mut rt.zone, &mut diff)?;
        rt.zone.set_soa_serial(to)?;
        Ok(())
    }) {
        Ok(()) => rt.zone.commit_write()?,
        Err(e) => {
            rt.zone.abort_write();
            return Err(e);
        }
    }
    diff.from_serial = from;
    diff.to_serial = to;
    rt.after_mutation(MutationKind::Diff(diff))?;
    Ok(())
}

fn soft_update_catalog_members(
    st: &mut ServeState,
    keys: &TsigKeyStore,
    report: &mut ReloadReport,
) {
    let members: Vec<(String, String, String)> = st
        .zones
        .iter()
        .filter_map(|(apex, rt)| match &lock_zone(rt).role {
            ZoneRole::CatalogMember { catalog } => {
                let tpl = st
                    .catalogs
                    .get(catalog)
                    .and_then(|c| c.members.get(apex))
                    .map(|m| m.template.clone())?;
                Some((apex.clone(), catalog.clone(), tpl))
            }
            _ => None,
        })
        .collect();
    for (apex, _catalog, tpl_name) in members {
        let Some(tpl) = st.templates.get(&tpl_name).cloned() else {
            continue;
        };
        let Ok(rz) = crate::inline::catalog::member_to_resolved_zone(
            &apex,
            &tpl,
            st.paths.data_root.as_ref(),
            st.paths.keys_root.as_ref(),
            st.paths.zones_root.as_ref(),
        ) else {
            continue;
        };
        let Some(arc) = st.zone_arc(&apex) else {
            continue;
        };
        let mut rt = lock_zone(&arc);
        let rt = &mut *rt;
        if zone_has_disruptive(rt, &rz) {
            continue;
        }
        if apply_soft_zone(rt, &rz, keys, &st.sig0) && !report.updated.iter().any(|u| u == &apex) {
            report.updated.push(apex);
        }
    }
}

fn resolve_upstreams(
    z: &ResolvedZone,
    keys: &TsigKeyStore,
    sig0_keys: &crate::inline::sig0::Sig0KeyStore,
) -> Vec<RuntimeUpstream> {
    let default_listen_tsig = z
        .listen_tsig_names
        .first()
        .and_then(|n| keys.get(n).cloned());
    z.upstreams
        .iter()
        .map(|u| {
            let tsig = match &u.tsig {
                Some(n) => keys.get(n).cloned(),
                None => default_listen_tsig.clone(),
            };
            let sig0 = u.sig0.as_ref().and_then(|n| sig0_keys.get(n).cloned());
            RuntimeUpstream {
                addr: u.addr.clone(),
                tsig,
                sig0,
                gss: u.gss,
                tls: u.tls,
                tls_server_name: u.tls_server_name.clone(),
                tls_ca: u.tls_ca.clone(),
                tls_insecure: u.tls_insecure,
                tls_client_cert: u.tls_client_cert.clone(),
                tls_client_key: u.tls_client_key.clone(),
            }
        })
        .collect()
}

fn resolve_notify_peers(z: &ResolvedZone, keys: &TsigKeyStore) -> Vec<RuntimeNotifyPeer> {
    z.notify_peers
        .iter()
        .map(|p| RuntimeNotifyPeer {
            addr: p.addr.clone(),
            tsig: p.tsig.as_ref().and_then(|n| keys.get(n).cloned()),
        })
        .collect()
}

fn resolve_egress_tsig(
    z: &ResolvedZone,
    keys: &TsigKeyStore,
    upstreams: &[RuntimeUpstream],
) -> Option<TsigKey> {
    z.ddns_tsig
        .as_ref()
        .and_then(|n| keys.get(n).cloned())
        .or_else(|| upstreams.iter().find_map(|u| u.tsig.clone()))
}

fn upstreams_eq(a: &[RuntimeUpstream], b: &[RuntimeUpstream]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).all(|(x, y)| {
        x.addr == y.addr
            && tsig_opt_eq(&x.tsig, &y.tsig)
            && x.tls == y.tls
            && x.tls_server_name == y.tls_server_name
            && x.tls_ca == y.tls_ca
            && x.tls_insecure == y.tls_insecure
            && x.tls_client_cert == y.tls_client_cert
            && x.tls_client_key == y.tls_client_key
    })
}

fn notify_eq(a: &[RuntimeNotifyPeer], b: &[RuntimeNotifyPeer]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b)
        .all(|(x, y)| x.addr == y.addr && tsig_opt_eq(&x.tsig, &y.tsig))
}

fn tsig_opt_eq(a: &Option<TsigKey>, b: &Option<TsigKey>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            x.name == y.name && x.algorithm == y.algorithm && x.secret == y.secret
        }
        _ => false,
    }
}

fn emit_skipped_warnings(skipped: &[SkippedChange]) {
    for s in skipped {
        let mut ev = WideEvent::new("daemon.reload_skipped");
        ev.set_str("class", s.class.as_str());
        ev.set_str("setting", &s.setting);
        if let Some(z) = &s.zone {
            ev.set_str("zone", z);
        }
        ev.set_str("action", &s.action);
        ev.warn(format!(
            "config reload skipped {}{}: {}",
            s.setting,
            s.zone
                .as_ref()
                .map(|z| format!(" for {z}"))
                .unwrap_or_default(),
            s.action
        ));
        ev.finish();
    }
}

/// Start a Unix SIGHUP watcher that reloads config into `serve`.
pub fn spawn_sighup_watcher(ctx: Arc<ReloadContext>, serve: Arc<Mutex<ServeState>>) {
    #[cfg(unix)]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::Duration;

        static HUP: AtomicBool = AtomicBool::new(false);

        // SAFETY: handler only stores an AtomicBool (async-signal-safe).
        unsafe extern "C" fn on_hup(_: libc::c_int) {
            HUP.store(true, Ordering::SeqCst);
        }
        unsafe {
            libc::signal(libc::SIGHUP, on_hup as *const () as libc::sighandler_t);
        }

        thread::Builder::new()
            .name("sighup-reload".into())
            .spawn(move || loop {
                thread::sleep(Duration::from_millis(250));
                if !HUP.swap(false, Ordering::SeqCst) {
                    continue;
                }
                emit_lifecycle("daemon.sighup", &[]);
                match reload_from_context(&ctx, &serve) {
                    Ok(r) => {
                        emit_lifecycle(
                            "daemon.reload",
                            &[
                                ("source", json!("sighup")),
                                ("added", json!(r.added.len())),
                                ("removed", json!(r.removed.len())),
                                ("updated", json!(r.updated.len())),
                                ("skipped", json!(r.skipped.len())),
                            ],
                        );
                    }
                    Err(e) => {
                        let mut ev = WideEvent::new("daemon.reload");
                        ev.error(format!("{e:#}"));
                        ev.finish();
                    }
                }
            })
            .expect("spawn sighup-reload");
    }
    #[cfg(not(unix))]
    {
        let _ = (ctx, serve);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::config::{ResolvedPaths, TransferAcl};
    use crate::inline::observe::{init_observe, LogFormat, ObserveConfig};
    use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
    use tempfile::TempDir;

    fn init_log() {
        let _ = init_observe(ObserveConfig {
            level: LogLevel::Warn,
            format: LogFormat::Json,
            service: "test".into(),
            version: "0".into(),
            otlp_endpoint: None,
            otlp_service_name: None,
        });
    }

    fn empty_boot(listen: &str) -> BootDaemonSnapshot {
        BootDaemonSnapshot {
            listen: listen.into(),
            listen_udp: true,
            control_listen: String::new(),
            control_token: String::new(),
            metrics_listen: "127.0.0.1:9100".into(),
            memory_limit: None,
            single_outgoing_xfr: false,
            log_format: "json".into(),
            otlp_endpoint: None,
            otlp_service_name: None,
        }
    }

    #[test]
    fn daemon_listen_change_is_skipped() {
        init_log();
        let boot = empty_boot("127.0.0.1:5353");
        let mut skipped = Vec::new();
        let cfg = ResolvedConfig {
            listen: "127.0.0.1:5354".into(),
            listen_udp: true,
            log_level: "info".into(),
            log_format: "json".into(),
            metrics_listen: "127.0.0.1:9100".into(),
            control_listen: String::new(),
            control_token: String::new(),
            control_token_path: None,
            control_token_auto_minted: false,
            control_token_auto: None,
            proxy_auth: Default::default(),
            authz: Default::default(),
            authz_groups: Vec::new(),
            control_store_dir: None,
            resign_interval_secs: 30,
            memory_limit: None,
            max_connections: 256,
            transfer_sample_cap: 3600,
            tcp_idle_secs: 60,
            tcp_keepalive_secs: 60,
            xfr_keepalive: true,
            xfr_pad_block: 468,
            gss_keytab: None,
            gss_principal: None,
            gss_service: None,
            single_outgoing_xfr: false,
            review_listen: String::new(),
            review_allow_transfer: crate::inline::acl::PeerAcl::loopback(),
            review_tls: false,
            review_tls_names: Vec::new(),
            tls: None,
            quic: None,
            otlp_endpoint: None,
            otlp_service_name: None,
            hostname_target_dnssec: crate::inline::dns_target::HostnameTargetDnssec::Off,
            ignore_bad_import_zonemd: false,
            hooks: None,
            review: None,
            tsig_keys: TsigKeyStore::new(),
            sig0_keys: crate::inline::sig0::Sig0KeyStore::new(),
            paths: ResolvedPaths::default(),
            templates: HashMap::new(),
            catalogs: Vec::new(),
            zones: Vec::new(),
        };
        collect_daemon_skips(&boot, &cfg, &mut skipped);
        assert!(skipped.iter().any(|s| s.setting == "listen"));
        assert!(skipped.iter().all(|s| s.class == SkipClass::DaemonRestart));
    }

    #[test]
    fn single_outgoing_xfr_change_is_skipped() {
        init_log();
        let boot = empty_boot("127.0.0.1:5353");
        let mut skipped = Vec::new();
        let cfg = ResolvedConfig {
            listen: "127.0.0.1:5353".into(),
            listen_udp: true,
            log_level: "info".into(),
            log_format: "json".into(),
            metrics_listen: "127.0.0.1:9100".into(),
            control_listen: String::new(),
            control_token: String::new(),
            control_token_path: None,
            control_token_auto_minted: false,
            control_token_auto: None,
            proxy_auth: Default::default(),
            authz: Default::default(),
            authz_groups: Vec::new(),
            control_store_dir: None,
            resign_interval_secs: 30,
            memory_limit: None,
            max_connections: 256,
            transfer_sample_cap: 3600,
            tcp_idle_secs: 60,
            tcp_keepalive_secs: 60,
            xfr_keepalive: true,
            xfr_pad_block: 468,
            gss_keytab: None,
            gss_principal: None,
            gss_service: None,
            single_outgoing_xfr: true,
            review_listen: String::new(),
            review_allow_transfer: crate::inline::acl::PeerAcl::loopback(),
            review_tls: false,
            review_tls_names: Vec::new(),
            tls: None,
            quic: None,
            otlp_endpoint: None,
            otlp_service_name: None,
            hostname_target_dnssec: crate::inline::dns_target::HostnameTargetDnssec::Off,
            ignore_bad_import_zonemd: false,
            hooks: None,
            review: None,
            tsig_keys: TsigKeyStore::new(),
            sig0_keys: crate::inline::sig0::Sig0KeyStore::new(),
            paths: ResolvedPaths::default(),
            templates: HashMap::new(),
            catalogs: Vec::new(),
            zones: Vec::new(),
        };
        collect_daemon_skips(&boot, &cfg, &mut skipped);
        assert!(skipped.iter().any(|s| s.setting == "single_outgoing_xfr"));
        assert!(skipped.iter().all(|s| s.class == SkipClass::DaemonRestart));
    }

    #[test]
    fn denial_change_is_zone_disruptive() {
        init_log();
        use crate::crypto::algorithm::Algorithm;
        use crate::crypto::keyfile::load_keys_from_dir;
        use crate::crypto::keygen::generate_key;

        let dir = TempDir::new().unwrap();
        let keys_dir = dir.path().join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys_dir).unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let keys = load_keys_from_dir(&keys_dir, "example.com.").unwrap();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: now as u32,
            expiration: (now + 3600) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let zone = InlineZone::new(cfg, keys, now).unwrap();
        let rt = ZoneRuntime {
            zone,
            key_dir: keys_dir.clone(),
            data_dir: None,
            hooks: None,
            review: None,
            parent_ds: None,
            dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
                require_dnskey_evidence: false,
                ..Default::default()
            },
            dsync: None,
            configured_strategy: crate::crypto::rollover::RolloverStrategy::default(),
            journal: crate::inline::DiffJournal::new(64),
            upstreams: Vec::new(),
            refresh_secs: 0,
            notify_peers: Vec::new(),
            notify_opts: crate::inline::notify::NotifySendOpts::default(),
            ddns_peers: Vec::new(),
            egress_tsig: None,
            allow_transfer: TransferAcl::Unrestricted,
            allow_query: None,
            transfer_auth: crate::inline::acl::TransferAuth::Open,
            allow_update: crate::inline::acl::PeerAcl::loopback(),
            allow_notify: crate::inline::acl::PeerAcl::Any,
            allow_update_sig0: Vec::new(),
            transfer_sig0_keys: Vec::new(),
            allow_gss_principals: Vec::new(),
            refresh_tx: None,
            role: ZoneRole::Static,
            resign: ResignPolicy::default(),
            resign_cursor: None,
            keyset_cursor: None,
            resign_last_tick: None,
            signals_last_tick: None,
            publish: PublishPolicy::stream(),
            serial_policy: crate::serial::SerialPolicy::Increment,
            published: None,
            pending: crate::inline::publish::PendingPublish::default(),
            zonemd: None,
            zonemd_scheme: crate::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            merkle3: None,
            stream_zonemd_good: None,
            apex_txt: Vec::new(),
            provide_zoneversion: true,
            provide_backend_version: false,
            backend_version_rr: true,
            blocked: false,
            frozen: false,
            pending_review: None,
            review_bypass_once: false,
            pending_candidate: None,
            working_gen: 0,
            refreshing: false,
            live_store: None,
            multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
            dnssec_mode: crate::inline::dnssec_mode::DnssecMode::StripResign,
            out_xfr_busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let mut z = ResolvedZone {
            name: "example.com.".into(),
            data_dir: None,
            key_dir: keys_dir,
            key_backend: "files".into(),
            keys_db: None,
            keys_kek_file: None,
            keys_kek_tpm: None,
            keys_kek_tpm_server: None,
            bootstrap: None,
            rebootstrap: false,
            denial: DenialMode::Nsec3OptOut,
            nsec3_iterations: 0,
            nsec3_salt: String::new(),
            nsec_ttl: 3600,
            journal: 64,
            inception_offset_secs: 0,
            expiration_offset_secs: 3600,
            resign_window_secs: 86400,
            resign_interval_secs: 30,
            resign_examine_budget: 100,
            resign_limit: 10,
            resign_enabled: true,
            mtl_batch: 512,
            publish_mode: PublishMode::Stream,
            publish_interval_secs: 0,
            serial_policy: crate::serial::SerialPolicy::Increment,
            zonemd: None,
            zonemd_scheme: crate::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            listen_tsig_names: Vec::new(),
            tsig_required: false,
            transfer_auth: crate::inline::acl::TransferAuth::Open,
            transfer_tls_names: Vec::new(),
            upstreams: Vec::new(),
            refresh_secs: 0,
            ingress_dnssec: crate::inline::dnssec_mode::DnssecMode::StripResign,
            notify_peers: Vec::new(),
            notify_opts: crate::inline::notify::NotifySendOpts::default(),
            ddns: Vec::new(),
            ddns_tsig: None,
            allow_transfer: TransferAcl::Unrestricted,
            allow_query: None,
            allow_update: crate::inline::acl::PeerAcl::loopback(),
            allow_notify: crate::inline::acl::PeerAcl::Any,
            allow_update_sig0: Vec::new(),
            transfer_sig0_keys: Vec::new(),
            allow_gss_principals: Vec::new(),
            props_fingerprint: 0,
            from_catalog: false,
            hooks: None,
            review: None,
            parent_ds: None,
            dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
                require_dnskey_evidence: false,
                ..Default::default()
            },
            dsync: None,
            apex_txt: Vec::new(),
            provide_zoneversion: true,
            provide_backend_version: false,
            backend_version_rr: true,
            rollover_strategy: crate::crypto::rollover::RolloverStrategy::default(),
            multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
            signals: crate::inline::signals::SignalsConfig::default(),
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut skipped = Vec::new();
        collect_zone_skips(&rt, &z, &mut skipped);
        assert!(skipped.iter().any(|s| s.setting == "denial"));
        assert!(zone_has_disruptive(&rt, &z));

        z.denial = DenialMode::Nsec;
        assert!(!zone_has_disruptive(&rt, &z));
    }

    #[test]
    fn parse_failure_keeps_state() {
        init_log();
        let dir = TempDir::new().unwrap();
        let bad = dir.path().join("bad.toml");
        std::fs::write(&bad, "not = valid toml [[[").unwrap();
        let serve = Arc::new(Mutex::new(ServeState::empty(TsigKeyStore::new())));
        let empty_raw = crate::inline::config::FileConfig {
            version: 1,
            daemon: Default::default(),
            paths: Default::default(),
            tsig: Default::default(),
            sig0: Default::default(),
            templates: vec![],
            catalogs: vec![],
            zones: vec![],
            authz: Default::default(),
            hooks: None,
            review: None,
            hsm: Default::default(),
        };
        let ctx = ReloadContext::new(
            bad,
            CliOverrides::default(),
            empty_boot("127.0.0.1:5353"),
            empty_raw,
        );
        let err = reload_from_context(&ctx, &serve).unwrap_err();
        assert!(
            format!("{err:#}").contains("reload_invalid")
                || err.root_cause().to_string().contains("parsing")
                || format!("{err:#}").contains("parsing")
                || format!("{err:#}").contains("TOML")
                || format!("{err:#}").contains("toml")
                || format!("{err:#}").contains("invalid")
        );
        assert!(serve.lock().unwrap().zones.is_empty());
    }

    #[test]
    fn soft_reload_reapplies_apex_txt() {
        init_log();
        use crate::crypto::algorithm::Algorithm;
        use crate::crypto::keyfile::load_keys_from_dir;
        use crate::crypto::keygen::generate_key;
        use crate::inline::bootstrap::bootstrap_from_zonefile;
        use crate::rr::types;

        let dir = TempDir::new().unwrap();
        let keys_dir = dir.path().join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        generate_key("example.com.", Algorithm::Ed25519, true, 0, &keys_dir).unwrap();
        let zonefile = dir.path().join("example.com.zone");
        std::fs::write(
            &zonefile,
            "example.com. 3600 IN SOA ns.example.com. a.example.com. 1 7200 3600 1209600 3600\n\
             example.com. 3600 IN NS ns.example.com.\n\
             ns.example.com. 3600 IN A 192.0.2.1\n",
        )
        .unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let keys = load_keys_from_dir(&keys_dir, "example.com.").unwrap();
        let cfg = InlineConfig {
            apex: "example.com.".into(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 14 * 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let mut zone = InlineZone::new(cfg, keys, now).unwrap();
        bootstrap_from_zonefile(&mut zone, &zonefile, now, 3600).unwrap();
        let serial_before = zone.soa_serial();

        let mut rt = ZoneRuntime {
            zone,
            key_dir: keys_dir.clone(),
            data_dir: None,
            hooks: None,
            review: None,
            parent_ds: None,
            dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
                require_dnskey_evidence: false,
                ..Default::default()
            },
            dsync: None,
            configured_strategy: crate::crypto::rollover::RolloverStrategy::default(),
            journal: crate::inline::DiffJournal::new(64),
            upstreams: Vec::new(),
            refresh_secs: 0,
            notify_peers: Vec::new(),
            notify_opts: crate::inline::notify::NotifySendOpts::default(),
            ddns_peers: Vec::new(),
            egress_tsig: None,
            allow_transfer: TransferAcl::Unrestricted,
            allow_query: None,
            transfer_auth: crate::inline::acl::TransferAuth::Open,
            allow_update: crate::inline::acl::PeerAcl::loopback(),
            allow_notify: crate::inline::acl::PeerAcl::Any,
            allow_update_sig0: Vec::new(),
            transfer_sig0_keys: Vec::new(),
            allow_gss_principals: Vec::new(),
            refresh_tx: None,
            role: ZoneRole::Static,
            resign: ResignPolicy::default(),
            resign_cursor: None,
            keyset_cursor: None,
            resign_last_tick: None,
            signals_last_tick: None,
            publish: PublishPolicy::stream(),
            serial_policy: crate::serial::SerialPolicy::Increment,
            published: None,
            pending: crate::inline::publish::PendingPublish::default(),
            zonemd: None,
            zonemd_scheme: crate::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            merkle3: None,
            stream_zonemd_good: None,
            apex_txt: Vec::new(),
            provide_zoneversion: true,
            provide_backend_version: false,
            backend_version_rr: true,
            blocked: false,
            frozen: false,
            pending_review: None,
            review_bypass_once: false,
            pending_candidate: None,
            working_gen: 0,
            refreshing: false,
            live_store: None,
            multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
            dnssec_mode: crate::inline::dnssec_mode::DnssecMode::StripResign,
            out_xfr_busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let mut z = ResolvedZone {
            name: "example.com.".into(),
            data_dir: None,
            key_dir: keys_dir,
            key_backend: "files".into(),
            keys_db: None,
            keys_kek_file: None,
            keys_kek_tpm: None,
            keys_kek_tpm_server: None,
            bootstrap: None,
            rebootstrap: false,
            denial: DenialMode::Nsec,
            nsec3_iterations: 0,
            nsec3_salt: String::new(),
            nsec_ttl: 3600,
            journal: 64,
            inception_offset_secs: -3600,
            expiration_offset_secs: 14 * 86400,
            resign_window_secs: 7 * 86400,
            resign_interval_secs: 60,
            resign_examine_budget: 100,
            resign_limit: 10,
            resign_enabled: true,
            mtl_batch: 512,
            publish_mode: PublishMode::Stream,
            publish_interval_secs: 0,
            serial_policy: crate::serial::SerialPolicy::Increment,
            zonemd: None,
            zonemd_scheme: crate::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            listen_tsig_names: Vec::new(),
            tsig_required: false,
            transfer_auth: crate::inline::acl::TransferAuth::Open,
            transfer_tls_names: Vec::new(),
            upstreams: Vec::new(),
            refresh_secs: 0,
            ingress_dnssec: crate::inline::dnssec_mode::DnssecMode::StripResign,
            notify_peers: Vec::new(),
            notify_opts: crate::inline::notify::NotifySendOpts::default(),
            ddns: Vec::new(),
            ddns_tsig: None,
            allow_transfer: TransferAcl::Unrestricted,
            allow_query: None,
            allow_update: crate::inline::acl::PeerAcl::loopback(),
            allow_notify: crate::inline::acl::PeerAcl::Any,
            allow_update_sig0: Vec::new(),
            transfer_sig0_keys: Vec::new(),
            allow_gss_principals: Vec::new(),
            props_fingerprint: 0,
            from_catalog: false,
            hooks: None,
            review: None,
            parent_ds: None,
            dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
                require_dnskey_evidence: false,
                ..Default::default()
            },
            dsync: None,
            apex_txt: vec![crate::apex_txt::ApexTxtRule::new(
                "^#Unsigned_Serial:",
                "#Unsigned_Serial: {serial}",
                None,
            )
            .unwrap()],
            provide_zoneversion: true,
            provide_backend_version: false,
            backend_version_rr: true,
            rollover_strategy: crate::crypto::rollover::RolloverStrategy::default(),
            multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
            signals: crate::inline::signals::SignalsConfig::default(),
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };

        assert!(apply_soft_zone(
            &mut rt,
            &z,
            &TsigKeyStore::new(),
            &crate::inline::sig0::Sig0KeyStore::new()
        ));
        let apex = rt
            .zone
            .store
            .get_data(&rt.zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        let texts: Vec<_> = apex
            .rrset(types::T_TXT)
            .iter()
            .map(|r| crate::apex_txt::decode_txt(&r.rdata).unwrap())
            .collect();
        assert!(
            texts
                .iter()
                .any(|t| t == &format!("#Unsigned_Serial: {serial_before}")),
            "texts={texts:?}"
        );
        assert_eq!(rt.zone.soa_serial(), serial_before.wrapping_add(1));
        assert_eq!(rt.zone.unsigned_soa_serial(), serial_before);
        assert_eq!(rt.journal.len(), 1);

        // Local SOA bumps (resign) must not change the annotation serial.
        let bumped = rt.zone.soa_serial().wrapping_add(5);
        rt.zone.begin_write().unwrap();
        rt.zone.set_soa_serial(bumped).unwrap();
        rt.zone.commit_write().unwrap();
        z.apex_txt[0] = crate::apex_txt::ApexTxtRule::new(
            "^#Unsigned_Serial:",
            "#Unsigned_Serial: {serial} (reloaded)",
            None,
        )
        .unwrap();
        assert!(apply_soft_zone(
            &mut rt,
            &z,
            &TsigKeyStore::new(),
            &crate::inline::sig0::Sig0KeyStore::new()
        ));
        let apex = rt
            .zone
            .store
            .get_data(&rt.zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        let texts: Vec<_> = apex
            .rrset(types::T_TXT)
            .iter()
            .map(|r| crate::apex_txt::decode_txt(&r.rdata).unwrap())
            .collect();
        assert!(
            texts
                .iter()
                .any(|t| t == &format!("#Unsigned_Serial: {serial_before} (reloaded)")),
            "texts={texts:?} working_soa={} unsigned={}",
            rt.zone.soa_serial(),
            rt.zone.unsigned_soa_serial()
        );

        // Clearing rules strips the owned RR.
        z.apex_txt.clear();
        assert!(apply_soft_zone(
            &mut rt,
            &z,
            &TsigKeyStore::new(),
            &crate::inline::sig0::Sig0KeyStore::new()
        ));
        let apex = rt
            .zone
            .store
            .get_data(&rt.zone.apex_key().unwrap())
            .unwrap()
            .unwrap();
        assert!(apex.rrset(types::T_TXT).is_empty());
    }

    #[test]
    fn catalog_clash_reload_keeps_oldest_advertiser() {
        init_log();
        use crate::crypto::algorithm::Algorithm;
        use crate::crypto::keygen::generate_key;
        use crate::inline::config::{load_file, load_file_with_raw};
        use crate::inline::loader::serve_state_from_config;

        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        let zones = dir.path().join("zones");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::create_dir_all(&zones).unwrap();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        for apex in ["cat-a.example.", "cat-b.example.", "member.example."] {
            let kd = keys.join(apex.trim_end_matches('.'));
            std::fs::create_dir_all(&kd).unwrap();
            generate_key(apex, Algorithm::Ed25519, true, 0, &kd).unwrap();
        }
        let write_catalog = |apex: &str, members: &[(&str, &str)]| {
            let mut body = format!(
                "{apex} 3600 IN SOA ns.{apex} admin.{apex} 1 7200 3600 1209600 3600\n\
                 {apex} 3600 IN NS ns.{apex}\n\
                 ns.{apex} 3600 IN A 192.0.2.1\n\
                 version.{apex} 3600 IN TXT \"2\"\n"
            );
            for (label, member) in members {
                body.push_str(&format!("{label}.zones.{apex} 3600 IN PTR {member}\n"));
            }
            std::fs::write(zones.join(format!("{apex}zone")), body).unwrap();
        };
        write_catalog("cat-a.example.", &[("m1", "member.example.")]);
        write_catalog("cat-b.example.", &[("m9", "member.example.")]);
        std::fs::write(
            zones.join("member.example.zone"),
            "member.example. 3600 IN SOA ns.member.example. admin.member.example. 1 7200 3600 1209600 3600\n\
             member.example. 3600 IN NS ns.member.example.\n\
             ns.member.example. 3600 IN A 192.0.2.1\n",
        )
        .unwrap();

        let write_toml = |first: &str, second: &str| {
            let cfg = dir.path().join("inline.toml");
            std::fs::write(
                &cfg,
                format!(
                    r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
[paths]
keys_root = "keys"
zones_root = "zones"
data_root = "data"
[[templates]]
name = "sec"
[templates.denial]
mode = "nsec"
[templates.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "{first}"
template = "sec"
bootstrap = "zones/{first}zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "{second}"
template = "sec"
bootstrap = "zones/{second}zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#
                ),
            )
            .unwrap();
            cfg
        };

        let cfg_path = write_toml("cat-b.example.", "cat-a.example.");
        let cfg = load_file(&cfg_path).unwrap();
        let state = serve_state_from_config(&cfg).unwrap();
        let owner = {
            let arc = state.zone_arc("member.example.").unwrap();
            let rt = lock_zone(&arc);
            match &rt.role {
                ZoneRole::CatalogMember { catalog } => catalog.clone(),
                other => panic!("unexpected role {other:?}"),
            }
        };
        assert_eq!(owner, "cat-b.example.");

        let serve = Arc::new(Mutex::new(state));
        let cfg_path = write_toml("cat-a.example.", "cat-b.example.");
        let (raw, _) = load_file_with_raw(&cfg_path).unwrap();
        let ctx = ReloadContext::new(
            cfg_path,
            CliOverrides::default(),
            empty_boot("127.0.0.1:0"),
            raw,
        );
        reload_from_context(&ctx, &serve).unwrap();
        let st = serve.lock().unwrap();
        let arc = st.zone_arc("member.example.").unwrap();
        let rt = lock_zone(&arc);
        match &rt.role {
            ZoneRole::CatalogMember { catalog } => {
                assert_eq!(catalog, "cat-b.example.");
            }
            other => panic!("unexpected role {other:?}"),
        }
    }
}
