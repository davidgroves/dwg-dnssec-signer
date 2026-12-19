//! Bootstrap [`ServeState`] from CLI args or resolved TOML config.

use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::store::KeyStore;
use crate::inline::bootstrap::{ensure_nsec3param, remove_nsec3param};
use crate::inline::catalog::{
    member_to_resolved_zone_with_props, parse_members, parse_xfr_bundle, resolve_member_props,
    select_template, CatalogMember, CatalogXfrBundle, XfrProperties,
};
use crate::inline::config::{PublishMode, ResolvedCatalog, ResolvedConfig, ResolvedZone};
use crate::inline::ingress;
use crate::inline::journal::DiffJournal;
use crate::inline::live_state_store::LiveStateStore;
use crate::inline::observe::{emit_lifecycle, metrics, WideEvent, EVENT_CATALOG_SYNC};
use crate::inline::publish::{
    ensure_durable_seed, published_serial, PendingPublish, PublishPolicy, PublishedView,
};
use crate::inline::resign::ResignPolicy;
use crate::inline::serve::{
    lock_zone, CatalogRuntime, MemberInfo, RuntimeNotifyPeer, RuntimeUpstream, ServeState,
    ZoneRole, ZoneRuntime,
};
use crate::inline::state::{DenialMode, InlineZone};
use crate::inline::tsig::TsigKey;
use crate::inline::verify_chain::verify_denial_chain;
use anyhow::{bail, ensure, Context, Result};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

/// Load every enabled zone + catalog members from config into a multi-zone [`ServeState`].
pub fn serve_state_from_config(cfg: &ResolvedConfig) -> Result<ServeState> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut state = ServeState::empty(cfg.tsig_keys.clone());
    state.tsig_required = cfg.zones.iter().any(|z| z.tsig_required)
        || cfg.catalogs.iter().any(|c| c.zone.tsig_required)
        || cfg.templates.values().any(|t| t.tsig_required)
        || !cfg.tsig_keys.is_empty();
    state.templates = cfg.templates.clone();
    state.paths = cfg.paths.clone();
    state.memory_limit = cfg.memory_limit;

    let live_store = open_live_store(cfg)?;
    state.live_store = live_store.clone();

    for z in &cfg.zones {
        let rt = load_zone_runtime(
            z,
            &cfg.tsig_keys,
            now,
            ZoneRole::Static,
            cfg.memory_limit.is_some(),
            live_store.clone(),
        )?;
        emit_lifecycle(
            "zone.loaded",
            &[
                ("zone", json!(rt.apex())),
                ("owners", json!(rt.zone.store.data_len()?)),
                ("serial", json!(rt.zone.soa_serial())),
                (
                    "store",
                    json!(if z.data_dir.is_some() {
                        "redb"
                    } else {
                        "memory"
                    }),
                ),
                ("role", json!("static")),
            ],
        );
        if let Some(m) = metrics() {
            m.set_soa_serial(rt.apex(), rt.published_serial());
            m.set_working_soa_serial(rt.apex(), rt.zone.soa_serial());
            m.set_unsigned_soa_serial(rt.apex(), rt.zone.unsigned_soa_serial());
            m.set_journal_depth(rt.apex(), rt.serve_journal_len());
        }
        state.insert_zone(rt)?;
    }

    for cat in &cfg.catalogs {
        load_catalog(&mut state, cat, &cfg.tsig_keys, now)?;
    }

    refresh_zone_gauges(&state);
    Ok(state)
}

fn refresh_zone_gauges(state: &ServeState) {
    let Some(m) = metrics() else {
        return;
    };
    let mut static_n = 0i64;
    let mut catalog_n = 0i64;
    let mut member_n = 0i64;
    for zone in state.zones.values() {
        let rt = lock_zone(zone);
        match &rt.role {
            ZoneRole::Static => static_n += 1,
            ZoneRole::Catalog => catalog_n += 1,
            ZoneRole::CatalogMember { .. } => member_n += 1,
        }
    }
    m.set_zones("static", static_n);
    m.set_zones("catalog", catalog_n);
    m.set_zones("catalog_member", member_n);
    for (apex, cat) in &state.catalogs {
        m.set_catalog_members(apex, cat.members.len() as i64);
    }
}

fn load_catalog(
    state: &mut ServeState,
    cat: &ResolvedCatalog,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
) -> Result<()> {
    let apex = cat.zone.name.clone();
    let memory_capped = state.memory_limit.is_some();
    let rt = load_zone_runtime(
        &cat.zone,
        keys,
        now,
        ZoneRole::Catalog,
        memory_capped,
        state.live_store.clone(),
    )?;
    emit_lifecycle(
        "catalog.loaded",
        &[
            ("zone", json!(apex.as_str())),
            ("serial", json!(rt.zone.soa_serial())),
            ("template", json!(cat.default_template.as_str())),
        ],
    );
    if let Some(m) = metrics() {
        m.set_soa_serial(rt.apex(), rt.zone.soa_serial());
    }
    state.insert_zone(rt)?;

    let (members, xfr_bundle) = {
        let cat_arc = state.zone_arc(&apex).context("catalog just inserted")?;
        let cat_rt = lock_zone(&cat_arc);
        match parse_members(&cat_rt.zone) {
            Ok(m) => {
                let bundle = if cat.xfr_properties {
                    match parse_xfr_bundle(&cat_rt.zone) {
                        Ok(b) => b,
                        Err(e) => {
                            let mut ev = WideEvent::new(EVENT_CATALOG_SYNC);
                            ev.set_str("catalog", &apex);
                            ev.warn(format!("XFR properties not processable yet: {e:#}"));
                            CatalogXfrBundle::default()
                        }
                    }
                } else {
                    CatalogXfrBundle::default()
                };
                (m, bundle)
            }
            Err(e) => {
                let mut ev = WideEvent::new(EVENT_CATALOG_SYNC);
                ev.set_str("catalog", &apex);
                ev.warn(format!("not processable yet: {e:#}"));
                (Vec::new(), CatalogXfrBundle::default())
            }
        }
    };

    let mut runtime = CatalogRuntime {
        default_template: cat.default_template.clone(),
        groups: cat.groups.clone(),
        members: HashMap::new(),
        xfr_properties: cat.xfr_properties,
        allow_xfr_override: cat.allow_xfr_override,
    };

    for m in &members {
        let props = member_props_for(&runtime, &xfr_bundle, m);
        add_catalog_member(state, &apex, m, keys, now, &mut runtime, props.as_ref())?;
    }
    if let Some(m) = metrics() {
        m.set_catalog_members(&apex, runtime.members.len() as i64);
    }
    state.catalogs.insert(apex, runtime);
    Ok(())
}

fn member_props_for(
    runtime: &CatalogRuntime,
    bundle: &CatalogXfrBundle,
    member: &CatalogMember,
) -> Option<XfrProperties> {
    if !runtime.xfr_properties {
        return None;
    }
    let props = resolve_member_props(bundle, member);
    if !runtime.allow_xfr_override {
        if !props.is_empty() {
            let mut ev = WideEvent::new(EVENT_CATALOG_SYNC);
            ev.warn(format!(
                "catalog XFR properties ignored for {} (xfr_properties.allow_override=false)",
                member.apex
            ));
        }
        return None;
    }
    Some(props)
}

fn add_catalog_member(
    state: &mut ServeState,
    catalog_apex: &str,
    member: &CatalogMember,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
    runtime: &mut CatalogRuntime,
    props: Option<&XfrProperties>,
) -> Result<()> {
    if state.zones.contains_key(&member.apex) {
        bail!(
            "catalog {catalog_apex}: member {} already loaded as a static/other zone",
            member.apex
        );
    }
    let tpl_name = select_template(member, &runtime.default_template, &runtime.groups);
    let tpl = state
        .templates
        .get(&tpl_name)
        .with_context(|| format!("template {tpl_name}"))?
        .clone();
    let rz = member_to_resolved_zone_with_props(
        &member.apex,
        &tpl,
        state.paths.data_root.as_ref(),
        state.paths.keys_root.as_ref(),
        state.paths.zones_root.as_ref(),
        props,
        runtime.xfr_properties && runtime.allow_xfr_override,
    )?;
    let props_fingerprint = rz.props_fingerprint;
    let memory_capped = state.memory_limit.is_some();
    let rt = load_zone_runtime(
        &rz,
        keys,
        now,
        ZoneRole::CatalogMember {
            catalog: catalog_apex.to_string(),
        },
        memory_capped,
        state.live_store.clone(),
    )?;
    emit_lifecycle(
        "catalog.member_add",
        &[
            ("catalog", json!(catalog_apex)),
            ("zone", json!(member.apex.as_str())),
            ("label", json!(member.label.as_str())),
            ("template", json!(tpl_name.as_str())),
        ],
    );
    if let Some(m) = metrics() {
        m.set_soa_serial(rt.apex(), rt.zone.soa_serial());
    }
    state.insert_zone(rt)?;
    runtime.members.insert(
        member.apex.clone(),
        MemberInfo {
            label: member.label.clone(),
            template: tpl_name,
            props_fingerprint,
        },
    );
    Ok(())
}

/// Re-read catalog contents and insert/remove member zones. Returns apexes that
/// were newly inserted (caller may arm refresh threads).
pub fn sync_catalog_members(
    state: &mut ServeState,
    catalog_apex: &str,
    now: i64,
) -> Result<Vec<String>> {
    let catalog_apex = InlineZone::normalize_owner(catalog_apex);
    let mut ev = WideEvent::new(EVENT_CATALOG_SYNC);
    ev.set_str("catalog", &catalog_apex);

    let (members, xfr_bundle) = {
        let cat_arc = state
            .zone_arc(&catalog_apex)
            .with_context(|| format!("catalog {catalog_apex} not loaded"))?;
        let cat_rt = lock_zone(&cat_arc);
        let members = parse_members(&cat_rt.zone)?;
        let xfr_on = state
            .catalogs
            .get(&catalog_apex)
            .map(|c| c.xfr_properties)
            .unwrap_or(false);
        let bundle = if xfr_on {
            parse_xfr_bundle(&cat_rt.zone)?
        } else {
            CatalogXfrBundle::default()
        };
        (members, bundle)
    };

    let (default_tpl, groups, old_members, xfr_properties, allow_xfr_override) = {
        let cat = state
            .catalogs
            .get(&catalog_apex)
            .with_context(|| format!("catalog runtime {catalog_apex}"))?;
        (
            cat.default_template.clone(),
            cat.groups.clone(),
            cat.members.clone(),
            cat.xfr_properties,
            cat.allow_xfr_override,
        )
    };

    let mut removed = 0u64;
    let mut added_n = 0u64;
    let new_set: HashMap<String, &CatalogMember> =
        members.iter().map(|m| (m.apex.clone(), m)).collect();
    for apex in old_members.keys() {
        if !new_set.contains_key(apex) {
            emit_lifecycle(
                "catalog.member_remove",
                &[
                    ("catalog", json!(catalog_apex.as_str())),
                    ("zone", json!(apex.as_str())),
                ],
            );
            state.remove_zone(apex);
            if let Some(cat) = state.catalogs.get_mut(&catalog_apex) {
                cat.members.remove(apex);
            }
            removed += 1;
        }
    }

    let keys = state.tsig.clone();
    let mut added = Vec::new();
    for m in &members {
        let tpl_name = select_template(m, &default_tpl, &groups);
        let mut scratch_meta = CatalogRuntime {
            default_template: default_tpl.clone(),
            groups: groups.clone(),
            members: HashMap::new(),
            xfr_properties,
            allow_xfr_override,
        };
        let props = member_props_for(&scratch_meta, &xfr_bundle, m);
        let props_fp = props.as_ref().map(|p| p.fingerprint()).unwrap_or(0);
        let needs_add = match old_members.get(&m.apex) {
            None => true,
            Some(info) if info.label != m.label => {
                emit_lifecycle(
                    "catalog.member_reset",
                    &[
                        ("catalog", json!(catalog_apex.as_str())),
                        ("zone", json!(m.apex.as_str())),
                        ("reason", json!("label_change")),
                        ("label_from", json!(info.label.as_str())),
                        ("label_to", json!(m.label.as_str())),
                    ],
                );
                state.remove_zone(&m.apex);
                if let Some(cat) = state.catalogs.get_mut(&catalog_apex) {
                    cat.members.remove(&m.apex);
                }
                true
            }
            Some(info) if info.template != tpl_name => {
                emit_lifecycle(
                    "catalog.member_reset",
                    &[
                        ("catalog", json!(catalog_apex.as_str())),
                        ("zone", json!(m.apex.as_str())),
                        ("reason", json!("template_change")),
                        ("template_from", json!(info.template.as_str())),
                        ("template_to", json!(tpl_name.as_str())),
                    ],
                );
                state.remove_zone(&m.apex);
                if let Some(cat) = state.catalogs.get_mut(&catalog_apex) {
                    cat.members.remove(&m.apex);
                }
                true
            }
            Some(info) if info.props_fingerprint != props_fp => {
                emit_lifecycle(
                    "catalog.member_reset",
                    &[
                        ("catalog", json!(catalog_apex.as_str())),
                        ("zone", json!(m.apex.as_str())),
                        ("reason", json!("xfr_props_change")),
                    ],
                );
                state.remove_zone(&m.apex);
                if let Some(cat) = state.catalogs.get_mut(&catalog_apex) {
                    cat.members.remove(&m.apex);
                }
                true
            }
            Some(_) => false,
        };
        if !needs_add {
            continue;
        }
        if let Some(existing) = state.zone_arc(&m.apex) {
            let is_ours = matches!(
                &lock_zone(&existing).role,
                ZoneRole::CatalogMember { catalog } if catalog == &catalog_apex
            );
            if is_ours {
                state.remove_zone(&m.apex);
            } else {
                bail!(
                    "catalog {catalog_apex}: member {} conflicts with existing zone",
                    m.apex
                );
            }
        }
        add_catalog_member(
            state,
            &catalog_apex,
            m,
            &keys,
            now,
            &mut scratch_meta,
            props.as_ref(),
        )?;
        if let Some(cat) = state.catalogs.get_mut(&catalog_apex) {
            if let Some(info) = scratch_meta.members.remove(&m.apex) {
                cat.members.insert(m.apex.clone(), info);
            }
        }
        added.push(m.apex.clone());
        added_n += 1;
    }

    ev.set_u64("added", added_n);
    ev.set_u64("removed", removed);
    ev.set_u64("members", members.len() as u64);
    if let Some(cat) = state.catalogs.get(&catalog_apex) {
        if let Some(m) = metrics() {
            m.set_catalog_members(&catalog_apex, cat.members.len() as i64);
        }
    }
    refresh_zone_gauges(state);
    Ok(added)
}

fn open_live_store(cfg: &ResolvedConfig) -> Result<Option<Arc<LiveStateStore>>> {
    let Some(dir) = &cfg.control_store_dir else {
        return Ok(None);
    };
    let store = Arc::new(LiveStateStore::open(dir)?);
    // Legacy API keys lived in `{data_root}/control/control.redb`.
    if let Some(root) = &cfg.paths.data_root {
        let legacy = root.join("control");
        match store.migrate_api_keys_from_control_dir(&legacy) {
            Ok(n) if n > 0 => {
                emit_lifecycle(
                    "daemon.live_state_migrated",
                    &[
                        ("api_keys", json!(n)),
                        ("from", json!(legacy.display().to_string())),
                    ],
                );
            }
            Ok(_) => {}
            Err(e) => {
                emit_lifecycle(
                    "daemon.live_state_migrate_error",
                    &[("detail", json!(format!("{e:#}")))],
                );
            }
        }
    }
    Ok(Some(store))
}

/// True when the durable store's denial chain does not match `zone.cfg.denial`
/// (e.g. catalog member flipped from NSEC3 template to NSEC without wipe).
fn denial_needs_rebuild(zone: &InlineZone) -> Result<bool> {
    if zone.store.backend_is_empty()? {
        return Ok(false);
    }
    let nsec_empty = zone.store.nsecs_is_empty()?;
    let nsec3_empty = zone.store.nsec3s_is_empty()?;
    match zone.cfg.denial {
        DenialMode::Nsec => Ok(!nsec3_empty || nsec_empty),
        DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
            if !nsec_empty || nsec3_empty {
                return Ok(true);
            }
            // Opt-out / salt / iterations drift vs stored NSEC3PARAM.
            let Some(want) = zone.cfg.nsec3.as_ref() else {
                return Ok(true);
            };
            let apex_key = zone.apex_key()?;
            let Some(data) = zone.store.get_data(&apex_key)? else {
                return Ok(true);
            };
            let Some(rr) = data
                .records
                .iter()
                .find(|r| r.rtype == crate::rr::types::T_NSEC3PARAM)
            else {
                return Ok(true);
            };
            Ok(rr.rdata.as_slice() != want.nsec3param_rdata().as_slice())
        }
    }
}

fn rebuild_denial_for_config(zone: &mut InlineZone) -> Result<()> {
    use crate::inline::nsec3_incr;
    use crate::inline::nsec_incr;
    use crate::rr::types;
    zone.begin_write()?;
    let result = (|| -> Result<()> {
        match zone.cfg.denial {
            DenialMode::Nsec => {
                zone.store.clear_nsec3s()?;
                remove_nsec3param(zone)?;
                zone.store.retain_rrsigs(&mut |(_, t)| {
                    *t != types::T_NSEC3 && *t != types::T_NSEC3PARAM
                })?;
                let _ = nsec_incr::nsec_rebuild_all(zone)?;
            }
            DenialMode::Nsec3 | DenialMode::Nsec3OptOut => {
                zone.store.clear_nsecs()?;
                zone.store
                    .retain_rrsigs(&mut |(_, t)| *t != types::T_NSEC)?;
                ensure_nsec3param(zone)?;
                let _ = nsec3_incr::nsec3_rebuild_all(zone)?;
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => zone.commit_write()?,
        Err(e) => {
            zone.abort_write();
            return Err(e);
        }
    }
    Ok(())
}

/// Load DNSSEC keys for a zone from the configured key backend.
///
/// `database` opens `keys.redb`, then mirrors records into `key_dir` so existing
/// rollover / settime paths that expect BIND files keep working. Keytag clashes
/// are refused by the store layer (same gate as peer/local uniqueness).
fn load_zone_dns_keys(z: &ResolvedZone) -> Result<Vec<crate::crypto::keyfile::DnssecKey>> {
    let backend = z.key_backend.trim().to_ascii_lowercase();
    if matches!(backend.as_str(), "database" | "db" | "redb") {
        let path = z
            .keys_db
            .as_ref()
            .context("keys.backend=database requires keys_db path")?;
        let kek = match &z.keys_kek_file {
            Some(p) => crate::crypto::store::KekSource::File(p.clone()),
            None => crate::crypto::store::KekSource::EphemeralGenerate,
        };
        let store = crate::crypto::store::DbKeyStore::open(
            path,
            crate::crypto::store::DbKeyStoreOpts { kek, create: true },
        )?;
        // Mirror into key_dir for file-shaped rollover APIs.
        if !z.key_dir.as_os_str().is_empty() {
            let _ = crate::crypto::store::export_keys_to_dir(&store, &z.name, &z.key_dir)?;
        }
        return store.list(&z.name);
    }
    load_keys_from_dir(&z.key_dir, &z.name)
}

pub fn load_zone_runtime(
    z: &ResolvedZone,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
    role: ZoneRole,
    memory_capped: bool,
    live_store: Option<Arc<LiveStateStore>>,
) -> Result<ZoneRuntime> {
    // Durable go-insecure / unsign override wins over TOML until cleared.
    let durable_mode = live_store
        .as_ref()
        .and_then(|s| s.load_gates(&z.name).ok().flatten())
        .and_then(|g| g.dnssec_mode);
    let dnssec_mode = durable_mode.unwrap_or(z.ingress_dnssec);

    if dnssec_mode.is_unsign() {
        return load_zone_runtime_unsign(
            z,
            keys,
            now,
            role,
            memory_capped,
            live_store,
            dnssec_mode,
        );
    }

    let dns_keys = load_zone_dns_keys(z).with_context(|| {
        format!(
            "loading keys for {} (backend={}, key_dir={})",
            z.name,
            z.key_backend,
            z.key_dir.display()
        )
    })?;
    let offline = crate::crypto::offline_ksk::has_offline_ksk(&dns_keys);
    if offline {
        anyhow::ensure!(
            z.offline_ksk.enabled,
            "zone {}: Engine: offline KSK stubs require [zones.offline_ksk] enabled = true \
             (strict opt-in; see docs/guides/offline-ksk.md)",
            z.name
        );
    } else if z.offline_ksk.enabled {
        anyhow::bail!(
            "zone {}: offline_ksk.enabled but no Engine: offline stubs in {}",
            z.name,
            z.key_dir.display()
        );
    }
    if z.offline_ksk.enabled
        && (z.multi_signer.is_active()
            || !crate::crypto::peer_dnskey::load_peer_dnskeys_sidecar(&z.key_dir)?.is_empty())
    {
        anyhow::bail!(
            "zone {}: offline KSK mode cannot be combined with multi-signer peer DNSKEYs (v1)",
            z.name
        );
    }
    let skr = if z.offline_ksk.enabled {
        let skr = if let Some(path) = &z.offline_ksk.skr_path {
            let txt = std::fs::read_to_string(path)
                .with_context(|| format!("reading offline_ksk.skr_path {}", path.display()))?;
            crate::crypto::offline_ksk::parse_skr(&txt)?
        } else {
            let store =
                crate::crypto::offline_ksk::load_skr_store(&z.key_dir)?.with_context(|| {
                    format!(
                        "zone {}: offline_ksk.enabled but no {} (run ksk import)",
                        z.name,
                        crate::crypto::offline_ksk::SKR_STORE_FILE
                    )
                })?;
            store.skr()?
        };
        let pinned: Vec<_> = dns_keys
            .iter()
            .filter(|k| k.signer.is_offline())
            .cloned()
            .collect();
        crate::crypto::offline_ksk::verify_skr_against_keys(&skr, &pinned)
            .context("offline_ksk SKR verification")?;
        Some(skr)
    } else {
        None
    };
    let icfg = z.inline_config(now)?;
    let mut zone = if let Some(dir) = &z.data_dir {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create data_dir {}", dir.display()))?;
        // Orphan candidate DBs are never auto-resumed across restart.
        let _ = crate::inline::store::purge_candidate_dir(dir);
        InlineZone::open_redb(icfg, dns_keys, now, dir.join("zone.redb"))?
    } else {
        InlineZone::new(icfg, dns_keys, now)?
    };
    zone.mtl_batch = z.mtl_batch;
    zone.skr = skr;

    // RFC 8901 Model 2: merge TOML peer ZSKs with API sidecar (TOML wins on tag).
    {
        use crate::crypto::peer_dnskey::{
            load_peer_dnskeys_sidecar, merge_peer_dnskeys, validate_peers_against_local,
        };
        let api_peers = load_peer_dnskeys_sidecar(&z.key_dir)?;
        let peers = merge_peer_dnskeys(&z.multi_signer.toml_peers, &api_peers);
        validate_peers_against_local(&zone.keys, &peers, now, &zone.cfg.sign_alg)
            .with_context(|| format!("zone {}: multi_signer peer DNSKEYs", z.name))?;
        zone.peer_dnskeys = peers;
        zone.csync = crate::inline::csync::load_csync_sidecar(&z.key_dir)?;
        let api_ns = crate::inline::peer_ns::load_peer_ns_sidecar(&z.key_dir)?;
        zone.peer_ns = crate::inline::peer_ns::merge_peer_ns(&z.multi_signer.toml_ns, &api_ns);
        zone.ns_merge = z.multi_signer.ns_merge;
    }

    let empty = zone.store.backend_is_empty()?;
    if empty || z.rebootstrap {
        if let Some(boot) = &z.bootstrap {
            if boot.exists() {
                crate::inline::bootstrap::bootstrap_from_zonefile_full(
                    &mut zone,
                    boot,
                    now,
                    3600,
                    &z.apex_txt,
                    z.backend_version_rr_enabled(),
                )
                .with_context(|| format!("bootstrap {}", boot.display()))?;
            } else if z.has_upstream() {
                bootstrap_from_upstreams(&mut zone, z, keys, now)?;
            } else if empty {
                bail!(
                    "zone {}: empty store needs bootstrap path or ingress.upstream",
                    z.name
                );
            }
        } else if z.has_upstream() {
            bootstrap_from_upstreams(&mut zone, z, keys, now)?;
        } else if empty {
            bail!(
                "zone {}: empty store needs bootstrap path or ingress.upstream",
                z.name
            );
        }
    }
    // ns_merge without explicit local_ns: adopt current apex NS as provider=local.
    if zone.ns_merge
        && !zone
            .peer_ns
            .iter()
            .any(|n| n.provider == crate::inline::peer_ns::LOCAL_PROVIDER)
        && !zone.store.backend_is_empty()?
    {
        let seeded = crate::inline::peer_ns::seed_local_from_apex(&zone)?;
        if !seeded.is_empty() {
            zone.peer_ns.extend(seeded);
            crate::inline::peer_ns::save_peer_ns_sidecar(&z.key_dir, &zone.peer_ns)?;
        }
    }
    let mut denial_rebuilt = false;
    if !zone.store.backend_is_empty()? {
        if denial_needs_rebuild(&zone)? {
            crate::inline::observe::emit_lifecycle(
                "zone.denial_realign",
                &[
                    ("zone", serde_json::json!(z.name.as_str())),
                    (
                        "denial",
                        serde_json::json!(match zone.cfg.denial {
                            DenialMode::Nsec => "nsec",
                            DenialMode::Nsec3 => "nsec3",
                            DenialMode::Nsec3OptOut => "nsec3optout",
                        }),
                    ),
                ],
            );
            rebuild_denial_for_config(&mut zone)?;
            denial_rebuilt = true;
        }
        verify_denial_chain(&zone).with_context(|| {
            format!(
                "denial chain for {} after load (mode={:?})",
                z.name, zone.cfg.denial
            )
        })?;
    }

    let journal = if denial_rebuilt {
        // Outbound IXFR history may reference the previous denial mode.
        let empty = crate::inline::DiffJournal::new(z.journal);
        let _ = zone.store.save_journal(&empty);
        empty
    } else {
        zone.store
            .load_journal(z.journal)
            .unwrap_or_else(|_| crate::inline::DiffJournal::new(z.journal))
    };

    let default_listen_tsig = z
        .listen_tsig_names
        .first()
        .and_then(|n| keys.get(n).cloned());
    let upstreams: Vec<RuntimeUpstream> = z
        .upstreams
        .iter()
        .filter_map(|u| {
            let tsig = match &u.tsig {
                Some(n) => match keys.get(n) {
                    Some(k) => Some(k.clone()),
                    None => {
                        // Missing key → skip this endpoint (draft MUST NOT attempt).
                        let mut ev = WideEvent::new("zone.upstream_skip");
                        ev.set_str("zone", &z.name);
                        ev.set_str("upstream", &u.addr);
                        ev.warn(format!("TSIG key {n} not found"));
                        return None;
                    }
                },
                None => default_listen_tsig.clone(),
            };
            Some(RuntimeUpstream {
                addr: u.addr.clone(),
                tsig,
                tls: u.tls,
                tls_server_name: u.tls_server_name.clone(),
                tls_ca: u.tls_ca.clone(),
                tls_insecure: u.tls_insecure,
                tls_client_cert: u.tls_client_cert.clone(),
                tls_client_key: u.tls_client_key.clone(),
            })
        })
        .collect();
    let notify_peers: Vec<RuntimeNotifyPeer> = z
        .notify_peers
        .iter()
        .filter_map(|p| {
            let tsig = match &p.tsig {
                Some(n) => match keys.get(n) {
                    Some(k) => Some(k.clone()),
                    None => {
                        let mut ev = WideEvent::new("zone.notify_skip");
                        ev.set_str("zone", &z.name);
                        ev.set_str("peer", &p.addr);
                        ev.warn(format!("TSIG key {n} not found"));
                        return None;
                    }
                },
                None => None,
            };
            Some(RuntimeNotifyPeer {
                addr: p.addr.clone(),
                tsig,
            })
        })
        .collect();
    let first_upstream_tsig = upstreams.iter().find_map(|u| u.tsig.clone());
    let egress_tsig = z
        .ddns_tsig
        .as_ref()
        .and_then(|n| keys.get(n).cloned())
        .or(first_upstream_tsig);

    let publish = match z.publish_mode {
        PublishMode::Stream => PublishPolicy::stream(),
        PublishMode::Periodic => PublishPolicy::periodic(z.publish_interval_secs),
    };
    let published = if publish.is_periodic() {
        let mut view = if memory_capped {
            ensure!(
                z.data_dir.is_some(),
                "periodic publish under memory_limit requires data_dir for {}",
                z.name
            );
            ensure_durable_seed(zone.store.as_mut())?;
            PublishedView::durable(z.journal)
        } else {
            if z.data_dir.is_some() {
                emit_lifecycle(
                    "zone.publish_warn",
                    &[
                        ("zone", json!(z.name.as_str())),
                        (
                            "warning",
                            json!(
                                "periodic publish keeps an in-RAM published snapshot; RSS ≈ working + published (prefer memory_limit + durable publish for large zones)"
                            ),
                        ),
                    ],
                );
            }
            PublishedView::from_memory(zone.store.as_ref(), z.journal)?
        };
        for d in journal.iter_diffs() {
            view.journal.push(d.clone());
        }
        Some(view)
    } else {
        None
    };

    // Unclean shutdown recovery (periodic + durable): working SOA can be ahead of
    // the last published generation while in-RAM `pending.dirty` was lost. Remark
    // dirty so the publish maintainer catches secondaries up promptly.
    let mut pending = PendingPublish::default();
    if let Some(ref view) = published {
        let work = zone.soa_serial();
        let pub_serial = published_serial(view, zone.store.as_ref()).unwrap_or(work);
        if work != pub_serial {
            let interval = std::time::Duration::from_secs(z.publish_interval_secs.max(1));
            pending.dirty = true;
            pending.dirty_since = Some(
                std::time::Instant::now()
                    .checked_sub(interval)
                    .unwrap_or_else(std::time::Instant::now),
            );
            emit_lifecycle(
                "zone.publish_recover",
                &[
                    ("zone", json!(z.name.as_str())),
                    ("working_serial", json!(work)),
                    ("published_serial", json!(pub_serial)),
                    (
                        "detail",
                        json!("working ahead of published after restart; marked dirty for publish"),
                    ),
                ],
            );
        }
    }

    let (meta_blocked, meta_frozen) = zone.store.load_publish_gates().unwrap_or((false, false));
    let (blocked, frozen) = if let Some(store) = &live_store {
        let _ = store.migrate_zone_from_sidecars(&z.name, &z.key_dir, true);
        // Cap roll history to the zone's configured retention (default 10).
        let _ = store.trim_history(&z.name, z.rollover_strategy.history_max);
        let _ = store.migrate_gates_if_absent(&z.name, meta_blocked, meta_frozen);
        match store.load_gates(&z.name)? {
            Some(g) => (g.blocked, g.frozen),
            None => (meta_blocked, meta_frozen),
        }
    } else {
        (meta_blocked, meta_frozen)
    };

    let merkle3 = match (
        z.zonemd_scheme,
        z.zonemd,
        zone.store.load_merkle3_blob().ok().flatten(),
    ) {
        (crate::cli::ZonemdScheme::Merkle3, Some(_), Some(bytes)) => {
            crate::inline::zonemd::Merkle3ZoneState::decode(&bytes).ok()
        }
        _ => None,
    };

    Ok(ZoneRuntime {
        zone,
        key_dir: z.key_dir.clone(),
        data_dir: z.data_dir.clone(),
        hooks: z.hooks.clone(),
        review: z.review.clone(),
        parent_ds: z.parent_ds.clone(),
        dnskey_evidence: z.dnskey_evidence.clone(),
        dsync: z.dsync.clone(),
        configured_strategy: z.rollover_strategy.clone(),
        journal,
        upstreams,
        refresh_secs: z.refresh_secs,
        notify_peers,
        notify_opts: z.notify_opts.clone(),
        ddns_peers: z.ddns.clone(),
        egress_tsig,
        allow_transfer: z.allow_transfer.clone(),
        allow_query: z.allow_query.clone(),
        transfer_auth: z.transfer_auth,
        allow_update: z.allow_update.clone(),
        allow_notify: z.allow_notify.clone(),
        refresh_tx: None,
        role,
        resign: ResignPolicy {
            enabled: z.resign_enabled,
            interval_secs: z.resign_interval_secs.max(1),
            window_secs: z.resign_window_secs,
            inception_offset_secs: z.inception_offset_secs,
            expiration_offset_secs: z.expiration_offset_secs,
            examine_budget: z.resign_examine_budget,
            resign_limit: z.resign_limit,
        },
        resign_cursor: None,
        keyset_cursor: None,
        resign_last_tick: None,
        publish,
        serial_policy: z.serial_policy,
        published,
        pending,
        zonemd: z.zonemd,
        zonemd_scheme: z.zonemd_scheme,
        zonemd_ttl: z.zonemd_ttl,
        merkle3,
        apex_txt: z.apex_txt.clone(),
        provide_zoneversion: z.provide_zoneversion,
        provide_backend_version: z.provide_backend_version,
        backend_version_rr: z.backend_version_rr,
        blocked,
        frozen,
        pending_review: None,
        review_bypass_once: false,
        pending_candidate: None,
        working_gen: 0,
        live_store,
        multi_signer: z.multi_signer.clone(),
        offline_ksk: z.offline_ksk.clone(),
        dnssec_mode,
    })
}

fn load_zone_runtime_unsign(
    z: &ResolvedZone,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
    role: ZoneRole,
    memory_capped: bool,
    live_store: Option<Arc<LiveStateStore>>,
    dnssec_mode: crate::inline::dnssec_mode::DnssecMode,
) -> Result<ZoneRuntime> {
    let icfg = z.inline_config(now)?;
    let mut zone = if let Some(dir) = &z.data_dir {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create data_dir {}", dir.display()))?;
        let _ = crate::inline::store::purge_candidate_dir(dir);
        let store = crate::inline::store::RedbStore::open(dir.join("zone.redb"))?;
        InlineZone::with_store_unsigned(icfg, Box::new(store))?
    } else {
        InlineZone::with_store_unsigned(icfg, Box::new(crate::inline::store::MemoryStore::new()))?
    };
    zone.mtl_batch = z.mtl_batch;

    let empty = zone.store.backend_is_empty()?;
    if empty || z.rebootstrap {
        if let Some(boot) = &z.bootstrap {
            if boot.exists() {
                crate::inline::bootstrap::bootstrap_from_zonefile_full(
                    &mut zone,
                    boot,
                    now,
                    3600,
                    &z.apex_txt,
                    z.backend_version_rr_enabled(),
                )
                .with_context(|| format!("bootstrap {}", boot.display()))?;
                // Bootstrap injects DNSKEY for signed mode; strip for unsign.
                ingress::strip_local_dnssec(&mut zone)?;
            } else if z.has_upstream() {
                bootstrap_from_upstreams_with(&mut zone, z, keys, now, dnssec_mode)?;
            } else if empty {
                bail!(
                    "zone {}: empty store needs bootstrap path or ingress.upstream",
                    z.name
                );
            }
        } else if z.has_upstream() {
            bootstrap_from_upstreams_with(&mut zone, z, keys, now, dnssec_mode)?;
        } else if empty {
            bail!(
                "zone {}: empty store needs bootstrap path or ingress.upstream",
                z.name
            );
        }
    } else {
        // Existing store: ensure DNSSEC tables are empty under unsign.
        ingress::strip_local_dnssec(&mut zone)?;
    }

    let journal = DiffJournal::new(z.journal);
    let upstreams: Vec<RuntimeUpstream> = z
        .upstreams
        .iter()
        .filter_map(|u| {
            let tsig = match &u.tsig {
                Some(n) => match keys.get(n) {
                    Some(k) => Some(k.clone()),
                    None => {
                        emit_lifecycle(
                            "zone.upstream_skip",
                            &[
                                ("zone", json!(z.name.as_str())),
                                ("upstream", json!(u.addr.as_str())),
                                ("warning", json!(format!("TSIG key {n} not found"))),
                            ],
                        );
                        return None;
                    }
                },
                None => None,
            };
            Some(RuntimeUpstream {
                addr: u.addr.clone(),
                tsig,
                tls: u.tls,
                tls_server_name: u.tls_server_name.clone(),
                tls_ca: u.tls_ca.clone(),
                tls_insecure: u.tls_insecure,
                tls_client_cert: u.tls_client_cert.clone(),
                tls_client_key: u.tls_client_key.clone(),
            })
        })
        .collect();
    let notify_peers: Vec<RuntimeNotifyPeer> = z
        .notify_peers
        .iter()
        .filter_map(|p| {
            let tsig = match &p.tsig {
                Some(n) => match keys.get(n) {
                    Some(k) => Some(k.clone()),
                    None => {
                        emit_lifecycle(
                            "zone.notify_skip",
                            &[
                                ("zone", json!(z.name.as_str())),
                                ("peer", json!(p.addr.as_str())),
                                ("warning", json!(format!("TSIG key {n} not found"))),
                            ],
                        );
                        return None;
                    }
                },
                None => None,
            };
            Some(RuntimeNotifyPeer {
                addr: p.addr.clone(),
                tsig,
            })
        })
        .collect();
    let first_upstream_tsig = upstreams.iter().find_map(|u| u.tsig.clone());
    let egress_tsig = z
        .ddns_tsig
        .as_ref()
        .and_then(|n| keys.get(n).cloned())
        .or(first_upstream_tsig);

    let publish = match z.publish_mode {
        PublishMode::Stream => PublishPolicy::stream(),
        PublishMode::Periodic => PublishPolicy::periodic(z.publish_interval_secs),
    };
    let published = if publish.is_periodic() {
        let mut view = if memory_capped {
            ensure!(
                z.data_dir.is_some(),
                "periodic publish under memory_limit requires data_dir for {}",
                z.name
            );
            ensure_durable_seed(zone.store.as_mut())?;
            PublishedView::durable(z.journal)
        } else {
            PublishedView::from_memory(zone.store.as_ref(), z.journal)?
        };
        for d in journal.iter_diffs() {
            view.journal.push(d.clone());
        }
        Some(view)
    } else {
        None
    };
    let pending = PendingPublish::default();

    let (meta_blocked, meta_frozen) = zone.store.load_publish_gates().unwrap_or((false, false));
    let (blocked, frozen) = if let Some(store) = &live_store {
        // Unsign often has an empty key_dir; skip sidecar migrate (nothing to import).
        if !z.key_dir.as_os_str().is_empty() {
            let _ = store.migrate_zone_from_sidecars(&z.name, &z.key_dir, true);
        }
        let _ = store.trim_history(&z.name, z.rollover_strategy.history_max);
        let _ = store.migrate_gates_if_absent(&z.name, meta_blocked, meta_frozen);
        match store.load_gates(&z.name)? {
            Some(g) => (g.blocked, g.frozen),
            None => (meta_blocked, meta_frozen),
        }
    } else {
        (meta_blocked, meta_frozen)
    };

    Ok(ZoneRuntime {
        zone,
        key_dir: z.key_dir.clone(),
        data_dir: z.data_dir.clone(),
        hooks: z.hooks.clone(),
        review: z.review.clone(),
        parent_ds: z.parent_ds.clone(),
        dnskey_evidence: z.dnskey_evidence.clone(),
        dsync: z.dsync.clone(),
        configured_strategy: z.rollover_strategy.clone(),
        journal,
        upstreams,
        refresh_secs: z.refresh_secs,
        notify_peers,
        notify_opts: z.notify_opts.clone(),
        ddns_peers: z.ddns.clone(),
        egress_tsig,
        allow_transfer: z.allow_transfer.clone(),
        allow_query: z.allow_query.clone(),
        transfer_auth: z.transfer_auth,
        allow_update: z.allow_update.clone(),
        allow_notify: z.allow_notify.clone(),
        refresh_tx: None,
        role,
        resign: ResignPolicy {
            enabled: false,
            interval_secs: z.resign_interval_secs.max(1),
            window_secs: z.resign_window_secs,
            inception_offset_secs: z.inception_offset_secs,
            expiration_offset_secs: z.expiration_offset_secs,
            examine_budget: z.resign_examine_budget,
            resign_limit: z.resign_limit,
        },
        resign_cursor: None,
        keyset_cursor: None,
        resign_last_tick: None,
        publish,
        serial_policy: z.serial_policy,
        published,
        pending,
        zonemd: None,
        zonemd_scheme: z.zonemd_scheme,
        zonemd_ttl: z.zonemd_ttl,
        merkle3: None,
        apex_txt: z.apex_txt.clone(),
        provide_zoneversion: z.provide_zoneversion,
        provide_backend_version: z.provide_backend_version,
        backend_version_rr: z.backend_version_rr,
        blocked,
        frozen,
        pending_review: None,
        review_bypass_once: false,
        pending_candidate: None,
        working_gen: 0,
        live_store,
        multi_signer: z.multi_signer.clone(),
        offline_ksk: z.offline_ksk.clone(),
        dnssec_mode,
    })
}

fn bootstrap_from_upstreams_with(
    zone: &mut InlineZone,
    z: &ResolvedZone,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
) -> Result<()> {
    let default_tsig = z.listen_tsig_names.first().and_then(|n| keys.get(n));
    let mut last_err = None;
    for u in &z.upstreams {
        let tsig = match &u.tsig {
            Some(n) => match keys.get(n) {
                Some(k) => Some(k),
                None => continue,
            },
            None => default_tsig,
        };
        let plan = ingress::RefreshFetchPlan {
            apex: zone.cfg.apex.clone(),
            empty: zone.store.backend_is_empty()?,
            local_serial: zone.soa_serial(),
            local_soa_rdata: Vec::new(),
        };
        match ingress::fetch_from_upstream(
            &plan,
            u.addr.as_str(),
            true,
            true,
            tsig,
            &crate::inline::client::ConnectOpts {
                tls: u.tls,
                tls_opts: crate::inline::tls::ClientTlsOpts {
                    server_name: u.tls_server_name.clone(),
                    ca_file: u.tls_ca.clone(),
                    insecure: u.tls_insecure,
                    client_cert_file: u.tls_client_cert.clone(),
                    client_key_file: u.tls_client_key.clone(),
                },
            },
        ) {
            Ok(fetched) => {
                ingress::apply_fetched_xfr_with(
                    zone,
                    fetched,
                    now,
                    &z.apex_txt,
                    z.backend_version_rr_enabled(),
                    dnssec,
                )?;
                return Ok(());
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no usable upstreams for {}", z.name)))
}

fn bootstrap_from_upstreams(
    zone: &mut InlineZone,
    z: &ResolvedZone,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
) -> Result<()> {
    let default_tsig = z.listen_tsig_names.first().and_then(|n| keys.get(n));
    let mut last_err = None;
    for u in &z.upstreams {
        let tsig = match &u.tsig {
            Some(n) => match keys.get(n) {
                Some(k) => Some(k),
                None => {
                    emit_lifecycle(
                        "zone.upstream_skip",
                        &[
                            ("zone", json!(z.name.as_str())),
                            ("upstream", json!(u.addr.as_str())),
                            ("warning", json!(format!("TSIG key {n} not found"))),
                        ],
                    );
                    continue;
                }
            },
            None => default_tsig,
        };
        emit_lifecycle(
            "zone.bootstrap_axfr",
            &[
                ("zone", json!(z.name.as_str())),
                ("upstream", json!(u.addr.as_str())),
            ],
        );
        match ingress::refresh_from_upstream(
            zone,
            u.addr.as_str(),
            now,
            true,
            false,
            tsig,
            &z.apex_txt,
            z.backend_version_rr_enabled(),
        ) {
            Ok(_) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no usable upstreams for {}", z.name)))
}

/// Resolve a named TSIG from the store (for CLI overrides).
pub fn lookup_tsig(store: &crate::inline::tsig::TsigKeyStore, name: &str) -> Option<TsigKey> {
    store.get(name).cloned()
}
