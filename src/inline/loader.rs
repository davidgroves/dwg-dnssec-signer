//! Bootstrap [`ServeState`] from CLI args or resolved TOML config.

use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::store::KeyStore;
use crate::inline::bootstrap::{ensure_nsec3param, remove_nsec3param};
use crate::inline::catalog::{
    member_to_resolved_zone_with_props, parse_members, parse_xfr_bundle, resolve_member_props,
    select_template, CatalogClaimLedger, CatalogMember, CatalogXfrBundle, XfrProperties,
};
use crate::inline::config::{PublishMode, ResolvedCatalog, ResolvedConfig, ResolvedZone};
use crate::inline::ingress;
use crate::inline::journal::DiffJournal;
use crate::inline::live_state_store::LiveStateStore;
use crate::inline::observe::{
    emit_lifecycle, metrics, WideEvent, EVENT_CATALOG_MEMBER_CLASH, EVENT_CATALOG_SYNC,
};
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
    state.sig0 = cfg.sig0_keys.clone();
    state.gss.configure(
        cfg.gss_keytab.clone(),
        cfg.gss_principal.clone(),
        cfg.gss_service.clone(),
    )?;
    crate::inline::gss_tsig::set_daemon_state(state.gss.clone());
    state.tsig_required = cfg.zones.iter().any(|z| z.tsig_required)
        || cfg.catalogs.iter().any(|c| c.zone.tsig_required)
        || cfg.templates.values().any(|t| t.tsig_required)
        || !cfg.tsig_keys.is_empty();
    state.templates = cfg.templates.clone();
    state.paths = cfg.paths.clone();
    state.memory_limit = cfg.memory_limit;
    state.ignore_bad_import_zonemd = cfg.ignore_bad_import_zonemd;
    state.single_outgoing_xfr = cfg.single_outgoing_xfr;
    state.xfr.set_sample_cap(cfg.transfer_sample_cap);

    let live_store = open_live_store(cfg)?;
    state.live_store = live_store.clone();
    if let Some(store) = &live_store {
        match store.load_catalog_claims() {
            Ok(ledger) => state.catalog_claims = ledger,
            Err(e) => {
                emit_lifecycle(
                    "catalog.claims_load_error",
                    &[("detail", json!(format!("{e:#}")))],
                );
            }
        }
    }
    {
        let mut live = state.live_auth.write().unwrap_or_else(|p| p.into_inner());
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

    for z in &cfg.zones {
        let rt = load_zone_runtime(
            z,
            &cfg.tsig_keys,
            &cfg.sig0_keys,
            now,
            ZoneRole::Static,
            cfg.memory_limit,
            live_store.clone(),
            cfg.ignore_bad_import_zonemd,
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
    drop_unconfigured_catalog_claims(&mut state);
    reconcile_catalog_members(&mut state, now)?;
    persist_catalog_claims(&state);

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
    let rt = load_zone_runtime(
        &cat.zone,
        keys,
        &state.sig0,
        now,
        ZoneRole::Catalog,
        state.memory_limit,
        state.live_store.clone(),
        state.ignore_bad_import_zonemd,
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

    let parsed = {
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
                Some((m, bundle))
            }
            Err(e) => {
                let mut ev = WideEvent::new(EVENT_CATALOG_SYNC);
                ev.set_str("catalog", &apex);
                ev.warn(format!("not processable yet: {e:#}"));
                None
            }
        }
    };

    let runtime = CatalogRuntime {
        default_template: cat.default_template.clone(),
        groups: cat.groups.clone(),
        members: HashMap::new(),
        advertised: HashMap::new(),
        xfr_bundle: CatalogXfrBundle::default(),
        parse_ok: false,
        xfr_properties: cat.xfr_properties,
        allow_xfr_override: cat.allow_xfr_override,
    };
    state.catalogs.insert(apex.clone(), runtime);
    if let Some((members, bundle)) = parsed {
        apply_catalog_advertisements(state, &apex, members, bundle);
    }
    if let Some(m) = metrics() {
        let n = state
            .catalogs
            .get(&apex)
            .map(|c| c.members.len() as i64)
            .unwrap_or(0);
        m.set_catalog_members(&apex, n);
    }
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
        return Ok(());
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
    crate::inline::config::warn_zone_hostname_targets(
        &format!("catalog member {}", member.apex),
        &rz,
    );
    let props_fingerprint = rz.props_fingerprint;
    let rt = load_zone_runtime(
        &rz,
        keys,
        &state.sig0,
        now,
        ZoneRole::CatalogMember {
            catalog: catalog_apex.to_string(),
        },
        state.memory_limit,
        state.live_store.clone(),
        state.ignore_bad_import_zonemd,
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

    refresh_catalog_advertisements(state, &catalog_apex, true)?;
    let before = loaded_catalog_members(state);
    let added = reconcile_catalog_members(state, now)?;
    persist_catalog_claims(state);

    let members_n = state
        .catalogs
        .get(&catalog_apex)
        .map(|c| c.advertised.len() as u64)
        .unwrap_or(0);
    let after = loaded_catalog_members(state);
    let removed = before.difference(&after).count() as u64;
    ev.set_u64("added", added.len() as u64);
    ev.set_u64("removed", removed);
    ev.set_u64("members", members_n);
    if let Some(cat) = state.catalogs.get(&catalog_apex) {
        if let Some(m) = metrics() {
            m.set_catalog_members(&catalog_apex, cat.members.len() as i64);
        }
    }
    refresh_zone_gauges(state);
    Ok(added)
}

/// Soft-reload helper: refresh every configured catalog, then reconcile owners.
pub fn reload_catalog_members(state: &mut ServeState, now: i64) -> Result<Vec<String>> {
    let apexes: Vec<String> = state.catalogs.keys().cloned().collect();
    for apex in apexes {
        // Broken catalogs keep the last successful advertisement (RFC 9432 §5.1).
        let _ = refresh_catalog_advertisements(state, &apex, false);
    }
    drop_unconfigured_catalog_claims(state);
    let added = reconcile_catalog_members(state, now)?;
    persist_catalog_claims(state);
    refresh_zone_gauges(state);
    Ok(added)
}

fn refresh_catalog_advertisements(
    state: &mut ServeState,
    catalog_apex: &str,
    fail_on_broken: bool,
) -> Result<()> {
    let (members, bundle) = {
        let cat_arc = state
            .zone_arc(catalog_apex)
            .with_context(|| format!("catalog {catalog_apex} not loaded"))?;
        let cat_rt = lock_zone(&cat_arc);
        let members = match parse_members(&cat_rt.zone) {
            Ok(m) => m,
            Err(e) if fail_on_broken => return Err(e),
            Err(e) => {
                let mut ev = WideEvent::new(EVENT_CATALOG_SYNC);
                ev.set_str("catalog", catalog_apex);
                ev.warn(format!("not processable yet: {e:#}"));
                return Ok(());
            }
        };
        let xfr_on = state
            .catalogs
            .get(catalog_apex)
            .map(|c| c.xfr_properties)
            .unwrap_or(false);
        let bundle = if xfr_on {
            match parse_xfr_bundle(&cat_rt.zone) {
                Ok(b) => b,
                Err(e) if fail_on_broken => return Err(e),
                Err(e) => {
                    let mut ev = WideEvent::new(EVENT_CATALOG_SYNC);
                    ev.set_str("catalog", catalog_apex);
                    ev.warn(format!("XFR properties not processable yet: {e:#}"));
                    CatalogXfrBundle::default()
                }
            }
        } else {
            CatalogXfrBundle::default()
        };
        (members, bundle)
    };
    apply_catalog_advertisements(state, catalog_apex, members, bundle);
    Ok(())
}

fn apply_catalog_advertisements(
    state: &mut ServeState,
    catalog_apex: &str,
    members: Vec<CatalogMember>,
    bundle: CatalogXfrBundle,
) {
    let new_set: HashMap<String, CatalogMember> =
        members.into_iter().map(|m| (m.apex.clone(), m)).collect();
    let old_apexes: Vec<String> = state
        .catalogs
        .get(catalog_apex)
        .map(|c| c.advertised.keys().cloned().collect())
        .unwrap_or_default();
    for apex in old_apexes {
        if !new_set.contains_key(&apex) {
            state.catalog_claims.drop_claim(&apex, catalog_apex);
        }
    }
    // Also drop persisted claims this catalog no longer lists after a successful parse.
    let stale: Vec<String> = state
        .catalog_claims
        .members
        .iter()
        .filter(|(_, claims)| claims.iter().any(|c| c.catalog == catalog_apex))
        .map(|(member, _)| member.clone())
        .filter(|member| !new_set.contains_key(member))
        .collect();
    for member in stale {
        state.catalog_claims.drop_claim(&member, catalog_apex);
    }
    for member in new_set.keys() {
        state.catalog_claims.note(member, catalog_apex);
    }
    if let Some(cat) = state.catalogs.get_mut(catalog_apex) {
        cat.advertised = new_set;
        cat.xfr_bundle = bundle;
        cat.parse_ok = true;
    }
}

fn drop_unconfigured_catalog_claims(state: &mut ServeState) {
    let configured: Vec<String> = state.catalogs.keys().cloned().collect();
    let claimed: Vec<String> = state
        .catalog_claims
        .members
        .values()
        .flat_map(|claims| claims.iter().map(|c| c.catalog.clone()))
        .collect();
    for catalog in claimed {
        if !configured.iter().any(|c| c == &catalog) {
            state.catalog_claims.drop_catalog(&catalog);
        }
    }
}

fn persist_catalog_claims(state: &ServeState) {
    if let Some(store) = &state.live_store {
        if let Err(e) = store.save_catalog_claims(&state.catalog_claims) {
            emit_lifecycle(
                "catalog.claims_save_error",
                &[("detail", json!(format!("{e:#}")))],
            );
        }
    }
}

fn loaded_catalog_members(state: &ServeState) -> std::collections::BTreeSet<String> {
    state
        .zones
        .iter()
        .filter_map(|(apex, rt)| match &lock_zone(rt).role {
            ZoneRole::CatalogMember { .. } => Some(apex.clone()),
            _ => None,
        })
        .collect()
}

fn warn_member_clash(zone: &str, claimant: &str, owner: &str) {
    let mut ev = WideEvent::new(EVENT_CATALOG_MEMBER_CLASH);
    ev.set_str("zone", zone);
    ev.set_str("catalog", claimant);
    ev.set_str("claimant", claimant);
    ev.set_str("owner", owner);
    ev.set_str("action", "ignored");
    ev.warn(format!(
        "misconfiguration: {zone} is advertised by catalog {claimant} but already owned by {owner}; ignoring the new instance"
    ));
}

fn clash_owner_label(state: &ServeState, member: &str) -> Option<String> {
    let arc = state.zone_arc(member)?;
    let role = lock_zone(&arc).role.clone();
    match role {
        ZoneRole::Static => Some("static".into()),
        ZoneRole::Catalog => Some(member.to_string()),
        ZoneRole::CatalogMember { catalog } => Some(catalog),
    }
}

fn desired_catalog_owner(
    ledger: &CatalogClaimLedger,
    state: &ServeState,
    member: &str,
) -> Option<String> {
    ledger.claims_for(member).iter().find_map(|claim| {
        if state.catalogs.contains_key(&claim.catalog) {
            Some(claim.catalog.clone())
        } else {
            None
        }
    })
}

fn emit_catalog_clashes(state: &ServeState) {
    for (member, claims) in &state.catalog_claims.members {
        let Some(owner) = clash_owner_label(state, member) else {
            continue;
        };
        for claim in claims {
            if claim.catalog != owner {
                warn_member_clash(member, &claim.catalog, &owner);
            }
        }
    }
}

/// Apply first-advertised ownership across all catalogs. Returns newly inserted apexes.
pub fn reconcile_catalog_members(state: &mut ServeState, now: i64) -> Result<Vec<String>> {
    let keys = state.tsig.clone();
    let mut added = Vec::new();

    let loaded: Vec<(String, String)> = state
        .zones
        .iter()
        .filter_map(|(apex, rt)| match &lock_zone(rt).role {
            ZoneRole::CatalogMember { catalog } => Some((apex.clone(), catalog.clone())),
            _ => None,
        })
        .collect();

    for (apex, current_owner) in loaded {
        if matches!(
            state.zone_arc(&apex).map(|z| lock_zone(&z).role.clone()),
            Some(ZoneRole::Static) | Some(ZoneRole::Catalog)
        ) {
            continue;
        }
        let desired = desired_catalog_owner(&state.catalog_claims, state, &apex);
        match desired {
            None => {
                emit_lifecycle(
                    "catalog.member_remove",
                    &[
                        ("catalog", json!(current_owner.as_str())),
                        ("zone", json!(apex.as_str())),
                    ],
                );
                state.remove_zone(&apex);
                if let Some(cat) = state.catalogs.get_mut(&current_owner) {
                    cat.members.remove(&apex);
                }
            }
            Some(owner) if owner != current_owner => {
                handoff_catalog_member(
                    state,
                    &apex,
                    &current_owner,
                    &owner,
                    &keys,
                    now,
                    &mut added,
                )?;
            }
            Some(owner) => {
                maybe_reset_owned_member(state, &apex, &owner, &keys, now, &mut added)?;
            }
        }
    }

    let claimed: Vec<String> = state.catalog_claims.members.keys().cloned().collect();
    for apex in claimed {
        if let Some(arc) = state.zone_arc(&apex) {
            match lock_zone(&arc).role.clone() {
                ZoneRole::Static | ZoneRole::Catalog => continue,
                ZoneRole::CatalogMember { .. } => continue,
            }
        }
        let Some(owner) = desired_catalog_owner(&state.catalog_claims, state, &apex) else {
            continue;
        };
        add_owned_member(state, &apex, &owner, &keys, now, &mut added)?;
    }

    let live_members: std::collections::BTreeSet<String> = loaded_catalog_members(state);
    for cat in state.catalogs.values_mut() {
        cat.members.retain(|apex, _| live_members.contains(apex));
    }

    emit_catalog_clashes(state);
    Ok(added)
}

fn add_owned_member(
    state: &mut ServeState,
    apex: &str,
    owner: &str,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
    added: &mut Vec<String>,
) -> Result<()> {
    let Some(member) = state
        .catalogs
        .get(owner)
        .and_then(|c| c.advertised.get(apex).cloned())
    else {
        return Ok(());
    };
    let mut runtime = state
        .catalogs
        .get(owner)
        .cloned()
        .with_context(|| format!("catalog runtime {owner}"))?;
    let props = member_props_for(&runtime, &runtime.xfr_bundle, &member);
    add_catalog_member(
        state,
        owner,
        &member,
        keys,
        now,
        &mut runtime,
        props.as_ref(),
    )?;
    if let Some(info) = runtime.members.remove(apex) {
        if let Some(cat) = state.catalogs.get_mut(owner) {
            cat.members.insert(apex.to_string(), info);
        }
        added.push(apex.to_string());
    }
    Ok(())
}

fn maybe_reset_owned_member(
    state: &mut ServeState,
    apex: &str,
    owner: &str,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
    added: &mut Vec<String>,
) -> Result<()> {
    let Some(member) = state
        .catalogs
        .get(owner)
        .and_then(|c| c.advertised.get(apex).cloned())
    else {
        return Ok(());
    };
    let runtime = state
        .catalogs
        .get(owner)
        .cloned()
        .with_context(|| format!("catalog runtime {owner}"))?;
    let tpl_name = select_template(&member, &runtime.default_template, &runtime.groups);
    let props = member_props_for(&runtime, &runtime.xfr_bundle, &member);
    let props_fp = props.as_ref().map(|p| p.fingerprint()).unwrap_or(0);
    let Some(info) = runtime.members.get(apex).cloned() else {
        // Zone is loaded under this catalog but members map missed it; record it.
        if let Some(cat) = state.catalogs.get_mut(owner) {
            cat.members.insert(
                apex.to_string(),
                MemberInfo {
                    label: member.label.clone(),
                    template: tpl_name,
                    props_fingerprint: props_fp,
                },
            );
        }
        return Ok(());
    };
    let reason = if info.label != member.label {
        Some("label_change")
    } else if info.template != tpl_name {
        Some("template_change")
    } else if info.props_fingerprint != props_fp {
        Some("xfr_props_change")
    } else {
        None
    };
    let Some(reason) = reason else {
        return Ok(());
    };
    emit_lifecycle(
        "catalog.member_reset",
        &[
            ("catalog", json!(owner)),
            ("zone", json!(apex)),
            ("reason", json!(reason)),
        ],
    );
    state.remove_zone(apex);
    if let Some(cat) = state.catalogs.get_mut(owner) {
        cat.members.remove(apex);
    }
    add_owned_member(state, apex, owner, keys, now, added)
}

fn handoff_catalog_member(
    state: &mut ServeState,
    apex: &str,
    from: &str,
    to: &str,
    keys: &crate::inline::tsig::TsigKeyStore,
    now: i64,
    added: &mut Vec<String>,
) -> Result<()> {
    let Some(member) = state
        .catalogs
        .get(to)
        .and_then(|c| c.advertised.get(apex).cloned())
    else {
        // New owner has not successfully parsed this member yet; keep serving.
        return Ok(());
    };
    let to_rt = state
        .catalogs
        .get(to)
        .cloned()
        .with_context(|| format!("catalog runtime {to}"))?;
    let tpl_name = select_template(&member, &to_rt.default_template, &to_rt.groups);
    let props = member_props_for(&to_rt, &to_rt.xfr_bundle, &member);
    let props_fp = props.as_ref().map(|p| p.fingerprint()).unwrap_or(0);
    let compatible = state
        .catalogs
        .get(from)
        .and_then(|c| c.members.get(apex))
        .is_some_and(|info| {
            info.label == member.label
                && info.template == tpl_name
                && info.props_fingerprint == props_fp
        });
    if compatible {
        if let Some(arc) = state.zone_arc(apex) {
            lock_zone(&arc).role = ZoneRole::CatalogMember {
                catalog: to.to_string(),
            };
        }
        if let Some(info) = state
            .catalogs
            .get_mut(from)
            .and_then(|c| c.members.remove(apex))
        {
            if let Some(cat) = state.catalogs.get_mut(to) {
                cat.members.insert(apex.to_string(), info);
            }
        }
        emit_lifecycle(
            "catalog.member_handoff",
            &[
                ("zone", json!(apex)),
                ("from", json!(from)),
                ("to", json!(to)),
            ],
        );
        return Ok(());
    }
    emit_lifecycle(
        "catalog.member_reset",
        &[
            ("catalog", json!(to)),
            ("zone", json!(apex)),
            ("reason", json!("owner_handoff")),
            ("from", json!(from)),
        ],
    );
    state.remove_zone(apex);
    if let Some(cat) = state.catalogs.get_mut(from) {
        cat.members.remove(apex);
    }
    add_owned_member(state, apex, to, keys, now, added)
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
        let kek = if let Some(blob) = &z.keys_kek_tpm {
            crate::crypto::store::KekSource::Tpm {
                blob: blob.clone(),
                server: z.keys_kek_tpm_server.clone(),
            }
        } else {
            match &z.keys_kek_file {
                Some(p) => crate::crypto::store::KekSource::File(p.clone()),
                None => crate::crypto::store::KekSource::EphemeralGenerate,
            }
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
    sig0_keys: &crate::inline::sig0::Sig0KeyStore,
    now: i64,
    role: ZoneRole,
    memory_limit: Option<usize>,
    live_store: Option<Arc<LiveStateStore>>,
    ignore_bad_import_zonemd: bool,
) -> Result<ZoneRuntime> {
    let memory_capped = memory_limit.is_some();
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
            sig0_keys,
            now,
            role,
            memory_limit,
            live_store,
            dnssec_mode,
            ignore_bad_import_zonemd,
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
    zone.memory_limit = memory_limit;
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
        zone.signals = crate::inline::signals::load_signals_sidecar(&z.key_dir)?
            .unwrap_or_else(|| z.signals.clone());
        crate::inline::signals::recover_signal_owners(&mut zone)?;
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
                    z.dnskey_ttl,
                    &z.apex_txt,
                    z.backend_version_rr_enabled(),
                )
                .with_context(|| format!("bootstrap {}", boot.display()))?;
            } else if z.has_upstream() {
                bootstrap_from_upstreams(
                    &mut zone,
                    z,
                    keys,
                    sig0_keys,
                    now,
                    ignore_bad_import_zonemd,
                )?;
            } else if empty {
                bail!(
                    "zone {}: empty store needs bootstrap path or ingress.upstream",
                    z.name
                );
            }
        } else if z.has_upstream() {
            bootstrap_from_upstreams(&mut zone, z, keys, sig0_keys, now, ignore_bad_import_zonemd)?;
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
        crate::inline::serve::persist_journal(zone.store.as_ref(), &empty, &z.name, "load")?;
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
                sig0: u.sig0.as_ref().and_then(|n| sig0_keys.get(n).cloned()),
                gss: u.gss,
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

    // Unclean shutdown recovery (periodic + durable): in-RAM pending diffs are
    // lost across restart. Mark dirty and force a full working→published copy
    // so a later mutation cannot diff-apply a partial change set onto a stale
    // published generation (broken NSEC3 / mismatched apex RRSIGs).
    let mut pending = PendingPublish::default();
    if let Some(ref view) = published {
        let work = zone.soa_serial();
        let pub_serial = published_serial(view, zone.store.as_ref()).unwrap_or(work);
        let dirty_saved = zone.store.load_publish_dirty().unwrap_or(false);
        if work != pub_serial || denial_rebuilt || dirty_saved {
            let interval = std::time::Duration::from_secs(z.publish_interval_secs.max(1));
            pending.dirty = true;
            pending.journal_reset = true;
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
                    ("denial_rebuilt", json!(denial_rebuilt)),
                    ("dirty_saved", json!(dirty_saved)),
                    (
                        "detail",
                        json!(
                            "working generation unpublished after restart; full publish recovery"
                        ),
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

    let mut rt = ZoneRuntime {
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
        allow_update_sig0: z.allow_update_sig0.clone(),
        transfer_sig0_keys: z.transfer_sig0_keys.clone(),
        allow_gss_principals: z.allow_gss_principals.clone(),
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
        signals_last_tick: None,
        publish,
        serial_policy: z.serial_policy,
        published,
        pending,
        zonemd: z.zonemd,
        zonemd_scheme: z.zonemd_scheme,
        zonemd_ttl: z.zonemd_ttl,
        merkle3,
        stream_zonemd_good: None,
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
        refreshing: false,
        live_store,
        multi_signer: z.multi_signer.clone(),
        offline_ksk: z.offline_ksk.clone(),
        dnssec_mode,
        out_xfr_busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    // Re-apply roll CDS overlay after restore. zone.redb may still hold a
    // pre-restart CDS set, and sidecars no longer carry live roll state.
    if !rt.key_dir.as_os_str().is_empty() && !rt.is_unsign() {
        if let Ok((_, Some(diff))) = rt.reload_keys_for_roll(now) {
            rt.pending.note_diff(diff);
        }
    }
    if rt.zonemd.is_some() && !rt.publish.is_periodic() {
        if let Ok(snap) = crate::inline::store::snapshot_memory(rt.zone.store.as_ref()) {
            rt.stream_zonemd_good = Some(snap);
        }
    }
    Ok(rt)
}

fn load_zone_runtime_unsign(
    z: &ResolvedZone,
    keys: &crate::inline::tsig::TsigKeyStore,
    sig0_keys: &crate::inline::sig0::Sig0KeyStore,
    now: i64,
    role: ZoneRole,
    memory_limit: Option<usize>,
    live_store: Option<Arc<LiveStateStore>>,
    dnssec_mode: crate::inline::dnssec_mode::DnssecMode,
    ignore_bad_import_zonemd: bool,
) -> Result<ZoneRuntime> {
    let memory_capped = memory_limit.is_some();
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
    zone.memory_limit = memory_limit;

    let empty = zone.store.backend_is_empty()?;
    if empty || z.rebootstrap {
        if let Some(boot) = &z.bootstrap {
            if boot.exists() {
                crate::inline::bootstrap::bootstrap_from_zonefile_full(
                    &mut zone,
                    boot,
                    now,
                    z.dnskey_ttl,
                    &z.apex_txt,
                    z.backend_version_rr_enabled(),
                )
                .with_context(|| format!("bootstrap {}", boot.display()))?;
                // Bootstrap injects DNSKEY for signed mode; strip for unsign.
                ingress::strip_local_dnssec(&mut zone)?;
            } else if z.has_upstream() {
                bootstrap_from_upstreams_with(
                    &mut zone,
                    z,
                    keys,
                    sig0_keys,
                    now,
                    dnssec_mode,
                    ignore_bad_import_zonemd,
                )?;
            } else if empty {
                bail!(
                    "zone {}: empty store needs bootstrap path or ingress.upstream",
                    z.name
                );
            }
        } else if z.has_upstream() {
            bootstrap_from_upstreams_with(
                &mut zone,
                z,
                keys,
                sig0_keys,
                now,
                dnssec_mode,
                ignore_bad_import_zonemd,
            )?;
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
                sig0: u.sig0.as_ref().and_then(|n| sig0_keys.get(n).cloned()),
                gss: u.gss,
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
        allow_update_sig0: z.allow_update_sig0.clone(),
        transfer_sig0_keys: z.transfer_sig0_keys.clone(),
        allow_gss_principals: z.allow_gss_principals.clone(),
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
        signals_last_tick: None,
        publish,
        serial_policy: z.serial_policy,
        published,
        pending,
        zonemd: None,
        zonemd_scheme: z.zonemd_scheme,
        zonemd_ttl: z.zonemd_ttl,
        merkle3: None,
        stream_zonemd_good: None,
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
        refreshing: false,
        live_store,
        multi_signer: z.multi_signer.clone(),
        offline_ksk: z.offline_ksk.clone(),
        dnssec_mode,
        out_xfr_busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    })
}

fn bootstrap_from_upstreams_with(
    zone: &mut InlineZone,
    z: &ResolvedZone,
    keys: &crate::inline::tsig::TsigKeyStore,
    sig0_keys: &crate::inline::sig0::Sig0KeyStore,
    now: i64,
    dnssec: crate::inline::dnssec_mode::DnssecMode,
    ignore_bad_import_zonemd: bool,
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
        let sig0 = u.sig0.as_ref().and_then(|n| sig0_keys.get(n).cloned());
        let plan = ingress::RefreshFetchPlan {
            apex: zone.cfg.apex.clone(),
            empty: zone.store.backend_is_empty()?,
            local_serial: ingress::ingress_serial(zone),
            local_soa_rdata: Vec::new(),
            spool_dir: z.data_dir.clone(),
            working_gen: None,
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
                sig0,
                gss: u.gss,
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
                    ignore_bad_import_zonemd,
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
    sig0_keys: &crate::inline::sig0::Sig0KeyStore,
    now: i64,
    ignore_bad_import_zonemd: bool,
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
        let sig0 = u.sig0.as_ref().and_then(|n| sig0_keys.get(n).cloned());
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
            &crate::inline::client::ConnectOpts {
                tls: u.tls,
                tls_opts: crate::inline::tls::ClientTlsOpts {
                    server_name: u.tls_server_name.clone(),
                    ca_file: u.tls_ca.clone(),
                    insecure: u.tls_insecure,
                    client_cert_file: u.tls_client_cert.clone(),
                    client_key_file: u.tls_client_key.clone(),
                },
                sig0,
                gss: u.gss,
            },
            &z.apex_txt,
            z.backend_version_rr_enabled(),
            ignore_bad_import_zonemd,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::config::load_file;
    use crate::inline::serve::lock_zone;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    fn write_zone(path: &Path, apex: &str, serial: u32) {
        fs::write(
            path,
            format!(
                "\
{apex} 3600 IN SOA ns.{apex} admin.{apex} {serial} 7200 3600 1209600 3600
{apex} 3600 IN NS ns.{apex}
ns.{apex} 3600 IN A 192.0.2.1
www.{apex} 3600 IN A 192.0.2.10
"
            ),
        )
        .unwrap();
    }

    fn write_catalog(path: &Path, apex: &str, serial: u32, members: &[(&str, &str)]) {
        let mut body = format!(
            "\
{apex} 3600 IN SOA ns.{apex} admin.{apex} {serial} 7200 3600 1209600 3600
{apex} 3600 IN NS ns.{apex}
ns.{apex} 3600 IN A 192.0.2.1
version.{apex} 3600 IN TXT \"2\"
"
        );
        for (label, member) in members {
            body.push_str(&format!("{label}.zones.{apex} 3600 IN PTR {member}\n"));
        }
        fs::write(path, body).unwrap();
    }

    fn keygen(root: &Path, apex: &str) {
        let dir = root.join(apex.trim_end_matches('.'));
        fs::create_dir_all(&dir).unwrap();
        generate_key(apex, Algorithm::Ed25519, true, 0, &dir).unwrap();
    }

    fn member_owner(state: &ServeState, apex: &str) -> String {
        let arc = state.zone_arc(apex).expect(apex);
        let rt = lock_zone(&arc);
        match &rt.role {
            ZoneRole::CatalogMember { catalog } => catalog.clone(),
            ZoneRole::Static => "static".into(),
            ZoneRole::Catalog => apex.into(),
        }
    }

    fn two_catalog_toml(dir: &Path, first: &str, second: &str) -> std::path::PathBuf {
        let cfg = dir.join("inline.toml");
        fs::write(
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
"#,
                first = first,
                second = second,
            ),
        )
        .unwrap();
        cfg
    }

    fn setup_two_catalogs(dir: &Path) {
        let keys = dir.join("keys");
        let zones = dir.join("zones");
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&zones).unwrap();
        fs::create_dir_all(dir.join("data")).unwrap();
        for apex in ["cat-a.example.", "cat-b.example.", "member.example."] {
            keygen(&keys, apex);
        }
        write_catalog(
            &zones.join("cat-a.example.zone"),
            "cat-a.example.",
            1,
            &[("m1", "member.example.")],
        );
        write_catalog(
            &zones.join("cat-b.example.zone"),
            "cat-b.example.",
            1,
            &[("m9", "member.example.")],
        );
        write_zone(&zones.join("member.example.zone"), "member.example.", 1);
    }

    #[test]
    fn catalog_clash_keeps_first_advertiser() {
        let dir = TempDir::new().unwrap();
        setup_two_catalogs(dir.path());
        // setup_two_catalogs overwrote cat-a zone file; rewrite catalogs after write_zone.
        write_catalog(
            &dir.path().join("zones/cat-a.example.zone"),
            "cat-a.example.",
            1,
            &[("m1", "member.example.")],
        );
        write_catalog(
            &dir.path().join("zones/cat-b.example.zone"),
            "cat-b.example.",
            1,
            &[("m9", "member.example.")],
        );
        let cfg_path = two_catalog_toml(dir.path(), "cat-a.example.", "cat-b.example.");
        let cfg = load_file(&cfg_path).unwrap();
        let state = serve_state_from_config(&cfg).unwrap();
        assert_eq!(member_owner(&state, "member.example."), "cat-a.example.");
        assert!(state.catalogs["cat-a.example."]
            .members
            .contains_key("member.example."));
        assert!(!state.catalogs["cat-b.example."]
            .members
            .contains_key("member.example."));
        assert_eq!(
            state.catalog_claims.oldest_catalog("member.example."),
            Some("cat-a.example.")
        );
    }

    #[test]
    fn catalog_clash_later_toml_catalog_can_win_if_listed_first() {
        let dir = TempDir::new().unwrap();
        setup_two_catalogs(dir.path());
        write_catalog(
            &dir.path().join("zones/cat-a.example.zone"),
            "cat-a.example.",
            1,
            &[("m1", "member.example.")],
        );
        write_catalog(
            &dir.path().join("zones/cat-b.example.zone"),
            "cat-b.example.",
            1,
            &[("m9", "member.example.")],
        );
        // Cold start observes catalogs in TOML order; listing B first makes B the oldest advertiser.
        let cfg_path = two_catalog_toml(dir.path(), "cat-b.example.", "cat-a.example.");
        let cfg = load_file(&cfg_path).unwrap();
        let state = serve_state_from_config(&cfg).unwrap();
        assert_eq!(member_owner(&state, "member.example."), "cat-b.example.");
    }

    #[test]
    fn catalog_clash_restart_keeps_persisted_owner_after_toml_reorder() {
        let dir = TempDir::new().unwrap();
        setup_two_catalogs(dir.path());
        write_catalog(
            &dir.path().join("zones/cat-a.example.zone"),
            "cat-a.example.",
            1,
            &[("m1", "member.example.")],
        );
        write_catalog(
            &dir.path().join("zones/cat-b.example.zone"),
            "cat-b.example.",
            1,
            &[("m9", "member.example.")],
        );
        let cfg_path = two_catalog_toml(dir.path(), "cat-b.example.", "cat-a.example.");
        let cfg = load_file(&cfg_path).unwrap();
        {
            let state = serve_state_from_config(&cfg).unwrap();
            assert_eq!(member_owner(&state, "member.example."), "cat-b.example.");
        }
        let cfg_path = two_catalog_toml(dir.path(), "cat-a.example.", "cat-b.example.");
        let cfg = load_file(&cfg_path).unwrap();
        let state = serve_state_from_config(&cfg).unwrap();
        assert_eq!(
            member_owner(&state, "member.example."),
            "cat-b.example.",
            "persisted oldest advertiser must survive restart and TOML reorder"
        );
    }

    #[test]
    fn catalog_clash_handoff_when_owner_drops_member() {
        let dir = TempDir::new().unwrap();
        setup_two_catalogs(dir.path());
        write_catalog(
            &dir.path().join("zones/cat-a.example.zone"),
            "cat-a.example.",
            1,
            &[("m1", "member.example.")],
        );
        write_catalog(
            &dir.path().join("zones/cat-b.example.zone"),
            "cat-b.example.",
            1,
            &[("m9", "member.example.")],
        );
        let cfg_path = two_catalog_toml(dir.path(), "cat-a.example.", "cat-b.example.");
        let cfg = load_file(&cfg_path).unwrap();
        let mut state = serve_state_from_config(&cfg).unwrap();
        assert_eq!(member_owner(&state, "member.example."), "cat-a.example.");

        write_catalog(
            &dir.path().join("zones/cat-a.example.zone"),
            "cat-a.example.",
            2,
            &[],
        );
        {
            let arc = state.zone_arc("cat-a.example.").unwrap();
            let mut rt = lock_zone(&arc);
            crate::inline::bootstrap::bootstrap_from_zonefile(
                &mut rt.zone,
                &dir.path().join("zones/cat-a.example.zone"),
                time::OffsetDateTime::now_utc().unix_timestamp(),
                3600,
            )
            .unwrap();
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        sync_catalog_members(&mut state, "cat-a.example.", now).unwrap();
        assert_eq!(member_owner(&state, "member.example."), "cat-b.example.");
    }

    #[test]
    fn static_zone_beats_catalog_member_claim() {
        let dir = TempDir::new().unwrap();
        setup_two_catalogs(dir.path());
        write_catalog(
            &dir.path().join("zones/cat-a.example.zone"),
            "cat-a.example.",
            1,
            &[("m1", "member.example.")],
        );
        write_catalog(
            &dir.path().join("zones/cat-b.example.zone"),
            "cat-b.example.",
            1,
            &[],
        );
        let keys = dir.path().join("keys/member.example");
        let cfg = dir.path().join("inline.toml");
        fs::write(
            &cfg,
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
[[zones]]
name = "member.example."
bootstrap = "zones/member.example.zone"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[catalogs]]
name = "cat-a.example."
template = "sec"
bootstrap = "zones/cat-a.example.zone"
[catalogs.denial]
mode = "nsec"
[catalogs.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let _ = keys;
        let cfg = load_file(&cfg).unwrap();
        let state = serve_state_from_config(&cfg).unwrap();
        assert_eq!(member_owner(&state, "member.example."), "static");
        assert!(state.zone_arc("member.example.").is_some());
    }

    #[test]
    fn periodic_restart_full_publishes_unpublished_working_set() {
        use crate::inline::apply::{apply_rr_delta_with, ApplyOpts, UnsignedDelta};
        use crate::rr::types::T_A;

        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        let zones = dir.path().join("zones");
        fs::create_dir_all(&keys).unwrap();
        fs::create_dir_all(&zones).unwrap();
        fs::create_dir_all(dir.path().join("data")).unwrap();
        keygen(&keys, "restart.example.");
        write_zone(&zones.join("restart.example.zone"), "restart.example.", 1);
        let cfg_path = dir.path().join("inline.toml");
        fs::write(
            &cfg_path,
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
memory_limit = "256M"
[paths]
keys_root = "keys"
zones_root = "zones"
data_root = "data"
[[zones]]
name = "restart.example."
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "periodic"
publish_interval = "1h"
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
        )
        .unwrap();
        let cfg = load_file(&cfg_path).unwrap();

        {
            let state = serve_state_from_config(&cfg).unwrap();
            let arc = state.zone_arc("restart.example.").unwrap();
            let mut rt = lock_zone(&arc);
            rt.publish_now_manual().unwrap();
            let diff = apply_rr_delta_with(
                &mut rt.zone,
                &[UnsignedDelta::add(
                    "pre.restart.example.",
                    T_A,
                    300,
                    vec![192, 0, 2, 9],
                )],
                ApplyOpts {
                    bump_serial: false,
                    ..ApplyOpts::default()
                },
            )
            .unwrap();
            rt.after_mutation(crate::inline::publish::MutationKind::Diff(diff))
                .unwrap();
            assert!(rt.pending.dirty);
            assert!(rt.zone.store.load_publish_dirty().unwrap());
        }

        let state = serve_state_from_config(&cfg).unwrap();
        let arc = state.zone_arc("restart.example.").unwrap();
        {
            let mut rt = lock_zone(&arc);
            assert!(
                rt.pending.journal_reset,
                "restart must full-copy published tables"
            );
            assert!(rt.pending.dirty);
            // A post-restart mutation must not drop the full-copy recovery.
            let diff = apply_rr_delta_with(
                &mut rt.zone,
                &[UnsignedDelta::add(
                    "post.restart.example.",
                    T_A,
                    300,
                    vec![192, 0, 2, 10],
                )],
                ApplyOpts {
                    bump_serial: false,
                    ..ApplyOpts::default()
                },
            )
            .unwrap();
            rt.after_mutation(crate::inline::publish::MutationKind::Diff(diff))
                .unwrap();
            assert!(rt.pending.journal_reset);
            rt.publish_now_manual().unwrap();
            assert!(!rt.zone.store.load_publish_dirty().unwrap());
        }

        let rt = lock_zone(&arc);
        let redb = rt.zone.store.as_redb().expect("durable store");
        let mut published = Vec::new();
        redb.for_each_published_data(&mut |_, data| {
            published.push(data.owner.clone());
            Ok(true)
        })
        .unwrap();
        assert!(
            published.iter().any(|o| o == "pre.restart.example."),
            "pre-restart owner missing from published: {published:?}"
        );
        assert!(
            published.iter().any(|o| o == "post.restart.example."),
            "post-restart owner missing from published: {published:?}"
        );
    }
}
