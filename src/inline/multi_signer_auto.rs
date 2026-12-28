//! Observe parent DS/NS and peer DNSKEY/CDS/NS, then auto-advance a recipe.

use crate::crypto::peer_dnskey::{
    save_peer_dnskeys_sidecar, validate_peers_against_local, PeerDnskey, PeerDnskeyOrigin,
};
use crate::crypto::rollover::TimingPolicy;
use crate::inline::dnsmsg::parse_message;
use crate::inline::multi_signer_recipe::{
    decide_auto, load_recipe, save_recipe, soak_secs_for, AutoAction, MultiSignerRecipe,
    RecipeKind, RecipeObservations, RecipePhase,
};
use crate::inline::parent_ds::{query_parent_ds_with_ttl, query_parent_ns_all, tcp_query};
use crate::inline::serve::{lock_state, lock_zone, EgressPlan, ServeState, ZoneRuntime};
use crate::inline::state::InlineZone;
use crate::name::wire::from_wire_name;
use crate::rr::types;
use anyhow::Result;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Tick every zone that has an active multi-signer recipe.
pub fn tick_all(state: &Arc<Mutex<ServeState>>) {
    let apexes = {
        let st = lock_state(state);
        st.zones
            .iter()
            .filter_map(|(a, z)| {
                let rt = lock_zone(z);
                if rt.key_dir.as_os_str().is_empty() {
                    return None;
                }
                match load_recipe(&rt.key_dir) {
                    Ok(Some(r)) if r.phase != RecipePhase::Done && !r.stalled => Some(a.clone()),
                    _ => None,
                }
            })
            .collect::<Vec<_>>()
    };
    for apex in apexes {
        if let Err(e) = tick_zone(state, &apex) {
            let mut ev = crate::inline::observe::WideEvent::new("multi_signer.recipe");
            ev.set_str("zone", &apex);
            ev.error(format!("{e:#}"));
        }
    }
}

fn tick_zone(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<()> {
    let snap = {
        let st = lock_state(state);
        let Some(arc) = st.zone_arc(apex) else {
            return Ok(());
        };
        let rt = lock_zone(&arc);
        let Some(recipe) = load_recipe(&rt.key_dir)? else {
            return Ok(());
        };
        if recipe.stalled || recipe.phase == RecipePhase::Done {
            return Ok(());
        }
        Snapshot::from_runtime(&rt, recipe, &st.tsig)?
    };

    let obs = observe(&snap);
    let keys_already = {
        let st = lock_state(state);
        st.zone_arc(apex)
            .map(|arc| peer_keys_present(&lock_zone(&arc), &snap.recipe))
            .unwrap_or(false)
    };
    if snap.recipe.kind == RecipeKind::Join
        && snap.recipe.phase == RecipePhase::Started
        && !keys_already
    {
        if let Err(e) = maybe_import_peer_keys(state, apex, &snap) {
            let mut ev = crate::inline::observe::WideEvent::new("multi_signer.peer_import");
            ev.set_str("zone", apex);
            ev.error(format!("{e:#}"));
        }
    }

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let arc = {
        let st = lock_state(state);
        match st.zone_arc(apex) {
            Some(a) => a,
            None => return Ok(()),
        }
    };
    let mut egress = EgressPlan::none();
    {
        let mut rt = lock_zone(&arc);
        let Some(mut recipe) = load_recipe(&rt.key_dir)? else {
            return Ok(());
        };
        if recipe.stalled || recipe.phase == RecipePhase::Done {
            return Ok(());
        }
        if recipe.in_parent_wait() && recipe.wait_started_at.is_none() {
            recipe.wait_started_at = Some(now);
            recipe.updated_at = now;
            save_recipe(&rt.key_dir, Some(&recipe))?;
        }
        if recipe.soak_until.is_none() {
            if let Some(secs) = soak_secs_for(&recipe, &obs) {
                recipe.soak_until = Some(now.saturating_add(secs as i64));
                recipe.updated_at = now;
                recipe.refresh_next_action();
                save_recipe(&rt.key_dir, Some(&recipe))?;
            }
        }
        // Recompute peer-keys after a possible import.
        let mut obs = obs;
        obs.peer_keys_present = peer_keys_present(&rt, &recipe);
        match decide_auto(&recipe, &obs, now, rt.multi_signer.step_timeout) {
            AutoAction::None => {}
            AutoAction::Stall(reason) => {
                recipe.stalled = true;
                recipe.last_error = Some(reason);
                recipe.updated_at = now;
                recipe.refresh_next_action();
                save_recipe(&rt.key_dir, Some(&recipe))?;
                let mut ev = crate::inline::observe::WideEvent::new("multi_signer.stalled");
                ev.set_str("zone", apex);
                ev.set_str("phase", recipe.phase.as_str());
                ev.finish();
            }
            AutoAction::Advance => {
                egress = crate::inline::control::ops::apply_recipe_advance(
                    &mut rt,
                    &mut recipe,
                    crate::inline::multi_signer_recipe::RecipeAck::None,
                    Some(&obs),
                    now,
                    false,
                )?;
            }
        }
    }
    egress.execute();
    Ok(())
}

struct Snapshot {
    apex: String,
    recipe: MultiSignerRecipe,
    parent_ds: Option<crate::inline::parent_ds::ParentDsConfig>,
    parent_tsig: Option<crate::inline::tsig::TsigKey>,
    local_cds_tags: BTreeSet<u16>,
    child_ns: BTreeSet<String>,
    dnskey_ttl: u32,
    data_ttl: u32,
    ns_ttl: u32,
    timing: TimingPolicy,
    peer_targets: Vec<String>,
    local_dnskey_rdata: BTreeSet<Vec<u8>>,
    timeout: Duration,
}

impl Snapshot {
    fn from_runtime(
        rt: &ZoneRuntime,
        recipe: MultiSignerRecipe,
        tsig_store: &crate::inline::tsig::TsigKeyStore,
    ) -> Result<Self> {
        let parent_tsig = match rt.parent_ds.as_ref() {
            Some(cfg) => cfg.resolve_tsig(tsig_store).ok().flatten(),
            None => None,
        };
        let timeout_ms = rt.parent_ds.as_ref().map(|c| c.timeout_ms).unwrap_or(5_000);
        let timing = rt.effective_strategy().timing.clone().unwrap_or_default();
        let apex_view = read_apex(&rt.zone)?;
        let local_cds_tags = apex_view.cds_tags;
        let child_ns = apex_view.ns;
        let dnskey_ttl = apex_view.dnskey_ttl;
        let data_ttl = apex_view.data_ttl;
        let ns_ttl = apex_view.ns_ttl;
        let local_dnskey_rdata = apex_view.dnskey_rdata;
        let mut peer_targets = Vec::new();
        for ns in recipe.nameservers.iter().chain(rt.zone.peer_ns.iter()) {
            if ns.provider != recipe.provider && recipe.kind == RecipeKind::Join {
                continue;
            }
            for a in ns.a.iter().chain(ns.aaaa.iter()) {
                peer_targets.push(format_peer_target(a));
            }
        }
        peer_targets.sort();
        peer_targets.dedup();
        // Keep peer polls short so an unreachable joining NS cannot stall resign.
        let cap = if rt.multi_signer.peer_poll_timeout_ms == 0 {
            crate::tune::multi_signer_peer_poll_cap_ms()
        } else {
            rt.multi_signer.peer_poll_timeout_ms
        };
        let timeout = Duration::from_millis(timeout_ms.min(cap));
        Ok(Self {
            apex: rt.apex().to_string(),
            recipe,
            parent_ds: rt.parent_ds.clone(),
            parent_tsig,
            local_cds_tags,
            child_ns,
            dnskey_ttl: dnskey_ttl.max(timing.ttl_dnskey),
            data_ttl: if data_ttl == 0 {
                timing.effective_ttl_data()
            } else {
                data_ttl
            },
            ns_ttl: ns_ttl.max(1),
            timing,
            peer_targets,
            local_dnskey_rdata,
            timeout,
        })
    }
}

fn format_peer_target(addr: &str) -> String {
    if addr.contains(':') && !addr.starts_with('[') {
        format!("[{addr}]:53")
    } else if addr.contains(':') {
        addr.to_string()
    } else {
        format!("{addr}:53")
    }
}

struct ApexView {
    cds_tags: BTreeSet<u16>,
    ns: BTreeSet<String>,
    dnskey_ttl: u32,
    data_ttl: u32,
    ns_ttl: u32,
    dnskey_rdata: BTreeSet<Vec<u8>>,
}

fn read_apex(zone: &InlineZone) -> Result<ApexView> {
    let mut view = ApexView {
        cds_tags: BTreeSet::new(),
        ns: BTreeSet::new(),
        dnskey_ttl: 0,
        data_ttl: 0,
        ns_ttl: 0,
        dnskey_rdata: BTreeSet::new(),
    };
    if let Some(entry) = zone.store.get_data(&zone.apex_key()?)? {
        for r in &entry.records {
            match r.rtype {
                types::T_CDS if r.rdata.len() >= 2 => {
                    view.cds_tags
                        .insert(u16::from_be_bytes([r.rdata[0], r.rdata[1]]));
                }
                types::T_NS => {
                    if let Ok((name, _)) = from_wire_name(&r.rdata) {
                        view.ns.insert(InlineZone::normalize_owner(&name));
                    }
                    view.ns_ttl = view.ns_ttl.max(r.ttl);
                }
                types::T_DNSKEY => {
                    view.dnskey_ttl = view.dnskey_ttl.max(r.ttl);
                    view.dnskey_rdata.insert(r.rdata.clone());
                }
                types::T_SOA | types::T_RRSIG | types::T_NSEC | types::T_NSEC3 | types::T_CSYNC => {
                }
                _ => view.data_ttl = view.data_ttl.max(r.ttl),
            }
        }
    }
    Ok(view)
}

fn observe(snap: &Snapshot) -> RecipeObservations {
    let mut obs = RecipeObservations {
        dnskey_ttl: snap.dnskey_ttl,
        data_ttl: snap.data_ttl,
        ns_ttl: snap.ns_ttl,
        secondary_publish_secs: snap.timing.propagation_delay,
        ds_ttl: snap.timing.ttl_ds,
        ..RecipeObservations::default()
    };
    if let Some(cfg) = snap.parent_ds.as_ref() {
        if let Ok((ds, ttl)) = query_parent_ds_with_ttl(cfg, &snap.apex, snap.parent_tsig.as_ref())
        {
            if ttl > 0 {
                obs.ds_ttl = ttl;
            }
            let parent_tags: BTreeSet<u16> = ds.iter().map(|d| d.key_tag).collect();
            obs.parent_ds_covers_cds = !snap.local_cds_tags.is_empty()
                && snap.local_cds_tags.iter().all(|t| parent_tags.contains(t));
            obs.parent_ds_missing_removed_seps = snap
                .recipe
                .removed_sep_tags
                .iter()
                .all(|t| !parent_tags.contains(t));
        }
        if let Ok(parent_ns) = query_parent_ns_all(cfg, &snap.apex, snap.parent_tsig.as_ref()) {
            if parent_ns.ttl > 0 {
                obs.ns_ttl = obs.ns_ttl.max(parent_ns.ttl);
            }
            let parent_set: BTreeSet<String> = parent_ns.names.into_iter().collect();
            obs.parent_ns_matches_child = parent_set == snap.child_ns;
        }
    }
    // Peer DNSKEY / CDS / NS while join is still waiting for keys.
    if snap.recipe.kind == RecipeKind::Join
        && snap.recipe.phase == RecipePhase::Started
        && !snap.recipe.provider.is_empty()
    {
        for target in &snap.peer_targets {
            let _ = query_peer_rrset(target, &snap.apex, types::T_DNSKEY, snap.timeout);
            let _ = query_peer_rrset(target, &snap.apex, types::T_CDS, snap.timeout);
            let _ = query_peer_rrset(target, &snap.apex, types::T_NS, snap.timeout);
        }
    }
    obs
}

fn peer_keys_present(rt: &ZoneRuntime, recipe: &MultiSignerRecipe) -> bool {
    rt.zone.peer_dnskeys.iter().any(|p| {
        p.provider
            .as_deref()
            .is_some_and(|pr| pr == recipe.provider)
    })
}

fn query_peer_rrset(
    server: &str,
    apex: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<Vec<Vec<u8>>> {
    let buf = tcp_query(server, apex, qtype, timeout, None, false)?;
    let parsed = parse_message(&buf)?;
    if (parsed.flags & 0x0f) as u8 != crate::inline::dnsmsg::RCODE_NOERROR {
        anyhow::bail!("peer query rcode");
    }
    Ok(parsed
        .answers
        .into_iter()
        .filter(|rr| rr.rtype == qtype)
        .map(|rr| rr.rdata)
        .collect())
}

fn maybe_import_peer_keys(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    snap: &Snapshot,
) -> Result<()> {
    if snap.peer_targets.is_empty() {
        return Ok(());
    }
    let mut found = Vec::new();
    for target in &snap.peer_targets {
        if let Ok(rdatas) = query_peer_rrset(target, apex, types::T_DNSKEY, snap.timeout) {
            for rd in rdatas {
                if rd.len() < 5 {
                    continue;
                }
                if snap.local_dnskey_rdata.contains(&rd) {
                    continue;
                }
                found.push(rd);
            }
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    found.sort();
    found.dedup();
    let arc = {
        let st = lock_state(state);
        match st.zone_arc(apex) {
            Some(a) => a,
            None => return Ok(()),
        }
    };
    let mut rt = lock_zone(&arc);
    let mut next = rt.zone.peer_dnskeys.clone();
    let mut changed = false;
    for rd in found {
        let flags = u16::from_be_bytes([rd[0], rd[1]]);
        let protocol = rd[2];
        let algorithm = rd[3];
        let public_key = rd[4..].to_vec();
        let peer = match PeerDnskey::from_parts(
            flags,
            protocol,
            algorithm,
            public_key,
            Some(snap.recipe.provider.clone()),
            None,
            PeerDnskeyOrigin::Api,
        ) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if rt.zone.keys.iter().any(|k| k.key_tag == peer.key_tag) {
            continue;
        }
        if next.iter().any(|p| p.key_tag == peer.key_tag) {
            continue;
        }
        next.push(peer);
        changed = true;
    }
    if !changed {
        return Ok(());
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    validate_peers_against_local(&rt.zone.keys, &next, now, &rt.zone.cfg.sign_alg)?;
    rt.zone.peer_dnskeys = next;
    save_peer_dnskeys_sidecar(&rt.key_dir, &rt.zone.peer_dnskeys)?;
    rt.multi_signer.enabled = true;
    let (_, diff) = rt.reload_keys_for_roll(now)?;
    let egress = match diff {
        Some(d) => rt.after_mutation(crate::inline::publish::MutationKind::Diff(d))?,
        None => EgressPlan::none(),
    };
    drop(rt);
    egress.execute();
    Ok(())
}
