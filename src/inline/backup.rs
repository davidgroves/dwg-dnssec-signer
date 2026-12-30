//! Signer backup dump / restore (config + live state + key material).
//!
//! Zone RR / denial / RRSIG / journal data is omitted by default and re-fetched
//! from unsigned primaries after restore.

use crate::crypto::rollover::load_roll_state;
use crate::inline::live_state_store::LiveStateExport;
use crate::inline::serve::{lock_state, lock_zone, ServeState};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const DUMP_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignerDump {
    pub version: u32,
    pub created_at: i64,
    #[serde(default)]
    pub include_toml: bool,
    #[serde(default)]
    pub redact_secrets: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toml: Option<String>,
    pub live: LiveStateExport,
    /// apex → filename → file bytes (base64 in JSON via serde with custom? use String base64)
    pub keys: BTreeMap<String, BTreeMap<String, String>>,
    pub zones: Vec<DumpZoneNote>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DumpZoneNote {
    pub apex: String,
    pub key_dir: String,
    pub has_upstream: bool,
    pub update_acl_nonempty: bool,
    #[serde(default)]
    pub role: String,
}

#[derive(Clone, Debug, Default)]
pub struct BackupOpts {
    pub include_toml: bool,
    pub redact_secrets: bool,
    pub toml_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct RestoreOpts {
    pub apply_toml: bool,
    pub toml_dest: Option<PathBuf>,
    pub force: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct RestoreReport {
    pub zones_restored: usize,
    pub api_keys: usize,
    pub keys_written: usize,
    pub toml_written: bool,
    pub restart_required: bool,
}

/// Build a dump from the running daemon.
pub fn create_dump(state: &Arc<Mutex<ServeState>>, opts: &BackupOpts) -> Result<SignerDump> {
    let (live_store, zone_arcs) = {
        let st = lock_state(state);
        let live_store = st.live_store.clone().context(
            "live state store not configured (set paths.data_root or daemon.control_store)",
        )?;
        let zone_arcs: Vec<_> = st
            .zones
            .iter()
            .map(|(apex, arc)| (apex.clone(), Arc::clone(arc)))
            .collect();
        (live_store, zone_arcs)
    };
    let live = live_store.export_live()?;

    let mut keys = BTreeMap::new();
    let mut zones = Vec::new();
    for (apex, arc) in &zone_arcs {
        let rt = lock_zone(arc);
        zones.push(DumpZoneNote {
            apex: apex.clone(),
            key_dir: rt.key_dir.display().to_string(),
            has_upstream: rt.has_upstream(),
            update_acl_nonempty: !matches!(rt.allow_update, crate::inline::acl::PeerAcl::None),
            role: match &rt.role {
                crate::inline::serve::ZoneRole::Static => "static".into(),
                crate::inline::serve::ZoneRole::Catalog => "catalog".into(),
                crate::inline::serve::ZoneRole::CatalogMember { .. } => "catalog_member".into(),
            },
        });
        if rt.key_dir.as_os_str().is_empty() {
            continue;
        }
        let files = collect_key_dir(&rt.key_dir, opts.redact_secrets)?;
        if !files.is_empty() {
            keys.insert(apex.clone(), files);
        }
    }

    let toml = if opts.include_toml {
        opts.toml_path
            .as_ref()
            .map(|p| std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display())))
            .transpose()?
    } else {
        None
    };

    Ok(SignerDump {
        version: DUMP_VERSION,
        created_at: time::OffsetDateTime::now_utc().unix_timestamp(),
        include_toml: opts.include_toml,
        redact_secrets: opts.redact_secrets,
        toml,
        live,
        keys,
        zones,
    })
}

fn collect_key_dir(key_dir: &Path, redact: bool) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    if !key_dir.is_dir() {
        return Ok(out);
    }
    for ent in std::fs::read_dir(key_dir)
        .with_context(|| format!("reading key_dir {}", key_dir.display()))?
    {
        let ent = ent?;
        let name = ent.file_name().to_string_lossy().into_owned();
        // Skip live-state sidecars (state.redb owns them). Keep the offline-KSK
        // SKR store — it is ceremony material, not live roll state.
        if name.starts_with(".dwg-") && name != crate::crypto::offline_ksk::SKR_STORE_FILE {
            continue;
        }
        if !ent.file_type()?.is_file() {
            continue;
        }
        if redact {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".private") || lower.ends_with(".pem") {
                continue;
            }
        }
        let bytes = std::fs::read(ent.path())
            .with_context(|| format!("reading {}", ent.path().display()))?;
        out.insert(name, base64_encode(&bytes));
    }
    Ok(out)
}

/// Restore live state + key material into the running daemon.
pub fn restore_dump(
    state: &Arc<Mutex<ServeState>>,
    dump: &SignerDump,
    opts: &RestoreOpts,
) -> Result<RestoreReport> {
    if dump.version != DUMP_VERSION {
        bail!("unsupported dump version {}", dump.version);
    }
    if dump.redact_secrets && !dump.keys.is_empty() {
        // Keys map may only have public .key files — still ok.
    }

    let zone_arcs: Vec<_> = {
        let st = lock_state(state);
        st.zones.values().map(Arc::clone).collect()
    };
    if !opts.force {
        for arc in &zone_arcs {
            let rt = lock_zone(arc);
            if rt.key_dir.as_os_str().is_empty() {
                continue;
            }
            let active = rt.with_live(|| load_roll_state(&rt.key_dir).ok().flatten());
            if let Some(roll) = active {
                if !roll.phase.is_terminal() {
                    bail!(
                        "active rollover on {}; pass force=true to override",
                        rt.apex()
                    );
                }
            }
        }
    }

    let live_store = {
        let st = lock_state(state);
        st.live_store
            .clone()
            .context("live state store not configured")?
    };
    live_store.import_live(&dump.live)?;

    let mut keys_written = 0;
    for note in &dump.zones {
        let Some(files) = dump.keys.get(&note.apex) else {
            continue;
        };
        let arc = {
            let st = lock_state(state);
            st.zone_arc(&note.apex)
        };
        let key_dir = if let Some(arc) = &arc {
            let rt = lock_zone(arc);
            rt.key_dir.clone()
        } else {
            PathBuf::from(&note.key_dir)
        };
        if key_dir.as_os_str().is_empty() {
            continue;
        }
        std::fs::create_dir_all(&key_dir)
            .with_context(|| format!("create key_dir {}", key_dir.display()))?;
        for (name, b64) in files {
            let bytes = base64_decode(b64)
                .with_context(|| format!("decode key file {name} for {}", note.apex))?;
            let path = key_dir.join(name);
            crate::crypto::store::write_key_file(
                &path,
                &bytes,
                crate::crypto::store::is_secret_key_filename(name),
            )
            .with_context(|| format!("write {}", path.display()))?;
            keys_written += 1;
        }
        // Refresh in-RAM gates from restored live state.
        if let Some(arc) = arc {
            let mut rt = lock_zone(&arc);
            if let Some(g) = live_store.load_gates(&note.apex)? {
                rt.blocked = g.blocked;
                rt.frozen = g.frozen;
            }
        }
    }

    let mut toml_written = false;
    let mut restart_required = false;
    if opts.apply_toml {
        if let Some(toml_text) = &dump.toml {
            let dest = opts
                .toml_dest
                .as_ref()
                .context("apply_toml requires toml_dest (config path)")?;
            let tmp = dest.with_extension("toml.restore.tmp");
            std::fs::write(&tmp, toml_text).with_context(|| format!("write {}", tmp.display()))?;
            std::fs::rename(&tmp, dest).with_context(|| format!("replace {}", dest.display()))?;
            toml_written = true;
            restart_required = true;
        }
    }

    Ok(RestoreReport {
        zones_restored: dump.zones.len(),
        api_keys: dump.live.api_keys.len(),
        keys_written,
        toml_written,
        restart_required,
    })
}

/// Per-zone live-config bundle for GET/PUT.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveConfigView {
    pub apex: String,
    pub blocked: bool,
    pub frozen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy_override: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roll: Option<serde_json::Value>,
}

pub fn get_live_config(state: &Arc<Mutex<ServeState>>, apex: &str) -> Result<LiveConfigView> {
    let apex = crate::inline::state::InlineZone::normalize_owner(apex);
    let arc = {
        let st = lock_state(state);
        st.zone_arc(&apex)
    };
    let Some(arc) = arc else {
        bail!("zone_not_found");
    };
    let rt = lock_zone(&arc);
    let (blocked, frozen, strategy_override, schedule, roll) = rt.with_live(|| {
        let roll = load_roll_state(&rt.key_dir)
            .ok()
            .flatten()
            .and_then(|r| serde_json::to_value(r).ok());
        let strategy_override = crate::crypto::rollover::load_strategy_override(&rt.key_dir)
            .ok()
            .flatten()
            .and_then(|o| serde_json::to_value(o).ok());
        let schedule = crate::crypto::rollover::load_schedule_state(&rt.key_dir)
            .ok()
            .and_then(|s| serde_json::to_value(s).ok());
        (rt.blocked, rt.frozen, strategy_override, schedule, roll)
    });
    Ok(LiveConfigView {
        apex,
        blocked,
        frozen,
        strategy_override,
        schedule,
        roll,
    })
}

#[derive(Clone, Debug, Deserialize)]
pub struct LiveConfigPut {
    pub blocked: Option<bool>,
    pub frozen: Option<bool>,
}

pub fn put_live_config(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    body: LiveConfigPut,
) -> Result<LiveConfigView> {
    let apex_n = crate::inline::state::InlineZone::normalize_owner(apex);
    let arc = {
        let st = lock_state(state);
        st.zone_arc(&apex_n)
    };
    let Some(arc) = arc else {
        bail!("zone_not_found");
    };
    let mut rt = lock_zone(&arc);
    if let Some(b) = body.blocked {
        rt.blocked = b;
    }
    if let Some(f) = body.frozen {
        rt.frozen = f;
    }
    let _ = rt.persist_publish_gates();
    drop(rt);
    get_live_config(state, &apex_n)
}

pub fn effective_config_summary(state: &Arc<Mutex<ServeState>>) -> serde_json::Value {
    let st = lock_state(state);
    let zones: Vec<_> = st.zones.keys().cloned().collect();
    serde_json::json!({
        "zone_count": zones.len(),
        "zones": zones,
        "live_store": st.live_store.as_ref().map(|s| s.path().display().to_string()),
        "memory_limit": st.memory_limit,
        "paths": {
            "data_root": st.paths.data_root.as_ref().map(|p| p.display().to_string()),
            "keys_root": st.paths.keys_root.as_ref().map(|p| p.display().to_string()),
            "zones_root": st.paths.zones_root.as_ref().map(|p| p.display().to_string()),
        },
        "templates": st.templates.keys().cloned().collect::<Vec<_>>(),
        "catalogs": st.catalogs.keys().cloned().collect::<Vec<_>>(),
    })
}

fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize]);
        out.push(T[((n >> 12) & 63) as usize]);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize]);
        } else {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize]);
        } else {
            out.push(b'=');
        }
    }
    String::from_utf8(out).expect("ascii")
}

fn base64_decode(s: &str) -> Result<Vec<u8>> {
    fn val(c: u8) -> Result<u8> {
        Ok(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => bail!("invalid base64"),
        })
    }
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        bail!("invalid base64 length");
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let n = ((val(chunk[0])? as u32) << 18)
            | ((val(if chunk[1] == b'=' { b'A' } else { chunk[1] })? as u32) << 12)
            | ((val(if chunk[2] == b'=' { b'A' } else { chunk[2] })? as u32) << 6)
            | (val(if chunk[3] == b'=' { b'A' } else { chunk[3] })? as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rollover::{
        RolloverMethod, RolloverPhase, RolloverStrategy, StrategyOverride, TimingPolicy,
    };
    use crate::inline::live_state_store::{LiveStateStore, ZoneGates};
    use crate::inline::publish::{PendingPublish, PublishPolicy};
    use crate::inline::resign::ResignPolicy;
    use crate::inline::serve::{ServeState, ZoneRole, ZoneRuntime};
    use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
    use crate::inline::tsig::TsigKeyStore;
    use crate::inline::DiffJournal;
    use tempfile::tempdir;

    fn minimal_zone(apex: &str, key_dir: &Path, live: Arc<LiveStateStore>) -> ZoneRuntime {
        use crate::crypto::algorithm::Algorithm;
        use crate::crypto::keyfile::load_keys_from_dir;
        use crate::crypto::keygen::generate_key;
        std::fs::create_dir_all(key_dir).unwrap();
        // Mint a CSK so InlineZone::new has a published DNSKEY at `now`.
        if load_keys_from_dir(key_dir, apex)
            .unwrap_or_default()
            .is_empty()
        {
            generate_key(apex, Algorithm::Ed25519, true, 0, key_dir).unwrap();
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let keys = load_keys_from_dir(key_dir, apex).unwrap();
        let cfg = InlineConfig {
            apex: apex.to_string(),
            denial: DenialMode::Nsec,
            nsec3: None,
            nsec_ttl: 3600,
            inception: (now - 3600) as u32,
            expiration: (now + 86400) as u32,
            sign_alg: Default::default(),
            jitter: 0,
            dnskey_ttl: 3600,
            cds_ttl: 0,
            cds_digests: Vec::new(),
        };
        let zone = InlineZone::new(cfg, keys, now).unwrap();
        ZoneRuntime {
            zone,
            key_dir: key_dir.to_path_buf(),
            data_dir: None,
            hooks: None,
            review: None,
            parent_ds: None,
            dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
                require_dnskey_evidence: false,
                ..Default::default()
            },
            dsync: None,
            configured_strategy: RolloverStrategy::default(),
            journal: DiffJournal::new(8),
            upstreams: Vec::new(),
            refresh_secs: 0,
            notify_peers: Vec::new(),
            notify_opts: crate::inline::notify::NotifySendOpts::default(),
            ddns_peers: Vec::new(),
            egress_tsig: None,
            allow_transfer: crate::inline::config::TransferAcl::Unrestricted,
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
            pending: PendingPublish::default(),
            zonemd: None,
            zonemd_scheme: crate::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            merkle3: None,
            stream_zonemd_good: None,
            apex_txt: Vec::new(),
            provide_zoneversion: true,
            provide_backend_version: false,
            backend_version_rr: true,
            blocked: true,
            frozen: true,
            pending_review: None,
            review_bypass_once: false,
            pending_candidate: None,
            working_gen: 0,
            refreshing: false,
            live_store: Some(live),
            multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
            dnssec_mode: crate::inline::dnssec_mode::DnssecMode::StripResign,
            out_xfr_busy: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    #[test]
    fn base64_roundtrip() {
        let samples: &[&[u8]] = &[b"", b"a", b"ab", b"abc", b"hello world", &[0, 1, 2, 255]];
        for s in samples {
            let enc = base64_encode(s);
            let dec = base64_decode(&enc).unwrap();
            assert_eq!(&dec, s);
        }
    }

    #[test]
    fn dump_restore_roundtrip_restores_gates_strategy_and_keys() {
        let dir = tempdir().unwrap();
        let live = Arc::new(LiveStateStore::open(&dir.path().join("state")).unwrap());
        let key_dir = dir.path().join("keys");
        let mut st = ServeState::empty(TsigKeyStore::new());
        st.live_store = Some(Arc::clone(&live));
        st.insert_zone(minimal_zone("example.com.", &key_dir, Arc::clone(&live)))
            .unwrap();
        // Marker private file (alongside real keygen output) for redact/restore checks.
        std::fs::write(key_dir.join("extra.private"), b"secret\n").unwrap();

        live.save_gates(
            "example.com.",
            &ZoneGates {
                blocked: true,
                frozen: true,
                dnssec_mode: None,
            },
        )
        .unwrap();
        live.save_strategy_override(
            "example.com.",
            &StrategyOverride {
                strategy: RolloverStrategy::default(),
                reason: "baseline".into(),
                set_by: Some("test".into()),
                set_at: 99,
                base_preset_at_set: Some("manual".into()),
            },
        )
        .unwrap();
        let state = Arc::new(Mutex::new(st));
        {
            let guard = lock_state(&state);
            let arc = guard.zone_arc("example.com.").unwrap();
            let mut rt = lock_zone(&arc);
            rt.blocked = true;
            rt.frozen = true;
            let _ = rt.persist_publish_gates();
        }

        let dump = create_dump(
            &state,
            &BackupOpts {
                include_toml: false,
                redact_secrets: false,
                toml_path: None,
            },
        )
        .unwrap();
        assert_eq!(dump.version, DUMP_VERSION);
        assert!(dump.keys["example.com."].contains_key("extra.private"));

        // Mutate away from dump state.
        live.save_gates(
            "example.com.",
            &ZoneGates {
                blocked: false,
                frozen: false,
                dnssec_mode: None,
            },
        )
        .unwrap();
        live.clear_strategy_override("example.com.").unwrap();
        std::fs::remove_file(key_dir.join("extra.private")).unwrap();
        {
            let st = lock_state(&state);
            let arc = st.zone_arc("example.com.").unwrap();
            let mut rt = lock_zone(&arc);
            rt.blocked = false;
            rt.frozen = false;
        }

        let report = restore_dump(
            &state,
            &dump,
            &RestoreOpts {
                apply_toml: false,
                toml_dest: None,
                force: false,
            },
        )
        .unwrap();
        assert!(report.keys_written >= 1);

        let gates = live.load_gates("example.com.").unwrap().unwrap();
        assert!(gates.blocked && gates.frozen);
        assert_eq!(
            live.load_strategy_override("example.com.")
                .unwrap()
                .unwrap()
                .reason,
            "baseline"
        );
        assert!(key_dir.join("extra.private").exists());
        {
            let st = lock_state(&state);
            let arc = st.zone_arc("example.com.").unwrap();
            let rt = lock_zone(&arc);
            assert!(rt.blocked && rt.frozen);
        }
    }

    #[test]
    fn redact_secrets_omits_private_material() {
        let dir = tempdir().unwrap();
        let live = Arc::new(LiveStateStore::open(&dir.path().join("state")).unwrap());
        let key_dir = dir.path().join("keys");
        let mut st = ServeState::empty(TsigKeyStore::new());
        st.live_store = Some(Arc::clone(&live));
        st.insert_zone(minimal_zone("example.com.", &key_dir, Arc::clone(&live)))
            .unwrap();
        std::fs::write(key_dir.join("marker.private"), b"sec").unwrap();
        std::fs::write(key_dir.join("marker.pem"), b"pem").unwrap();
        let state = Arc::new(Mutex::new(st));
        let dump = create_dump(
            &state,
            &BackupOpts {
                include_toml: false,
                redact_secrets: true,
                toml_path: None,
            },
        )
        .unwrap();
        let files = &dump.keys["example.com."];
        assert!(files.keys().any(|k| k.ends_with(".key")));
        assert!(!files.contains_key("marker.private"));
        assert!(!files.contains_key("marker.pem"));
    }

    #[test]
    fn restore_refuses_active_roll_without_force() {
        use crate::crypto::rollover::RollState;
        let dir = tempdir().unwrap();
        let live = Arc::new(LiveStateStore::open(&dir.path().join("state")).unwrap());
        let key_dir = dir.path().join("keys");

        let mut st = ServeState::empty(TsigKeyStore::new());
        st.live_store = Some(Arc::clone(&live));
        st.insert_zone(minimal_zone("example.com.", &key_dir, Arc::clone(&live)))
            .unwrap();
        let state = Arc::new(Mutex::new(st));

        let dump = create_dump(
            &state,
            &BackupOpts {
                include_toml: false,
                redact_secrets: false,
                toml_path: None,
            },
        )
        .unwrap();

        // Active non-terminal roll in live state.
        live.save_roll(
            "example.com.",
            &RollState {
                id: "active".into(),
                zone: "example.com.".into(),
                method: RolloverMethod::ZskPrePublication,
                phase: RolloverPhase::Planned,
                phase_since: 1,
                old_key_tags: vec![],
                new_key_tags: vec![],
                old_key_bases: vec![],
                new_key_bases: vec![],
                timing: TimingPolicy::default(),
                next_eligible_at: None,
                blocker: None,
                parent_ds_acked: false,
                parent_ds_remove_acked: false,
                trust_anchor_acked: false,
                resign_percent: 0,
                last_error: None,
                created_at: 1,
                updated_at: 1,
                cds_delete_all: false,
                jfdi_used: false,
                jfdi_reason: None,
                jfdi_at: None,
                hook_last_error: None,
                purge_deleted_keys: true,
                undo_stack: vec![],
                parent_ds_rollback_acked: false,
                parent_ds_remove_rollback_acked: false,
                parent_evidence_seen_at: None,
            },
        )
        .unwrap();

        let err = restore_dump(
            &state,
            &dump,
            &RestoreOpts {
                apply_toml: false,
                toml_dest: None,
                force: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("active rollover"), "err={err}");
        restore_dump(
            &state,
            &dump,
            &RestoreOpts {
                apply_toml: false,
                toml_dest: None,
                force: true,
            },
        )
        .unwrap();
    }
}
