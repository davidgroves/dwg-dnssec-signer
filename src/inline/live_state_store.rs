//! Daemon-wide durable live state (`state.redb`).
//!
//! Holds per-zone publish gates, rollover/strategy data (formerly `.dwg-*.json`
//! under `key_dir`), control API keys (formerly `control.redb`), and catalog
//! member claim order (RFC 9432 §5.2).

use crate::crypto::rollover::{
    clear_roll_state_sidecar, clear_strategy_override_sidecar, load_roll_history_sidecar,
    load_roll_state_sidecar, load_schedule_state_sidecar, load_strategy_override_sidecar,
    RollState, StrategyOverride, StrategyScheduleState, ZoneLiveState, ROLL_HISTORY_FILE,
    ROLL_HISTORY_MAX, STRATEGY_SCHEDULE_FILE,
};
use crate::inline::control::groups::{ApiKeyGroupGrant, AuthzGroup};
use crate::inline::control::Privs;
use anyhow::{bail, Context, Result};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const T_META: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("meta");
const T_ZONE_GATES: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("zone_gates");
const T_ZONE_ROLL: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("zone_roll");
const T_ZONE_ROLL_HISTORY: TableDefinition<'_, &str, &[u8]> =
    TableDefinition::new("zone_roll_history");
const T_ZONE_STRATEGY: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("zone_strategy");
const T_ZONE_SCHEDULE: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("zone_schedule");
const T_API_KEYS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("api_keys");
const T_API_HASH: TableDefinition<'_, &str, &str> = TableDefinition::new("api_key_hash");
const T_CATALOG_CLAIMS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("catalog_claims");
const CATALOG_CLAIMS_KEY: &str = "ledger";
const T_AUTHZ_GROUPS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("authz_groups");

const META_SCHEMA: &str = "schema_version";
const SCHEMA_VERSION: u32 = 1;

/// Persisted API key metadata (never includes the raw secret).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub name: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub owner_id: String,
    pub owner_email: String,
    pub privs: Privs,
    /// Tenant group bindings. Empty = daemon-wide `privs` (compat).
    #[serde(default)]
    pub groups: Vec<ApiKeyGroupGrant>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub retire_at: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZoneGates {
    pub blocked: bool,
    pub frozen: bool,
    /// Durable DNSSEC mode override (e.g. after go-insecure). `None` = honour TOML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec_mode: Option<crate::inline::dnssec_mode::DnssecMode>,
}

/// Shared daemon live-state database.
pub struct LiveStateStore {
    path: PathBuf,
    db: Mutex<Database>,
}

impl LiveStateStore {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("create live state dir {}", dir.display()))?;
        let path = dir.join("state.redb");
        let db = match Database::create(&path) {
            Ok(db) => db,
            Err(redb::DatabaseError::UpgradeRequired(ver)) => {
                bail!(
                    "open live state store {}: file format v{ver} needs a wipe \
                     (redb 5 cannot open stores written by redb 2); delete this \
                     file or its data_dir and restart",
                    path.display()
                );
            }
            Err(e) => {
                return Err(e).with_context(|| format!("open live state store {}", path.display()));
            }
        };
        {
            let txn = db.begin_write().context("live state init txn")?;
            {
                let mut meta = txn.open_table(T_META)?;
                let ver = SCHEMA_VERSION.to_le_bytes();
                meta.insert(META_SCHEMA, ver.as_slice())?;
                let _ = txn.open_table(T_ZONE_GATES)?;
                let _ = txn.open_table(T_ZONE_ROLL)?;
                let _ = txn.open_table(T_ZONE_ROLL_HISTORY)?;
                let _ = txn.open_table(T_ZONE_STRATEGY)?;
                let _ = txn.open_table(T_ZONE_SCHEDULE)?;
                let _ = txn.open_table(T_API_KEYS)?;
                let _ = txn.open_table(T_API_HASH)?;
                let _ = txn.open_table(T_CATALOG_CLAIMS)?;
                let _ = txn.open_table(T_AUTHZ_GROUPS)?;
            }
            txn.commit()?;
        }
        Ok(Self {
            path,
            db: Mutex::new(db),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Per-zone adapter for [`crate::crypto::rollover::with_zone_live_state`].
    pub fn for_zone(self: &Arc<Self>, apex: &str) -> StoreZoneLiveState {
        StoreZoneLiveState {
            store: Arc::clone(self),
            apex: normalize_apex(apex),
        }
    }

    /// Import JSON sidecars from `key_dir` when the redb row is empty.
    /// Deletes sidecars after a successful import when `delete_sidecars` is set.
    pub fn migrate_zone_from_sidecars(
        &self,
        apex: &str,
        key_dir: &Path,
        delete_sidecars: bool,
    ) -> Result<bool> {
        let apex = normalize_apex(apex);
        let mut imported = false;

        if self.load_roll(&apex)?.is_none() {
            if let Some(roll) = load_roll_state_sidecar(key_dir)? {
                self.save_roll(&apex, &roll)?;
                imported = true;
                if delete_sidecars {
                    let _ = clear_roll_state_sidecar(key_dir);
                }
            }
        }
        if self.load_history(&apex)?.is_empty() {
            let mut hist = load_roll_history_sidecar(key_dir)?;
            if !hist.is_empty() {
                if hist.len() > ROLL_HISTORY_MAX {
                    hist.truncate(ROLL_HISTORY_MAX);
                }
                self.save_history(&apex, &hist)?;
                imported = true;
                if delete_sidecars {
                    let _ = std::fs::remove_file(key_dir.join(ROLL_HISTORY_FILE));
                }
            }
        }
        if self.load_strategy_override(&apex)?.is_none() {
            if let Some(o) = load_strategy_override_sidecar(key_dir)? {
                self.save_strategy_override(&apex, &o)?;
                imported = true;
                if delete_sidecars {
                    let _ = clear_strategy_override_sidecar(key_dir);
                }
            }
        }
        if self.load_schedule(&apex)?.is_none() {
            let sched = load_schedule_state_sidecar(key_dir)?;
            if sched.last_zsk_start.is_some()
                || sched.last_ksk_start.is_some()
                || sched.zsk_since_ksk > 0
            {
                self.save_schedule(&apex, &sched)?;
                imported = true;
                if delete_sidecars {
                    let _ = std::fs::remove_file(key_dir.join(STRATEGY_SCHEDULE_FILE));
                }
            }
        }

        Ok(imported)
    }

    /// Import publish gates from an older `zone.redb` meta when unset in state.
    pub fn migrate_gates_if_absent(&self, apex: &str, blocked: bool, frozen: bool) -> Result<()> {
        let apex = normalize_apex(apex);
        if self.load_gates(&apex)?.is_some() {
            return Ok(());
        }
        if blocked || frozen {
            self.save_gates(
                &apex,
                &ZoneGates {
                    blocked,
                    frozen,
                    dnssec_mode: None,
                },
            )?;
        }
        Ok(())
    }

    /// Copy API keys from a legacy `control.redb` directory if this store has none.
    pub fn migrate_api_keys_from_control_dir(&self, control_dir: &Path) -> Result<usize> {
        let legacy = control_dir.join("control.redb");
        if !legacy.exists() {
            return Ok(0);
        }
        if !self.list_api_keys()?.is_empty() {
            return Ok(0);
        }
        let legacy_db = match Database::open(&legacy) {
            Ok(db) => db,
            Err(redb::DatabaseError::UpgradeRequired(ver)) => {
                bail!(
                    "open legacy control store {}: file format v{ver} needs a wipe \
                     (redb 5 cannot open stores written by redb 2); delete this \
                     file and restart",
                    legacy.display()
                );
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("open legacy control store {}", legacy.display()));
            }
        };
        let txn = legacy_db.begin_read().context("legacy control read")?;
        let keys = txn.open_table(T_API_KEYS)?;
        let mut n = 0;
        for item in keys.iter()? {
            let (_, v) = item?;
            let rec: ApiKeyRecord =
                serde_json::from_slice(v.value()).context("decode legacy api key")?;
            self.insert_api_key(&rec)?;
            n += 1;
        }
        Ok(n)
    }

    pub fn load_gates(&self, apex: &str) -> Result<Option<ZoneGates>> {
        get_json(&self.db, T_ZONE_GATES, apex)
    }

    pub fn save_gates(&self, apex: &str, gates: &ZoneGates) -> Result<()> {
        put_json(&self.db, T_ZONE_GATES, apex, gates)
    }

    pub fn load_roll(&self, apex: &str) -> Result<Option<RollState>> {
        get_json(&self.db, T_ZONE_ROLL, apex)
    }

    pub fn save_roll(&self, apex: &str, state: &RollState) -> Result<()> {
        put_json(&self.db, T_ZONE_ROLL, apex, state)
    }

    pub fn clear_roll(&self, apex: &str) -> Result<()> {
        delete_key(&self.db, T_ZONE_ROLL, apex)
    }

    pub fn load_history(&self, apex: &str) -> Result<Vec<RollState>> {
        Ok(get_json(&self.db, T_ZONE_ROLL_HISTORY, apex)?.unwrap_or_default())
    }

    pub fn save_history(&self, apex: &str, entries: &[RollState]) -> Result<()> {
        put_json(&self.db, T_ZONE_ROLL_HISTORY, apex, &entries)
    }

    pub fn archive_finished(&self, apex: &str, finished: &RollState, max: usize) -> Result<()> {
        if !finished.phase.is_terminal() {
            return Ok(());
        }
        let mut entries = self.load_history(apex)?;
        if entries.iter().any(|e| e.id == finished.id) {
            return Ok(());
        }
        let mut archived = finished.clone();
        archived.undo_stack.clear();
        entries.insert(0, archived);
        let cap = max.min(entries.len());
        if entries.len() > cap {
            entries.truncate(cap);
        }
        self.save_history(apex, &entries)
    }

    pub fn trim_history(&self, apex: &str, max: usize) -> Result<()> {
        let mut entries = self.load_history(apex)?;
        if entries.len() <= max {
            return Ok(());
        }
        entries.truncate(max);
        self.save_history(apex, &entries)
    }

    pub fn load_strategy_override(&self, apex: &str) -> Result<Option<StrategyOverride>> {
        get_json(&self.db, T_ZONE_STRATEGY, apex)
    }

    pub fn save_strategy_override(&self, apex: &str, o: &StrategyOverride) -> Result<()> {
        put_json(&self.db, T_ZONE_STRATEGY, apex, o)
    }

    pub fn clear_strategy_override(&self, apex: &str) -> Result<()> {
        delete_key(&self.db, T_ZONE_STRATEGY, apex)
    }

    pub fn load_schedule(&self, apex: &str) -> Result<Option<StrategyScheduleState>> {
        get_json(&self.db, T_ZONE_SCHEDULE, apex)
    }

    pub fn save_schedule(&self, apex: &str, s: &StrategyScheduleState) -> Result<()> {
        put_json(&self.db, T_ZONE_SCHEDULE, apex, s)
    }

    pub fn load_catalog_claims(&self) -> Result<crate::inline::catalog::CatalogClaimLedger> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_read()?;
        let t = txn.open_table(T_CATALOG_CLAIMS)?;
        let decoded = t.get(CATALOG_CLAIMS_KEY)?.map(|v| v.value().to_vec());
        drop(t);
        match decoded {
            Some(bytes) => Ok(serde_json::from_slice(&bytes).context("decode catalog claims")?),
            None => Ok(crate::inline::catalog::CatalogClaimLedger::default()),
        }
    }

    pub fn save_catalog_claims(
        &self,
        ledger: &crate::inline::catalog::CatalogClaimLedger,
    ) -> Result<()> {
        let bytes = serde_json::to_vec(ledger).context("serialize catalog claims")?;
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_write()?;
        {
            let mut t = txn.open_table(T_CATALOG_CLAIMS)?;
            t.insert(CATALOG_CLAIMS_KEY, bytes.as_slice())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn insert_api_key(&self, rec: &ApiKeyRecord) -> Result<()> {
        let bytes = serde_json::to_vec(rec).context("serialize api key")?;
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_write().context("api key insert txn")?;
        {
            let mut keys = txn.open_table(T_API_KEYS)?;
            if keys.get(rec.id.as_str())?.is_some() {
                bail!("api_key_exists");
            }
            keys.insert(rec.id.as_str(), bytes.as_slice())?;
            let mut by_hash = txn.open_table(T_API_HASH)?;
            if by_hash.get(rec.key_hash.as_str())?.is_some() {
                bail!("api_key_hash_collision");
            }
            by_hash.insert(rec.key_hash.as_str(), rec.id.as_str())?;
        }
        txn.commit()?;
        Ok(())
    }

    pub fn get_api_key_by_id(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_read().context("api key get txn")?;
        let keys = txn.open_table(T_API_KEYS)?;
        let out = match keys.get(id)? {
            Some(v) => Some(serde_json::from_slice(v.value()).context("decode api key")?),
            None => None,
        };
        Ok(out)
    }

    pub fn get_api_key_by_hash(&self, key_hash: &str) -> Result<Option<ApiKeyRecord>> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_read().context("api key by hash txn")?;
        let by_hash = txn.open_table(T_API_HASH)?;
        let Some(id_guard) = by_hash.get(key_hash)? else {
            return Ok(None);
        };
        let id = id_guard.value().to_string();
        drop(id_guard);
        let keys = txn.open_table(T_API_KEYS)?;
        let out = match keys.get(id.as_str())? {
            Some(v) => Some(serde_json::from_slice(v.value()).context("decode api key")?),
            None => None,
        };
        Ok(out)
    }

    pub fn list_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_read().context("api key list txn")?;
        let keys = txn.open_table(T_API_KEYS)?;
        let mut out: Vec<ApiKeyRecord> = Vec::new();
        for item in keys.iter()? {
            let (_, v) = item?;
            out.push(serde_json::from_slice(v.value()).context("decode api key")?);
        }
        out.sort_by_key(|a| a.created_at);
        Ok(out)
    }

    pub fn list_api_keys_for_owner(&self, owner_id: &str) -> Result<Vec<ApiKeyRecord>> {
        Ok(self
            .list_api_keys()?
            .into_iter()
            .filter(|k| k.owner_id == owner_id)
            .collect())
    }

    pub fn revoke_api_key(&self, id: &str, now: i64) -> Result<bool> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_write().context("api key revoke txn")?;
        let mut changed = false;
        {
            let mut keys = txn.open_table(T_API_KEYS)?;
            let existing = keys.get(id)?.map(|v| v.value().to_vec());
            let Some(bytes) = existing else {
                return Ok(false);
            };
            let mut rec: ApiKeyRecord = serde_json::from_slice(&bytes).context("decode api key")?;
            if rec.revoked_at.is_none() {
                rec.revoked_at = Some(now);
                let bytes = serde_json::to_vec(&rec)?;
                keys.insert(id, bytes.as_slice())?;
                changed = true;
            }
        }
        txn.commit()?;
        Ok(changed)
    }

    pub fn insert_authz_group(&self, group: &AuthzGroup) -> Result<()> {
        put_json(
            &self.db,
            T_AUTHZ_GROUPS,
            &group.name.to_ascii_lowercase(),
            group,
        )
    }

    pub fn get_authz_group(&self, name: &str) -> Result<Option<AuthzGroup>> {
        get_json(&self.db, T_AUTHZ_GROUPS, &name.to_ascii_lowercase())
    }

    pub fn delete_authz_group(&self, name: &str) -> Result<bool> {
        let key = name.to_ascii_lowercase();
        let existed = self.get_authz_group(&key)?.is_some();
        if existed {
            delete_key(&self.db, T_AUTHZ_GROUPS, &key)?;
        }
        Ok(existed)
    }

    pub fn list_authz_groups(&self) -> Result<Vec<AuthzGroup>> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_read().context("authz group list txn")?;
        let table = txn.open_table(T_AUTHZ_GROUPS)?;
        let mut out: Vec<AuthzGroup> = Vec::new();
        for item in table.iter()? {
            let (_, v) = item?;
            out.push(serde_json::from_slice(v.value()).context("decode authz group")?);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn export_live(&self) -> Result<LiveStateExport> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_read().context("export read")?;
        let api_keys = {
            let keys = txn.open_table(T_API_KEYS)?;
            let mut out = Vec::new();
            for item in keys.iter()? {
                let (_, v) = item?;
                out.push(serde_json::from_slice(v.value())?);
            }
            out.sort_by_key(|a: &ApiKeyRecord| a.created_at);
            out
        };
        let catalog_claims = {
            let t = txn.open_table(T_CATALOG_CLAIMS)?;
            let decoded = match t.get(CATALOG_CLAIMS_KEY)? {
                Some(v) => serde_json::from_slice(v.value()).unwrap_or(serde_json::Value::Null),
                None => serde_json::Value::Null,
            };
            decoded
        };
        let authz_groups = {
            let table = txn.open_table(T_AUTHZ_GROUPS)?;
            let mut out = Vec::new();
            for item in table.iter()? {
                let (_, v) = item?;
                out.push(serde_json::from_slice(v.value())?);
            }
            out
        };
        Ok(LiveStateExport {
            gates: dump_table(&txn, T_ZONE_GATES)?,
            rolls: dump_table(&txn, T_ZONE_ROLL)?,
            histories: dump_table(&txn, T_ZONE_ROLL_HISTORY)?,
            strategies: dump_table(&txn, T_ZONE_STRATEGY)?,
            schedules: dump_table(&txn, T_ZONE_SCHEDULE)?,
            api_keys,
            catalog_claims,
            authz_groups,
        })
    }

    pub fn import_live(&self, export: &LiveStateExport) -> Result<()> {
        let db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let txn = db.begin_write().context("import write")?;
        {
            replace_table(&txn, T_ZONE_GATES, &export.gates)?;
            replace_table(&txn, T_ZONE_ROLL, &export.rolls)?;
            replace_table(&txn, T_ZONE_ROLL_HISTORY, &export.histories)?;
            replace_table(&txn, T_ZONE_STRATEGY, &export.strategies)?;
            replace_table(&txn, T_ZONE_SCHEDULE, &export.schedules)?;
            {
                let mut t = txn.open_table(T_CATALOG_CLAIMS)?;
                if export.catalog_claims.is_null() {
                    let _ = t.remove(CATALOG_CLAIMS_KEY)?;
                } else {
                    let bytes = serde_json::to_vec(&export.catalog_claims)?;
                    t.insert(CATALOG_CLAIMS_KEY, bytes.as_slice())?;
                }
            }
            {
                let mut keys = txn.open_table(T_API_KEYS)?;
                let mut hashes = txn.open_table(T_API_HASH)?;
                let old: Vec<String> = keys
                    .iter()?
                    .map(|r| r.map(|(k, _)| k.value().to_string()))
                    .collect::<Result<Vec<_>, _>>()?;
                for id in &old {
                    keys.remove(id.as_str())?;
                }
                let old_h: Vec<String> = hashes
                    .iter()?
                    .map(|r| r.map(|(k, _)| k.value().to_string()))
                    .collect::<Result<Vec<_>, _>>()?;
                for h in &old_h {
                    hashes.remove(h.as_str())?;
                }
                for rec in &export.api_keys {
                    let bytes = serde_json::to_vec(rec)?;
                    keys.insert(rec.id.as_str(), bytes.as_slice())?;
                    hashes.insert(rec.key_hash.as_str(), rec.id.as_str())?;
                }
            }
            {
                let mut groups = txn.open_table(T_AUTHZ_GROUPS)?;
                let old: Vec<String> = groups
                    .iter()?
                    .map(|r| r.map(|(k, _)| k.value().to_string()))
                    .collect::<Result<Vec<_>, _>>()?;
                for id in &old {
                    groups.remove(id.as_str())?;
                }
                for g in &export.authz_groups {
                    let bytes = serde_json::to_vec(g)?;
                    groups.insert(g.name.to_ascii_lowercase().as_str(), bytes.as_slice())?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }
}

/// JSON-serialisable backup of live-state tables (no key files).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LiveStateExport {
    pub gates: Vec<(String, serde_json::Value)>,
    pub rolls: Vec<(String, serde_json::Value)>,
    pub histories: Vec<(String, serde_json::Value)>,
    pub strategies: Vec<(String, serde_json::Value)>,
    pub schedules: Vec<(String, serde_json::Value)>,
    pub api_keys: Vec<ApiKeyRecord>,
    /// Catalog member claim ledger (`null` when absent / legacy backup).
    #[serde(default)]
    pub catalog_claims: serde_json::Value,
    #[serde(default)]
    pub authz_groups: Vec<AuthzGroup>,
}

/// [`ZoneLiveState`] bound to one apex in a [`LiveStateStore`].
pub struct StoreZoneLiveState {
    store: Arc<LiveStateStore>,
    apex: String,
}

impl StoreZoneLiveState {
    pub fn apex(&self) -> &str {
        &self.apex
    }
}

impl ZoneLiveState for StoreZoneLiveState {
    fn load_roll(&self) -> Result<Option<RollState>> {
        self.store.load_roll(&self.apex)
    }
    fn save_roll(&self, state: &RollState) -> Result<()> {
        self.store.save_roll(&self.apex, state)
    }
    fn clear_roll(&self) -> Result<()> {
        self.store.clear_roll(&self.apex)
    }
    fn load_history(&self) -> Result<Vec<RollState>> {
        self.store.load_history(&self.apex)
    }
    fn archive_finished(&self, finished: &RollState, max: usize) -> Result<()> {
        self.store.archive_finished(&self.apex, finished, max)
    }
    fn trim_history(&self, max: usize) -> Result<()> {
        self.store.trim_history(&self.apex, max)
    }
    fn load_strategy_override(&self) -> Result<Option<StrategyOverride>> {
        self.store.load_strategy_override(&self.apex)
    }
    fn save_strategy_override(&self, o: &StrategyOverride) -> Result<()> {
        self.store.save_strategy_override(&self.apex, o)
    }
    fn clear_strategy_override(&self) -> Result<()> {
        self.store.clear_strategy_override(&self.apex)
    }
    fn load_schedule(&self) -> Result<StrategyScheduleState> {
        Ok(self.store.load_schedule(&self.apex)?.unwrap_or_default())
    }
    fn save_schedule(&self, s: &StrategyScheduleState) -> Result<()> {
        self.store.save_schedule(&self.apex, s)
    }
}

fn normalize_apex(apex: &str) -> String {
    let mut a = apex.to_ascii_lowercase();
    if !a.ends_with('.') {
        a.push('.');
    }
    a
}

fn get_json<T: for<'de> Deserialize<'de>>(
    db: &Mutex<Database>,
    table: TableDefinition<'_, &str, &[u8]>,
    apex: &str,
) -> Result<Option<T>> {
    let apex = normalize_apex(apex);
    let db = db.lock().unwrap_or_else(|p| p.into_inner());
    let txn = db.begin_read()?;
    let t = txn.open_table(table)?;
    let out = match t.get(apex.as_str())? {
        Some(v) => Some(serde_json::from_slice(v.value())?),
        None => None,
    };
    Ok(out)
}

fn put_json<T: Serialize>(
    db: &Mutex<Database>,
    table: TableDefinition<'_, &str, &[u8]>,
    apex: &str,
    value: &T,
) -> Result<()> {
    let apex = normalize_apex(apex);
    let bytes = serde_json::to_vec(value)?;
    let db = db.lock().unwrap_or_else(|p| p.into_inner());
    let txn = db.begin_write()?;
    {
        let mut t = txn.open_table(table)?;
        t.insert(apex.as_str(), bytes.as_slice())?;
    }
    txn.commit()?;
    Ok(())
}

fn delete_key(
    db: &Mutex<Database>,
    table: TableDefinition<'_, &str, &[u8]>,
    apex: &str,
) -> Result<()> {
    let apex = normalize_apex(apex);
    let db = db.lock().unwrap_or_else(|p| p.into_inner());
    let txn = db.begin_write()?;
    {
        let mut t = txn.open_table(table)?;
        let _ = t.remove(apex.as_str())?;
    }
    txn.commit()?;
    Ok(())
}

fn dump_table(
    txn: &redb::ReadTransaction,
    table: TableDefinition<'_, &str, &[u8]>,
) -> Result<Vec<(String, serde_json::Value)>> {
    let t = txn.open_table(table)?;
    let mut out = Vec::new();
    for item in t.iter()? {
        let (k, v) = item?;
        let val: serde_json::Value = serde_json::from_slice(v.value())?;
        out.push((k.value().to_string(), val));
    }
    Ok(out)
}

fn replace_table(
    txn: &redb::WriteTransaction,
    table: TableDefinition<'_, &str, &[u8]>,
    rows: &[(String, serde_json::Value)],
) -> Result<()> {
    let mut t = txn.open_table(table)?;
    let old: Vec<String> = t
        .iter()?
        .map(|r| r.map(|(k, _)| k.value().to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    for id in &old {
        t.remove(id.as_str())?;
    }
    for (k, v) in rows {
        let bytes = serde_json::to_vec(v)?;
        t.insert(k.as_str(), bytes.as_slice())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::rollover::{
        save_roll_state_sidecar, RolloverMethod, RolloverPhase, RolloverStrategy,
        StrategyScheduleState, TimingPolicy,
    };
    use tempfile::tempdir;

    fn sample_roll() -> RollState {
        RollState {
            id: "roll-1".into(),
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
        }
    }

    #[test]
    fn roll_roundtrip_and_sidecar_migrate() {
        let dir = tempdir().unwrap();
        let store = LiveStateStore::open(dir.path()).unwrap();
        let apex = "example.com.";
        store.save_roll(apex, &sample_roll()).unwrap();
        assert_eq!(store.load_roll(apex).unwrap().unwrap().id, "roll-1");

        let key_dir = tempdir().unwrap();
        save_roll_state_sidecar(key_dir.path(), &sample_roll()).unwrap();
        let s2dir = dir.path().join("s2");
        let store2 = LiveStateStore::open(&s2dir).unwrap();
        assert!(store2
            .migrate_zone_from_sidecars(apex, key_dir.path(), true)
            .unwrap());
        assert_eq!(store2.load_roll(apex).unwrap().unwrap().id, "roll-1");
        assert!(!key_dir.path().join(".dwg-rollover.json").exists());
    }

    #[test]
    fn gates_and_api_keys() {
        let dir = tempdir().unwrap();
        let store = Arc::new(LiveStateStore::open(dir.path()).unwrap());
        store
            .save_gates(
                "ex.com.",
                &ZoneGates {
                    blocked: true,
                    frozen: false,
                    dnssec_mode: None,
                },
            )
            .unwrap();
        assert!(store.load_gates("ex.com").unwrap().unwrap().blocked);

        let rec = ApiKeyRecord {
            id: "k1".into(),
            name: "test".into(),
            key_prefix: "dwg_abcd".into(),
            key_hash: "hash1".into(),
            owner_id: "u1".into(),
            owner_email: "u1@example.com".into(),
            privs: Privs {
                read: true,
                operator: false,
                admin: false,
            },
            groups: Vec::new(),
            created_at: 1,
            revoked_at: None,
            retire_at: None,
        };
        store.insert_api_key(&rec).unwrap();
        assert_eq!(
            store.get_api_key_by_hash("hash1").unwrap().unwrap().id,
            "k1"
        );

        let live = store.for_zone("ex.com.");
        let o = StrategyOverride {
            strategy: RolloverStrategy::default(),
            reason: "test".into(),
            set_by: None,
            set_at: 1,
            base_preset_at_set: None,
        };
        live.save_strategy_override(&o).unwrap();
        assert!(live.load_strategy_override().unwrap().is_some());
    }

    #[test]
    fn export_import_roundtrip() {
        let dir = tempdir().unwrap();
        let store = LiveStateStore::open(dir.path()).unwrap();
        store
            .save_gates(
                "a.com.",
                &ZoneGates {
                    blocked: true,
                    frozen: true,
                    dnssec_mode: None,
                },
            )
            .unwrap();
        store.save_roll("a.com.", &sample_roll()).unwrap();
        let export = store.export_live().unwrap();

        let dir2 = tempdir().unwrap();
        let store2 = LiveStateStore::open(dir2.path()).unwrap();
        store2.import_live(&export).unwrap();
        assert!(store2.load_gates("a.com.").unwrap().unwrap().blocked);
        assert_eq!(store2.load_roll("a.com.").unwrap().unwrap().id, "roll-1");
    }

    #[test]
    fn history_schedule_clear_and_zone_adapter() {
        let dir = tempdir().unwrap();
        let store = Arc::new(LiveStateStore::open(dir.path()).unwrap());
        let apex = "hist.example.";
        let mut finished = sample_roll();
        finished.phase = RolloverPhase::Done;
        finished.id = "roll-done".into();
        store
            .archive_finished(apex, &finished, ROLL_HISTORY_MAX)
            .unwrap();
        assert_eq!(store.load_history(apex).unwrap().len(), 1);

        // history_max trims oldest (newest first).
        for i in 0..5 {
            let mut r = sample_roll();
            r.phase = RolloverPhase::Done;
            r.id = format!("roll-{i}");
            store.archive_finished(apex, &r, 3).unwrap();
        }
        let hist = store.load_history(apex).unwrap();
        assert_eq!(hist.len(), 3);
        assert_eq!(hist[0].id, "roll-4");
        assert_eq!(hist[2].id, "roll-2");
        store.trim_history(apex, 1).unwrap();
        assert_eq!(store.load_history(apex).unwrap().len(), 1);

        let sched = StrategyScheduleState {
            last_zsk_start: Some(10),
            last_ksk_start: None,
            zsk_since_ksk: 1,
        };
        store.save_schedule(apex, &sched).unwrap();
        assert_eq!(store.load_schedule(apex).unwrap().unwrap().zsk_since_ksk, 1);

        let live = store.for_zone(apex);
        live.save_roll(&sample_roll()).unwrap();
        assert_eq!(live.load_roll().unwrap().unwrap().id, "roll-1");
        live.clear_roll().unwrap();
        assert!(live.load_roll().unwrap().is_none());
        live.clear_strategy_override().unwrap();
        assert!(live.load_strategy_override().unwrap().is_none());
    }

    #[test]
    fn migrate_api_keys_from_legacy_control_redb() {
        let dir = tempdir().unwrap();
        let legacy_dir = dir.path().join("control");
        // Seed a legacy control.redb via ControlStore façade (writes state.redb now).
        // Write a raw redb with only api_keys tables to simulate the old file name.
        {
            use redb::{Database, TableDefinition};
            std::fs::create_dir_all(&legacy_dir).unwrap();
            let path = legacy_dir.join("control.redb");
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                const T_KEYS: TableDefinition<'_, &str, &[u8]> = TableDefinition::new("api_keys");
                const T_HASH: TableDefinition<'_, &str, &str> =
                    TableDefinition::new("api_key_hash");
                let mut keys = txn.open_table(T_KEYS).unwrap();
                let mut hashes = txn.open_table(T_HASH).unwrap();
                let rec = ApiKeyRecord {
                    id: "legacy".into(),
                    name: "old".into(),
                    key_prefix: "dwg_leg".into(),
                    key_hash: "legacyhash".into(),
                    owner_id: "u".into(),
                    owner_email: "u@x".into(),
                    privs: Privs {
                        read: true,
                        operator: true,
                        admin: false,
                    },
                    groups: Vec::new(),
                    created_at: 42,
                    revoked_at: None,
                    retire_at: None,
                };
                let bytes = serde_json::to_vec(&rec).unwrap();
                keys.insert("legacy", bytes.as_slice()).unwrap();
                hashes.insert("legacyhash", "legacy").unwrap();
            }
            txn.commit().unwrap();
        }
        let store = LiveStateStore::open(&dir.path().join("state")).unwrap();
        assert_eq!(
            store
                .migrate_api_keys_from_control_dir(&legacy_dir)
                .unwrap(),
            1
        );
        assert_eq!(
            store.get_api_key_by_hash("legacyhash").unwrap().unwrap().id,
            "legacy"
        );
        // Second migrate is a no-op once keys exist.
        assert_eq!(
            store
                .migrate_api_keys_from_control_dir(&legacy_dir)
                .unwrap(),
            0
        );
    }

    #[test]
    fn catalog_claims_roundtrip() {
        let dir = tempdir().unwrap();
        let store = LiveStateStore::open(dir.path()).unwrap();
        let mut ledger = crate::inline::catalog::CatalogClaimLedger::default();
        ledger.note("member.example.", "cat-b.example.");
        ledger.note("member.example.", "cat-a.example.");
        store.save_catalog_claims(&ledger).unwrap();
        let loaded = store.load_catalog_claims().unwrap();
        assert_eq!(loaded, ledger);
        assert_eq!(
            loaded.oldest_catalog("member.example."),
            Some("cat-b.example.")
        );
    }
}
