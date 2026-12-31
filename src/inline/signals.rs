//! RFC 9615 `_dsboot` signals published by the signer.
//!
//! For each configured child the signer copies that child's CDS / CDNSKEY to
//! `_dsboot.<child>._signal.<ns>` for every in-bailiwick apex nameserver.
//! The names sit in this signed zone. Copies are withdrawn when the child
//! no longer publishes CDS or CDNSKEY.

use crate::inline::diff::SignedDiff;
use crate::inline::nsec3_incr;
use crate::inline::nsec_incr;
use crate::inline::parent_agent::bootstrap::signal_name;
use crate::inline::parent_agent::wire::{query, rcode, QueryOpts};
use crate::inline::peer_ns::in_bailiwick;
use crate::inline::sign_queue;
use crate::inline::state::{InlineZone, OwnerData};
use crate::name::wire::from_wire_name;
use crate::rr::types::{self, T_CDNSKEY, T_CDS};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const SIGNALS_SIDECAR: &str = ".dwg-signals.json";
/// Children whose CDS / CDNSKEY this zone republishes as RFC 9615 signals.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalsConfig {
    #[serde(default)]
    pub children: Vec<String>,
    /// Authoritative servers queried when the child is not loaded here.
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    /// TTL of published `_dsboot` signal RRsets (default 3600).
    #[serde(default = "default_ttl")]
    pub ttl: u32,
}

fn default_ttl() -> u32 {
    3600
}

fn default_interval() -> u64 {
    30
}

impl SignalsConfig {
    pub fn normalize(mut self) -> Self {
        for c in &mut self.children {
            *c = InlineZone::normalize_owner(c);
        }
        self.children.sort();
        self.children.dedup();
        if self.interval_secs == 0 {
            self.interval_secs = default_interval();
        }
        if self.ttl == 0 {
            self.ttl = default_ttl();
        }
        self
    }

    pub fn enabled(&self) -> bool {
        !self.children.is_empty()
    }
}

/// CDS / CDNSKEY copied from one child. Empty means withdraw.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChildSignal {
    pub child: String,
    pub cds: Vec<Vec<u8>>,
    pub cdnskey: Vec<Vec<u8>>,
}

#[derive(Serialize, Deserialize, Default)]
struct SignalsSidecar {
    #[serde(default)]
    children: Vec<String>,
    #[serde(default)]
    sources: Vec<String>,
}

pub fn load_signals_sidecar(key_dir: &Path) -> Result<Option<SignalsConfig>> {
    let path = key_dir.join(SIGNALS_SIDECAR);
    if !path.exists() {
        return Ok(None);
    }
    let txt =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let file: SignalsSidecar =
        serde_json::from_str(&txt).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(
        SignalsConfig {
            children: file.children,
            sources: file.sources,
            interval_secs: default_interval(),
            ttl: default_ttl(),
        }
        .normalize(),
    ))
}

pub fn save_signals_sidecar(key_dir: &Path, cfg: &SignalsConfig) -> Result<()> {
    let path = key_dir.join(SIGNALS_SIDECAR);
    if cfg.children.is_empty() && cfg.sources.is_empty() {
        if path.exists() {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
        return Ok(());
    }
    let file = SignalsSidecar {
        children: cfg.children.clone(),
        sources: cfg.sources.clone(),
    };
    let txt = serde_json::to_string_pretty(&file)?;
    std::fs::write(&path, txt).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Apex NS names that live inside this zone.
pub fn signaling_ns(zone: &InlineZone) -> Result<Vec<String>> {
    let apex = InlineZone::normalize_owner(&zone.cfg.apex);
    let Some(entry) = zone.store.get_data(&zone.apex_key()?)? else {
        return Ok(Vec::new());
    };
    let mut names = BTreeSet::new();
    for r in entry.records.iter().filter(|r| r.rtype == types::T_NS) {
        if let Ok((name, _)) = from_wire_name(&r.rdata) {
            let name = InlineZone::normalize_owner(&name);
            if in_bailiwick(&name, &apex) {
                names.insert(name);
            }
        }
    }
    Ok(names.into_iter().collect())
}

/// CDS and CDNSKEY currently published at the child's apex.
pub fn read_local_child(zone: &InlineZone) -> Result<ChildSignal> {
    let apex = InlineZone::normalize_owner(&zone.cfg.apex);
    let entry = zone.store.get_data(&zone.apex_key()?)?;
    let mut cds = Vec::new();
    let mut cdnskey = Vec::new();
    if let Some(entry) = entry {
        for r in &entry.records {
            if r.rtype == T_CDS {
                cds.push(r.rdata.clone());
            } else if r.rtype == T_CDNSKEY {
                cdnskey.push(r.rdata.clone());
            }
        }
    }
    cds.sort();
    cdnskey.sort();
    Ok(ChildSignal {
        child: apex,
        cds,
        cdnskey,
    })
}

/// Query CDS and CDNSKEY from the first source that answers.
pub fn fetch_child(child: &str, sources: &[String]) -> Result<ChildSignal> {
    let child = InlineZone::normalize_owner(child);
    if sources.is_empty() {
        bail!("{child}: no local zone and no signals sources");
    }
    let opts = QueryOpts {
        dnssec_ok: true,
        recursion: false,
        timeout: crate::tune::signals_query_timeout(),
        tsig: None,
    };
    let mut last = None;
    for src in sources {
        match fetch_one(src, &child, opts) {
            Ok(sig) => return Ok(sig),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("{child}: no source answered")))
}

fn fetch_one(src: &str, child: &str, opts: QueryOpts<'_>) -> Result<ChildSignal> {
    let cds = query_type(src, child, T_CDS, opts)?;
    let cdnskey = query_type(src, child, T_CDNSKEY, opts)?;
    Ok(ChildSignal {
        child: child.to_string(),
        cds,
        cdnskey,
    })
}

fn query_type(src: &str, child: &str, qtype: u16, opts: QueryOpts<'_>) -> Result<Vec<Vec<u8>>> {
    let resp = query(src, child, qtype, opts).with_context(|| format!("{src} {child}"))?;
    let rc = rcode(&resp);
    if rc != crate::inline::dnsmsg::RCODE_NOERROR && rc != crate::inline::dnsmsg::RCODE_NXDOMAIN {
        bail!("{src} {child} type {qtype}: rcode {rc}");
    }
    let mut out: Vec<Vec<u8>> = resp
        .answers
        .iter()
        .filter(|rr| rr.rtype == qtype && InlineZone::normalize_owner(&rr.owner) == child)
        .map(|rr| rr.rdata.clone())
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

fn desired_owners(
    apex: &str,
    ns: &[String],
    children: &[ChildSignal],
) -> BTreeMap<String, ChildSignal> {
    let mut out = BTreeMap::new();
    for child in children {
        if child.cds.is_empty() && child.cdnskey.is_empty() {
            continue;
        }
        for name in ns {
            let owner = signal_name(&child.child, name);
            if in_bailiwick(&owner, apex) {
                out.insert(owner, child.clone());
            }
        }
    }
    out
}

/// Remember signal owners already in the store so a restart can withdraw them.
pub fn recover_signal_owners(zone: &mut InlineZone) -> Result<()> {
    if !zone.signal_owners.is_empty() {
        return Ok(());
    }
    let mut owners = Vec::new();
    for (_, data) in zone.store.iter_data()? {
        let owner = InlineZone::normalize_owner(&data.owner);
        if owner.starts_with("_dsboot.")
            && data
                .records
                .iter()
                .any(|r| r.rtype == T_CDS || r.rtype == T_CDNSKEY)
        {
            owners.push(owner);
        }
    }
    zone.signal_owners = owners;
    Ok(())
}

/// Collect child CDS/CDNSKEY. Local zones win; otherwise query `sources`.
/// Network I/O happens here; caller must not hold zone locks.
pub fn collect_children(
    local: &BTreeMap<String, ChildSignal>,
    cfg: &SignalsConfig,
) -> Result<Vec<ChildSignal>> {
    let mut out = Vec::new();
    for child in &cfg.children {
        if let Some(sig) = local.get(child) {
            out.push(sig.clone());
            continue;
        }
        out.push(fetch_child(child, &cfg.sources)?);
    }
    Ok(out)
}

/// Publish or withdraw signal RRsets. Caller holds a write batch.
pub fn sync_signals(
    zone: &mut InlineZone,
    children: &[ChildSignal],
    ttl: u32,
) -> Result<SignedDiff> {
    let ttl = if ttl == 0 { 3600 } else { ttl };
    let apex = InlineZone::normalize_owner(&zone.cfg.apex);
    let ns = signaling_ns(zone)?;
    let want = desired_owners(&apex, &ns, children);
    let mut have = BTreeSet::new();
    for owner in zone.signal_owners.clone() {
        have.insert(owner);
    }
    if have.is_empty() {
        for (_, data) in zone.store.iter_data()? {
            let owner = InlineZone::normalize_owner(&data.owner);
            if owner.starts_with("_dsboot.")
                && data
                    .records
                    .iter()
                    .any(|r| r.rtype == T_CDS || r.rtype == T_CDNSKEY)
            {
                have.insert(owner);
            }
        }
    }
    let serial = zone.soa_serial();
    let mut diff = SignedDiff {
        from_serial: serial,
        to_serial: serial,
        changes: Vec::new(),
    };
    let mut touched = BTreeSet::new();
    let mut next_owners = BTreeSet::new();

    for (owner, child) in &want {
        next_owners.insert(owner.clone());
        if replace_signal(zone, &mut diff, owner, child, ttl)? {
            touched.insert(owner.clone());
        }
    }
    for owner in have.difference(&next_owners) {
        if clear_signal(zone, &mut diff, owner)? {
            touched.insert(owner.clone());
        }
    }
    zone.signal_owners = next_owners.into_iter().collect();

    if touched.is_empty() {
        return Ok(diff);
    }
    for owner in &touched {
        let key = zone.owner_key(owner)?;
        let present = zone.store.contains_data(&key)?;
        match zone.cfg.denial {
            crate::inline::state::DenialMode::Nsec => {
                if present {
                    nsec_incr::nsec_ensure(zone, &mut diff, owner)?;
                } else {
                    nsec_incr::nsec_remove(zone, &mut diff, owner)?;
                }
                nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
            }
            crate::inline::state::DenialMode::Nsec3
            | crate::inline::state::DenialMode::Nsec3OptOut => {
                if present {
                    nsec3_incr::nsec3_ensure(zone, &mut diff, owner)?;
                } else {
                    nsec3_incr::nsec3_remove_owner(zone, &mut diff, owner)?;
                }
                nsec_incr::resign_owner_data(zone, &mut diff, owner)?;
            }
        }
    }
    sign_queue::flush_signatures(zone, &mut diff)?;
    Ok(diff)
}

fn replace_signal(
    zone: &mut InlineZone,
    diff: &mut SignedDiff,
    owner: &str,
    child: &ChildSignal,
    ttl: u32,
) -> Result<bool> {
    let key = zone.owner_key(owner)?;
    let mut entry = zone.store.get_data(&key)?.unwrap_or_else(|| OwnerData {
        owner: owner.to_string(),
        records: Vec::new(),
    });
    let before: Vec<(u16, Vec<u8>)> = entry
        .records
        .iter()
        .filter(|r| r.rtype == T_CDS || r.rtype == T_CDNSKEY)
        .map(|r| (r.rtype, r.rdata.clone()))
        .collect();
    let mut want: Vec<(u16, Vec<u8>)> = child
        .cds
        .iter()
        .map(|rd| (T_CDS, rd.clone()))
        .chain(child.cdnskey.iter().map(|rd| (T_CDNSKEY, rd.clone())))
        .collect();
    want.sort();
    let mut before_sorted = before.clone();
    before_sorted.sort();
    if before_sorted == want
        && entry
            .records
            .iter()
            .any(|r| r.rtype == T_CDS || r.rtype == T_CDNSKEY)
    {
        return Ok(false);
    }
    for (t, rd) in &before {
        if !want.iter().any(|(wt, wr)| wt == t && wr == rd) {
            diff.push_delete(owner.to_string(), *t, ttl, rd.clone());
        }
    }
    entry
        .records
        .retain(|r| r.rtype != T_CDS && r.rtype != T_CDNSKEY);
    for (t, rd) in &want {
        if !before.iter().any(|(bt, br)| bt == t && br == rd) {
            diff.push_add(owner.to_string(), *t, ttl, rd.clone());
        }
        entry.upsert_rr(*t, ttl, rd.clone());
    }
    if entry.records.is_empty() {
        zone.store.remove_data(&key)?;
    } else {
        zone.store.insert_data(key, entry)?;
    }
    Ok(true)
}

fn clear_signal(zone: &mut InlineZone, diff: &mut SignedDiff, owner: &str) -> Result<bool> {
    let key = zone.owner_key(owner)?;
    let Some(mut entry) = zone.store.get_data(&key)? else {
        return Ok(false);
    };
    let removed: Vec<_> = entry
        .records
        .iter()
        .filter(|r| r.rtype == T_CDS || r.rtype == T_CDNSKEY)
        .cloned()
        .collect();
    if removed.is_empty() {
        return Ok(false);
    }
    entry
        .records
        .retain(|r| r.rtype != T_CDS && r.rtype != T_CDNSKEY);
    for r in removed {
        diff.push_delete(owner.to_string(), r.rtype, r.ttl, r.rdata);
    }
    if entry.records.is_empty() {
        zone.store.remove_data(&key)?;
    } else {
        zone.store.insert_data(key, entry)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keyfile::load_keys_from_dir;
    use crate::crypto::keygen;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::state::{DenialMode, InlineConfig};
    use tempfile::tempdir;

    #[test]
    fn signal_owner_is_under_signaling_zone() {
        assert_eq!(
            signal_name("boot.lab.", "ns.signal.lab."),
            "_dsboot.boot.lab._signal.ns.signal.lab."
        );
        assert!(in_bailiwick(
            "_dsboot.boot.lab._signal.ns.signal.lab.",
            "signal.lab."
        ));
    }

    fn signed_zone(apex: &str, ns: &str) -> InlineZone {
        let dir = tempdir().unwrap();
        let keys_dir = dir.path().join("keys");
        std::fs::create_dir_all(&keys_dir).unwrap();
        keygen::generate_key(apex, Algorithm::Ecdsap256sha256, true, 0, &keys_dir).unwrap();
        let keys = load_keys_from_dir(&keys_dir, apex).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let cfg = InlineConfig {
            apex: apex.into(),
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
        let mut zone = InlineZone::new(cfg, keys, now).unwrap();
        let zpath = dir.path().join("zone");
        std::fs::write(
            &zpath,
            format!(
                "{apex} 3600 IN SOA {ns} hostmaster.{apex} 1 7200 3600 1209600 3600\n\
                 {apex} 3600 IN NS {ns}\n\
                 {ns} 3600 IN A 192.0.2.10\n"
            ),
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        // Keep the temp dir alive by leaking the path contents already loaded.
        std::mem::forget(dir);
        zone
    }

    #[test]
    fn publishes_and_withdraws_child_cds() {
        let mut zone = signed_zone("signal.lab.", "ns.signal.lab.");
        let child = ChildSignal {
            child: "boot.lab.".into(),
            cds: vec![vec![0, 1, 13, 2, 0xaa]],
            cdnskey: vec![vec![1, 3, 13, 0xbb]],
        };
        zone.begin_write().unwrap();
        let diff = sync_signals(&mut zone, std::slice::from_ref(&child), 3600).unwrap();
        zone.commit_write().unwrap();
        assert!(!diff.is_empty());
        let owner = signal_name("boot.lab.", "ns.signal.lab.");
        let key = zone.owner_key(&owner).unwrap();
        let data = zone.store.get_data(&key).unwrap().unwrap();
        assert!(data.records.iter().any(|r| r.rtype == T_CDS));
        assert!(data.records.iter().any(|r| r.rtype == T_CDNSKEY));

        zone.begin_write().unwrap();
        let gone = ChildSignal {
            child: "boot.lab.".into(),
            cds: Vec::new(),
            cdnskey: Vec::new(),
        };
        let diff = sync_signals(&mut zone, &[gone], 3600).unwrap();
        zone.commit_write().unwrap();
        assert!(!diff.is_empty());
        assert!(zone.store.get_data(&key).unwrap().is_none());
    }
}
