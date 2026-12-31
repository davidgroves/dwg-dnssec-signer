//! RFC 1035 presentation export of inline zones (ctl / control API).
//!
//! Walks an [`AxfrSnapshot`] and writes presentation lines, wrapping the sink
//! in gzip/zstd when requested, or packing many zones into a ustar archive.
//! Callers stream the body; this module never materializes a full zone as a
//! `String`.

use crate::inline::axfr_snap::AxfrSnapshot;
use crate::inline::serve::{
    capture_axfr_snapshot, capture_working_axfr_snapshot, lock_state, lock_zone, ServeState,
    ZoneRuntime,
};
use crate::review::presentation_line_for_rr;
use anyhow::{bail, Context, Result};
use std::io::{self, Write};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

/// Which zone view to dump.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZonefileView {
    /// Published view (what AXFR serves); falls back to working in stream mode.
    #[default]
    Published,
    /// Live working store (pre-publish).
    Working,
    /// Pending rollover candidate snapshot, if any.
    Candidate,
}

impl FromStr for ZonefileView {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "published" | "" => Ok(Self::Published),
            "working" => Ok(Self::Working),
            "candidate" => Ok(Self::Candidate),
            other => bail!("unknown zonefile view {other:?}; expected published|working|candidate"),
        }
    }
}

impl ZonefileView {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Working => "working",
            Self::Candidate => "candidate",
        }
    }
}

/// Outer compression for a single zonefile or an all-zones tar stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ZonefileCompress {
    #[default]
    None,
    Gzip,
    Zstd,
}

impl FromStr for ZonefileCompress {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "raw" | "" => Ok(Self::None),
            "gzip" | "gz" => Ok(Self::Gzip),
            "zstd" | "zst" => Ok(Self::Zstd),
            other => bail!("unknown compress {other:?}; expected none|gzip|zstd"),
        }
    }
}

impl ZonefileCompress {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }

    pub fn content_type_zonefile(self) -> &'static str {
        match self {
            Self::None => "text/plain; charset=utf-8",
            Self::Gzip => "application/gzip",
            Self::Zstd => "application/zstd",
        }
    }

    pub fn content_type_tar(self) -> &'static str {
        match self {
            Self::None => "application/x-tar",
            Self::Gzip => "application/gzip",
            Self::Zstd => "application/zstd",
        }
    }

    pub fn filename_zonefile(self, apex: &str) -> String {
        let base = apex.trim_end_matches('.');
        match self {
            Self::None => format!("{base}.zone"),
            Self::Gzip => format!("{base}.zone.gz"),
            Self::Zstd => format!("{base}.zone.zst"),
        }
    }

    pub fn filename_tar(self) -> &'static str {
        match self {
            Self::None => "zonefiles.tar",
            Self::Gzip => "zonefiles.tar.gz",
            Self::Zstd => "zonefiles.tar.zst",
        }
    }
}

/// HTTP metadata for a zonefile or all-zones archive response.
#[derive(Clone, Debug)]
pub struct ZonefileMeta {
    pub content_type: &'static str,
    pub filename: String,
}

/// Snapshots captured under brief zone locks, ready to stream without ServeState.
pub struct ZonefileExport {
    pub meta: ZonefileMeta,
    snaps: Vec<(String, AxfrSnapshot)>,
    compress: ZonefileCompress,
    tar: bool,
}

struct WriteRef<'a>(&'a mut dyn Write);

impl Write for WriteRef<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn snapshot_for_view(rt: &ZoneRuntime, view: ZonefileView) -> Result<AxfrSnapshot> {
    match view {
        ZonefileView::Published => capture_axfr_snapshot(rt),
        ZonefileView::Working => capture_working_axfr_snapshot(rt),
        ZonefileView::Candidate => {
            let cand = rt
                .pending_candidate
                .as_ref()
                .context("candidate_not_found")?;
            cand.axfr_snapshot()
        }
    }
}

/// Write presentation lines for a snapshot to `out`.
pub fn write_snapshot_zonefile(snap: &AxfrSnapshot, out: &mut dyn Write) -> Result<()> {
    snap.for_each_rr(&mut |rr| {
        let line = presentation_line_for_rr(&rr)?;
        writeln!(out, "{line}")?;
        Ok(true)
    })?;
    out.flush()?;
    Ok(())
}

fn write_compressed<F>(compress: ZonefileCompress, out: &mut dyn Write, write_raw: F) -> Result<()>
where
    F: FnOnce(&mut dyn Write) -> Result<()>,
{
    match compress {
        ZonefileCompress::None => write_raw(out),
        ZonefileCompress::Gzip => {
            let mut enc =
                flate2::write::GzEncoder::new(WriteRef(out), flate2::Compression::default());
            write_raw(&mut enc)?;
            enc.finish().context("gzip finish")?;
            Ok(())
        }
        ZonefileCompress::Zstd => {
            let mut enc =
                zstd::stream::write::Encoder::new(WriteRef(out), 3).context("zstd encoder")?;
            write_raw(&mut enc)?;
            enc.finish().context("zstd finish")?;
            Ok(())
        }
    }
}

fn write_ustar_members(snaps: &[(String, AxfrSnapshot)], out: &mut dyn Write) -> Result<()> {
    let mut builder = tar::Builder::new(WriteRef(out));
    for (apex, snap) in snaps {
        // Tar headers need a known member size; spill the presentation to disk
        // rather than holding the whole zone in RAM.
        let mut tmp = tempfile::NamedTempFile::new().context("zonefile tar tempfile")?;
        write_snapshot_zonefile(snap, tmp.as_file_mut())?;
        tmp.as_file_mut().flush()?;
        let size = tmp.as_file().metadata()?.len();
        let mut file = tmp.reopen().context("reopen zonefile tar member")?;
        let name = format!("{}.zone", apex.trim_end_matches('.'));
        let mut header = tar::Header::new_ustar();
        header.set_size(size);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, name, &mut file)
            .context("tar append")?;
    }
    builder.finish().context("tar finish")?;
    Ok(())
}

impl ZonefileExport {
    /// Stream the captured view(s) to `out` (optionally compressed).
    pub fn write_to(&self, out: &mut dyn Write) -> Result<()> {
        write_compressed(self.compress, out, |sink| {
            if self.tar {
                write_ustar_members(&self.snaps, sink)
            } else {
                let snap = &self.snaps.first().context("zonefile snapshot missing")?.1;
                write_snapshot_zonefile(snap, sink)
            }
        })
    }
}

/// Capture one zone for a later streamed dump (fail-fast on missing zone/candidate).
pub fn capture_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    view: ZonefileView,
    compress: ZonefileCompress,
) -> Result<ZonefileExport> {
    let apex = crate::inline::state::InlineZone::normalize_owner(apex);
    let snap = {
        let st = lock_state(state);
        let arc = st.zone_arc(&apex).context("zone_not_found")?;
        drop(st);
        let rt = lock_zone(&arc);
        snapshot_for_view(&rt, view)?
    };
    Ok(ZonefileExport {
        meta: ZonefileMeta {
            content_type: compress.content_type_zonefile(),
            filename: compress.filename_zonefile(&apex),
        },
        snaps: vec![(apex, snap)],
        compress,
        tar: false,
    })
}

/// Capture all (or candidate-bearing) zones for a streamed ustar dump.
pub fn capture_all_zones(
    state: &Arc<Mutex<ServeState>>,
    view: ZonefileView,
    compress: ZonefileCompress,
) -> Result<ZonefileExport> {
    capture_all_zones_filtered(state, view, compress, None)
}

pub fn capture_all_zones_filtered(
    state: &Arc<Mutex<ServeState>>,
    view: ZonefileView,
    compress: ZonefileCompress,
    allow: Option<&dyn Fn(&str) -> bool>,
) -> Result<ZonefileExport> {
    let snaps: Vec<(String, AxfrSnapshot)> = {
        let st = lock_state(state);
        let arcs: Vec<_> = st
            .zones
            .iter()
            .map(|(a, z)| (a.clone(), Arc::clone(z)))
            .collect();
        drop(st);

        let mut out = Vec::new();
        for (apex, arc) in arcs {
            if let Some(allow) = allow {
                if !allow(&apex) {
                    continue;
                }
            }
            let rt = lock_zone(&arc);
            match view {
                ZonefileView::Candidate => {
                    if rt.pending_candidate.is_none() {
                        continue;
                    }
                }
                ZonefileView::Published | ZonefileView::Working => {}
            }
            let snap = snapshot_for_view(&rt, view)
                .with_context(|| format!("snapshot {apex} view={}", view.as_str()))?;
            out.push((apex, snap));
        }
        out
    };

    if view == ZonefileView::Candidate && snaps.is_empty() {
        bail!("no_candidates");
    }

    Ok(ZonefileExport {
        meta: ZonefileMeta {
            content_type: compress.content_type_tar(),
            filename: compress.filename_tar().to_string(),
        },
        snaps,
        compress,
        tar: true,
    })
}

/// Collect a captured export into bytes (tests / tiny dumps only).
pub fn export_to_vec(export: &ZonefileExport) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    export.write_to(&mut buf)?;
    Ok(buf)
}

/// Export one zone as presentation bytes (optionally compressed).
pub fn export_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    view: ZonefileView,
    compress: ZonefileCompress,
) -> Result<(ZonefileMeta, Vec<u8>)> {
    let cap = capture_zone(state, apex, view, compress)?;
    let body = export_to_vec(&cap)?;
    Ok((cap.meta, body))
}

/// Export all (or candidate-bearing) zones as a ustar archive, optionally compressed.
pub fn export_all_zones(
    state: &Arc<Mutex<ServeState>>,
    view: ZonefileView,
    compress: ZonefileCompress,
) -> Result<(ZonefileMeta, Vec<u8>)> {
    let cap = capture_all_zones(state, view, compress)?;
    let body = export_to_vec(&cap)?;
    Ok((cap.meta, body))
}

/// Append a compression suffix to an output path when the operator omitted one.
pub fn ensure_output_suffix(
    path: &std::path::Path,
    all: bool,
    compress: ZonefileCompress,
) -> std::path::PathBuf {
    let s = path.to_string_lossy();
    let needed = if all {
        match compress {
            ZonefileCompress::None => {
                if s.ends_with(".tar") {
                    return path.to_path_buf();
                }
                ".tar"
            }
            ZonefileCompress::Gzip => {
                if s.ends_with(".tar.gz") || s.ends_with(".tgz") {
                    return path.to_path_buf();
                }
                ".tar.gz"
            }
            ZonefileCompress::Zstd => {
                if s.ends_with(".tar.zst") {
                    return path.to_path_buf();
                }
                ".tar.zst"
            }
        }
    } else {
        match compress {
            ZonefileCompress::None => return path.to_path_buf(),
            ZonefileCompress::Gzip => {
                if s.ends_with(".gz") {
                    return path.to_path_buf();
                }
                ".gz"
            }
            ZonefileCompress::Zstd => {
                if s.ends_with(".zst") {
                    return path.to_path_buf();
                }
                ".zst"
            }
        }
    };
    std::path::PathBuf::from(format!("{s}{needed}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keyfile::load_keys_from_dir;
    use crate::crypto::keygen::generate_key;
    use crate::crypto::rollover::{ProposedAdvance, RollState, RolloverMethod, RolloverPhase};
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::candidate::{CandidateFingerprint, RollCandidate};
    use crate::inline::publish::{PendingPublish, PublishPolicy};
    use crate::inline::resign::ResignPolicy;
    use crate::inline::serve::{lock_zone, ServeState, ZoneRole, ZoneRuntime};
    use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
    use crate::inline::store::snapshot_memory;
    use crate::inline::tsig::TsigKeyStore;
    use crate::inline::view::soa_rr;
    use crate::inline::DiffJournal;
    use std::io::Read;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn dummy_roll_state(now: i64) -> RollState {
        RollState {
            id: "roll-test".into(),
            zone: "example.com.".into(),
            method: RolloverMethod::ZskPrePublication,
            phase: RolloverPhase::Planned,
            phase_since: now,
            old_key_tags: vec![],
            new_key_tags: vec![],
            old_key_bases: vec![],
            new_key_bases: vec![],
            timing: crate::crypto::rollover::TimingPolicy::default(),
            next_eligible_at: None,
            blocker: None,
            parent_ds_acked: false,
            parent_ds_remove_acked: false,
            trust_anchor_acked: false,
            resign_percent: 0,
            last_error: None,
            created_at: now,
            updated_at: now,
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

    fn install_memory_candidate(rt: &mut ZoneRuntime) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mem = snapshot_memory(rt.zone.store.as_ref()).unwrap();
        let soa = soa_rr(&rt.zone).unwrap();
        let proposed_state = dummy_roll_state(now);
        rt.pending_candidate = Some(RollCandidate {
            id: "cand-test".into(),
            proposed: ProposedAdvance {
                from: RolloverPhase::Planned,
                next: RolloverPhase::Prepublish,
                proposed_state,
                timing_updates: vec![],
                destroy_old_keys: false,
                strip_dnssec: false,
                now,
            },
            fingerprint: CandidateFingerprint {
                roll_id: "roll-test".into(),
                from_phase: "planned".into(),
                base_serial: 1,
                working_gen: rt.working_gen,
            },
            created_at: now,
            serial: 1,
            unsigned_soa_serial: 1,
            redb_path: None,
            redb: None,
            memory: Some(Arc::new(mem)),
            denial: DenialMode::Nsec,
            nsec3: None,
            soa,
        });
    }

    fn minimal_rt(apex: &str, dir: &TempDir) -> ZoneRuntime {
        let key_dir = dir.path().join("keys");
        std::fs::create_dir_all(&key_dir).unwrap();
        generate_key(apex, Algorithm::Ed25519, true, 0, &key_dir).unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let keys = load_keys_from_dir(&key_dir, apex).unwrap();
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
        let mut zone = InlineZone::new(cfg, keys, now).unwrap();
        let zpath = dir.path().join("zone");
        let owner = apex.trim_end_matches('.');
        std::fs::write(
            &zpath,
            format!(
                "{apex} 3600 IN SOA ns.{owner}. a.{owner}. 1 7200 3600 1209600 3600\n\
                 {apex} 3600 IN NS ns.{owner}.\n\
                 ns.{owner}. 3600 IN A 192.0.2.1\n"
            ),
        )
        .unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        ZoneRuntime {
            zone,
            key_dir,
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
        }
    }

    fn tiny_state(dir: &TempDir) -> Arc<Mutex<ServeState>> {
        let mut st = ServeState::empty(TsigKeyStore::new());
        st.insert_zone(minimal_rt("example.com.", dir)).unwrap();
        Arc::new(Mutex::new(st))
    }

    #[test]
    fn export_raw_contains_soa() {
        let dir = TempDir::new().unwrap();
        let state = tiny_state(&dir);
        let (meta, body) = export_zone(
            &state,
            "example.com",
            ZonefileView::Published,
            ZonefileCompress::None,
        )
        .unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("SOA"), "{text}");
        assert_eq!(meta.filename, "example.com.zone");
        assert!(meta.content_type.starts_with("text/plain"));
    }

    #[test]
    fn export_gzip_and_zstd_roundtrip() {
        let dir = TempDir::new().unwrap();
        let state = tiny_state(&dir);
        let raw = export_zone(
            &state,
            "example.com.",
            ZonefileView::Working,
            ZonefileCompress::None,
        )
        .unwrap()
        .1;

        let (meta, gz) = export_zone(
            &state,
            "example.com.",
            ZonefileView::Working,
            ZonefileCompress::Gzip,
        )
        .unwrap();
        let mut dec = flate2::read::GzDecoder::new(gz.as_slice());
        let mut got = Vec::new();
        dec.read_to_end(&mut got).unwrap();
        assert_eq!(got, raw);
        assert!(meta.filename.ends_with(".zone.gz"));

        let (meta, z) = export_zone(
            &state,
            "example.com.",
            ZonefileView::Working,
            ZonefileCompress::Zstd,
        )
        .unwrap();
        let got = zstd::stream::decode_all(z.as_slice()).unwrap();
        assert_eq!(got, raw);
        assert!(meta.filename.ends_with(".zone.zst"));
    }

    #[test]
    fn export_all_tar_lists_member() {
        let dir = TempDir::new().unwrap();
        let state = tiny_state(&dir);
        let (meta, body) =
            export_all_zones(&state, ZonefileView::Published, ZonefileCompress::None).unwrap();
        assert_eq!(meta.filename, "zonefiles.tar");
        let mut archive = tar::Archive::new(body.as_slice());
        let mut names = Vec::new();
        let mut saw_soa = false;
        for entry in archive.entries().unwrap() {
            let mut e = entry.unwrap();
            names.push(e.path().unwrap().to_string_lossy().into_owned());
            let mut text = String::new();
            e.read_to_string(&mut text).unwrap();
            if text.contains("SOA") {
                saw_soa = true;
            }
        }
        assert_eq!(names, vec!["example.com.zone"]);
        assert!(saw_soa);
    }

    #[test]
    fn candidate_view_errors_when_absent() {
        let dir = TempDir::new().unwrap();
        let state = tiny_state(&dir);
        let err = export_zone(
            &state,
            "example.com.",
            ZonefileView::Candidate,
            ZonefileCompress::None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("candidate_not_found"), "{err}");
        let err =
            export_all_zones(&state, ZonefileView::Candidate, ZonefileCompress::None).unwrap_err();
        assert!(err.to_string().contains("no_candidates"), "{err}");
    }

    #[test]
    fn candidate_view_dumps_when_pending() {
        let dir = TempDir::new().unwrap();
        let state = tiny_state(&dir);
        {
            let arc = state.lock().unwrap().zone_arc("example.com.").unwrap();
            let mut rt = lock_zone(&arc);
            install_memory_candidate(&mut rt);
        }
        let (_, body) = export_zone(
            &state,
            "example.com.",
            ZonefileView::Candidate,
            ZonefileCompress::None,
        )
        .unwrap();
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("SOA"), "{text}");

        let (_, tar) =
            export_all_zones(&state, ZonefileView::Candidate, ZonefileCompress::None).unwrap();
        let mut archive = tar::Archive::new(tar.as_slice());
        let names: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["example.com.zone"]);
    }

    #[test]
    fn ensure_suffix_appends() {
        assert_eq!(
            ensure_output_suffix(std::path::Path::new("out"), false, ZonefileCompress::Gzip),
            PathBuf::from("out.gz")
        );
        assert_eq!(
            ensure_output_suffix(std::path::Path::new("out"), true, ZonefileCompress::Zstd),
            PathBuf::from("out.tar.zst")
        );
    }
}
