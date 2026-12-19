//! RFC 1035 presentation export of inline zones (ctl / control API).
//!
//! Walks an [`AxfrSnapshot`] and writes presentation lines, optionally wrapping
//! the body in gzip/zstd, or packing many zones into a ustar archive.

use crate::inline::axfr_snap::AxfrSnapshot;
use crate::inline::serve::{
    capture_axfr_snapshot, capture_working_axfr_snapshot, lock_state, lock_zone, ServeState,
    ZoneRuntime,
};
use crate::review::presentation_line_for_rr;
use anyhow::{bail, Context, Result};
use std::io::Write;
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

/// Result of a zonefile export ready for an HTTP response body.
#[derive(Clone, Debug)]
pub struct ZonefileBytes {
    pub body: Vec<u8>,
    pub content_type: &'static str,
    pub filename: String,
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

fn compress_bytes(raw: &[u8], compress: ZonefileCompress) -> Result<Vec<u8>> {
    match compress {
        ZonefileCompress::None => Ok(raw.to_vec()),
        ZonefileCompress::Gzip => {
            let mut out = Vec::new();
            {
                let mut enc =
                    flate2::write::GzEncoder::new(&mut out, flate2::Compression::default());
                enc.write_all(raw)?;
                enc.finish()?;
            }
            Ok(out)
        }
        ZonefileCompress::Zstd => zstd::stream::encode_all(raw, 3).context("zstd compress"),
    }
}

fn encode_zonefile(snap: &AxfrSnapshot, compress: ZonefileCompress) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    write_snapshot_zonefile(snap, &mut raw)?;
    compress_bytes(&raw, compress)
}

/// Export one zone as presentation bytes (optionally compressed).
pub fn export_zone(
    state: &Arc<Mutex<ServeState>>,
    apex: &str,
    view: ZonefileView,
    compress: ZonefileCompress,
) -> Result<ZonefileBytes> {
    let apex = crate::inline::state::InlineZone::normalize_owner(apex);
    let snap = {
        let st = lock_state(state);
        let arc = st.zone_arc(&apex).context("zone_not_found")?;
        drop(st);
        let rt = lock_zone(&arc);
        snapshot_for_view(&rt, view)?
    };

    let body = encode_zonefile(&snap, compress)?;
    Ok(ZonefileBytes {
        body,
        content_type: compress.content_type_zonefile(),
        filename: compress.filename_zonefile(&apex),
    })
}

/// Export all (or candidate-bearing) zones as a ustar archive, optionally compressed.
pub fn export_all_zones(
    state: &Arc<Mutex<ServeState>>,
    view: ZonefileView,
    compress: ZonefileCompress,
) -> Result<ZonefileBytes> {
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

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (apex, snap) in &snaps {
            let mut zone_text = Vec::new();
            write_snapshot_zonefile(snap, &mut zone_text)?;
            let name = format!("{}.zone", apex.trim_end_matches('.'));
            let mut header = tar::Header::new_gnu();
            header.set_size(zone_text.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, name, zone_text.as_slice())
                .context("tar append")?;
        }
        builder.finish().context("tar finish")?;
    }

    let body = compress_bytes(&tar_buf, compress)?;
    Ok(ZonefileBytes {
        body,
        content_type: compress.content_type_tar(),
        filename: compress.filename_tar().to_string(),
    })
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
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::publish::{PendingPublish, PublishPolicy};
    use crate::inline::resign::ResignPolicy;
    use crate::inline::serve::{ServeState, ZoneRole, ZoneRuntime};
    use crate::inline::state::{DenialMode, InlineConfig, InlineZone};
    use crate::inline::tsig::TsigKeyStore;
    use crate::inline::DiffJournal;
    use std::io::Read;
    use std::path::PathBuf;
    use tempfile::TempDir;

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
            refresh_tx: None,
            role: ZoneRole::Static,
            resign: ResignPolicy::default(),
            resign_cursor: None,
            keyset_cursor: None,
            resign_last_tick: None,
            publish: PublishPolicy::stream(),
            serial_policy: crate::serial::SerialPolicy::Increment,
            published: None,
            pending: PendingPublish::default(),
            zonemd: None,
            zonemd_scheme: crate::cli::ZonemdScheme::Simple,
            zonemd_ttl: None,
            merkle3: None,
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
            live_store: None,
            multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
            offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
            dnssec_mode: crate::inline::dnssec_mode::DnssecMode::StripResign,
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
        let out = export_zone(
            &state,
            "example.com",
            ZonefileView::Published,
            ZonefileCompress::None,
        )
        .unwrap();
        let text = String::from_utf8(out.body).unwrap();
        assert!(text.contains("SOA"), "{text}");
        assert_eq!(out.filename, "example.com.zone");
        assert!(out.content_type.starts_with("text/plain"));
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
        .body;

        let gz = export_zone(
            &state,
            "example.com.",
            ZonefileView::Working,
            ZonefileCompress::Gzip,
        )
        .unwrap();
        let mut dec = flate2::read::GzDecoder::new(gz.body.as_slice());
        let mut got = Vec::new();
        dec.read_to_end(&mut got).unwrap();
        assert_eq!(got, raw);
        assert!(gz.filename.ends_with(".zone.gz"));

        let z = export_zone(
            &state,
            "example.com.",
            ZonefileView::Working,
            ZonefileCompress::Zstd,
        )
        .unwrap();
        let got = zstd::stream::decode_all(z.body.as_slice()).unwrap();
        assert_eq!(got, raw);
        assert!(z.filename.ends_with(".zone.zst"));
    }

    #[test]
    fn export_all_tar_lists_member() {
        let dir = TempDir::new().unwrap();
        let state = tiny_state(&dir);
        let out =
            export_all_zones(&state, ZonefileView::Published, ZonefileCompress::None).unwrap();
        assert_eq!(out.filename, "zonefiles.tar");
        let mut archive = tar::Archive::new(out.body.as_slice());
        let names: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["example.com.zone"]);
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
