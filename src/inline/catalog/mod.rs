//! RFC 9432 catalog zone consumer: member discovery + template application.

mod claims;
mod props;

pub use claims::{CatalogClaim, CatalogClaimLedger};
pub use props::{
    parse_xfr_bundle, resolve_member_props, CatalogXfrBundle, NotifyTarget, PrimaryEndpoint,
    XfrProperties,
};

use crate::inline::acl::AclPolicy;
use crate::inline::config::{
    NotifyPeerSpec, ResolvedTemplate, ResolvedZone, TransferAcl, UpstreamEndpoint,
};
use crate::inline::state::InlineZone;
use crate::name::wire::{depth_below_apex, from_wire_name, labels_of};
use crate::rr::types::{T_PTR, T_TXT};
use anyhow::{bail, ensure, Context, Result};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;

/// One member listed under `zones.$CATZ`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogMember {
    pub apex: String,
    /// Unique label under `zones.$CATZ`.
    pub label: String,
    /// Optional `group` TXT values (first known mapping wins at apply time).
    pub groups: Vec<String>,
}

/// Parse RFC 9432 members from a loaded catalog zone.
///
/// Requires `version.$CATZ TXT "2"`. Broken catalogs (duplicate PTR RRset,
/// duplicate member apex) return an error and must not be applied.
pub fn parse_members(zone: &InlineZone) -> Result<Vec<CatalogMember>> {
    let apex = InlineZone::normalize_owner(&zone.cfg.apex);
    ensure_version(zone, &apex)?;

    let zones_owner = format!("zones.{apex}");
    let mut by_label: HashMap<String, CatalogMember> = HashMap::new();
    let mut seen_apex: HashSet<String> = HashSet::new();

    for (_key, data) in zone.store.iter_data()? {
        let owner = InlineZone::normalize_owner(&data.owner);
        let Some(depth) = depth_below_apex(&owner, &zones_owner) else {
            continue;
        };
        if depth != 1 {
            continue;
        }
        let labels = labels_of(&owner);
        let Some(unique) = labels.first().cloned() else {
            continue;
        };
        let ptrs: Vec<_> = data.rrset(T_PTR);
        if ptrs.is_empty() {
            continue;
        }
        ensure!(
            ptrs.len() == 1,
            "catalog {apex}: member node {owner} has {} PTR records (broken)",
            ptrs.len()
        );
        let (member, n) = from_wire_name(&ptrs[0].rdata)
            .with_context(|| format!("catalog {apex}: PTR at {owner}"))?;
        ensure!(
            n == ptrs[0].rdata.len(),
            "catalog {apex}: trailing PTR rdata at {owner}"
        );
        let member = InlineZone::normalize_owner(&member);
        ensure!(
            seen_apex.insert(member.clone()),
            "catalog {apex}: duplicate member {member} (broken)"
        );

        let groups = read_groups(zone, &unique, &zones_owner)?;
        by_label.insert(
            unique.clone(),
            CatalogMember {
                apex: member,
                label: unique,
                groups,
            },
        );
    }

    let mut out: Vec<_> = by_label.into_values().collect();
    out.sort_by(|a, b| a.apex.cmp(&b.apex));
    Ok(out)
}

fn ensure_version(zone: &InlineZone, apex: &str) -> Result<()> {
    let owner = format!("version.{apex}");
    let key = zone.owner_key(&owner)?;
    let Some(data) = zone.store.get_data(&key)? else {
        bail!("catalog {apex}: missing version.{apex} TXT (not a catalog)");
    };
    let txts = data.rrset(T_TXT);
    ensure!(
        txts.len() == 1,
        "catalog {apex}: version TXT must have exactly one RR"
    );
    let val = decode_txt(&txts[0].rdata)?;
    ensure!(
        val == "2",
        "catalog {apex}: unsupported schema version {val:?} (need \"2\")"
    );
    Ok(())
}

fn read_groups(zone: &InlineZone, unique: &str, zones_owner: &str) -> Result<Vec<String>> {
    let owner = format!("group.{unique}.{zones_owner}");
    let key = zone.owner_key(&owner)?;
    let Some(data) = zone.store.get_data(&key)? else {
        return Ok(Vec::new());
    };
    let mut groups = Vec::new();
    for rr in data.rrset(T_TXT) {
        groups.push(decode_txt(&rr.rdata)?);
    }
    Ok(groups)
}

/// Decode TXT RDATA (concatenated character-strings) to a UTF-8 string.
pub fn decode_txt(rdata: &[u8]) -> Result<String> {
    let mut out = String::new();
    let mut i = 0;
    while i < rdata.len() {
        let len = rdata[i] as usize;
        i += 1;
        ensure!(i + len <= rdata.len(), "truncated TXT rdata");
        out.push_str(std::str::from_utf8(&rdata[i..i + len]).context("TXT rdata is not UTF-8")?);
        i += len;
    }
    Ok(out)
}

/// Encode a single-string TXT RDATA (for tests / synthetic catalogs).
pub fn encode_txt(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    ensure!(b.len() <= 255, "TXT string too long");
    let mut out = Vec::with_capacity(1 + b.len());
    out.push(b.len() as u8);
    out.extend_from_slice(b);
    Ok(out)
}

/// Pick a template name for a member: first `groups` entry that maps, else default.
pub fn select_template(
    member: &CatalogMember,
    default_template: &str,
    group_map: &HashMap<String, String>,
) -> String {
    for g in &member.groups {
        if let Some(t) = group_map.get(g) {
            return t.clone();
        }
    }
    default_template.to_string()
}

/// Build a [`ResolvedZone`] for a catalog member from a template + path roots.
pub fn member_to_resolved_zone(
    member_apex: &str,
    tpl: &ResolvedTemplate,
    data_root: Option<&PathBuf>,
    keys_root: Option<&PathBuf>,
    zones_root: Option<&PathBuf>,
) -> Result<ResolvedZone> {
    member_to_resolved_zone_with_props(
        member_apex,
        tpl,
        data_root,
        keys_root,
        zones_root,
        None,
        false,
    )
}

/// Like [`member_to_resolved_zone`], overlaying optional catalog XFR properties.
///
/// When `xfr_properties` is true and `props` is provided, catalog values replace
/// template ingress/egress/ACL fields. Missing `allow-transfer` becomes deny-all.
pub fn member_to_resolved_zone_with_props(
    member_apex: &str,
    tpl: &ResolvedTemplate,
    data_root: Option<&PathBuf>,
    keys_root: Option<&PathBuf>,
    zones_root: Option<&PathBuf>,
    props: Option<&XfrProperties>,
    xfr_properties: bool,
) -> Result<ResolvedZone> {
    let name = InlineZone::normalize_owner(member_apex);
    let leaf = name.trim_end_matches('.');
    // Unsign members need no local keys; skip keys_root rather than inventing a path.
    let key_dir = if tpl.ingress_dnssec.is_unsign() {
        PathBuf::new()
    } else {
        keys_root
            .map(|r| r.join(leaf))
            .context("catalog member needs paths.keys_root (or per-catalog keys_root)")?
    };
    let data_dir = data_root.map(|r| r.join(leaf));
    let bootstrap = zones_root.map(|r| r.join(format!("{leaf}.zone")));

    let mut upstreams = tpl.upstreams.clone();
    let mut notify_peers = tpl.notify_peers.clone();
    let mut allow_transfer = TransferAcl::Unrestricted;
    let mut allow_query: Option<AclPolicy> = None;
    let mut props_fingerprint = 0u64;

    if xfr_properties {
        if let Some(p) = props {
            props_fingerprint = p.fingerprint();
            if let Some(primaries) = &p.primaries {
                upstreams = primaries_to_upstreams(primaries, tpl.upstreams.first());
                if let Some(sig0) = tpl.upstreams.first().and_then(|u| u.sig0.clone()) {
                    for u in &mut upstreams {
                        u.sig0 = Some(sig0.clone());
                    }
                }
            }
            if let Some(notify) = &p.notify {
                notify_peers = notify_to_peers(notify, tpl.notify_tsig.as_deref());
            }
            allow_transfer = match &p.allow_transfer {
                Some(acl) => TransferAcl::Policy(acl.clone()),
                None => TransferAcl::DenyAll,
            };
            allow_query = p.allow_query.clone();
        } else {
            allow_transfer = TransferAcl::DenyAll;
        }
    }

    Ok(ResolvedZone {
        name,
        data_dir,
        key_dir,
        key_backend: "files".into(),
        keys_db: None,
        keys_kek_file: None,
        keys_kek_tpm: None,
        keys_kek_tpm_server: None,
        bootstrap,
        rebootstrap: false,
        denial: tpl.denial,
        nsec3_iterations: tpl.nsec3_iterations,
        nsec3_salt: tpl.nsec3_salt.clone(),
        nsec_ttl: tpl.nsec_ttl,
        journal: tpl.journal,
        inception_offset_secs: tpl.inception_offset_secs,
        expiration_offset_secs: tpl.expiration_offset_secs,
        resign_window_secs: tpl.resign_window_secs,
        resign_interval_secs: tpl.resign_interval_secs,
        resign_examine_budget: tpl.resign_examine_budget,
        resign_limit: tpl.resign_limit,
        resign_enabled: tpl.resign_enabled,
        mtl_batch: tpl.mtl_batch,
        publish_mode: tpl.publish_mode,
        publish_interval_secs: tpl.publish_interval_secs,
        serial_policy: tpl.serial_policy,
        zonemd: tpl.zonemd,
        zonemd_scheme: tpl.zonemd_scheme,
        zonemd_ttl: tpl.zonemd_ttl,
        listen_tsig_names: tpl.listen_tsig_names.clone(),
        tsig_required: tpl.tsig_required,
        transfer_auth: tpl.transfer_auth,
        transfer_tls_names: tpl.transfer_tls_names.clone(),
        upstreams,
        refresh_secs: tpl.refresh_secs,
        ingress_dnssec: tpl.ingress_dnssec,
        notify_peers,
        notify_opts: tpl.notify_opts.clone(),
        ddns: tpl.ddns.clone(),
        ddns_tsig: tpl.ddns_tsig.clone(),
        allow_transfer: if xfr_properties {
            allow_transfer
        } else {
            tpl.allow_transfer.clone()
        },
        allow_query,
        allow_update: tpl.allow_update.clone(),
        allow_notify: tpl.allow_notify.clone(),
        allow_update_sig0: tpl.allow_update_sig0.clone(),
        transfer_sig0_keys: tpl.transfer_sig0_keys.clone(),
        allow_gss_principals: tpl.allow_gss_principals.clone(),
        props_fingerprint,
        from_catalog: true,
        hooks: None,
        review: None,
        parent_ds: None,
        // Catalog members have no per-member TOML; keep DNSKEY evidence off
        // unless/until templates grow a dnskey_evidence section.
        dnskey_evidence: crate::inline::dnskey_evidence::DnskeyEvidenceConfig {
            require_dnskey_evidence: false,
            ..Default::default()
        },
        dsync: None,
        apex_txt: tpl.apex_txt.clone(),
        provide_zoneversion: tpl.provide_zoneversion,
        provide_backend_version: tpl.provide_backend_version,
        backend_version_rr: tpl.backend_version_rr,
        rollover_strategy: tpl.rollover_strategy.clone(),
        multi_signer: crate::inline::config::ResolvedMultiSigner::default(),
        offline_ksk: crate::inline::config::ResolvedOfflineKsk::default(),
        signals: crate::inline::signals::SignalsConfig::default(),
        sign_alg: tpl.sign_alg.clone(),
        jitter: tpl.jitter,
        dnskey_ttl: tpl.dnskey_ttl,
        cds_ttl: tpl.cds_ttl,
        cds_digests: tpl.cds_digests.clone(),
    })
}

fn primaries_to_upstreams(
    primaries: &[PrimaryEndpoint],
    tls_from: Option<&UpstreamEndpoint>,
) -> Vec<UpstreamEndpoint> {
    let mut out = Vec::new();
    for p in primaries {
        if p.addrs.is_empty() {
            continue;
        }
        // TLSA under a labeled primary → XoT on 853 (RFC 9103). DoQ is explicit config only.
        let (port, tls) = if p.has_tlsa { (853, true) } else { (53, false) };
        for addr in &p.addrs {
            let sock = SocketAddr::new(*addr, port);
            // Catalog TLSA pin validation is a follow-up. Inherit template CA /
            // SNI / client cert so operators can trust a private XoT primary.
            let (tls_server_name, tls_ca, tls_insecure, tls_client_cert, tls_client_key) = if tls {
                match tls_from {
                    Some(u) => (
                        u.tls_server_name.clone(),
                        u.tls_ca.clone(),
                        u.tls_insecure,
                        u.tls_client_cert.clone(),
                        u.tls_client_key.clone(),
                    ),
                    None => (None, None, false, None, None),
                }
            } else {
                (None, None, false, None, None)
            };
            out.push(UpstreamEndpoint {
                addr: sock.to_string(),
                tsig: p.tsig.clone(),
                sig0: None,
                gss: false,
                tls,
                tls_server_name,
                tls_ca,
                tls_insecure,
                tls_client_cert,
                tls_client_key,
            });
        }
    }
    out
}

fn notify_to_peers(targets: &[NotifyTarget], default_tsig: Option<&str>) -> Vec<NotifyPeerSpec> {
    let mut out = Vec::new();
    for t in targets {
        let tsig = t
            .tsig
            .clone()
            .or_else(|| default_tsig.map(|s| s.to_string()));
        for addr in &t.addrs {
            let sock = SocketAddr::new(*addr, 53);
            out.push(NotifyPeerSpec {
                addr: sock.to_string(),
                tsig: tsig.clone(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::state::{DenialMode, InlineConfig};
    use crate::name::wire::to_wire_name;
    use std::fs;
    use tempfile::TempDir;

    fn load_catalog_zonefile(text: &str) -> (TempDir, InlineZone) {
        let dir = TempDir::new().unwrap();
        let keys = dir.path().join("keys");
        fs::create_dir_all(&keys).unwrap();
        generate_key("catalog.example.", Algorithm::Ed25519, true, 0, &keys).unwrap();
        let keys_loaded =
            crate::crypto::keyfile::load_keys_from_dir(&keys, "catalog.example.").unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cfg = InlineConfig {
            apex: "catalog.example.".into(),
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
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let zpath = dir.path().join("cat.zone");
        fs::write(&zpath, text).unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        (dir, zone)
    }

    #[test]
    fn parse_version2_members_and_groups() {
        let (_dir, zone) = load_catalog_zonefile(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"2\"
a1.zones.catalog.example. 0 IN PTR example.com.
group.a1.zones.catalog.example. 0 IN TXT \"signed\"
b2.zones.catalog.example. 0 IN PTR example.net.
",
        );
        let members = parse_members(&zone).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].apex, "example.com.");
        assert_eq!(members[0].label, "a1");
        assert_eq!(members[0].groups, vec!["signed".to_string()]);
        assert_eq!(members[1].apex, "example.net.");
        assert!(members[1].groups.is_empty());
    }

    #[test]
    fn reject_bad_version() {
        let (_dir, zone) = load_catalog_zonefile(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"1\"
",
        );
        assert!(parse_members(&zone)
            .unwrap_err()
            .to_string()
            .contains("version"));
    }

    #[test]
    fn select_template_prefers_mapped_group() {
        let m = CatalogMember {
            apex: "example.com.".into(),
            label: "x".into(),
            groups: vec!["other".into(), "signed".into()],
        };
        let mut map = HashMap::new();
        map.insert("signed".into(), "tpl-signed".into());
        assert_eq!(select_template(&m, "default", &map), "tpl-signed");
        assert_eq!(select_template(&m, "default", &HashMap::new()), "default");
    }

    #[test]
    fn encode_decode_txt_roundtrip() {
        let w = encode_txt("2").unwrap();
        assert_eq!(decode_txt(&w).unwrap(), "2");
        let (n, _) = from_wire_name(&to_wire_name("example.com.").unwrap()).unwrap();
        assert_eq!(n, "example.com.");
    }

    #[test]
    fn tlsa_primary_inherits_template_tls_trust() {
        let primaries = [PrimaryEndpoint {
            label: "ns1".into(),
            addrs: vec!["10.66.0.10".parse().unwrap()],
            tsig: Some("xfer.lab.".into()),
            has_tlsa: true,
        }];
        let tpl = UpstreamEndpoint {
            addr: "primary:53".into(),
            tsig: Some("xfer.lab.".into()),
            sig0: None,
            gss: false,
            tls: false,
            tls_server_name: Some("primary".into()),
            tls_ca: Some(PathBuf::from("/tls/ca.crt")),
            tls_insecure: false,
            tls_client_cert: None,
            tls_client_key: None,
        };
        let up = primaries_to_upstreams(&primaries, Some(&tpl));
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].addr, "10.66.0.10:853");
        assert!(up[0].tls);
        assert_eq!(up[0].tls_server_name.as_deref(), Some("primary"));
        assert_eq!(
            up[0].tls_ca.as_deref(),
            Some(std::path::Path::new("/tls/ca.crt"))
        );
        assert!(!up[0].tls_insecure);
    }
}
