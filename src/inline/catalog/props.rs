//! Catalog XFR properties (draft-axu-dnsop-catalog-zone-xfr-properties-02).

use crate::inline::acl::{apl_rrset_to_prefixes, AclEntry, AclPolicy};
use crate::inline::catalog::{decode_txt, CatalogMember};
use crate::inline::state::InlineZone;
use crate::name::wire::{depth_below_apex, from_wire_name, labels_of};
use crate::rr::types::{T_A, T_AAAA, T_APL, T_CNAME, T_DNAME, T_TLSA, T_TXT};
use anyhow::{bail, ensure, Context, Result};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const PROP_PRIMARIES: &str = "primaries";
const PROP_NOTIFY: &str = "notify";
const PROP_ALLOW_TRANSFER: &str = "allow-transfer";
const PROP_ALLOW_QUERY: &str = "allow-query";
const PROP_GROUPS: &str = "groups";

/// One primary name server endpoint from the `primaries` property.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PrimaryEndpoint {
    /// Extra label below `primaries` (empty when unlabeled).
    pub label: String,
    pub addrs: Vec<IpAddr>,
    pub tsig: Option<String>,
    /// TLSA present under a labeled primary → XoT on port 853 (RFC 9103).
    pub has_tlsa: bool,
}

/// Outbound NOTIFY target from the `notify` property.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NotifyTarget {
    pub label: String,
    pub addrs: Vec<IpAddr>,
    pub tsig: Option<String>,
}

/// XFR-related properties at one locus (apex, group, or member).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XfrProperties {
    pub primaries: Option<Vec<PrimaryEndpoint>>,
    pub notify: Option<Vec<NotifyTarget>>,
    pub allow_transfer: Option<AclPolicy>,
    pub allow_query: Option<AclPolicy>,
}

impl XfrProperties {
    /// Replace each property that `other` sets (full RRset replace per draft §2).
    pub fn overlay(&mut self, other: &XfrProperties) {
        if other.primaries.is_some() {
            self.primaries = other.primaries.clone();
        }
        if other.notify.is_some() {
            self.notify = other.notify.clone();
        }
        if other.allow_transfer.is_some() {
            self.allow_transfer = other.allow_transfer.clone();
        }
        if other.allow_query.is_some() {
            self.allow_query = other.allow_query.clone();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.primaries.is_none()
            && self.notify.is_none()
            && self.allow_transfer.is_none()
            && self.allow_query.is_none()
    }

    /// Stable fingerprint for catalog member reset detection.
    pub fn fingerprint(&self) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        // Debug is stable enough for in-process change detection.
        format!("{self:?}").hash(&mut h);
        h.finish()
    }
}

/// Parsed catalog-wide XFR property bags.
#[derive(Clone, Debug, Default)]
pub struct CatalogXfrBundle {
    pub apex: XfrProperties,
    /// Group name → properties assigned under `groups.$CATZ`.
    pub groups: HashMap<String, XfrProperties>,
    /// Member unique label → properties under `{label}.zones.$CATZ`.
    pub members: HashMap<String, XfrProperties>,
}

/// Parse draft XFR properties from a catalog zone (version already validated).
pub fn parse_xfr_bundle(zone: &InlineZone) -> Result<CatalogXfrBundle> {
    let apex = InlineZone::normalize_owner(&zone.cfg.apex);
    let mut bundle = CatalogXfrBundle::default();
    bundle.apex = parse_locus_props(zone, &apex, &apex)?;

    // Apex groups property: `<unique>.groups.$CATZ TXT "groupname"`
    let groups_owner = format!("{PROP_GROUPS}.{apex}");
    let mut group_names: HashMap<String, String> = HashMap::new(); // name → unique label
    for (_key, data) in zone.store.iter_data()? {
        let owner = InlineZone::normalize_owner(&data.owner);
        let Some(depth) = depth_below_apex(&owner, &groups_owner) else {
            continue;
        };
        if depth != 1 {
            continue;
        }
        let labels = labels_of(&owner);
        let Some(unique) = labels.first().cloned() else {
            continue;
        };
        let txts = data.rrset(T_TXT);
        if txts.is_empty() {
            continue;
        }
        ensure!(
            txts.len() == 1,
            "catalog {apex}: groups node {owner} has {} TXT records (broken)",
            txts.len()
        );
        let gname = decode_txt(&txts[0].rdata)?;
        ensure!(
            !group_names.values().any(|u| u == &unique) || group_names.get(&gname) == Some(&unique),
            "catalog {apex}: duplicate groups label {unique} (broken)"
        );
        if let Some(prev) = group_names.insert(gname.clone(), unique.clone()) {
            ensure!(
                prev == unique,
                "catalog {apex}: group {gname:?} listed under multiple labels (broken)"
            );
        }
        let locus = format!("{unique}.{groups_owner}");
        let props = parse_locus_props(zone, &apex, &locus)?;
        bundle.groups.insert(gname, props);
    }

    // Member loci: properties under `{label}.zones.$CATZ`
    let zones_owner = format!("zones.{apex}");
    let mut seen_labels = HashSet::new();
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
        if !seen_labels.insert(unique.clone()) {
            continue;
        }
        // Only care when the node is a member (has PTR) or has property children.
        let locus = format!("{unique}.{zones_owner}");
        let props = parse_locus_props(zone, &apex, &locus)?;
        if !props.is_empty() {
            bundle.members.insert(unique, props);
        }
    }

    Ok(bundle)
}

/// Resolve effective properties for a member: apex → group → member.
pub fn resolve_member_props(bundle: &CatalogXfrBundle, member: &CatalogMember) -> XfrProperties {
    let mut out = XfrProperties::default();
    out.overlay(&bundle.apex);
    for g in &member.groups {
        if let Some(gp) = bundle.groups.get(g) {
            out.overlay(gp);
        }
    }
    if let Some(mp) = bundle.members.get(&member.label) {
        out.overlay(mp);
    }
    out
}

/// Parse all four properties at `locus` (apex, group node, or member node).
fn parse_locus_props(zone: &InlineZone, apex: &str, locus: &str) -> Result<XfrProperties> {
    let mut props = XfrProperties::default();
    if let Some(p) = parse_primaries(zone, apex, locus)? {
        props.primaries = Some(p);
    }
    if let Some(n) = parse_notify(zone, apex, locus)? {
        props.notify = Some(n);
    }
    if let Some(a) = parse_acl_property(zone, apex, locus, PROP_ALLOW_TRANSFER)? {
        props.allow_transfer = Some(a);
    }
    if let Some(a) = parse_acl_property(zone, apex, locus, PROP_ALLOW_QUERY)? {
        props.allow_query = Some(a);
    }
    Ok(props)
}

fn property_base(prop: &str, locus: &str, apex: &str) -> String {
    if locus == apex {
        format!("{prop}.{apex}")
    } else {
        format!("{prop}.{locus}")
    }
}

fn parse_primaries(
    zone: &InlineZone,
    apex: &str,
    locus: &str,
) -> Result<Option<Vec<PrimaryEndpoint>>> {
    let base = property_base(PROP_PRIMARIES, locus, apex);
    let nodes = collect_property_nodes(zone, apex, &base)?;
    if nodes.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for (label, owner) in nodes {
        let data = match load_owner_data(zone, apex, &owner)? {
            Some(d) => d,
            None => continue,
        };
        let mut addrs = Vec::new();
        for rr in data.rrset(T_A) {
            addrs.push(IpAddr::V4(decode_a(&rr.rdata)?));
        }
        for rr in data.rrset(T_AAAA) {
            addrs.push(IpAddr::V6(decode_aaaa(&rr.rdata)?));
        }
        let txts = data.rrset(T_TXT);
        let tsig = match txts.len() {
            0 => None,
            1 => Some(normalize_key_name(&decode_txt(&txts[0].rdata)?)),
            n => bail!(
                "catalog {apex}: primaries at {owner} has {n} TXT records (broken)"
            ),
        };
        // Ignore unknown RR types (SHOULD); TLSA on labeled primary marks unusable.
        let has_tlsa = if label.is_empty() {
            false
        } else {
            subtree_has_type(zone, apex, &owner, T_TLSA)?
        };
        if addrs.is_empty() && tsig.is_none() && !has_tlsa {
            continue;
        }
        out.push(PrimaryEndpoint {
            label,
            addrs,
            tsig,
            has_tlsa,
        });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.addrs.cmp(&b.addrs)));
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn parse_notify(
    zone: &InlineZone,
    apex: &str,
    locus: &str,
) -> Result<Option<Vec<NotifyTarget>>> {
    let base = property_base(PROP_NOTIFY, locus, apex);
    let nodes = collect_property_nodes(zone, apex, &base)?;
    if nodes.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for (label, owner) in nodes {
        let data = match load_owner_data(zone, apex, &owner)? {
            Some(d) => d,
            None => continue,
        };
        let mut addrs = Vec::new();
        for rr in data.rrset(T_A) {
            addrs.push(IpAddr::V4(decode_a(&rr.rdata)?));
        }
        for rr in data.rrset(T_AAAA) {
            addrs.push(IpAddr::V6(decode_aaaa(&rr.rdata)?));
        }
        let txts = data.rrset(T_TXT);
        let tsig = match txts.len() {
            0 => None,
            1 => {
                let s = decode_txt(&txts[0].rdata)?;
                if s.is_empty() {
                    None
                } else {
                    Some(normalize_key_name(&s))
                }
            }
            n => bail!("catalog {apex}: notify at {owner} has {n} TXT records (broken)"),
        };
        if addrs.is_empty() {
            continue;
        }
        out.push(NotifyTarget { label, addrs, tsig });
    }
    out.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.addrs.cmp(&b.addrs)));
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

fn parse_acl_property(
    zone: &InlineZone,
    apex: &str,
    locus: &str,
    prop: &str,
) -> Result<Option<AclPolicy>> {
    let base = property_base(prop, locus, apex);
    let nodes = collect_property_nodes(zone, apex, &base)?;
    if nodes.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::new();
    let mut any = false;
    for (label, owner) in nodes {
        let data = match load_owner_data(zone, apex, &owner)? {
            Some(d) => d,
            None => continue,
        };
        let apls: Vec<_> = data.rrset(T_APL);
        let txts: Vec<_> = data.rrset(T_TXT);
        // CNAME already followed in load_owner_data; if still only CNAME with no APL/TXT, skip.
        if apls.is_empty() && txts.is_empty() {
            // Meaningless property content → most restrictive for allow-transfer.
            if prop == PROP_ALLOW_TRANSFER {
                return Ok(Some(AclPolicy::deny_all(&label)));
            }
            continue;
        }
        any = true;
        let prefixes = if apls.is_empty() {
            Vec::new()
        } else {
            let slices: Vec<&[u8]> = apls.iter().map(|r| r.rdata.as_slice()).collect();
            apl_rrset_to_prefixes(&slices)?
        };
        let mut tsig_names = Vec::new();
        let mut tls_names = Vec::new();
        for rr in &txts {
            let txt = decode_txt(&rr.rdata)?;
            let trimmed = txt.trim();
            if let Some(rest) = trimmed
                .strip_prefix("tls:")
                .or_else(|| trimmed.strip_prefix("TLS:"))
            {
                tls_names.push(normalize_key_name(rest));
            } else {
                tsig_names.push(normalize_key_name(trimmed));
            }
        }
        entries.push(AclEntry {
            label,
            prefixes,
            tsig_names,
            tls_names,
        });
    }
    if !any {
        return Ok(None);
    }
    let mut pol = AclPolicy { entries };
    pol.sort_canonical();
    Ok(Some(pol))
}

/// Owners at `base` (label "") and one label below (extra attribute label).
fn collect_property_nodes(
    zone: &InlineZone,
    apex: &str,
    base: &str,
) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    // Exact property owner (after CNAME/DNAME chase of base itself).
    if let Some(resolved) = chase_name(zone, apex, base)? {
        if seen.insert(resolved.clone()) {
            out.push((String::new(), resolved));
        }
    }
    for (_key, data) in zone.store.iter_data()? {
        let owner = InlineZone::normalize_owner(&data.owner);
        let Some(depth) = depth_below_apex(&owner, base) else {
            continue;
        };
        if depth != 1 {
            continue;
        }
        let labels = labels_of(&owner);
        let Some(extra) = labels.first().cloned() else {
            continue;
        };
        // Skip TLSA service labels (_853 etc.) — those are under an extra label already.
        if extra.starts_with('_') {
            continue;
        }
        if let Some(resolved) = chase_name(zone, apex, &owner)? {
            if seen.insert(format!("{extra}|{resolved}")) {
                out.push((extra, resolved));
            }
        }
    }
    Ok(out)
}

fn load_owner_data(
    zone: &InlineZone,
    apex: &str,
    owner: &str,
) -> Result<Option<crate::inline::state::OwnerData>> {
    let Some(final_owner) = chase_name(zone, apex, owner)? else {
        return Ok(None);
    };
    let key = zone.owner_key(&final_owner)?;
    Ok(zone.store.get_data(&key)?)
}

/// Follow in-catalog CNAME/DNAME; out-of-zone or loops → `None` (ignore).
fn chase_name(zone: &InlineZone, apex: &str, name: &str) -> Result<Option<String>> {
    let mut cur = InlineZone::normalize_owner(name);
    let mut visited = HashSet::new();
    for _ in 0..32 {
        if !visited.insert(cur.clone()) {
            return Ok(None); // loop
        }
        if !name_in_zone(&cur, apex) {
            return Ok(None);
        }
        // Apply closest DNAME ancestor.
        if let Some(next) = apply_dname(zone, apex, &cur)? {
            cur = next;
            continue;
        }
        let key = zone.owner_key(&cur)?;
        let Some(data) = zone.store.get_data(&key)? else {
            return Ok(Some(cur));
        };
        let cnames = data.rrset(T_CNAME);
        if cnames.is_empty() {
            return Ok(Some(cur));
        }
        // Follow first CNAME target.
        let (target, n) = from_wire_name(&cnames[0].rdata)
            .with_context(|| format!("CNAME at {cur}"))?;
        ensure!(n == cnames[0].rdata.len(), "trailing CNAME rdata at {cur}");
        cur = InlineZone::normalize_owner(&target);
    }
    Ok(None)
}

fn apply_dname(zone: &InlineZone, apex: &str, name: &str) -> Result<Option<String>> {
    let labels = labels_of(name);
    let apex_labels = labels_of(apex);
    if labels.len() <= apex_labels.len() {
        return Ok(None);
    }
    // Walk parents from closest to apex.
    for skip in 1..=(labels.len() - apex_labels.len()) {
        let ancestor = format!("{}.", labels[skip..].join("."));
        let key = zone.owner_key(&ancestor)?;
        let Some(data) = zone.store.get_data(&key)? else {
            continue;
        };
        let dnames = data.rrset(T_DNAME);
        if dnames.is_empty() {
            continue;
        }
        let (target, n) = from_wire_name(&dnames[0].rdata)
            .with_context(|| format!("DNAME at {ancestor}"))?;
        ensure!(n == dnames[0].rdata.len(), "trailing DNAME rdata at {ancestor}");
        let target = InlineZone::normalize_owner(&target);
        if !name_in_zone(&target, apex) {
            return Ok(None);
        }
        let prefix = labels[..skip].join(".");
        return Ok(Some(format!("{prefix}.{target}")));
    }
    Ok(None)
}

fn name_in_zone(name: &str, apex: &str) -> bool {
    let n = InlineZone::normalize_owner(name);
    let a = InlineZone::normalize_owner(apex);
    n == a || depth_below_apex(&n, &a).is_some()
}

fn subtree_has_type(zone: &InlineZone, apex: &str, owner: &str, rtype: u16) -> Result<bool> {
    let owner = InlineZone::normalize_owner(owner);
    for (_key, data) in zone.store.iter_data()? {
        let o = InlineZone::normalize_owner(&data.owner);
        if o == owner || depth_below_apex(&o, &owner).is_some() {
            if name_in_zone(&o, apex) && data.has_type(rtype) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn decode_a(rdata: &[u8]) -> Result<Ipv4Addr> {
    ensure!(rdata.len() == 4, "A rdata length");
    Ok(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))
}

fn decode_aaaa(rdata: &[u8]) -> Result<Ipv6Addr> {
    ensure!(rdata.len() == 16, "AAAA rdata length");
    let mut o = [0u8; 16];
    o.copy_from_slice(rdata);
    Ok(Ipv6Addr::from(o))
}

fn normalize_key_name(s: &str) -> String {
    let mut n = s.trim().to_ascii_lowercase();
    if !n.is_empty() && !n.ends_with('.') {
        n.push('.');
    }
    n
}

/// Also accept PTR under property nodes as draft TLSA auth name — ignored here.
#[allow(dead_code)]
fn _decode_ptr(rdata: &[u8]) -> Result<String> {
    let (n, rest) = from_wire_name(rdata)?;
    ensure!(rest == rdata.len(), "trailing PTR");
    Ok(InlineZone::normalize_owner(&n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::algorithm::Algorithm;
    use crate::crypto::keygen::generate_key;
    use crate::inline::bootstrap::bootstrap_from_zonefile;
    use crate::inline::catalog::parse_members;
    use crate::inline::state::{DenialMode, InlineConfig};
    use std::fs;
    use tempfile::TempDir;

    fn load(text: &str) -> (TempDir, InlineZone) {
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
        };
        let mut zone = InlineZone::new(cfg, keys_loaded, now).unwrap();
        let zpath = dir.path().join("cat.zone");
        fs::write(&zpath, text).unwrap();
        bootstrap_from_zonefile(&mut zone, &zpath, now, 3600).unwrap();
        (dir, zone)
    }

    #[test]
    fn apex_and_member_primaries_override() {
        let (_d, zone) = load(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"2\"
primaries.catalog.example. 0 IN A 192.0.2.53
a1.zones.catalog.example. 0 IN PTR example.com.
primaries.a1.zones.catalog.example. 0 IN AAAA 2001:db8::53
b2.zones.catalog.example. 0 IN PTR example.net.
",
        );
        let bundle = parse_xfr_bundle(&zone).unwrap();
        let apex_p = bundle.apex.primaries.as_ref().unwrap();
        assert_eq!(apex_p.len(), 1);
        assert_eq!(apex_p[0].addrs[0], "192.0.2.53".parse::<IpAddr>().unwrap());

        let members = parse_members(&zone).unwrap();
        let m0 = resolve_member_props(&bundle, &members[0]);
        let p = m0.primaries.as_ref().unwrap();
        assert_eq!(p[0].addrs[0], "2001:db8::53".parse::<IpAddr>().unwrap());

        let m1 = resolve_member_props(&bundle, &members[1]);
        assert_eq!(
            m1.primaries.as_ref().unwrap()[0].addrs[0],
            "192.0.2.53".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn broken_multi_txt_on_primaries() {
        let (_d, zone) = load(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"2\"
primaries.catalog.example. 0 IN A 192.0.2.53
primaries.catalog.example. 0 IN TXT \"k1\"
primaries.catalog.example. 0 IN TXT \"k2\"
",
        );
        assert!(parse_xfr_bundle(&zone)
            .unwrap_err()
            .to_string()
            .contains("broken"));
    }

    #[test]
    fn cname_allow_transfer() {
        let (_d, zone) = load(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"2\"
a1.zones.catalog.example. 0 IN PTR example.com.
allow-transfer.a1.zones.catalog.example. 0 IN CNAME internal.acls.config.catalog.example.
internal.acls.config.catalog.example. 0 IN APL 1:10.0.0.0/8
",
        );
        let bundle = parse_xfr_bundle(&zone).unwrap();
        let members = parse_members(&zone).unwrap();
        let props = resolve_member_props(&bundle, &members[0]);
        let acl = props.allow_transfer.as_ref().unwrap();
        let auth = crate::inline::acl::AuthIds {
            tsig_key: None,
            tls_names: &[],
        };
        assert!(acl.allows("10.1.2.3".parse().unwrap(), &auth));
        assert!(!acl.allows("192.0.2.1".parse().unwrap(), &auth));
    }

    #[test]
    fn allow_transfer_tls_txt_prefix() {
        let (_d, zone) = load(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"2\"
a1.zones.catalog.example. 0 IN PTR example.com.
allow-transfer.a1.zones.catalog.example. 0 IN APL 1:0.0.0.0/0
allow-transfer.a1.zones.catalog.example. 0 IN TXT \"tls:ns2.example.net.\"
allow-transfer.a1.zones.catalog.example. 0 IN TXT \"xfer.key.\"
",
        );
        let bundle = parse_xfr_bundle(&zone).unwrap();
        let members = parse_members(&zone).unwrap();
        let props = resolve_member_props(&bundle, &members[0]);
        let acl = props.allow_transfer.as_ref().unwrap();
        let ent = &acl.entries[0];
        assert!(ent
            .tls_names
            .iter()
            .any(|n| n == "ns2.example.net."));
        assert!(ent.tsig_names.iter().any(|n| n == "xfer.key."));
        let names = vec!["ns2.example.net.".to_string()];
        assert!(acl.allows(
            "192.0.2.1".parse().unwrap(),
            &crate::inline::acl::AuthIds {
                tsig_key: None,
                tls_names: &names,
            }
        ));
        assert!(acl.allows(
            "192.0.2.1".parse().unwrap(),
            &crate::inline::acl::AuthIds {
                tsig_key: Some("xfer.key."),
                tls_names: &[],
            }
        ));
        assert!(!acl.allows(
            "192.0.2.1".parse().unwrap(),
            &crate::inline::acl::AuthIds {
                tsig_key: None,
                tls_names: &[],
            }
        ));
    }

    #[test]
    fn groups_property_overlay() {
        let (_d, zone) = load(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"2\"
primaries.catalog.example. 0 IN A 192.0.2.1
g1.groups.catalog.example. 0 IN TXT \"signed\"
primaries.g1.groups.catalog.example. 0 IN A 192.0.2.99
a1.zones.catalog.example. 0 IN PTR example.com.
group.a1.zones.catalog.example. 0 IN TXT \"signed\"
",
        );
        let bundle = parse_xfr_bundle(&zone).unwrap();
        assert!(bundle.groups.contains_key("signed"));
        let members = parse_members(&zone).unwrap();
        let props = resolve_member_props(&bundle, &members[0]);
        assert_eq!(
            props.primaries.as_ref().unwrap()[0].addrs[0],
            "192.0.2.99".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn tlsa_marks_primary_unusable_flag() {
        let (_d, zone) = load(
            "\
catalog.example. 3600 IN SOA ns.invalid. hostmaster.catalog.example. 1 7200 3600 1209600 3600
catalog.example. 3600 IN NS invalid.
version.catalog.example. 0 IN TXT \"2\"
ns1.primaries.catalog.example. 0 IN AAAA 2001:db8::53
_853._tcp.ns1.primaries.catalog.example. 0 IN TLSA 3 1 1 aabbccdd
",
        );
        let bundle = parse_xfr_bundle(&zone).unwrap();
        let p = bundle.apex.primaries.as_ref().unwrap();
        assert!(p[0].has_tlsa);
    }
}
