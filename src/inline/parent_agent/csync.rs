//! CSYNC (RFC 7477): copy child NS (+ in-bailiwick A/AAAA) to the parent.
//!
//! The parental scheduler calls [`process_csync`] with a [`ChildView`] from
//! every child nameserver. In validated mode the CSYNC, NS, and glue RRsets
//! must be DNSSEC-signed by the child's keys (anchored at the parent DS); an
//! insecure child is skipped. Each server's SOA serial must satisfy
//! `soaminimum`, and a set of serials is only processed once. Only the NS type
//! bit is supported; any other bit makes the whole CSYNC a no-op (RFC 7477
//! §3.2.1 all-or-nothing). The UPDATE is guarded by the NS RRset the parent
//! held when the plan was made and also clears glue for names that left the
//! NS set.

use super::child::{in_bailiwick, normalize, ChildView, ServerView};
use super::ds::DsSpec;
use super::update::{Prereq, RrUpdateOp};
use super::validate::{validate_dnskeys, Rrset};
use super::wire::query;
use super::ParentAgent;
use crate::inline::csync::decode_csync_rdata;
use crate::inline::dnsmsg::RCODE_NOERROR;
use crate::name::wire::from_wire_name;
use crate::rr::types::{T_A, T_AAAA, T_CSYNC, T_DNSKEY, T_NS};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

const FLAG_IMMEDIATE: u16 = 0x0001;
const FLAG_SOAMINIMUM: u16 = 0x0002;

pub type Glue = BTreeMap<String, Vec<(u16, Vec<u8>)>>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CsyncPlan {
    /// Desired parent NS RDATA (wire nameserver names).
    pub ns: Vec<Vec<u8>>,
    /// In-bailiwick glue: owner → (A and/or AAAA rdata blobs).
    pub glue: Glue,
    pub skipped_reason: Option<String>,
}

fn skip(reason: impl Into<String>) -> Result<CsyncPlan> {
    Ok(CsyncPlan {
        skipped_reason: Some(reason.into()),
        ..Default::default()
    })
}

/// Pure planner from one server's view + the current parent NS / glue.
pub fn plan_from_csync(
    child_apex: &str,
    view: &ServerView,
    parent_ns: &[Vec<u8>],
    parent_glue: &Glue,
) -> Result<CsyncPlan> {
    let apex = normalize(child_apex);
    let csync_rd = view.rdatas(&apex, T_CSYNC);
    if csync_rd.is_empty() {
        return skip("no CSYNC");
    }
    if csync_rd.len() > 1 {
        return skip("multiple CSYNC RRs");
    }
    let (csync_serial, flags, types) = decode_csync_rdata(&csync_rd[0])?;
    if flags & FLAG_IMMEDIATE == 0 {
        return skip("CSYNC immediate flag not set");
    }
    if flags & FLAG_SOAMINIMUM != 0 {
        let Some(soa) = view.soa(&apex) else {
            return skip("soaminimum set but SOA serial missing");
        };
        if serial_lt(soa.serial, csync_serial) {
            return skip(format!(
                "soaminimum: {} SOA {} < CSYNC serial {csync_serial}",
                view.server, soa.serial
            ));
        }
    }
    let mut want_ns = false;
    for &t in &types {
        if t == T_NS {
            want_ns = true;
        } else {
            return skip(format!(
                "unsupported CSYNC type {} (only NS)",
                crate::rr::types::rr_type_to_str(t)
            ));
        }
    }
    if !want_ns {
        return skip("CSYNC bitmap has no NS");
    }

    let ns = view.rdatas(&apex, T_NS);
    if ns.is_empty() {
        return skip("child has no NS");
    }
    let mut glue = Glue::new();
    for ns_name in view.ns_names(&apex) {
        if !in_bailiwick(&ns_name, &apex) {
            continue;
        }
        let mut addrs: Vec<(u16, Vec<u8>)> = Vec::new();
        for t in [T_A, T_AAAA] {
            addrs.extend(view.rdatas(&ns_name, t).into_iter().map(|rd| (t, rd)));
        }
        addrs.sort();
        addrs.dedup();
        if addrs.is_empty() {
            return skip(format!(
                "in-bailiwick NS {ns_name} has no address in the child"
            ));
        }
        glue.insert(ns_name, addrs);
    }

    if ns_set(parent_ns) == ns_set(&ns) && parent_glue == &glue {
        return skip("already in sync");
    }
    Ok(CsyncPlan {
        ns,
        glue,
        skipped_reason: None,
    })
}

fn ns_set(ns: &[Vec<u8>]) -> BTreeSet<Vec<u8>> {
    ns.iter().cloned().collect()
}

/// RFC 1982 serial comparison: `a` is less than `b`.
fn serial_lt(a: u32, b: u32) -> bool {
    let diff = b.wrapping_sub(a);
    diff != 0 && diff < 0x8000_0000
}

/// UPDATE RRs: replace NS, and replace or clear glue for every in-bailiwick
/// name that is (or was) in the NS set.
pub fn build_ops(
    child: &str,
    plan: &CsyncPlan,
    parent_ns: &[Vec<u8>],
    ttl: u32,
) -> Vec<RrUpdateOp> {
    let child = normalize(child);
    let mut ops = vec![RrUpdateOp::delete_rrset(&child, T_NS)];
    for rd in &plan.ns {
        ops.push(RrUpdateOp::add(&child, T_NS, ttl, rd.clone()));
    }
    let mut owners: BTreeSet<String> = plan.glue.keys().cloned().collect();
    for rd in parent_ns {
        if let Ok((n, _)) = from_wire_name(rd) {
            let n = normalize(&n);
            if in_bailiwick(&n, &child) {
                owners.insert(n);
            }
        }
    }
    for owner in owners {
        ops.push(RrUpdateOp::delete_rrset(&owner, T_A));
        ops.push(RrUpdateOp::delete_rrset(&owner, T_AAAA));
        for (t, rd) in plan.glue.get(&owner).into_iter().flatten() {
            ops.push(RrUpdateOp::add(&owner, *t, ttl, rd.clone()));
        }
    }
    ops
}

fn rrset_or_empty(v: &ServerView, owner: &str, rtype: u16) -> Rrset {
    v.rrset(owner, rtype)
        .cloned()
        .unwrap_or_else(|| Rrset::new(owner, rtype))
}

/// DNSSEC-validate CSYNC, NS, and glue on every server (anchored at `parent_ds`).
pub fn validate_view(view: &ChildView, parent_ds: &[DsSpec], now: u32) -> Result<()> {
    let child = normalize(&view.child);
    for v in &view.servers {
        let keys = validate_dnskeys(&child, &rrset_or_empty(v, &child, T_DNSKEY), parent_ds, now)
            .with_context(|| format!("{}: DNSKEY", v.server))?;
        let mut sets = vec![(child.clone(), T_CSYNC), (child.clone(), T_NS)];
        for ns in v.ns_names(&child) {
            if in_bailiwick(&ns, &child) {
                for t in [T_A, T_AAAA] {
                    if v.rrset(&ns, t).is_some() {
                        sets.push((ns.clone(), t));
                    }
                }
            }
        }
        for (owner, t) in sets {
            let r = rrset_or_empty(v, &owner, t);
            keys.verify_by_zone(&r, &child, now)
                .with_context(|| format!("{}: {owner} type {t}", v.server))?;
        }
    }
    Ok(())
}

/// Per-server SOA serials from the view (provider-specific in multi-signer).
pub fn serials(view: &ChildView) -> BTreeMap<String, u32> {
    let child = normalize(&view.child);
    view.servers
        .iter()
        .filter_map(|v| v.soa(&child).map(|s| (v.server.clone(), s.serial)))
        .collect()
}

/// Run one CSYNC pass for `view`. Returns a short outcome for status.
///
/// `last_serials` holds the per-server serials last processed; a view with
/// the same serials is not processed again.
pub fn process_csync(
    agent: &ParentAgent,
    view: &ChildView,
    validated: bool,
    parent_ds: &[DsSpec],
    last_serials: &mut BTreeMap<String, u32>,
    ttl: u32,
) -> Result<String> {
    let child = normalize(&view.child);
    let base = view.consistent()?;
    if base.rrset(&child, T_CSYNC).is_none() {
        return Ok("no CSYNC".into());
    }
    let now_serials = serials(view);
    if !last_serials.is_empty() && *last_serials == now_serials {
        return Ok("CSYNC already processed at these serials".into());
    }
    if validated {
        if parent_ds.is_empty() {
            return Ok("CSYNC ignored: child is insecure".into());
        }
        validate_view(view, parent_ds, super::validate::now_u32())?;
    }
    let (parent_ns, parent_glue) = query_parent_ns_glue(agent, &child)?;
    let mut plan = None;
    for v in &view.servers {
        let p = plan_from_csync(&child, v, &parent_ns, &parent_glue)?;
        if let Some(reason) = p.skipped_reason {
            if reason == "already in sync" {
                *last_serials = now_serials;
            }
            return Ok(format!("CSYNC skipped: {reason}"));
        }
        plan.get_or_insert(p);
    }
    let Some(plan) = plan else {
        bail!("no child servers");
    };
    let ops = build_ops(&child, &plan, &parent_ns, ttl);
    let pre = Prereq::rrset_is(&child, T_NS, parent_ns.clone());
    let sent = agent.send_update_msg(&[pre], &ops);
    super::metrics::metrics().record_update(&child, "NS", &sent);
    sent?;
    let deadline = Instant::now() + agent.cfg.confirm_timeout;
    loop {
        let (got_ns, got_glue) = query_parent_ns_glue(agent, &child)?;
        if ns_set(&got_ns) == ns_set(&plan.ns) && got_glue == plan.glue {
            *last_serials = now_serials;
            return Ok("CSYNC applied: parent NS/glue updated".into());
        }
        if Instant::now() >= deadline {
            bail!("CSYNC confirm timeout for {child}");
        }
        std::thread::sleep(agent.cfg.poll_interval);
    }
}

/// Parent NS set at `child` and glue for its in-bailiwick names, read from
/// the parent primary (referral authority + additional sections).
pub fn query_parent_ns_glue(agent: &ParentAgent, child: &str) -> Result<(Vec<Vec<u8>>, Glue)> {
    let primary = agent.update_primary()?;
    let server = crate::inline::dns_target::format_socket(primary[0]);
    let opts = agent.query_opts();
    let resp = query(&server, child, T_NS, opts)?;
    if super::wire::rcode(&resp) != RCODE_NOERROR {
        bail!("parent NS {child}: rcode {}", super::wire::rcode(&resp));
    }
    let mut ns = Vec::new();
    let mut names = Vec::new();
    for rr in resp.answers.iter().chain(resp.authority.iter()) {
        if rr.rtype == T_NS && normalize(&rr.owner) == child {
            if !ns.contains(&rr.rdata) {
                ns.push(rr.rdata.clone());
            }
            if let Ok((name, _)) = from_wire_name(&rr.rdata) {
                names.push(normalize(&name));
            }
        }
    }
    let mut glue = Glue::new();
    for name in names {
        if !in_bailiwick(&name, child) {
            continue;
        }
        let mut addrs = Vec::new();
        for rr in &resp.additional {
            if (rr.rtype == T_A || rr.rtype == T_AAAA) && normalize(&rr.owner) == name {
                addrs.push((rr.rtype, rr.rdata.clone()));
            }
        }
        for t in [T_A, T_AAAA] {
            if let Ok(p) = query(&server, &name, t, opts) {
                for rr in p.answers.iter().chain(p.additional.iter()) {
                    if rr.rtype == t && normalize(&rr.owner) == name {
                        addrs.push((t, rr.rdata.clone()));
                    }
                }
            }
        }
        addrs.sort();
        addrs.dedup();
        if !addrs.is_empty() {
            glue.insert(name, addrs);
        }
    }
    Ok((ns, glue))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline::view::WireRr;
    use crate::name::wire::to_wire_name;
    use crate::rr::types::T_SOA;

    fn rr(owner: &str, rtype: u16, rdata: Vec<u8>) -> WireRr {
        WireRr {
            owner: owner.into(),
            rtype,
            ttl: 3600,
            rdata,
        }
    }

    fn csync(flags: u16, types: Vec<u16>, serial: u32) -> Vec<u8> {
        crate::inline::csync::CsyncDesire {
            flags,
            types,
            ttl: 3600,
        }
        .to_rdata(serial)
        .unwrap()
    }

    fn soa(serial: u32) -> Vec<u8> {
        let mut rd = to_wire_name("m.dual.").unwrap();
        rd.extend(to_wire_name("h.dual.").unwrap());
        for v in [serial, 1, 1, 1, 1] {
            rd.extend_from_slice(&v.to_be_bytes());
        }
        rd
    }

    fn dual(extra: Vec<WireRr>) -> ServerView {
        let mut rrs = vec![
            rr("dual.", T_NS, to_wire_name("ns0.dual.").unwrap()),
            rr("dual.", T_NS, to_wire_name("ns1.dual.").unwrap()),
            rr("ns0.dual.", T_A, vec![10, 66, 0, 33]),
            rr("ns1.dual.", T_A, vec![10, 66, 0, 34]),
        ];
        rrs.extend(extra);
        ServerView::from_wire_rrs("a", &rrs)
    }

    #[test]
    fn plans_ns_and_glue() {
        let v = dual(vec![rr(
            "dual.",
            T_CSYNC,
            csync(FLAG_IMMEDIATE, vec![T_NS], 1),
        )]);
        let plan = plan_from_csync("dual.", &v, &[], &Glue::new()).unwrap();
        assert!(plan.skipped_reason.is_none());
        assert_eq!(plan.ns.len(), 2);
        assert_eq!(plan.glue.len(), 2);
    }

    #[test]
    fn skips_unsupported_type() {
        let v = dual(vec![rr(
            "dual.",
            T_CSYNC,
            csync(FLAG_IMMEDIATE, vec![T_NS, T_A], 1),
        )]);
        let plan = plan_from_csync("dual.", &v, &[], &Glue::new()).unwrap();
        assert!(plan.skipped_reason.unwrap().contains("unsupported"));
    }

    #[test]
    fn soaminimum_checked() {
        let flags = FLAG_IMMEDIATE | FLAG_SOAMINIMUM;
        let v = dual(vec![
            rr("dual.", T_CSYNC, csync(flags, vec![T_NS], 10)),
            rr("dual.", T_SOA, soa(9)),
        ]);
        let plan = plan_from_csync("dual.", &v, &[], &Glue::new()).unwrap();
        assert!(plan.skipped_reason.unwrap().contains("soaminimum"));
        let v = dual(vec![
            rr("dual.", T_CSYNC, csync(flags, vec![T_NS], 10)),
            rr("dual.", T_SOA, soa(10)),
        ]);
        assert!(plan_from_csync("dual.", &v, &[], &Glue::new())
            .unwrap()
            .skipped_reason
            .is_none());
    }

    #[test]
    fn missing_in_bailiwick_address_refused() {
        let v = ServerView::from_wire_rrs(
            "a",
            &[
                rr("dual.", T_NS, to_wire_name("ns0.dual.").unwrap()),
                rr("dual.", T_CSYNC, csync(FLAG_IMMEDIATE, vec![T_NS], 1)),
            ],
        );
        let plan = plan_from_csync("dual.", &v, &[], &Glue::new()).unwrap();
        assert!(plan.skipped_reason.unwrap().contains("no address"));
    }

    #[test]
    fn stale_glue_cleared() {
        let v = dual(vec![rr(
            "dual.",
            T_CSYNC,
            csync(FLAG_IMMEDIATE, vec![T_NS], 1),
        )]);
        let parent_ns = vec![to_wire_name("ns-stale.dual.").unwrap()];
        let plan = plan_from_csync("dual.", &v, &parent_ns, &Glue::new()).unwrap();
        let ops = build_ops("dual.", &plan, &parent_ns, 60);
        let stale: Vec<_> = ops.iter().filter(|o| o.owner == "ns-stale.dual.").collect();
        assert_eq!(stale.len(), 2, "{ops:?}");
        assert!(stale
            .iter()
            .all(|o| o.class == super::super::update::CLASS_ANY));
        assert!(ops.iter().any(|o| o.owner == "ns0.dual."
            && o.rtype == T_A
            && o.class == crate::inline::dnsmsg::CLASS_IN));
    }

    #[test]
    fn serial_lt_wrap() {
        assert!(serial_lt(1, 2));
        assert!(!serial_lt(2, 1));
        assert!(serial_lt(0xffff_fff0, 5));
    }
}
