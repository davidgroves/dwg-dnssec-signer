//! Optional CSYNC poll: copy child NS (+ in-bailiwick A/AAAA) to the parent.
//!
//! RFC 7477 parental agent (lab-grade): trusts child AXFR the same way CDS-poll
//! does. Only the NS type bit is supported; any other bitmap bit → no-op.

use super::update::{build_rr_update, send_update, RrUpdateOp};
use super::ParentAgent;
use crate::inline::client::axfr_pull;
use crate::inline::csync::decode_csync_rdata;
use crate::inline::dnsmsg::{parse_message, CLASS_IN, OPCODE_QUERY};
use crate::inline::tsig::TsigKey;
use crate::inline::view::WireRr;
use crate::name::wire::{from_wire_name, to_wire_name};
use crate::rr::types::{T_A, T_AAAA, T_CSYNC, T_NS, T_SOA};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const FLAG_IMMEDIATE: u16 = 0x0001;
const FLAG_SOAMINIMUM: u16 = 0x0002;

#[derive(Clone, Debug)]
pub struct CsyncPollConfig {
    pub child_server: String,
    pub interval: Duration,
    pub tsig: Option<TsigKey>,
    /// TTL written on parent NS / glue ADD updates.
    pub ttl: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CsyncPlan {
    /// Desired parent NS RDATA (wire nameserver names).
    pub ns: Vec<Vec<u8>>,
    /// In-bailiwick glue: owner → (A and/or AAAA rdata blobs).
    pub glue: BTreeMap<String, Vec<(u16, Vec<u8>)>>,
    pub skipped_reason: Option<String>,
}

/// Pure planner from one child AXFR snapshot + current parent NS set.
pub fn plan_from_csync(
    child_apex: &str,
    child_rrs: &[WireRr],
    parent_ns: &[Vec<u8>],
    parent_glue: &BTreeMap<String, Vec<(u16, Vec<u8>)>>,
) -> Result<CsyncPlan> {
    let apex = normalize(child_apex);
    let mut csync_rd: Vec<&[u8]> = Vec::new();
    let mut soa_serial: Option<u32> = None;
    for rr in child_rrs {
        if !rr.owner.eq_ignore_ascii_case(&apex) {
            continue;
        }
        if rr.rtype == T_CSYNC {
            csync_rd.push(rr.rdata.as_slice());
        }
        if rr.rtype == T_SOA && soa_serial.is_none() && rr.rdata.len() >= 20 {
            // SOA: MNAME + RNAME + serial…
            if let Ok((_, n)) = from_wire_name(&rr.rdata) {
                if let Ok((_, n2)) = from_wire_name(&rr.rdata[n..]) {
                    let off = n + n2;
                    if rr.rdata.len() >= off + 4 {
                        soa_serial = Some(u32::from_be_bytes(
                            rr.rdata[off..off + 4].try_into().unwrap(),
                        ));
                    }
                }
            }
        }
    }
    if csync_rd.is_empty() {
        return Ok(CsyncPlan {
            skipped_reason: Some("no CSYNC".into()),
            ..Default::default()
        });
    }
    if csync_rd.len() > 1 {
        return Ok(CsyncPlan {
            skipped_reason: Some("multiple CSYNC RRs".into()),
            ..Default::default()
        });
    }
    let (csync_serial, flags, types) = decode_csync_rdata(csync_rd[0])?;
    if flags & FLAG_IMMEDIATE == 0 {
        return Ok(CsyncPlan {
            skipped_reason: Some("CSYNC immediate flag not set".into()),
            ..Default::default()
        });
    }
    if flags & FLAG_SOAMINIMUM != 0 {
        let Some(soa) = soa_serial else {
            return Ok(CsyncPlan {
                skipped_reason: Some("soaminimum set but SOA serial missing".into()),
                ..Default::default()
            });
        };
        if serial_lt(soa, csync_serial) {
            return Ok(CsyncPlan {
                skipped_reason: Some(format!(
                    "soaminimum: child SOA {soa} < CSYNC serial {csync_serial}"
                )),
                ..Default::default()
            });
        }
    }
    // Only NS supported; any other bit → no-op (RFC: all-or-nothing).
    let mut want_ns = false;
    for &t in &types {
        if t == T_NS {
            want_ns = true;
        } else {
            return Ok(CsyncPlan {
                skipped_reason: Some(format!(
                    "unsupported CSYNC type {} (only NS)",
                    crate::rr::types::rr_type_to_str(t)
                )),
                ..Default::default()
            });
        }
    }
    if !want_ns {
        return Ok(CsyncPlan {
            skipped_reason: Some("CSYNC bitmap has no NS".into()),
            ..Default::default()
        });
    }

    let mut ns: BTreeSet<Vec<u8>> = BTreeSet::new();
    for rr in child_rrs {
        if rr.rtype == T_NS && rr.owner.eq_ignore_ascii_case(&apex) {
            ns.insert(rr.rdata.clone());
        }
    }
    if ns.is_empty() {
        return Ok(CsyncPlan {
            skipped_reason: Some("child has no NS".into()),
            ..Default::default()
        });
    }

    let mut glue: BTreeMap<String, Vec<(u16, Vec<u8>)>> = BTreeMap::new();
    for nsd in &ns {
        let (ns_name, _) = from_wire_name(nsd).context("decode NS rdata")?;
        let ns_name = normalize(&ns_name);
        if !is_bailiwick(&ns_name, &apex) {
            continue;
        }
        let mut addrs: Vec<(u16, Vec<u8>)> = Vec::new();
        for rr in child_rrs {
            if !rr.owner.eq_ignore_ascii_case(&ns_name) {
                continue;
            }
            if rr.rtype == T_A || rr.rtype == T_AAAA {
                addrs.push((rr.rtype, rr.rdata.clone()));
            }
        }
        addrs.sort();
        addrs.dedup();
        if !addrs.is_empty() {
            glue.insert(ns_name, addrs);
        }
    }

    let desired_ns: Vec<Vec<u8>> = ns.into_iter().collect();
    let ns_same = parent_ns_set(parent_ns) == parent_ns_set(&desired_ns);
    let glue_same = parent_glue == &glue;
    if ns_same && glue_same {
        return Ok(CsyncPlan {
            skipped_reason: Some("already in sync".into()),
            ..Default::default()
        });
    }

    Ok(CsyncPlan {
        ns: desired_ns,
        glue,
        skipped_reason: None,
    })
}

fn parent_ns_set(ns: &[Vec<u8>]) -> BTreeSet<Vec<u8>> {
    ns.iter().cloned().collect()
}

fn normalize(name: &str) -> String {
    let mut n = name.to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

fn is_bailiwick(name: &str, apex: &str) -> bool {
    let n = normalize(name);
    let a = normalize(apex);
    n == a || n.ends_with(&format!(".{a}"))
}

/// RFC 1982 serial comparison: `a` is less than `b`.
fn serial_lt(a: u32, b: u32) -> bool {
    let diff = b.wrapping_sub(a);
    diff != 0 && diff < 0x8000_0000
}

fn build_ops(child: &str, plan: &CsyncPlan, ttl: u32) -> Vec<RrUpdateOp> {
    let mut ops = Vec::new();
    ops.push(RrUpdateOp::delete_rrset(child, T_NS));
    for rd in &plan.ns {
        ops.push(RrUpdateOp::add(child, T_NS, ttl, rd.clone()));
    }
    for (owner, addrs) in &plan.glue {
        let mut have_a = false;
        let mut have_aaaa = false;
        for (t, _) in addrs {
            if *t == T_A {
                have_a = true;
            }
            if *t == T_AAAA {
                have_aaaa = true;
            }
        }
        if have_a {
            ops.push(RrUpdateOp::delete_rrset(owner, T_A));
        }
        if have_aaaa {
            ops.push(RrUpdateOp::delete_rrset(owner, T_AAAA));
        }
        for (t, rd) in addrs {
            ops.push(RrUpdateOp::add(owner, *t, ttl, rd.clone()));
        }
    }
    ops
}

pub fn run_csync_poll(
    agent: Arc<ParentAgent>,
    cfg: CsyncPollConfig,
    child: String,
    stop: Arc<AtomicBool>,
    nudge: Option<std::sync::mpsc::Receiver<()>>,
) {
    while !stop.load(Ordering::Relaxed) {
        if let Err(e) = poll_once(&agent, &cfg, &child) {
            eprintln!("[parent-agent] csync-poll {child}: {e:#}");
        }
        if let Some(ref rx) = nudge {
            super::dsync_listen::wait_interval_or_nudge(rx, cfg.interval, &stop);
        } else {
            let until = Instant::now() + cfg.interval;
            while Instant::now() < until && !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn poll_once(agent: &ParentAgent, cfg: &CsyncPollConfig, child: &str) -> Result<()> {
    let child_rrs = axfr_pull(cfg.child_server.as_str(), child, cfg.tsig.as_ref())
        .with_context(|| format!("AXFR {child} from {}", cfg.child_server))?;
    let (parent_ns, parent_glue) = query_parent_ns_glue(agent, child)?;
    let plan = plan_from_csync(child, &child_rrs, &parent_ns, &parent_glue)?;
    if let Some(reason) = &plan.skipped_reason {
        if reason != "already in sync" && reason != "no CSYNC" {
            eprintln!("[parent-agent] csync-poll {child}: skip ({reason})");
        }
        return Ok(());
    }
    let ops = build_ops(child, &plan, cfg.ttl);
    let id = agent.next_id.fetch_add(1, Ordering::Relaxed);
    let msg = build_rr_update(id, &agent.cfg.parent_zone, &ops)?;
    send_update(
        &agent.cfg.parent,
        msg,
        agent.cfg.tsig.as_ref(),
        agent.cfg.io_timeout,
    )?;
    // Confirm
    let deadline = Instant::now() + agent.cfg.confirm_timeout;
    loop {
        let (got_ns, got_glue) = query_parent_ns_glue(agent, child)?;
        let ns_ok = parent_ns_set(&got_ns) == parent_ns_set(&plan.ns);
        let glue_ok = got_glue == plan.glue;
        if ns_ok && glue_ok {
            eprintln!("[parent-agent] csync-poll {child}: parent NS/glue updated");
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("CSYNC confirm timeout for {child}");
        }
        std::thread::sleep(agent.cfg.poll_interval);
    }
}

#[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
fn query_parent_ns_glue(
    agent: &ParentAgent,
    child: &str,
) -> Result<(Vec<Vec<u8>>, BTreeMap<String, Vec<(u16, Vec<u8>)>>)> {
    let ns_msg = query_parent(agent, child, T_NS)?;
    let parsed = parse_message(&ns_msg)?;
    let mut ns = Vec::new();
    let mut ns_names = Vec::new();
    for rr in parsed.answers.iter().chain(parsed.authority.iter()) {
        if rr.rtype == T_NS && rr.owner.eq_ignore_ascii_case(child) {
            ns.push(rr.rdata.clone());
            if let Ok((name, _)) = from_wire_name(&rr.rdata) {
                ns_names.push(normalize(&name));
            }
        }
    }
    let mut glue: BTreeMap<String, Vec<(u16, Vec<u8>)>> = BTreeMap::new();
    for name in ns_names {
        if !is_bailiwick(&name, child) {
            continue;
        }
        let mut addrs = Vec::new();
        for &t in &[T_A, T_AAAA] {
            let buf = query_parent(agent, &name, t)?;
            let p = parse_message(&buf)?;
            for rr in &p.answers {
                if rr.rtype == t && rr.owner.eq_ignore_ascii_case(&name) {
                    addrs.push((t, rr.rdata.clone()));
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

fn query_parent(agent: &ParentAgent, qname: &str, qtype: u16) -> Result<Vec<u8>> {
    use super::wire::tcp_exchange;
    let mut msg = Vec::new();
    let id = agent.next_id.fetch_add(1, Ordering::Relaxed);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes()); // flags (no RD)
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend(to_wire_name(qname)?);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    // Lab parents answer NS/glue unsigned; only sign when tsig_ds_queries.
    let (wire, mac) = match (&agent.cfg.tsig, agent.cfg.tsig_ds_queries) {
        (Some(k), true) => crate::inline::tsig::sign_request(msg, k)?,
        _ => (msg, Vec::new()),
    };
    let resp = tcp_exchange(&agent.cfg.parent, &wire, agent.cfg.io_timeout)?;
    let resp = match (&agent.cfg.tsig, agent.cfg.tsig_ds_queries) {
        (Some(k), true) => crate::inline::tsig::verify_response(&resp, k, &mac, false)?.0,
        _ => resp,
    };
    let p = parse_message(&resp)?;
    if p.opcode != OPCODE_QUERY {
        bail!("unexpected opcode {}", p.opcode);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(owner: &str, rtype: u16, rdata: Vec<u8>) -> WireRr {
        WireRr {
            owner: owner.into(),
            rtype,
            ttl: 3600,
            rdata,
        }
    }

    #[test]
    fn plans_ns_and_glue() {
        let apex = "dual.";
        let ns0 = to_wire_name("ns0.dual.").unwrap();
        let ns1 = to_wire_name("ns1.dual.").unwrap();
        let csync = crate::inline::csync::CsyncDesire {
            flags: FLAG_IMMEDIATE,
            types: vec![T_NS],
            ttl: 3600,
        }
        .to_rdata(1)
        .unwrap();
        let child = vec![
            rr(apex, T_CSYNC, csync),
            rr(apex, T_NS, ns0.clone()),
            rr(apex, T_NS, ns1.clone()),
            rr("ns0.dual.", T_A, vec![10, 66, 0, 33]),
            rr("ns1.dual.", T_A, vec![10, 66, 0, 34]),
        ];
        let plan = plan_from_csync(apex, &child, &[], &BTreeMap::new()).unwrap();
        assert!(plan.skipped_reason.is_none());
        assert_eq!(plan.ns.len(), 2);
        assert_eq!(plan.glue.len(), 2);
    }

    #[test]
    fn skips_unsupported_type() {
        let apex = "dual.";
        let csync = crate::inline::csync::CsyncDesire {
            flags: FLAG_IMMEDIATE,
            types: vec![T_NS, T_A],
            ttl: 3600,
        }
        .to_rdata(1)
        .unwrap();
        let child = vec![rr(apex, T_CSYNC, csync)];
        let plan = plan_from_csync(apex, &child, &[], &BTreeMap::new()).unwrap();
        assert!(plan
            .skipped_reason
            .as_deref()
            .unwrap()
            .contains("unsupported"));
    }

    #[test]
    fn serial_lt_wrap() {
        assert!(serial_lt(1, 2));
        assert!(!serial_lt(2, 1));
        assert!(serial_lt(0xffff_fff0, 5));
    }
}
