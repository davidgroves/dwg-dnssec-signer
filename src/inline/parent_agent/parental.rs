//! Parental-mode scheduler: poll every managed child, decide, UPDATE.
//!
//! One thread walks the children on a timer; RFC 9859 NOTIFYs move a child
//! to the front of the queue (bounded, coalesced). Each poll fetches one
//! [`ChildView`] and runs the CDS / CDNSKEY and CSYNC passes on it.
//! Decisions that change the parent need [`AcceptancePolicy::stable_polls`]
//! identical observations first; deletes also wait out
//! [`AcceptancePolicy::delete_hold_down`].

use super::bootstrap;
use super::cds::{legacy_poll, LegacyCdsState};
use super::child::{normalize, ChildSource, ChildSourceKind, ChildView};
use super::csync::process_csync;
use super::ds::DsSpec;
use super::dsync_listen::DsyncNudgeRx;
use super::policy::{evaluate_cds, CdsDecision};
use super::update::PrereqFailed;
use super::validate::now_u32;
use super::ParentAgent;
use crate::rr::types::{T_CDNSKEY, T_CDS};
use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Settled views are re-evaluated at least this often (RRSIGs expire).
const RECHECK: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug)]
pub struct ParentalConfig {
    pub cds: bool,
    pub csync: bool,
    pub interval: Duration,
    /// TTL for NS / glue written from CSYNC.
    pub csync_ttl: u32,
    /// Legacy AXFR: bootstrap owned SEP tags (refreshed from the signer).
    pub owned_key_tags: Vec<u16>,
}

/// What the agent last did for one child (`GET /status`).
#[derive(Clone, Debug, Default, Serialize)]
pub struct ChildStatus {
    pub child: String,
    pub source: String,
    pub last_poll_unix: i64,
    pub servers: Vec<String>,
    pub parent_ds: Vec<String>,
    pub cds: Option<String>,
    pub csync: Option<String>,
    pub error: Option<String>,
    pub last_change_unix: Option<i64>,
}

#[derive(Clone, Debug)]
struct Candidate {
    desired: Vec<DsSpec>,
    polls: u32,
    first_seen: Instant,
}

#[derive(Default)]
struct Track {
    candidate: Option<Candidate>,
    settled: Option<(u64, Instant)>,
    csync_serials: BTreeMap<String, u32>,
    legacy: LegacyCdsState,
}

pub struct Parental {
    agent: Arc<ParentAgent>,
    source: Box<dyn ChildSource>,
    cfg: ParentalConfig,
    tracks: Mutex<HashMap<String, Track>>,
}

fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

enum Step {
    /// Nothing more to do until the child changes.
    Settled(String),
    /// Waiting on time or repeat observations.
    Pending(String),
    /// Parent was changed.
    Changed(String),
}

impl Parental {
    pub fn new(agent: Arc<ParentAgent>, source: Box<dyn ChildSource>, cfg: ParentalConfig) -> Self {
        Self {
            agent,
            source,
            cfg,
            tracks: Mutex::new(HashMap::new()),
        }
    }

    /// One full pass for `child`; records and returns its status.
    pub fn poll_child(&self, child: &str) -> ChildStatus {
        let child = normalize(child);
        let started = Instant::now();
        let mut st = ChildStatus {
            child: child.clone(),
            source: self.source.kind().as_str().into(),
            last_poll_unix: now_unix(),
            ..Default::default()
        };
        let prev = self
            .agent
            .status
            .lock()
            .expect("poison")
            .get(&child)
            .cloned();
        st.last_change_unix = prev.as_ref().and_then(|p| p.last_change_unix);
        let mut tracks = self.tracks.lock().expect("poison");
        let track = tracks.entry(child.clone()).or_default();
        if let Err(e) = self.poll_inner(&child, track, &mut st) {
            st.error = Some(format!("{e:#}"));
        }
        drop(tracks);
        let old = |f: fn(&ChildStatus) -> &Option<String>| prev.as_ref().and_then(|p| f(p).clone());
        for (now, was) in [
            (&st.cds, old(|p| &p.cds)),
            (&st.csync, old(|p| &p.csync)),
            (&st.error, old(|p| &p.error)),
        ] {
            if let Some(line) = now {
                if line != "unchanged" && Some(line) != was.as_ref() {
                    eprintln!("[parent-agent] {child}: {line}");
                }
            }
        }
        super::metrics::metrics().record_poll(&st, started.elapsed().as_secs_f64());
        self.agent
            .status
            .lock()
            .expect("poison")
            .insert(child, st.clone());
        st
    }

    fn poll_inner(&self, child: &str, track: &mut Track, st: &mut ChildStatus) -> Result<()> {
        let view = self.source.fetch(child)?;
        st.servers = view.servers.iter().map(|v| v.server.clone()).collect();
        let parent_ds = self.agent.observe_parent_ds(child)?;
        st.parent_ds = parent_ds.iter().map(|d| d.presentation(child)).collect();

        let fp = {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            view.fingerprint().hash(&mut h);
            for d in &parent_ds {
                d.rdata().hash(&mut h);
            }
            h.finish()
        };
        if let Some((seen, at)) = track.settled {
            if seen == fp && at.elapsed() < RECHECK && track.candidate.is_none() {
                st.cds = Some("unchanged".into());
                return Ok(());
            }
        }

        let mut settled = true;
        let mut ds_after = parent_ds.clone();
        if self.cfg.cds {
            let step = match self.source.kind() {
                ChildSourceKind::Axfr => legacy_poll(
                    &self.agent,
                    &view,
                    &self.cfg.owned_key_tags,
                    &mut track.legacy,
                )
                .map(Step::Settled),
                ChildSourceKind::Dns => self.cds_step(&view, &parent_ds, track),
            };
            match step {
                Ok(Step::Settled(s)) => st.cds = Some(s),
                Ok(Step::Pending(s)) => {
                    settled = false;
                    st.cds = Some(s);
                }
                Ok(Step::Changed(s)) => {
                    st.cds = Some(s);
                    st.last_change_unix = Some(now_unix());
                    ds_after = self.agent.observe_parent_ds(child).unwrap_or(ds_after);
                    st.parent_ds = ds_after.iter().map(|d| d.presentation(child)).collect();
                    settled = false;
                }
                Err(e) => {
                    settled = false;
                    let msg = if e.downcast_ref::<PrereqFailed>().is_some() {
                        format!("{e:#}; parent DS changed underneath, will retry")
                    } else {
                        format!("{e:#}")
                    };
                    st.cds = Some(format!("error: {msg}"));
                }
            }
        }
        if self.cfg.csync {
            let validated = self.source.kind() == ChildSourceKind::Dns;
            match process_csync(
                &self.agent,
                &view,
                validated,
                &ds_after,
                &mut track.csync_serials,
                self.cfg.csync_ttl,
            ) {
                Ok(s) => {
                    if s.starts_with("CSYNC applied") {
                        st.last_change_unix = Some(now_unix());
                    }
                    st.csync = Some(s);
                }
                Err(e) => {
                    settled = false;
                    st.csync = Some(format!("error: {e:#}"));
                }
            }
        }
        track.settled = settled.then(|| (fp, Instant::now()));
        Ok(())
    }

    /// Validated CDS / CDNSKEY pass (RFC 7344 / 8078 / 9615).
    fn cds_step(&self, view: &ChildView, parent_ds: &[DsSpec], track: &mut Track) -> Result<Step> {
        let policy = &self.agent.cfg.policy;
        let child = normalize(&view.child);
        let decision = evaluate_cds(view, parent_ds, policy, now_u32());
        let (desired, what) = match decision {
            CdsDecision::NoSignal => {
                track.candidate = None;
                return Ok(Step::Settled("no CDS/CDNSKEY".into()));
            }
            CdsDecision::InSync => {
                track.candidate = None;
                return Ok(Step::Settled("in sync".into()));
            }
            CdsDecision::Reject(why) => {
                track.candidate = None;
                return Ok(Step::Settled(format!("rejected: {why}")));
            }
            CdsDecision::Apply { desired } => (desired, "rollover"),
            CdsDecision::Delete => {
                if !policy.allow_delete {
                    track.candidate = None;
                    return Ok(Step::Settled(
                        "delete signal ignored (deletes not allowed by policy)".into(),
                    ));
                }
                (Vec::new(), "delete")
            }
            CdsDecision::Bootstrap { desired } => {
                let boot = &policy.bootstrap;
                if !boot.enabled() {
                    track.candidate = None;
                    return Ok(Step::Settled("insecure child; bootstrap disabled".into()));
                }
                let mut authenticated = false;
                if !boot.resolvers.is_empty() {
                    let base = view.consistent()?;
                    match bootstrap::authenticate(
                        &child,
                        &view.ns_names,
                        &base.rdatas(&child, T_CDS),
                        &base.rdatas(&child, T_CDNSKEY),
                        &boot.resolvers,
                        self.agent.cfg.io_timeout,
                    ) {
                        Ok(()) => authenticated = true,
                        Err(e) if boot.accept_after.is_none() => {
                            track.candidate = None;
                            return Ok(Step::Settled(format!("bootstrap rejected: {e:#}")));
                        }
                        Err(e) => eprintln!(
                            "[parent-agent] {child}: RFC 9615 check failed ({e:#}); \
                             falling back to accept-after-delay"
                        ),
                    }
                }
                (
                    desired,
                    if authenticated {
                        "bootstrap (RFC 9615)"
                    } else {
                        "bootstrap (accept-after-delay)"
                    },
                )
            }
        };

        // Stability: the same request must be seen on consecutive polls.
        let cand = match track.candidate.take() {
            Some(mut c) if c.desired == desired => {
                c.polls += 1;
                c
            }
            _ => Candidate {
                desired: desired.clone(),
                polls: 1,
                first_seen: Instant::now(),
            },
        };
        let need = policy.stable_polls.max(1);
        if cand.polls < need {
            let msg = format!("{what} pending: seen {}/{need} times", cand.polls);
            track.candidate = Some(cand);
            return Ok(Step::Pending(msg));
        }
        let wait = match what {
            "delete" => Some(policy.delete_hold_down),
            "bootstrap (accept-after-delay)" => policy.bootstrap.accept_after,
            _ => None,
        };
        if let Some(wait) = wait {
            let age = cand.first_seen.elapsed();
            if age < wait {
                let msg = format!(
                    "{what} pending: {}s of {}s hold-down",
                    age.as_secs(),
                    wait.as_secs()
                );
                track.candidate = Some(cand);
                return Ok(Step::Pending(msg));
            }
        }

        self.agent.replace_ds(&child, parent_ds, &desired)?;
        let removed: Vec<DsSpec> = parent_ds
            .iter()
            .filter(|d| !desired.contains(d))
            .cloned()
            .collect();
        self.agent
            .confirm_ds(&child, &desired, &removed, self.agent.cfg.confirm_timeout)?;
        Ok(Step::Changed(format!(
            "{what}: parent DS set to {} record(s)",
            desired.len()
        )))
    }
}

/// Poll every child on `interval`; NOTIFY nudges jump the queue.
pub fn run_parental(
    parental: Arc<Parental>,
    children: Vec<String>,
    stop: Arc<AtomicBool>,
    nudges: Option<DsyncNudgeRx>,
) {
    let interval = parental.cfg.interval.max(Duration::from_millis(100));
    let mut due: BTreeMap<String, Instant> = children
        .iter()
        .map(|c| (normalize(c), Instant::now()))
        .collect();
    while !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        let ready: Vec<String> = due
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(c, _)| c.clone())
            .collect();
        for child in ready {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            parental.poll_child(&child);
            due.insert(child, Instant::now() + interval);
        }
        let next = due.values().min().copied().unwrap_or(now + interval);
        let wait = next
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500));
        match &nudges {
            Some(rx) => {
                if let Ok((child, _)) = rx.recv_timeout(wait) {
                    let mut hit = vec![child];
                    while let Ok((c, _)) = rx.try_recv() {
                        hit.push(c);
                    }
                    for c in hit {
                        if let Some(at) = due.get_mut(&c) {
                            *at = Instant::now();
                        }
                    }
                }
            }
            None => std::thread::sleep(wait),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    //! Parental mode over real sockets: TestParent delegates to two TestChild
    //! servers on 127.0.0.1 / 127.0.0.2 (same port).

    use super::super::validate::testkit::TestZone;
    use super::super::validate::Rrset;
    use super::super::{AgentConfig, DnsChildSource};
    use super::*;
    use crate::crypto::keyfile::DnssecKey;
    use crate::inline::view::WireRr;
    use crate::name::wire::to_wire_name;
    use crate::rr::types::{T_A, T_CSYNC, T_DNSKEY, T_DS, T_NS, T_RRSIG, T_SOA};
    use crate::test_support::inline_common::{TestChild, TestParent};

    const CHILD: &str = "child.com.";

    struct Lab {
        parent: TestParent,
        a: TestChild,
        b: TestChild,
        parental: Parental,
    }

    fn lab(policy: crate::inline::parent_agent::AcceptancePolicy) -> Option<Lab> {
        let a = TestChild::start("127.0.0.1:0", CHILD).unwrap();
        let port = a.addr.port();
        let Ok(b) = TestChild::start(&format!("127.0.0.2:{port}"), CHILD) else {
            eprintln!("skip: cannot bind 127.0.0.2");
            return None;
        };
        let parent = TestParent::start("com.");
        parent.delegate(
            CHILD,
            &[
                ("ns1.child.com.", [127, 0, 0, 1]),
                ("ns2.child.com.", [127, 0, 0, 2]),
            ],
        );
        let mut cfg = AgentConfig::parental(&parent.addr, "com.", &[CHILD.to_string()]);
        cfg.confirm_timeout = Duration::from_secs(5);
        cfg.poll_interval = Duration::from_millis(50);
        cfg.io_timeout = Duration::from_secs(2);
        cfg.policy = policy;
        let agent = ParentAgent::new(cfg);
        let source = DnsChildSource {
            parent: parent.addr.clone(),
            servers: Vec::new(),
            timeout: Duration::from_secs(2),
            parent_tsig: None,
            port,
        };
        let parental = Parental::new(
            agent,
            Box::new(source),
            ParentalConfig {
                cds: true,
                csync: true,
                interval: Duration::from_secs(1),
                csync_ttl: 300,
                owned_key_tags: Vec::new(),
            },
        );
        Some(Lab {
            parent,
            a,
            b,
            parental,
        })
    }

    fn push(out: &mut Vec<WireRr>, r: &Rrset) {
        for rd in &r.rdatas {
            out.push(WireRr {
                owner: r.owner.clone(),
                rtype: r.rtype,
                ttl: r.ttl,
                rdata: rd.clone(),
            });
        }
        for s in &r.sigs {
            out.push(WireRr {
                owner: r.owner.clone(),
                rtype: T_RRSIG,
                ttl: r.ttl,
                rdata: s.clone(),
            });
        }
    }

    fn signed(
        z: &TestZone,
        rtype: u16,
        owner: &str,
        rdatas: Vec<Vec<u8>>,
        keys: &[&DnssecKey],
    ) -> Rrset {
        let mut r = Rrset::new(owner, rtype);
        for rd in rdatas {
            r.push(300, rd);
        }
        for k in keys {
            z.sign(&mut r, k);
        }
        r
    }

    fn soa(serial: u32) -> WireRr {
        let mut rd = to_wire_name("ns1.child.com.").unwrap();
        rd.extend(to_wire_name("h.child.com.").unwrap());
        for v in [serial, 1, 1, 1, 1] {
            rd.extend_from_slice(&v.to_be_bytes());
        }
        WireRr {
            owner: CHILD.into(),
            rtype: T_SOA,
            ttl: 300,
            rdata: rd,
        }
    }

    /// Apex with DNSKEY {ksk, zsk, extra...} signed by `dnskey_signers`,
    /// CDS signed by `cds_signers`, NS ns1/ns2 + glue signed by the ZSK.
    fn apex(
        z: &TestZone,
        extra: &[&DnssecKey],
        dnskey_signers: &[&DnssecKey],
        cds: &[DsSpec],
        cds_signers: &[&DnssecKey],
        csync: bool,
    ) -> Vec<WireRr> {
        let mut out = vec![soa(10)];
        let mut keys = vec![z.ksk.dnskey_rdata(), z.zsk.dnskey_rdata()];
        keys.extend(extra.iter().map(|k| k.dnskey_rdata()));
        push(&mut out, &signed(z, T_DNSKEY, CHILD, keys, dnskey_signers));
        if !cds.is_empty() {
            let rds = cds.iter().map(DsSpec::rdata).collect();
            push(
                &mut out,
                &signed(z, crate::rr::types::T_CDS, CHILD, rds, cds_signers),
            );
        }
        let ns = vec![
            to_wire_name("ns1.child.com.").unwrap(),
            to_wire_name("ns2.child.com.").unwrap(),
        ];
        push(&mut out, &signed(z, T_NS, CHILD, ns, &[&z.zsk]));
        push(
            &mut out,
            &signed(
                z,
                T_A,
                "ns1.child.com.",
                vec![vec![127, 0, 0, 1]],
                &[&z.zsk],
            ),
        );
        push(
            &mut out,
            &signed(
                z,
                T_A,
                "ns2.child.com.",
                vec![vec![127, 0, 0, 2]],
                &[&z.zsk],
            ),
        );
        if csync {
            let rd = crate::inline::csync::CsyncDesire {
                flags: 0x0001,
                types: vec![T_NS],
                ttl: 300,
            }
            .to_rdata(10)
            .unwrap();
            push(&mut out, &signed(z, T_CSYNC, CHILD, vec![rd], &[&z.zsk]));
        }
        out
    }

    #[test]
    fn validated_ksk_roll_updates_parent() {
        let Some(l) = lab(Default::default()) else {
            return;
        };
        let z = TestZone::new(CHILD);
        let new = z.new_ksk();
        l.parent.set_ds(CHILD, vec![z.ds(&z.ksk).rdata()]);
        let rrs = apex(
            &z,
            &[&new],
            &[&z.ksk, &new],
            &[z.ds(&new)],
            &[&z.ksk, &new],
            false,
        );
        l.a.set_rrs(rrs.clone());
        l.b.set_rrs(rrs);

        let st = l.parental.poll_child(CHILD);
        assert!(st.cds.as_deref().unwrap().contains("pending"), "{st:?}");
        assert_eq!(l.parent.ds_at(CHILD), vec![z.ds(&z.ksk).rdata()]);
        assert_eq!(st.servers.len(), 2, "{st:?}");

        let st = l.parental.poll_child(CHILD);
        assert!(
            st.cds.as_deref().unwrap().contains("parent DS set"),
            "{st:?}"
        );
        assert_eq!(l.parent.ds_at(CHILD), vec![z.ds(&new).rdata()]);
        let ups = l.parent.updates();
        assert!(ups.iter().all(|u| u.rtype == T_DS));
        assert_eq!(ups.len(), 2, "{ups:?}");
        assert_eq!(l.parent.prereq_failures(), 0);

        let st = l.parental.poll_child(CHILD);
        assert_eq!(st.cds.as_deref(), Some("in sync"), "{st:?}");
    }

    #[test]
    fn forged_cds_on_one_nameserver_is_refused() {
        let Some(l) = lab(Default::default()) else {
            return;
        };
        let z = TestZone::new(CHILD);
        let attacker = TestZone::new(CHILD);
        l.parent.set_ds(CHILD, vec![z.ds(&z.ksk).rdata()]);
        l.a.set_rrs(apex(&z, &[], &[&z.ksk], &[z.ds(&z.ksk)], &[&z.ksk], false));
        l.b.set_rrs(apex(
            &attacker,
            &[],
            &[&attacker.ksk],
            &[attacker.ds(&attacker.ksk)],
            &[&attacker.ksk],
            false,
        ));
        for _ in 0..3 {
            let st = l.parental.poll_child(CHILD);
            assert!(st.cds.as_deref().unwrap().starts_with("rejected"), "{st:?}");
        }
        assert_eq!(l.parent.ds_at(CHILD), vec![z.ds(&z.ksk).rdata()]);
        assert!(l.parent.updates().is_empty());
    }

    #[test]
    fn insecure_child_needs_bootstrap_policy() {
        let Some(l) = lab(Default::default()) else {
            return;
        };
        let z = TestZone::new(CHILD);
        let rrs = apex(&z, &[], &[&z.ksk], &[z.ds(&z.ksk)], &[&z.ksk], false);
        l.a.set_rrs(rrs.clone());
        l.b.set_rrs(rrs);
        let st = l.parental.poll_child(CHILD);
        assert!(
            st.cds.as_deref().unwrap().contains("bootstrap disabled"),
            "{st:?}"
        );
        let st = l.parental.poll_child(CHILD);
        assert_eq!(st.cds.as_deref(), Some("unchanged"), "{st:?}");
        assert!(l.parent.ds_at(CHILD).is_empty());
    }

    #[test]
    fn accept_after_delay_bootstraps() {
        let policy = crate::inline::parent_agent::AcceptancePolicy {
            bootstrap: crate::inline::parent_agent::BootstrapPolicy {
                resolvers: Vec::new(),
                accept_after: Some(Duration::ZERO),
            },
            ..Default::default()
        };
        let Some(l) = lab(policy) else { return };
        let z = TestZone::new(CHILD);
        let rrs = apex(&z, &[], &[&z.ksk], &[z.ds(&z.ksk)], &[&z.ksk], false);
        l.a.set_rrs(rrs.clone());
        l.b.set_rrs(rrs);
        l.parental.poll_child(CHILD);
        let st = l.parental.poll_child(CHILD);
        assert!(
            st.cds.as_deref().unwrap().contains("accept-after-delay"),
            "{st:?}"
        );
        assert_eq!(l.parent.ds_at(CHILD), vec![z.ds(&z.ksk).rdata()]);
    }

    #[test]
    fn validated_csync_replaces_ns_and_clears_stale_glue() {
        let Some(l) = lab(Default::default()) else {
            return;
        };
        let z = TestZone::new(CHILD);
        l.parent.set_ds(CHILD, vec![z.ds(&z.ksk).rdata()]);
        // Parent delegates to ns1 + a stale name that points at server b.
        l.parent.delegate(
            CHILD,
            &[
                ("ns1.child.com.", [127, 0, 0, 1]),
                ("nsold.child.com.", [127, 0, 0, 2]),
            ],
        );
        let rrs = apex(&z, &[], &[&z.ksk], &[], &[], true);
        l.a.set_rrs(rrs.clone());
        l.b.set_rrs(rrs);

        let st = l.parental.poll_child(CHILD);
        assert!(st.csync.as_deref().unwrap().contains("applied"), "{st:?}");
        let mut ns = l.parent.rrset(CHILD, T_NS);
        ns.sort();
        let mut want = vec![
            to_wire_name("ns1.child.com.").unwrap(),
            to_wire_name("ns2.child.com.").unwrap(),
        ];
        want.sort();
        assert_eq!(ns, want);
        assert_eq!(
            l.parent.rrset("ns2.child.com.", T_A),
            vec![vec![127, 0, 0, 2]]
        );
        assert!(l.parent.rrset("nsold.child.com.", T_A).is_empty());

        // Unchanged view: skipped without another UPDATE.
        let n = l.parent.updates().len();
        let st = l.parental.poll_child(CHILD);
        assert_eq!(st.cds.as_deref(), Some("unchanged"), "{st:?}");
        assert_eq!(l.parent.updates().len(), n);
    }

    #[test]
    fn unsigned_csync_is_refused() {
        let Some(l) = lab(Default::default()) else {
            return;
        };
        let z = TestZone::new(CHILD);
        l.parent.set_ds(CHILD, vec![z.ds(&z.ksk).rdata()]);
        let mut rrs = apex(&z, &[], &[&z.ksk], &[], &[], true);
        // Strip the CSYNC signature.
        rrs.retain(|r| !(r.rtype == T_RRSIG && r.rdata[0..2] == T_CSYNC.to_be_bytes()));
        l.a.set_rrs(rrs.clone());
        l.b.set_rrs(rrs);
        let st = l.parental.poll_child(CHILD);
        assert!(st.csync.as_deref().unwrap().starts_with("error"), "{st:?}");
        assert!(l.parent.updates().is_empty());
    }
}
