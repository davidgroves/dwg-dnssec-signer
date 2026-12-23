//! Parental acceptance policy for CDS / CDNSKEY (RFC 7344, RFC 8078).
//!
//! [`derive_signal`] turns the child's CDS and CDNSKEY RRsets into one
//! requested DS set (or a delete request) and enforces digest / algorithm
//! policy. [`evaluate_cds`] validates that request against a [`ChildView`]
//! and the DS set the parent holds today. Both are pure so they can be tested
//! without sockets; timing (stability, hold-down, bootstrap delay) lives in
//! the caller.

use super::child::{normalize, ChildView, ServerView};
use super::ds::DsSpec;
use super::validate::{ds_digest, ds_matches_key, validate_dnskeys, ValidatedKeys, ZoneKey};
use crate::crypto::algorithm::Algorithm;
use crate::rr::types::{T_CDNSKEY, T_CDS, T_DNSKEY};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::time::Duration;

/// What the parent will accept from a child signal.
#[derive(Clone, Debug)]
pub struct AcceptancePolicy {
    /// DS digest types the parent publishes (default SHA-256 and SHA-384).
    pub digest_types: Vec<u8>,
    /// DNSKEY algorithms the parent accepts; empty = every algorithm this
    /// build can validate.
    pub algorithms: Vec<u8>,
    /// Digest type used when DS is computed from CDNSKEY only.
    pub cdnskey_digest: u8,
    /// Identical consecutive polls required before acting.
    pub stable_polls: u32,
    /// Honour the RFC 8078 delete signal.
    pub allow_delete: bool,
    /// How long a delete signal must persist before DS is removed.
    pub delete_hold_down: Duration,
    pub bootstrap: BootstrapPolicy,
}

/// How an insecure child (no parent DS) may become secure.
#[derive(Clone, Debug, Default)]
pub struct BootstrapPolicy {
    /// RFC 9615 authenticated bootstrap via these validating resolvers.
    pub resolvers: Vec<String>,
    /// RFC 8078 §3.3 accept-after-delay: act once the same self-consistent
    /// signal has been seen for this long.
    pub accept_after: Option<Duration>,
}

impl BootstrapPolicy {
    pub fn enabled(&self) -> bool {
        !self.resolvers.is_empty() || self.accept_after.is_some()
    }
}

impl Default for AcceptancePolicy {
    fn default() -> Self {
        Self {
            digest_types: vec![2, 4],
            algorithms: Vec::new(),
            cdnskey_digest: 2,
            stable_polls: 2,
            allow_delete: false,
            delete_hold_down: Duration::from_secs(3600),
            bootstrap: BootstrapPolicy::default(),
        }
    }
}

impl AcceptancePolicy {
    pub fn algorithm_allowed(&self, alg: u8) -> bool {
        if self.algorithms.is_empty() {
            Algorithm::from_number(alg).is_ok()
        } else {
            self.algorithms.contains(&alg)
        }
    }
}

/// What the child asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signal {
    /// No CDS and no CDNSKEY.
    None,
    /// RFC 8078 delete signal.
    Delete,
    /// Desired parent DS set (sorted, de-duplicated).
    Set(Vec<DsSpec>),
}

/// RFC 8078 §4: `CDNSKEY 0 3 0 AA==`.
pub fn is_cdnskey_delete(rd: &[u8]) -> bool {
    rd.len() >= 4
        && rd[0..2] == [0, 0]
        && rd[2] == 3
        && rd[3] == 0
        && rd[4..].iter().all(|b| *b == 0)
}

fn sorted(mut v: Vec<DsSpec>) -> Vec<DsSpec> {
    v.sort_by_key(DsSpec::rdata);
    v.dedup();
    v
}

/// Combine CDS and CDNSKEY into one signal under `policy`.
pub fn derive_signal(
    child: &str,
    cds: &[Vec<u8>],
    cdnskey: &[Vec<u8>],
    policy: &AcceptancePolicy,
) -> Result<Signal> {
    let child = normalize(child);
    let cds: Vec<DsSpec> = cds
        .iter()
        .map(|rd| DsSpec::from_rdata(rd))
        .collect::<Result<_>>()
        .context("parse CDS")?;
    let cds_delete = cds.iter().any(DsSpec::is_delete_sentinel);
    let cdnskey_delete = cdnskey.iter().any(|rd| is_cdnskey_delete(rd));
    if cds_delete && cds.len() > 1 {
        bail!("CDS delete signal mixed with other CDS records");
    }
    if cdnskey_delete && cdnskey.len() > 1 {
        bail!("CDNSKEY delete signal mixed with other CDNSKEY records");
    }
    if (cds_delete && !cdnskey.is_empty() && !cdnskey_delete)
        || (cdnskey_delete && !cds.is_empty() && !cds_delete)
    {
        bail!("CDS and CDNSKEY disagree about deleting the delegation");
    }
    if cds_delete || cdnskey_delete {
        return Ok(Signal::Delete);
    }
    if cds.is_empty() && cdnskey.is_empty() {
        return Ok(Signal::None);
    }

    let keys: Vec<ZoneKey> = cdnskey
        .iter()
        .map(|rd| ZoneKey::from_rdata(rd).context("parse CDNSKEY"))
        .collect::<Result<_>>()?;
    for k in &keys {
        if !policy.algorithm_allowed(k.algorithm) {
            bail!(
                "CDNSKEY tag {} uses algorithm {} which the parent does not accept",
                k.key_tag,
                k.algorithm
            );
        }
    }
    for d in &cds {
        if !policy.algorithm_allowed(d.algorithm) {
            bail!(
                "CDS tag {} uses algorithm {} which the parent does not accept",
                d.key_tag,
                d.algorithm
            );
        }
    }

    if !cds.is_empty() && !keys.is_empty() {
        // RFC 7344 §4: both RRsets must describe the same keys.
        let cds_keys: BTreeSet<(u16, u8)> = cds.iter().map(|d| (d.key_tag, d.algorithm)).collect();
        let cdnskey_keys: BTreeSet<(u16, u8)> =
            keys.iter().map(|k| (k.key_tag, k.algorithm)).collect();
        if cds_keys != cdnskey_keys {
            bail!("CDS and CDNSKEY name different keys");
        }
        for d in &cds {
            if !matches!(d.digest_type, 1 | 2 | 4) {
                continue;
            }
            if !keys.iter().any(|k| ds_matches_key(d, &child, k)) {
                bail!(
                    "CDS tag {} digest type {} does not match its CDNSKEY",
                    d.key_tag,
                    d.digest_type
                );
            }
        }
    }

    let desired = if cds.is_empty() {
        keys.iter()
            .map(|k| {
                let Some(digest) = ds_digest(&child, &k.rdata, policy.cdnskey_digest) else {
                    bail!("unsupported CDNSKEY digest type {}", policy.cdnskey_digest);
                };
                Ok(DsSpec {
                    key_tag: k.key_tag,
                    algorithm: k.algorithm,
                    digest_type: policy.cdnskey_digest,
                    digest,
                })
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        let mut out = Vec::new();
        let tags: BTreeSet<(u16, u8)> = cds.iter().map(|d| (d.key_tag, d.algorithm)).collect();
        for (tag, alg) in tags {
            let allowed: Vec<DsSpec> = cds
                .iter()
                .filter(|d| d.key_tag == tag && d.algorithm == alg)
                .filter(|d| policy.digest_types.contains(&d.digest_type))
                .cloned()
                .collect();
            if allowed.is_empty() {
                bail!("CDS for key tag {tag} uses only digest types the parent does not accept");
            }
            out.extend(allowed);
        }
        out
    };
    Ok(Signal::Set(sorted(desired)))
}

/// Outcome of evaluating one consistent child view against the parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CdsDecision {
    /// Child publishes no CDS / CDNSKEY.
    NoSignal,
    /// Parent already matches the signal.
    InSync,
    /// Replace the parent DS set with `desired` (validated, continuity held).
    Apply { desired: Vec<DsSpec> },
    /// Validated delete signal while the parent still has DS.
    Delete,
    /// Child is insecure; `desired` is self-consistent (each server's DNSKEY
    /// RRset is signed by a key the signal names) but needs a bootstrap check.
    Bootstrap { desired: Vec<DsSpec> },
    /// Refuse to act.
    Reject(String),
}

fn rrset_or_empty(v: &ServerView, owner: &str, rtype: u16) -> super::validate::Rrset {
    v.rrset(owner, rtype)
        .cloned()
        .unwrap_or_else(|| super::validate::Rrset::new(owner, rtype))
}

fn check_signal_sigs(v: &ServerView, child: &str, keys: &ValidatedKeys, now: u32) -> Result<()> {
    for t in [T_CDS, T_CDNSKEY] {
        if let Some(r) = v.rrset(child, t) {
            keys.verify_by_trusted(r, child, now).with_context(|| {
                format!("{}: {} not signed by a trusted key", v.server, type_name(t))
            })?;
        }
    }
    Ok(())
}

fn type_name(t: u16) -> &'static str {
    match t {
        T_CDS => "CDS",
        T_CDNSKEY => "CDNSKEY",
        _ => "RRset",
    }
}

/// RFC 7344 §4.1 continuity: the new DS set must still authenticate the
/// DNSKEY RRset each server publishes.
fn continuity(v: &ServerView, child: &str, desired: &[DsSpec], keys: &ValidatedKeys) -> Result<()> {
    let ok = keys.dnskey_signers.iter().any(|&i| {
        desired
            .iter()
            .any(|d| ds_matches_key(d, child, &keys.keys[i]))
    });
    if !ok {
        bail!(
            "{}: no DNSKEY that signs the DNSKEY RRset matches the requested DS set",
            v.server
        );
    }
    Ok(())
}

/// Validate the child signal and decide what to do (RFC 7344 §4.1 / §6.1).
pub fn evaluate_cds(
    view: &ChildView,
    parent_ds: &[DsSpec],
    policy: &AcceptancePolicy,
    now: u32,
) -> CdsDecision {
    match evaluate_inner(view, parent_ds, policy, now) {
        Ok(d) => d,
        Err(e) => CdsDecision::Reject(format!("{e:#}")),
    }
}

fn evaluate_inner(
    view: &ChildView,
    parent_ds: &[DsSpec],
    policy: &AcceptancePolicy,
    now: u32,
) -> Result<CdsDecision> {
    let child = normalize(&view.child);
    let base = view.consistent()?;
    let signal = derive_signal(
        &child,
        &base.rdatas(&child, T_CDS),
        &base.rdatas(&child, T_CDNSKEY),
        policy,
    )?;
    let parent = sorted(parent_ds.to_vec());
    match signal {
        Signal::None => Ok(CdsDecision::NoSignal),
        Signal::Delete if parent.is_empty() => Ok(CdsDecision::InSync),
        Signal::Delete => {
            for v in &view.servers {
                let keys =
                    validate_dnskeys(&child, &rrset_or_empty(v, &child, T_DNSKEY), &parent, now)
                        .with_context(|| format!("{}: DNSKEY", v.server))?;
                check_signal_sigs(v, &child, &keys, now)?;
            }
            Ok(CdsDecision::Delete)
        }
        Signal::Set(desired) if parent.is_empty() => {
            for v in &view.servers {
                let keys =
                    validate_dnskeys(&child, &rrset_or_empty(v, &child, T_DNSKEY), &desired, now)
                        .with_context(|| {
                        format!("{}: DNSKEY not signed by a key the signal names", v.server)
                    })?;
                check_signal_sigs(v, &child, &keys, now)?;
            }
            Ok(CdsDecision::Bootstrap { desired })
        }
        Signal::Set(desired) => {
            for v in &view.servers {
                let keys =
                    validate_dnskeys(&child, &rrset_or_empty(v, &child, T_DNSKEY), &parent, now)
                        .with_context(|| format!("{}: DNSKEY", v.server))?;
                check_signal_sigs(v, &child, &keys, now)?;
                continuity(v, &child, &desired, &keys)?;
            }
            if desired == parent {
                Ok(CdsDecision::InSync)
            } else {
                Ok(CdsDecision::Apply { desired })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::validate::testkit::TestZone;
    use super::super::validate::Rrset;
    use super::*;
    use crate::crypto::keyfile::DnssecKey;

    fn server(
        z: &TestZone,
        name: &str,
        dnskey: &Rrset,
        cds: &[DsSpec],
        cds_key: &DnssecKey,
    ) -> ServerView {
        let mut v = ServerView::new(name);
        v.rrsets.insert((z.zone.clone(), T_DNSKEY), dnskey.clone());
        if !cds.is_empty() {
            let mut r = Rrset::new(&z.zone, T_CDS);
            for d in cds {
                r.push(3600, d.rdata());
            }
            z.sign(&mut r, cds_key);
            v.rrsets.insert((z.zone.clone(), T_CDS), r);
        }
        v
    }

    fn view(z: &TestZone, servers: Vec<ServerView>) -> ChildView {
        ChildView {
            child: z.zone.clone(),
            servers,
            ..Default::default()
        }
    }

    fn dnskey_with(z: &TestZone, extra: &DnssecKey, signers: &[&DnssecKey]) -> Rrset {
        let mut r = Rrset::new(&z.zone, T_DNSKEY);
        r.push(3600, z.ksk.dnskey_rdata());
        r.push(3600, z.zsk.dnskey_rdata());
        r.push(3600, extra.dnskey_rdata());
        for k in signers {
            z.sign(&mut r, k);
        }
        r
    }

    #[test]
    fn steady_roll_applies_with_continuity() {
        let z = TestZone::new("child.test.");
        let new = z.new_ksk();
        let dnskey = dnskey_with(&z, &new, &[&z.ksk, &new]);
        let cds = vec![z.ds(&new)];
        let v = view(&z, vec![server(&z, "a", &dnskey, &cds, &z.ksk)]);
        let d = evaluate_cds(
            &v,
            &[z.ds(&z.ksk)],
            &AcceptancePolicy::default(),
            super::super::validate::now_u32(),
        );
        assert_eq!(
            d,
            CdsDecision::Apply {
                desired: cds.clone()
            }
        );
        let d = evaluate_cds(
            &v,
            &cds,
            &AcceptancePolicy::default(),
            super::super::validate::now_u32(),
        );
        // Now parent has only the new DS; the CDS is signed by the old KSK
        // which is no longer trusted.
        assert!(matches!(d, CdsDecision::Reject(_)), "{d:?}");
    }

    #[test]
    fn continuity_failure_rejected() {
        let z = TestZone::new("child.test.");
        let new = z.new_ksk();
        // New key published but does not sign DNSKEY: switching DS to it breaks the chain.
        let dnskey = dnskey_with(&z, &new, &[&z.ksk]);
        let v = view(&z, vec![server(&z, "a", &dnskey, &[z.ds(&new)], &z.ksk)]);
        let d = evaluate_cds(
            &v,
            &[z.ds(&z.ksk)],
            &AcceptancePolicy::default(),
            super::super::validate::now_u32(),
        );
        match d {
            CdsDecision::Reject(e) => assert!(e.contains("matches the requested DS"), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cds_signed_by_zsk_rejected() {
        let z = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let v = view(&z, vec![server(&z, "a", &dnskey, &[z.ds(&z.ksk)], &z.zsk)]);
        let d = evaluate_cds(
            &v,
            &[z.ds(&z.ksk)],
            &AcceptancePolicy::default(),
            super::super::validate::now_u32(),
        );
        assert!(matches!(d, CdsDecision::Reject(_)), "{d:?}");
    }

    #[test]
    fn in_sync_and_no_signal() {
        let z = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let now = super::super::validate::now_u32();
        let v = view(&z, vec![server(&z, "a", &dnskey, &[z.ds(&z.ksk)], &z.ksk)]);
        assert_eq!(
            evaluate_cds(&v, &[z.ds(&z.ksk)], &AcceptancePolicy::default(), now),
            CdsDecision::InSync
        );
        let v = view(&z, vec![server(&z, "a", &dnskey, &[], &z.ksk)]);
        assert_eq!(
            evaluate_cds(&v, &[z.ds(&z.ksk)], &AcceptancePolicy::default(), now),
            CdsDecision::NoSignal
        );
    }

    #[test]
    fn insecure_child_needs_bootstrap() {
        let z = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let now = super::super::validate::now_u32();
        let v = view(&z, vec![server(&z, "a", &dnskey, &[z.ds(&z.ksk)], &z.ksk)]);
        assert_eq!(
            evaluate_cds(&v, &[], &AcceptancePolicy::default(), now),
            CdsDecision::Bootstrap {
                desired: vec![z.ds(&z.ksk)]
            }
        );
        // Signal naming a key that does not sign DNSKEY is not self-consistent.
        let v = view(&z, vec![server(&z, "a", &dnskey, &[z.ds(&z.zsk)], &z.ksk)]);
        assert!(matches!(
            evaluate_cds(&v, &[], &AcceptancePolicy::default(), now),
            CdsDecision::Reject(_)
        ));
    }

    #[test]
    fn forged_cds_on_one_server_rejected() {
        let z = TestZone::new("child.test.");
        let attacker = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let now = super::super::validate::now_u32();
        let good = server(&z, "a", &dnskey, &[z.ds(&z.ksk)], &z.ksk);
        let forged = server(
            &attacker,
            "b",
            &attacker.dnskey_rrset(),
            &[attacker.ds(&attacker.ksk)],
            &attacker.ksk,
        );
        let v = view(&z, vec![good, forged]);
        assert!(matches!(
            evaluate_cds(&v, &[z.ds(&z.ksk)], &AcceptancePolicy::default(), now),
            CdsDecision::Reject(_)
        ));
    }

    #[test]
    fn delete_signal_validated() {
        let z = TestZone::new("child.test.");
        let dnskey = z.dnskey_rrset();
        let now = super::super::validate::now_u32();
        let sentinel = DsSpec::from_rdata(&[0, 0, 0, 0, 0]).unwrap();
        let v = view(
            &z,
            vec![server(
                &z,
                "a",
                &dnskey,
                std::slice::from_ref(&sentinel),
                &z.ksk,
            )],
        );
        assert_eq!(
            evaluate_cds(&v, &[z.ds(&z.ksk)], &AcceptancePolicy::default(), now),
            CdsDecision::Delete
        );
        assert_eq!(
            evaluate_cds(&v, &[], &AcceptancePolicy::default(), now),
            CdsDecision::InSync
        );
    }

    #[test]
    fn signal_rules() {
        let z = TestZone::new("child.test.");
        let p = AcceptancePolicy::default();
        let k = TestZone::zone_key(&z.ksk);
        let ds2 = z.ds(&z.ksk);
        let mut ds1 = ds2.clone();
        ds1.digest_type = 1;
        ds1.digest = ds_digest(&z.zone, &k.rdata, 1).unwrap();
        // SHA-1 alongside SHA-256: SHA-1 dropped.
        assert_eq!(
            derive_signal(&z.zone, &[ds1.rdata(), ds2.rdata()], &[], &p).unwrap(),
            Signal::Set(vec![ds2.clone()])
        );
        // SHA-1 only: refused.
        assert!(derive_signal(&z.zone, &[ds1.rdata()], &[], &p).is_err());
        // CDNSKEY only: DS computed with SHA-256.
        assert_eq!(
            derive_signal(&z.zone, &[], std::slice::from_ref(&k.rdata), &p).unwrap(),
            Signal::Set(vec![ds2.clone()])
        );
        // CDS / CDNSKEY mismatch.
        let other = TestZone::zone_key(&z.zsk);
        assert!(derive_signal(
            &z.zone,
            &[ds2.rdata()],
            std::slice::from_ref(&other.rdata),
            &p
        )
        .is_err());
        // Delete sentinel mixed with a real CDS.
        assert!(derive_signal(&z.zone, &[vec![0, 0, 0, 0], ds2.rdata()], &[], &p).is_err());
        // CDNSKEY delete agrees with CDS delete.
        assert_eq!(
            derive_signal(&z.zone, &[vec![0, 0, 0, 0, 0]], &[vec![0, 0, 3, 0, 0]], &p).unwrap(),
            Signal::Delete
        );
        assert!(derive_signal(&z.zone, &[ds2.rdata()], &[vec![0, 0, 3, 0, 0]], &p).is_err());
        // Unaccepted algorithm.
        let p13 = AcceptancePolicy {
            algorithms: vec![15],
            ..Default::default()
        };
        assert!(derive_signal(&z.zone, &[ds2.rdata()], &[], &p13).is_err());
    }
}
