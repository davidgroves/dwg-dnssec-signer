//! Small independently assembled zones, including NSEC3 policies the signer
//! does not emit. Every changed NSEC3 is re-signed with the fixture key.

use anyhow::Result;
use dwg_dnssec_signer::crypto::{
    ds::{compute_ds, DigestType},
    keygen::generate_key,
    load_key_pair, Algorithm, DnssecKey,
};
use dwg_dnssec_signer::denial::nsec3::{base32hex_encode, nsec3_hash_owner};
use dwg_dnssec_signer::name::to_wire_name;
use dwg_dnssec_signer::rr::{types::*, TypeBitmap};
use dwg_dnssec_signer::sign::rrsig::{rrsig_to_presentation, sign_rrset};
use dwg_dnssec_signer::verify::{verify_with_policy, AlgorithmCoverage, VerifyPolicy};
use std::fs;
use tempfile::{tempdir, TempDir};

const ZONE: &str = "example.";
const START: u32 = 1_750_000_000;
const END: u32 = START + 3600;
const LOCAL: VerifyPolicy<'static> = VerifyPolicy {
    now: START,
    algorithm_coverage: AlgorithmCoverage::Any,
    trust_anchor: None,
    allow_nonstandard_denial_ttl: false,
    direct_io: false,
    expire_in: None,
};

type Hash = [u8; 20];
fn hash(name: &str) -> Hash {
    nsec3_hash_owner(name, &[], 0).unwrap()
}

struct Fixture {
    dir: TempDir,
    keys: Vec<DnssecKey>,
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = tempdir()?;
        let mut keys = Vec::new();
        for alg in [Algorithm::Ed25519, Algorithm::Ecdsap256sha256] {
            keys.push(load_key_pair(&generate_key(
                ZONE,
                alg,
                true,
                2048,
                dir.path(),
            )?)?);
        }
        Ok(Self { dir, keys })
    }

    fn sign(&self, text: &mut String, name: &str, ty: u16, ttl: u32, data: &[&[u8]]) -> Result<()> {
        for key in &self.keys {
            let sig = sign_rrset(name, ty, ttl, data, key, START, END)?;
            text.push_str(&rrsig_to_presentation(name, ttl, &sig)?);
            text.push('\n');
        }
        Ok(())
    }

    fn zone(&self, ttl: u32, include_ent: bool, opt_out: impl Fn(Hash) -> bool) -> Result<String> {
        let mut text = String::from(
            "example. 3600 IN SOA ns.example. admin.example. 1 60 60 7200 300\n\
             example. 3600 IN NS ns.example.\n\
             ns.example. 3600 IN A 192.0.2.1\n\
             child.branch.example. 3600 IN NS ns.other.\n\
             example. 0 IN NSEC3PARAM 1 0 0 -\n",
        );
        let ns = to_wire_name("ns.example.")?;
        let mut soa = ns.clone();
        soa.extend(to_wire_name("admin.example.")?);
        for val in [1u32, 60, 60, 7200, 300] {
            soa.extend(val.to_be_bytes());
        }
        self.sign(&mut text, ZONE, T_SOA, 3600, &[&soa])?;
        self.sign(&mut text, ZONE, T_NS, 3600, &[&ns])?;
        self.sign(&mut text, "ns.example.", T_A, 3600, &[&[192, 0, 2, 1]])?;
        self.sign(&mut text, ZONE, T_NSEC3PARAM, 0, &[&[1, 0, 0, 0, 0]])?;
        let mut keys = Vec::new();
        for k in &self.keys {
            keys.push(k.dnskey_rdata());
            text.push_str(&k.to_presentation());
            text.push('\n');
        }
        self.sign(
            &mut text,
            ZONE,
            T_DNSKEY,
            3600,
            &keys.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        )?;

        let mut members = vec![
            (
                hash(ZONE),
                vec![T_NS, T_SOA, T_RRSIG, T_DNSKEY, T_NSEC3PARAM],
            ),
            (hash("ns.example."), vec![T_A, T_RRSIG]),
            (hash("child.branch.example."), vec![T_NS]),
        ];
        if include_ent {
            members.push((hash("branch.example."), vec![]));
        }
        members.sort_unstable();
        for (i, (h, types)) in members.iter().enumerate() {
            let name = format!("{}.example.", base32hex_encode(h));
            let flags = u8::from(opt_out(*h));
            let next = members[(i + 1) % members.len()].0;
            let bm = TypeBitmap::from_types(types);
            let mut data = vec![1, flags, 0, 0, 0, 20];
            data.extend(next);
            data.extend(bm.as_bytes());
            text.push_str(&format!(
                "{name} {ttl} IN NSEC3 1 {flags} 0 - {} {}\n",
                base32hex_encode(&next),
                bm.to_presentation_list().join(" ")
            ));
            self.sign(&mut text, &name, T_NSEC3, ttl, &[&data])?;
        }
        Ok(text)
    }

    fn verify(&self, text: &str, policy: VerifyPolicy<'_>) -> Result<()> {
        let path = self.dir.path().join("signed");
        fs::write(&path, text)?;
        let tmp = tempdir()?;
        verify_with_policy(ZONE, &path, 64 << 20, tmp.path(), 2, policy)
    }
}

#[test]
fn validity_includes_both_endpoints() -> Result<()> {
    let f = Fixture::new()?;
    let text = f.zone(300, true, |_| false)?;
    for now in [START, END] {
        f.verify(&text, VerifyPolicy { now, ..LOCAL })?;
    }
    for now in [START - 1, END + 1] {
        assert!(f.verify(&text, VerifyPolicy { now, ..LOCAL }).is_err());
    }
    Ok(())
}

#[test]
fn publication_requires_every_algorithm_on_each_authoritative_rrset() -> Result<()> {
    let f = Fixture::new()?;
    let text = f.zone(300, true, |_| false)?;
    let publication = VerifyPolicy {
        algorithm_coverage: AlgorithmCoverage::AllPublished,
        ..LOCAL
    };
    f.verify(&text, publication)?;
    for ty in ["A", "NSEC3", "DNSKEY"] {
        let partial = text
            .lines()
            .filter(|l| !l.contains(&format!(" RRSIG {ty} 15 ")))
            .collect::<Vec<_>>()
            .join("\n");
        f.verify(&partial, LOCAL)?;
        assert!(f.verify(&partial, publication).is_err());
    }
    Ok(())
}

#[test]
fn approved_key_must_sign_the_dnskey_set() -> Result<()> {
    let f = Fixture::new()?;
    let text = f.zone(300, true, |_| false)?;
    let partial = text
        .lines()
        .filter(|l| !l.contains(" RRSIG DNSKEY 15 "))
        .collect::<Vec<_>>()
        .join("\n");
    f.verify(&partial, LOCAL)?;
    let key = &f.keys[0];
    let path = f.dir.path().join("approved");
    let policy = VerifyPolicy {
        trust_anchor: Some(&path),
        ..LOCAL
    };
    for approved in [
        fs::read_to_string(&key.key_file)?,
        compute_ds(key, DigestType::Sha256)?.to_presentation(),
        compute_ds(key, DigestType::Sha384)?.to_presentation(),
    ] {
        fs::write(&path, approved)?;
        f.verify(&text, policy)?;
        assert!(f.verify(&partial, policy).is_err());
    }
    let mut wrong_ds = compute_ds(key, DigestType::Sha256)?;
    wrong_ds.digest[0] ^= 1;
    fs::write(&path, wrong_ds.to_presentation())?;
    assert!(f.verify(&text, policy).is_err());
    let other = Fixture::new()?;
    fs::write(&path, other.keys[0].to_presentation())?;
    assert!(f.verify(&text, policy).is_err());
    Ok(())
}

#[test]
fn opt_out_is_per_interval_including_wraparound() -> Result<()> {
    let f = Fixture::new()?;
    let mut chain = [
        hash(ZONE),
        hash("branch.example."),
        hash("child.branch.example."),
        hash("ns.example."),
    ];
    chain.sort_unstable();
    // Add an unsigned delegation in the first interval and before the
    // first hash. The other insecure delegation stays included in both.
    for (lo, hi, pred) in [
        ([0; 20], chain[0], chain[3]),
        (chain[0], chain[1], chain[0]),
    ] {
        let owner = (0..10000)
            .map(|i| format!("omit{i}.example."))
            .find(|n| lo < hash(n) && hash(n) < hi)
            .unwrap();
        let extra = format!("{owner} 3600 IN NS ns.other.\n");
        let good = f.zone(300, true, |h| h == pred)? + &extra;
        f.verify(&good, LOCAL)?;
        let bad = f.zone(300, true, |h| h != pred)? + &extra;
        assert!(f.verify(&bad, LOCAL).is_err());
    }
    // All intervals permit opt-out, but an included child requires its ENT.
    assert!(f.verify(&f.zone(300, false, |_| true)?, LOCAL).is_err());
    Ok(())
}

#[test]
fn omitted_ent_needs_its_own_covering_opt_out_interval() -> Result<()> {
    let f = Fixture::new()?;
    let mut chain = [
        hash(ZONE),
        hash("branch.example."),
        hash("child.branch.example."),
        hash("ns.example."),
    ];
    chain.sort_unstable();
    let covering = |name: &str| {
        let h = hash(name);
        chain
            .iter()
            .rev()
            .copied()
            .find(|&r| r < h)
            .unwrap_or(chain[3])
    };
    let ent = "omitted.example.";
    let ancestor_interval = covering(ent);
    let child = (0..10000)
        .map(|i| format!("ns{i}.{ent}"))
        .find(|n| covering(n) != ancestor_interval)
        .unwrap();
    let delegation_interval = covering(&child);
    let extra = format!("{child} 3600 IN NS ns.other.\n");
    let good = f.zone(300, true, |h| {
        h == ancestor_interval || h == delegation_interval
    })? + &extra;
    f.verify(&good, LOCAL)?;
    let bad = f.zone(300, true, |h| h == delegation_interval)? + &extra;
    assert!(f.verify(&bad, LOCAL).is_err());
    Ok(())
}

#[test]
fn many_omitted_delegations_under_one_ent_survive_spilling() -> Result<()> {
    use std::fmt::Write;
    let f = Fixture::new()?;
    let mut text = f.zone(300, true, |_| true)?;
    for i in 0..12_000 {
        writeln!(text, "child{i}.deep.omitted.example. 3600 IN NS ns.other.")?;
    }
    let path = f.dir.path().join("large");
    fs::write(&path, text)?;
    let tmp = tempdir()?;
    verify_with_policy(ZONE, &path, 8 << 20, tmp.path(), 2, LOCAL)
}

#[test]
fn ttl_deviations_need_explicit_permission_in_both_directions() -> Result<()> {
    let f = Fixture::new()?;
    let allow = VerifyPolicy {
        allow_nonstandard_denial_ttl: true,
        ..LOCAL
    };
    for ttl in [299, 301] {
        let text = f.zone(ttl, true, |_| false)?;
        assert!(f.verify(&text, LOCAL).is_err());
        f.verify(&text, allow)?;
        let bad = text.replacen(
            &format!(" {ttl} IN RRSIG NSEC3 "),
            " 100 IN RRSIG NSEC3 ",
            1,
        );
        assert!(f.verify(&bad, allow).is_err());
    }
    Ok(())
}

#[test]
fn reject_unexpanded_text_instead_of_ignoring_it() -> Result<()> {
    let f = Fixture::new()?;
    let text = f.zone(300, true, |_| false)?;
    f.verify(&text, LOCAL)?;
    for extra in [
        "$TTL 300",
        "$INCLUDE missing",
        "$ORIGIN example.",
        " IN A 192.0.2.1",
        "ns 3600 IN A 192.0.2.1",
    ] {
        assert!(f.verify(&format!("{text}{extra}\n"), LOCAL).is_err());
    }
    Ok(())
}
