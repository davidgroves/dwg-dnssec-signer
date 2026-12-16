//! Selective multi-algorithm RRSIG coverage ([draft-ietf-dnsop-multi-alg-rules][draft]).
//!
//! # What this is
//!
//! RFC 4035 requires an RRSIG for **every** algorithm in the apex DNSKEY
//! RRset (and, for the apex DNSKEY RRset itself, every algorithm in the
//! parent DS / trust anchors). That forces dual-signing whenever more than
//! one algorithm is advertised — including multi-signer setups where each
//! provider uses a different algorithm, and algorithm / trust-anchor
//! pre-publication before the new algorithm signs data.
//!
//! The draft relaxes the **signer** duty when the DS/TA set contains at
//! least one **UNIVERSAL** algorithm and no **FORMERLY-UNIVERSAL** one:
//! sign with ≥1 UNIVERSAL algorithm; RRSIGs for other advertised algorithms
//! are optional. Validators already accept any one valid path (RFC 6840);
//! this policy is permission to omit signatures, not a new crypto scheme.
//!
//! # What this is not
//!
//! Publishing a NEVER-UNIVERSAL DNSKEY (for example algorithm 18/19) on a
//! **single** signer and never emitting matching RRSIGs does **not** make
//! the zone “PQC-ready.” Resolvers need a DS/TA path and RRSIGs. Orphan
//! DNSKEYs are ballast unless a peer signs with them (multi-signer Model 2)
//! or you are mid-rollover toward using them.
//!
//! Useful operator cases:
//!
//! - Multi-signer / provider transfer with disjoint algorithms (shared
//!   DNSKEY union; each side emits RRSIGs for its own algorithm only)
//! - Pre-publish a new algorithm’s DNSKEY (or DS/TA) before dual-signing
//! - Opt out of signing with NEVER-UNIVERSAL keys that are present for a
//!   peer or upcoming roll (`--rrsig-algorithms` / default UNIVERSAL-only)
//!
//! Default signing remains RFC 4035 complete coverage (`SignCoverage::All`).
//!
//! [draft]: https://datatracker.ietf.org/doc/html/draft-ietf-dnsop-multi-alg-rules-00

use anyhow::{bail, ensure, Result};
use std::collections::BTreeSet;

/// IANA-facing validation-support class from the multi-alg-rules draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationSupport {
    /// Must be widely supported for validation (initially algorithms 8 and 13).
    Universal,
    /// Was UNIVERSAL; declining support. Presence forces full multi-alg signing.
    FormerlyUniversal,
    /// Everything else (EdDSA, PQC drafts, …).
    NeverUniversal,
}

/// Draft §6 initial registry: only 8 and 13 are UNIVERSAL; none are FORMERLY-UNIVERSAL.
pub fn validation_support(algorithm: u8) -> ValidationSupport {
    match algorithm {
        8 | 13 => ValidationSupport::Universal,
        _ => ValidationSupport::NeverUniversal,
    }
}

pub fn is_universal(algorithm: u8) -> bool {
    validation_support(algorithm) == ValidationSupport::Universal
}

pub fn is_formerly_universal(algorithm: u8) -> bool {
    validation_support(algorithm) == ValidationSupport::FormerlyUniversal
}

/// How many algorithms must receive RRSIGs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignCoverage {
    /// RFC 4035 / RFC 6840: every published DNSKEY algorithm must sign.
    #[default]
    All,
    /// draft-ietf-dnsop-multi-alg-rules: when DS/TA allows, ≥1 UNIVERSAL only.
    MultiAlgRules,
}

/// Options for [`crate::sign::rrsig::SigningPlan`] algorithm selection.
#[derive(Debug, Clone, Default)]
pub struct SignAlgOpts {
    pub coverage: SignCoverage,
    /// Explicit RRSIG algorithm set. `None` = derive from `coverage`.
    pub rrsig_algorithms: Option<BTreeSet<u8>>,
    /// Algorithms treated as present in the DS RRset / trust-anchor set.
    /// `None` = use the zone’s published DNSKEY algorithms (local consistency).
    pub ds_algorithms: Option<BTreeSet<u8>>,
}

impl SignAlgOpts {
    pub fn all() -> Self {
        Self::default()
    }

    pub fn multi_alg_rules() -> Self {
        Self {
            coverage: SignCoverage::MultiAlgRules,
            ..Self::default()
        }
    }
}

/// Whether draft signer requirement 2 applies (selective RRSIGs allowed).
pub fn selective_signing_allowed(ds_algorithms: &BTreeSet<u8>) -> bool {
    let has_universal = ds_algorithms.iter().any(|&a| is_universal(a));
    let has_formerly = ds_algorithms.iter().any(|&a| is_formerly_universal(a));
    has_universal && !has_formerly
}

/// Algorithms involved in verify coverage for a policy.
///
/// `apex_algorithms` is the set of algorithms in the apex DNSKEY RRset (the
/// local stand-in for “advertised” when no separate DS file is supplied).
///
/// Under selective multi-alg-rules this is the set of UNIVERSAL apex algorithms
/// of which **at least one** must cover each RRset (not every member). Under
/// [`SignCoverage::All`] (or non-selective multi-alg-rules) every returned
/// algorithm must cover each RRset.
pub fn verify_required_algorithms(
    apex_algorithms: &BTreeSet<u8>,
    coverage: SignCoverage,
) -> BTreeSet<u8> {
    match coverage {
        SignCoverage::All => apex_algorithms.clone(),
        SignCoverage::MultiAlgRules => {
            if selective_signing_allowed(apex_algorithms) {
                apex_algorithms
                    .iter()
                    .copied()
                    .filter(|&a| is_universal(a))
                    .collect()
            } else {
                apex_algorithms.clone()
            }
        }
    }
}

/// True when verify should accept any one algorithm from
/// [`verify_required_algorithms`] rather than requiring all of them.
pub fn verify_any_of_required(apex_algorithms: &BTreeSet<u8>, coverage: SignCoverage) -> bool {
    coverage == SignCoverage::MultiAlgRules && selective_signing_allowed(apex_algorithms)
}

/// Resolve which published algorithms must produce RRSIGs.
///
/// `published` = algorithms with at least one published local DNSKEY.
/// `active` = subset of `published` that has an active signer at `--now`.
pub fn resolve_sign_algorithms(
    published: &BTreeSet<u8>,
    active: &BTreeSet<u8>,
    opts: &SignAlgOpts,
) -> Result<BTreeSet<u8>> {
    ensure!(!published.is_empty(), "no published DNSKEY algorithms");
    let ds = opts.ds_algorithms.as_ref().unwrap_or(published);
    ensure!(!ds.is_empty(), "DS/trust-anchor algorithm set is empty");

    match opts.coverage {
        SignCoverage::All => resolve_all(published, active, opts.rrsig_algorithms.as_ref()),
        SignCoverage::MultiAlgRules => {
            resolve_multi_alg_rules(published, active, ds, opts.rrsig_algorithms.as_ref())
        }
    }
}

fn resolve_all(
    published: &BTreeSet<u8>,
    active: &BTreeSet<u8>,
    explicit: Option<&BTreeSet<u8>>,
) -> Result<BTreeSet<u8>> {
    if let Some(want) = explicit {
        ensure!(
            want == published,
            "--rrsig-algorithms under --multi-alg-policy=all must list every published \
             algorithm {published:?} (got {want:?}); use --multi-alg-policy=multi-alg-rules \
             to omit algorithms"
        );
    }
    for &alg in published {
        ensure!(
            active.contains(&alg),
            "no active signer for published algorithm {alg} (RFC 4035 complete coverage)"
        );
    }
    Ok(published.clone())
}

fn resolve_multi_alg_rules(
    published: &BTreeSet<u8>,
    active: &BTreeSet<u8>,
    ds: &BTreeSet<u8>,
    explicit: Option<&BTreeSet<u8>>,
) -> Result<BTreeSet<u8>> {
    let selective = selective_signing_allowed(ds);

    let sign = if let Some(want) = explicit {
        for &alg in want {
            ensure!(
                published.contains(&alg),
                "--rrsig-algorithms includes {alg}, which has no published local DNSKEY"
            );
            ensure!(
                active.contains(&alg),
                "--rrsig-algorithms includes {alg}, which has no active signer at --now"
            );
        }
        ensure!(!want.is_empty(), "--rrsig-algorithms must not be empty");
        want.clone()
    } else if selective {
        // Default: RRSIG only for UNIVERSAL published algorithms that are
        // active. NEVER-UNIVERSAL keys may stay published (peer / pre-publish)
        // without forcing dual-signing.
        let sign: BTreeSet<u8> = published
            .iter()
            .copied()
            .filter(|&a| is_universal(a) && active.contains(&a))
            .collect();
        ensure!(
            !sign.is_empty(),
            "multi-alg-rules selective mode needs at least one active UNIVERSAL \
             signer (algorithms 8 or 13) among published DNSKEYs; published={published:?} \
             active={active:?}"
        );
        sign
    } else {
        // Draft requirement 1: sign with all algorithms listed in DS/TA that
        // we publish locally.
        let required: BTreeSet<u8> = ds.intersection(published).copied().collect();
        let sign = if required.is_empty() {
            published.clone()
        } else {
            required
        };
        for &alg in &sign {
            ensure!(
                active.contains(&alg),
                "no active signer for algorithm {alg} (multi-alg-rules requires full \
                 coverage when no UNIVERSAL DS/TA algorithm is present, or a \
                 FORMERLY-UNIVERSAL algorithm is present)"
            );
        }
        sign
    };

    if selective {
        ensure!(
            sign.iter().any(|&a| is_universal(a) && ds.contains(&a)),
            "multi-alg-rules requires RRSIGs from at least one UNIVERSAL algorithm \
             present in the DS/trust-anchor set {ds:?}; signing set is {sign:?}"
        );
    } else if let Some(want) = explicit {
        let required: BTreeSet<u8> = ds.intersection(published).copied().collect();
        ensure!(
            required.is_subset(want),
            "multi-alg-rules full-coverage mode requires RRSIGs for all DS/TA \
             algorithms published locally {required:?}; --rrsig-algorithms is {want:?}"
        );
    }

    Ok(sign)
}

/// Parse a comma/space-separated algorithm list (`13,18` or `ecdsap256sha256 mldsa44`).
pub fn parse_algorithm_list(s: &str) -> Result<BTreeSet<u8>> {
    let mut out = BTreeSet::new();
    for part in s.split(|c: char| c == ',' || c.is_whitespace()) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let alg = crate::crypto::Algorithm::parse_cli(part)?;
        out.insert(alg.number());
    }
    ensure!(!out.is_empty(), "algorithm list is empty");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(algs: &[u8]) -> BTreeSet<u8> {
        algs.iter().copied().collect()
    }

    #[test]
    fn registry_initial_universal() {
        assert!(is_universal(8));
        assert!(is_universal(13));
        assert!(!is_universal(14));
        assert!(!is_universal(15));
        assert!(!is_universal(18));
        assert!(!is_universal(19));
        assert!(!is_formerly_universal(8));
    }

    #[test]
    fn all_requires_every_published_active() {
        let published = set(&[13, 18]);
        let active = set(&[13]);
        let err = resolve_sign_algorithms(&published, &active, &SignAlgOpts::all()).unwrap_err();
        assert!(err.to_string().contains("18"), "{err}");
    }

    #[test]
    fn multi_alg_default_skips_never_universal() {
        let published = set(&[13, 18]);
        let active = set(&[13, 18]);
        let sign =
            resolve_sign_algorithms(&published, &active, &SignAlgOpts::multi_alg_rules()).unwrap();
        assert_eq!(sign, set(&[13]));
    }

    #[test]
    fn multi_alg_allows_inactive_never_universal_prepublish() {
        let published = set(&[13, 18]);
        let active = set(&[13]);
        let sign =
            resolve_sign_algorithms(&published, &active, &SignAlgOpts::multi_alg_rules()).unwrap();
        assert_eq!(sign, set(&[13]));
    }

    #[test]
    fn multi_alg_explicit_can_include_pqc() {
        let published = set(&[13, 18]);
        let active = set(&[13, 18]);
        let opts = SignAlgOpts {
            coverage: SignCoverage::MultiAlgRules,
            rrsig_algorithms: Some(set(&[13, 18])),
            ds_algorithms: None,
        };
        let sign = resolve_sign_algorithms(&published, &active, &opts).unwrap();
        assert_eq!(sign, set(&[13, 18]));
    }

    #[test]
    fn multi_alg_rejects_explicit_without_universal() {
        let published = set(&[13, 18]);
        let active = set(&[13, 18]);
        let opts = SignAlgOpts {
            coverage: SignCoverage::MultiAlgRules,
            rrsig_algorithms: Some(set(&[18])),
            ds_algorithms: None,
        };
        assert!(resolve_sign_algorithms(&published, &active, &opts).is_err());
    }

    #[test]
    fn verify_required_selective() {
        let apex = set(&[13, 18]);
        assert_eq!(
            verify_required_algorithms(&apex, SignCoverage::MultiAlgRules),
            set(&[13])
        );
        assert!(verify_any_of_required(&apex, SignCoverage::MultiAlgRules));
        let dual_universal = set(&[8, 13]);
        assert_eq!(
            verify_required_algorithms(&dual_universal, SignCoverage::MultiAlgRules),
            set(&[8, 13])
        );
        assert!(verify_any_of_required(
            &dual_universal,
            SignCoverage::MultiAlgRules
        ));
        assert_eq!(
            verify_required_algorithms(&apex, SignCoverage::All),
            set(&[13, 18])
        );
        assert!(!verify_any_of_required(&apex, SignCoverage::All));
    }

    #[test]
    fn parse_list() {
        assert_eq!(parse_algorithm_list("13,18").unwrap(), set(&[13, 18]));
        assert_eq!(
            parse_algorithm_list("ecdsap256sha256 mldsa44").unwrap(),
            set(&[13, 18])
        );
    }
}
