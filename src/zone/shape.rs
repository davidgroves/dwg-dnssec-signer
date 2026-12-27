//! Zone-shape rules shared by the offline scanner, independent verify, and
//! inline apply: CNAME/DNAME exclusivity, DNAME occlusion, and RRset TTLs.

use crate::rr::types::{self, RrType};
use anyhow::{bail, Result};

/// DNSSEC meta types that may sit beside a CNAME after signing.
fn is_cname_companion(t: RrType) -> bool {
    matches!(
        t,
        types::T_CNAME | types::T_RRSIG | types::T_NSEC | types::T_NSEC3 | types::T_NSEC3PARAM
    )
}

/// True when `owner` is a strict descendant of DNAME owner `cut`.
pub fn dname_occludes(cut_owner: &str, owner: &str) -> bool {
    let cut = cut_owner.trim_end_matches('.').to_ascii_lowercase();
    let name = owner.trim_end_matches('.').to_ascii_lowercase();
    if cut.is_empty() {
        return name != cut;
    }
    name.len() > cut.len()
        && name.ends_with(&cut)
        && name.as_bytes()[name.len() - cut.len() - 1] == b'.'
}

/// CNAME / DNAME exclusivity at one owner (RFC 1034, RFC 2181, RFC 6672).
pub fn check_owner_shape(owner: &str, apex: &str, types_at_owner: &[RrType]) -> Result<()> {
    let cname_count = types_at_owner
        .iter()
        .filter(|&&t| t == types::T_CNAME)
        .count();
    let dname_count = types_at_owner
        .iter()
        .filter(|&&t| t == types::T_DNAME)
        .count();
    let apex_owner = owner.eq_ignore_ascii_case(apex);

    if cname_count > 0 {
        if apex_owner {
            bail!("{owner}: CNAME cannot appear at the zone apex");
        }
        if cname_count > 1 {
            bail!("{owner}: CNAME RRset must contain exactly one record");
        }
        if types_at_owner.iter().any(|&t| !is_cname_companion(t)) {
            bail!("{owner}: CNAME cannot coexist with other data");
        }
    }
    if dname_count > 0 {
        if apex_owner {
            bail!("{owner}: DNAME cannot appear at the zone apex");
        }
        if dname_count > 1 {
            bail!("{owner}: DNAME RRset must contain exactly one record");
        }
        if types_at_owner.contains(&types::T_CNAME) {
            bail!("{owner}: DNAME cannot coexist with CNAME");
        }
    }
    Ok(())
}

/// RFC 2181 §5.2: every RR in an RRset must have the same TTL.
pub fn check_rrset_ttls(owner: &str, records: &[(RrType, u32)]) -> Result<()> {
    let mut seen: Vec<(RrType, u32)> = Vec::new();
    for &(rtype, ttl) in records {
        if let Some((_, prev)) = seen.iter().find(|(t, _)| *t == rtype) {
            if *prev != ttl {
                bail!(
                    "{owner}: RRset {} has differing TTLs (RFC 2181 §5.2)",
                    types::rr_type_to_str(rtype)
                );
            }
        } else {
            seen.push((rtype, ttl));
        }
    }
    Ok(())
}

/// True when this owner is an authoritative DNAME cut (DNAME without NS/DELEG).
pub fn is_dname_cut(types_at_owner: &[RrType]) -> bool {
    types_at_owner.contains(&types::T_DNAME)
        && !types_at_owner.contains(&types::T_NS)
        && !types_at_owner.contains(&types::T_DELEG)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cname_must_be_exclusive() {
        assert!(check_owner_shape("www.example.com.", "example.com.", &[types::T_CNAME]).is_ok());
        assert!(check_owner_shape(
            "www.example.com.",
            "example.com.",
            &[types::T_CNAME, types::T_RRSIG, types::T_NSEC]
        )
        .is_ok());
        assert!(check_owner_shape(
            "www.example.com.",
            "example.com.",
            &[types::T_CNAME, types::T_A]
        )
        .is_err());
        assert!(check_owner_shape("example.com.", "example.com.", &[types::T_CNAME]).is_err());
        assert!(check_owner_shape(
            "www.example.com.",
            "example.com.",
            &[types::T_CNAME, types::T_CNAME]
        )
        .is_err());
    }

    #[test]
    fn dname_allows_other_data_except_cname() {
        assert!(check_owner_shape(
            "dn.example.com.",
            "example.com.",
            &[types::T_DNAME, types::T_TXT]
        )
        .is_ok());
        assert!(check_owner_shape(
            "dn.example.com.",
            "example.com.",
            &[types::T_DNAME, types::T_CNAME]
        )
        .is_err());
        assert!(check_owner_shape("example.com.", "example.com.", &[types::T_DNAME]).is_err());
        assert!(dname_occludes("dn.example.com.", "below.dn.example.com."));
        assert!(!dname_occludes("dn.example.com.", "dn.example.com."));
        assert!(!dname_occludes("dn.example.com.", "other.example.com."));
        assert!(is_dname_cut(&[types::T_DNAME, types::T_TXT]));
        assert!(!is_dname_cut(&[types::T_DNAME, types::T_NS]));
    }

    #[test]
    fn mixed_rrset_ttl_is_rejected() {
        assert!(
            check_rrset_ttls("a.example.com.", &[(types::T_A, 300), (types::T_A, 300)]).is_ok()
        );
        assert!(
            check_rrset_ttls("a.example.com.", &[(types::T_A, 300), (types::T_A, 600)]).is_err()
        );
        assert!(
            check_rrset_ttls("a.example.com.", &[(types::T_A, 300), (types::T_AAAA, 600)]).is_ok()
        );
    }
}
