//! Owner classification against the current unsigned index.

use crate::inline::state::{InlineZone, OwnerData};
use crate::name::{encode_sort_key, SortKey};
use crate::rr::types;
use crate::rr::OwnerBlock;
use crate::zone::OwnerClass;

/// Immediate parent presentation name, or `None` at the root label.
pub fn parent_owner(name: &str) -> Option<String> {
    let n = name.trim_end_matches('.');
    if n.is_empty() {
        return None;
    }
    match n.find('.') {
        Some(i) => Some(format!("{}.", &n[i + 1..])),
        None => Some(".".to_string()),
    }
}

/// Walk ancestors looking for an NS cut above `owner`.
fn enclosing_cut(zone: &InlineZone, owner: &str, key: &SortKey) -> Option<OwnerData> {
    let mut cur = parent_owner(owner)?;
    while cur != zone.cfg.apex {
        if let Ok(pk) = zone.owner_key(&cur) {
            if let Ok(Some(data)) = zone.store.get_data(&pk) {
                if (data.has_type(types::T_NS)
                    || data.has_type(types::T_DNAME)
                    || data.has_type(types::T_DELEG))
                    && pk.is_ancestor_of(key)
                {
                    return Some(data);
                }
            }
        }
        cur = parent_owner(&cur)?;
        if cur == "." && zone.cfg.apex != "." {
            break;
        }
    }
    None
}

pub fn classify_owner(zone: &InlineZone, data: &OwnerData) -> OwnerClass {
    let Ok(key) = zone.owner_key(&data.owner) else {
        return OwnerClass::Occluded;
    };
    if key == zone.apex_key().unwrap_or_else(|_| SortKey(Vec::new())) {
        return OwnerClass::Apex;
    }
    if let Some(cut) = enclosing_cut(zone, &data.owner, &key) {
        let cut_types: Vec<_> = cut.records.iter().map(|r| r.rtype).collect();
        if crate::zone::shape::is_dname_cut(&cut_types) {
            return OwnerClass::Occluded;
        }
        if data.has_type(types::T_NS) || data.has_type(types::T_DELEG) {
            return OwnerClass::Occluded;
        }
        return OwnerClass::Glue;
    }
    let has_ns = data.has_type(types::T_NS);
    let has_deleg = data.has_type(types::T_DELEG);
    let has_ds = data.has_type(types::T_DS);
    if has_ns || has_deleg {
        if has_ds || has_deleg {
            OwnerClass::SecureDelegation
        } else {
            OwnerClass::InsecureDelegation
        }
    } else {
        OwnerClass::Auth
    }
}

pub fn owner_data_as_block(zone: &InlineZone, data: &OwnerData) -> Option<OwnerBlock> {
    let key = encode_sort_key(&data.owner, &zone.cfg.apex)?;
    let mut block = OwnerBlock::new(key, data.owner.clone());
    for r in &data.records {
        block.push(r.rtype, r.ttl, r.rdata.clone());
    }
    Some(block)
}

/// True when `owner` sits under an authoritative DNAME (RFC 6672 occlusion).
pub fn under_dname_occlusion(zone: &InlineZone, owner: &str) -> bool {
    let Ok(key) = zone.owner_key(owner) else {
        return false;
    };
    enclosing_cut(zone, owner, &key).is_some_and(|cut| {
        let types: Vec<_> = cut.records.iter().map(|r| r.rtype).collect();
        crate::zone::shape::is_dname_cut(&types)
    })
}

/// Names that participate in the NSEC chain (not glue/occluded).
pub fn in_nsec_chain(class: OwnerClass) -> bool {
    matches!(
        class,
        OwnerClass::Apex
            | OwnerClass::Auth
            | OwnerClass::SecureDelegation
            | OwnerClass::InsecureDelegation
    )
}

/// Names that get an NSEC3 (opt-out: insecure delegations excluded).
pub fn in_nsec3_chain(class: OwnerClass, opt_out: bool) -> bool {
    match class {
        OwnerClass::Apex | OwnerClass::Auth | OwnerClass::SecureDelegation => true,
        OwnerClass::InsecureDelegation => !opt_out,
        OwnerClass::Glue | OwnerClass::Occluded => false,
    }
}
