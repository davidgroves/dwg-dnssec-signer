//! Spillable name joins: missing glue and CNAME-at-target warnings.

use crate::mem::MemoryBudget;
use crate::name::encode_sort_key;
use crate::rr::types::{self, RrType};
use crate::sort::{merge_runs_bounded, MergedBlockIter, SortArena};
use crate::verify::Report;
use crate::zonefile::ParsedRecord;
use anyhow::Result;
use std::path::PathBuf;

pub struct NameSpill {
    arena: SortArena,
    zone: String,
}

impl NameSpill {
    pub fn new(zone: &str, dir: PathBuf, budget: &MemoryBudget, direct_io: bool) -> Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            arena: SortArena::new(budget, dir, direct_io),
            zone: zone.to_string(),
        })
    }

    pub fn push(&mut self, name: &str, kind: RrType) -> Result<()> {
        let Some(key) = encode_sort_key(name, &self.zone) else {
            return Ok(());
        };
        self.arena.push_record(ParsedRecord {
            owner: name.to_ascii_lowercase(),
            key,
            rtype: kind,
            ttl: 0,
            rdata: Vec::new(),
            strip: false,
        })
    }

    fn into_merged(self, budget: &MemoryBudget, direct_io: bool) -> Result<MergedBlockIter> {
        merge_runs_bounded(self.arena.finish()?, budget, direct_io)
    }
}

fn next_owner(iter: &mut MergedBlockIter) -> Result<Option<String>> {
    match iter.next() {
        Some(block) => Ok(Some(block?.owner)),
        None => Ok(None),
    }
}

/// Names in `need` that are absent from `have`.
pub fn missing_glue(
    need: NameSpill,
    have: NameSpill,
    budget: &MemoryBudget,
    direct_io: bool,
    report: &mut Report,
) -> Result<()> {
    let mut need = need.into_merged(budget, direct_io)?;
    let mut have = have.into_merged(budget, direct_io)?;
    let mut have_cur = next_owner(&mut have)?;
    while let Some(name) = next_owner(&mut need)? {
        while have_cur.as_ref().is_some_and(|h| h < &name) {
            have_cur = next_owner(&mut have)?;
        }
        if have_cur.as_ref() != Some(&name) {
            report.error(format!(
                "{name}: missing glue A/AAAA for in-bailiwick nameserver"
            ));
        }
    }
    Ok(())
}

pub fn cname_targets(
    targets: NameSpill,
    cnames: NameSpill,
    budget: &MemoryBudget,
    direct_io: bool,
    report: &mut Report,
) -> Result<()> {
    let mut targets = targets.into_merged(budget, direct_io)?;
    let mut cnames = cnames.into_merged(budget, direct_io)?;
    let mut cname_cur = next_owner(&mut cnames)?;
    while let Some(name) = next_owner(&mut targets)? {
        while cname_cur.as_ref().is_some_and(|c| c < &name) {
            cname_cur = next_owner(&mut cnames)?;
        }
        if cname_cur.as_ref() == Some(&name) {
            report.warn(format!(
                "{name}: MX/SRV/NS/CNAME/DNAME target is a CNAME (RFC 2181)"
            ));
        }
    }
    Ok(())
}

pub fn alias_target(rtype: RrType, rdata: &[u8]) -> Option<String> {
    match rtype {
        types::T_NS | types::T_CNAME | types::T_DNAME | types::T_PTR => name_from_rdata(rdata, 0),
        types::T_MX => name_from_rdata(rdata, 2),
        types::T_SRV => name_from_rdata(rdata, 6),
        _ => None,
    }
}

pub fn in_zone(name: &str, zone: &str) -> bool {
    encode_sort_key(name, zone).is_some()
}

fn name_from_rdata(rdata: &[u8], skip: usize) -> Option<String> {
    crate::name::wire::from_wire_name(rdata.get(skip..)?)
        .ok()
        .map(|(n, _)| n)
}
