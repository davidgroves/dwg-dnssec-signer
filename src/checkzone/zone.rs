//! Streaming RFC zone-validity checks over canonically ordered owner blocks.

use super::join::{alias_target, cname_targets, in_zone, missing_glue, NameSpill};
use crate::mem::MemoryBudget;
use crate::name::{encode_sort_key, labels_of, SortKey};
use crate::rr::types::{self, RrType};
use crate::rr::OwnerBlock;
use crate::verify::Report;
use anyhow::{Context, Result};
use std::path::Path;

#[derive(Default)]
pub struct ZoneStats {
    pub rrsets: u64,
    pub wildcards: u64,
    pub cname: u64,
    pub dname: u64,
    pub glue_owners: u64,
    pub soa_serial: Option<u32>,
    pub soa_ttl: Option<u32>,
    pub soa_minimum: Option<u32>,
    pub delegations: u64,
    pub secure_delegations: u64,
    pub insecure_delegations: u64,
    pub dnskeys: u64,
    pub dnskey_algs: Vec<u8>,
    pub ksks: u64,
    pub zsks: u64,
    pub rrsigs: u64,
    pub dnssec: u64,
    pub nsec3_iterations: Option<u16>,
    pub nsec3_salt: bool,
    pub zonemd: bool,
    pub cds: bool,
    pub cdnskey: bool,
    pub saw_deleg: bool,
    pub saw_adt: bool,
}

impl ZoneStats {
    pub fn signed(&self) -> bool {
        self.dnssec > 0
    }
}

pub struct ZoneCheck {
    zone: String,
    apex_key: SortKey,
    cut: Option<SortKey>,
    cut_owner: Option<String>,
    cut_dname: bool,
    pub stats: ZoneStats,
    need_glue: NameSpill,
    have_addr: NameSpill,
    cname_owners: NameSpill,
    alias_targets: NameSpill,
    budget: MemoryBudget,
    direct_io: bool,
    saw_apex: bool,
    spill_root: std::path::PathBuf,
}

impl ZoneCheck {
    pub fn new(zone: &str, tmp_dir: &Path, budget: &MemoryBudget, direct_io: bool) -> Result<Self> {
        let apex_key = encode_sort_key(zone, zone).context("invalid zone name")?;
        Ok(Self {
            zone: zone.to_string(),
            apex_key,
            cut: None,
            cut_owner: None,
            cut_dname: false,
            stats: ZoneStats::default(),
            need_glue: NameSpill::new(zone, tmp_dir.join("glue-need"), budget, direct_io)?,
            have_addr: NameSpill::new(zone, tmp_dir.join("glue-have"), budget, direct_io)?,
            cname_owners: NameSpill::new(zone, tmp_dir.join("cname-owners"), budget, direct_io)?,
            alias_targets: NameSpill::new(zone, tmp_dir.join("alias-targets"), budget, direct_io)?,
            budget: budget.clone(),
            direct_io,
            saw_apex: false,
            spill_root: tmp_dir.to_path_buf(),
        })
    }

    pub fn observe(&mut self, b: &OwnerBlock, report: &mut Report) -> Result<()> {
        if b.coalesced > 0 {
            report.warn(format!(
                "{}: {} duplicate RR(s) coalesced (RFC 2181)",
                b.owner, b.coalesced
            ));
        }
        let types_at: Vec<RrType> = b.records.iter().map(|r| r.rtype).collect();
        if let Err(e) = crate::zone::shape::check_owner_shape(&b.owner, &self.zone, &types_at) {
            report.error(format!("{e:#}"));
        }
        // RRSIG TTLs follow the covered RRset (RFC 4035), so one owner can
        // legally carry RRSIGs with different TTLs.
        let ttl_pairs: Vec<_> = b
            .records
            .iter()
            .filter(|r| r.rtype != types::T_RRSIG)
            .map(|r| (r.rtype, r.ttl))
            .collect();
        if let Err(e) = crate::zone::shape::check_rrset_ttls(&b.owner, &ttl_pairs) {
            report.error(format!("{e:#}"));
        }

        let present = present_types(b);
        self.stats.rrsets += present.iter().filter(|&&t| t != types::T_RRSIG).count() as u64;
        if b.owner.starts_with("*.") {
            self.stats.wildcards += 1;
        }
        if present.contains(&types::T_CNAME) {
            self.stats.cname += 1;
            self.cname_owners.push(&b.owner, types::T_CNAME)?;
        }
        if present.contains(&types::T_DNAME) {
            self.stats.dname += 1;
        }
        for r in &b.records {
            if matches!(
                r.rtype,
                types::T_DNSKEY
                    | types::T_RRSIG
                    | types::T_NSEC
                    | types::T_NSEC3
                    | types::T_NSEC3PARAM
            ) {
                self.stats.dnssec += 1;
            }
            if r.rtype == types::T_RRSIG {
                self.stats.rrsigs += 1;
            }
            if matches!(r.rtype, types::T_A | types::T_AAAA) {
                self.have_addr.push(&b.owner, r.rtype)?;
            }
            if let Some(target) = alias_target(r.rtype, &r.rdata) {
                if in_zone(&target, &self.zone) {
                    self.alias_targets.push(&target, r.rtype)?;
                }
            }
        }

        self.check_wildcards(b, &present, report);
        if present.contains(&types::T_SOA) && b.key != self.apex_key {
            report.error(format!("{}: SOA is only allowed at the zone apex", b.owner));
        }
        if present.contains(&types::T_DNSKEY) && b.key != self.apex_key {
            report.error(format!(
                "{}: DNSKEY is only allowed at the zone apex",
                b.owner
            ));
        }
        if present.contains(&types::T_DELEG) && b.key == self.apex_key {
            report.error("DELEG cannot appear at the zone apex");
        }
        if present.contains(&types::T_DELEG) && b.owner.starts_with("*.") {
            report.error(format!("{}: DELEG cannot appear at a wildcard", b.owner));
        }
        if present.contains(&types::T_DELEGPARAM)
            && (present.contains(&types::T_NS) || present.contains(&types::T_DELEG))
        {
            report.error(format!(
                "{}: DELEGPARAM cannot appear at a delegation",
                b.owner
            ));
        }
        if present.contains(&types::T_DELEG) {
            self.stats.saw_deleg = true;
        }

        if b.key == self.apex_key {
            self.saw_apex = true;
            self.cut = None;
            self.cut_owner = None;
            self.cut_dname = false;
            self.observe_apex(b, &present, report)?;
            return Ok(());
        }

        if let Some(c) = &self.cut {
            if !c.is_ancestor_of(&b.key) {
                self.cut = None;
                self.cut_owner = None;
                self.cut_dname = false;
            }
        }
        if self.cut.is_some() {
            if self.cut_dname {
                report.error(format!(
                    "{}: data below a DNAME is occluded (RFC 6672)",
                    b.owner
                ));
            }
            if present.contains(&types::T_NS) || present.contains(&types::T_DELEG) {
                report.error(format!("{}: nested NS/DELEG below a zone cut", b.owner));
            }
            for &t in &present {
                if !matches!(t, types::T_A | types::T_AAAA) {
                    report.error(format!(
                        "{}: {} below a zone cut is not glue address data",
                        b.owner,
                        types::rr_type_to_str(t)
                    ));
                }
            }
            self.stats.glue_owners += 1;
            return Ok(());
        }

        if present.contains(&types::T_NS) || present.contains(&types::T_DELEG) {
            self.cut = Some(b.key.clone());
            self.cut_owner = Some(b.owner.clone());
            self.cut_dname = false;
            self.stats.delegations += 1;
            if present.contains(&types::T_DS) || present.contains(&types::T_DELEG) {
                self.stats.secure_delegations += 1;
            } else {
                self.stats.insecure_delegations += 1;
            }
            self.queue_ns_glue(b, &b.owner)?;
            return Ok(());
        }
        if present.contains(&types::T_DNAME) {
            self.cut = Some(b.key.clone());
            self.cut_owner = Some(b.owner.clone());
            self.cut_dname = crate::zone::shape::is_dname_cut(&types_at);
        }
        Ok(())
    }

    fn observe_apex(
        &mut self,
        b: &OwnerBlock,
        present: &[RrType],
        report: &mut Report,
    ) -> Result<()> {
        let soas: Vec<_> = b
            .records
            .iter()
            .filter(|r| r.rtype == types::T_SOA)
            .collect();
        if soas.len() != 1 {
            report.error(format!(
                "apex must have exactly one SOA (found {})",
                soas.len()
            ));
        } else if let Some((serial, min)) = parse_soa(&soas[0].rdata) {
            self.stats.soa_serial = Some(serial);
            self.stats.soa_ttl = Some(soas[0].ttl);
            self.stats.soa_minimum = Some(min);
        } else {
            report.error("malformed apex SOA");
        }
        if !present.contains(&types::T_NS) {
            report.error("apex has no NS RRset");
        }
        let apex = self.zone.clone();
        self.queue_ns_glue(b, &apex)?;
        for r in b.records.iter().filter(|r| r.rtype == types::T_DNSKEY) {
            self.stats.dnskeys += 1;
            if r.rdata.len() >= 4 {
                let flags = u16::from_be_bytes([r.rdata[0], r.rdata[1]]);
                let alg = r.rdata[3];
                if !self.stats.dnskey_algs.contains(&alg) {
                    self.stats.dnskey_algs.push(alg);
                }
                if flags & 0x0001 != 0 {
                    self.stats.ksks += 1;
                } else {
                    self.stats.zsks += 1;
                }
                if flags & crate::rr::deleg::DNSKEY_FLAG_ADT != 0 {
                    self.stats.saw_adt = true;
                }
            }
        }
        if present.contains(&types::T_ZONEMD) {
            self.stats.zonemd = true;
        }
        if present.contains(&types::T_CDS) {
            self.stats.cds = true;
        }
        if present.contains(&types::T_CDNSKEY) {
            self.stats.cdnskey = true;
        }
        if let Some(p) = b.records.iter().find(|r| r.rtype == types::T_NSEC3PARAM) {
            if p.rdata.len() >= 5 {
                let iter = u16::from_be_bytes([p.rdata[2], p.rdata[3]]);
                self.stats.nsec3_iterations = Some(iter);
                self.stats.nsec3_salt = p.rdata[4] > 0;
                if iter > 0 {
                    report.warn(format!(
                        "NSEC3PARAM iterations {iter} (RFC 9276 recommends 0)"
                    ));
                }
            }
        }
        Ok(())
    }

    fn queue_ns_glue(&mut self, b: &OwnerBlock, cut_owner: &str) -> Result<()> {
        for r in b.records.iter().filter(|r| r.rtype == types::T_NS) {
            let Some(target) = name_from_rdata(&r.rdata, 0) else {
                continue;
            };
            if needs_glue(&target, cut_owner, &self.zone) {
                self.need_glue.push(&target, types::T_NS)?;
            }
        }
        Ok(())
    }

    fn check_wildcards(&self, b: &OwnerBlock, present: &[RrType], report: &mut Report) {
        let labels = labels_of(&b.owner);
        if labels.iter().skip(1).any(|l| l == "*") {
            report.error(format!(
                "{}: '*' is only allowed as the leftmost label",
                b.owner
            ));
        }
        if b.owner.starts_with("*.") && present.contains(&types::T_SOA) {
            report.error(format!("{}: SOA cannot appear at a wildcard", b.owner));
        }
        if b.owner.starts_with("*.") && present.contains(&types::T_NS) {
            report.error(format!("{}: NS cannot appear at a wildcard", b.owner));
        }
        if b.owner.starts_with("*.") && present.contains(&types::T_DNAME) {
            report.error(format!("{}: DNAME cannot appear at a wildcard", b.owner));
        }
    }

    pub fn finish_joins(&mut self, report: &mut Report) -> Result<()> {
        if !self.saw_apex {
            report.error(format!("no records at the zone apex {}", self.zone));
        }
        if self.stats.saw_deleg && !self.stats.saw_adt {
            report.warn("zone publishes DELEG but no DNSKEY has the ADT flag");
        }
        let zone = self.zone.clone();
        let root = self.spill_root.clone();
        let budget = self.budget.clone();
        let direct_io = self.direct_io;
        let empty = |suffix: &str| NameSpill::new(&zone, root.join(suffix), &budget, direct_io);
        let need = std::mem::replace(&mut self.need_glue, empty("glue-need-done")?);
        let have = std::mem::replace(&mut self.have_addr, empty("glue-have-done")?);
        missing_glue(need, have, &budget, direct_io, report)?;
        let targets = std::mem::replace(&mut self.alias_targets, empty("alias-done")?);
        let cnames = std::mem::replace(&mut self.cname_owners, empty("cname-done")?);
        cname_targets(targets, cnames, &budget, direct_io, report)?;
        Ok(())
    }
}

fn present_types(b: &OwnerBlock) -> Vec<RrType> {
    let mut v = Vec::new();
    for r in &b.records {
        if v.last() != Some(&r.rtype) {
            v.push(r.rtype);
        }
    }
    v
}

pub fn name_from_rdata(rdata: &[u8], skip: usize) -> Option<String> {
    crate::name::wire::from_wire_name(rdata.get(skip..)?)
        .ok()
        .map(|(n, _)| n)
}

fn parse_soa(rd: &[u8]) -> Option<(u32, u32)> {
    let (_, a) = crate::name::wire::from_wire_name(rd).ok()?;
    let (_, b) = crate::name::wire::from_wire_name(rd.get(a..)?).ok()?;
    let numbers = rd.get(a + b..)?;
    if numbers.len() != 20 {
        return None;
    }
    let serial = u32::from_be_bytes(numbers[..4].try_into().ok()?);
    let min = u32::from_be_bytes(numbers[16..].try_into().ok()?);
    Some((serial, min))
}

fn needs_glue(target: &str, cut_owner: &str, zone: &str) -> bool {
    if !in_zone(target, zone) {
        return false;
    }
    if cut_owner == zone {
        return true;
    }
    target == cut_owner || target.ends_with(&format!(".{cut_owner}"))
}
