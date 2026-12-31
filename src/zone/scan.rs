//! Streaming zone scan over sorted owner blocks.

use super::glue::{GlueBuffer, GlueSpill};
use crate::cli::SerialPolicy;
use crate::crypto::DnssecKey;
use crate::name::SortKey;
use crate::rr::types::{self, RrType};
use crate::rr::{OwnerBlock, TypeBitmap};
use anyhow::Result;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerClass {
    Apex,
    Auth,
    SecureDelegation,
    InsecureDelegation,
    Occluded,
    Glue,
}

#[derive(Debug, Clone)]
pub struct ZoneScanConfig {
    pub apex: String,
    pub apex_key: SortKey,
    pub serial_policy: SerialPolicy,
    pub now_unix: i64,
    pub nsec3_opt_out: bool,
    pub denial_nsec3: bool,
    /// ZONEMD will be present at the apex (include it in the apex bitmap).
    pub has_zonemd: bool,
}

pub enum ScanEvent {
    /// One output owner, including unsigned glue and opted-out delegations.
    Owner {
        block: OwnerBlock,
        class: OwnerClass,
        bitmap: TypeBitmap,
        /// Types to sign (at delegations, DS and DELEG).
        sign_types: Vec<RrType>,
        /// Next owner in the zone's NSEC chain; `None` for the last owner
        /// (NSEC wraps to the apex). Only meaningful for NSEC denial.
        next: Option<String>,
    },
    /// Empty non-terminal (NSEC3 only).
    EmptyNonTerminal { owner: String, key: SortKey },
    /// Replay in order as `ScanEvent::glue(block?)` before the next event.
    /// Only NSEC needs to defer glue until its cut's successor is known.
    GlueSpill(GlueSpill),
}

impl ScanEvent {
    pub fn glue(block: OwnerBlock) -> Self {
        Self::Owner {
            block,
            class: OwnerClass::Glue,
            bitmap: TypeBitmap(Vec::new()),
            sign_types: Vec::new(),
            next: None,
        }
    }
}

pub struct ZoneScan {
    cfg: ZoneScanConfig,
    current_cut: Option<SortKey>,
    /// True when `current_cut` is an authoritative DNAME (not an NS/DELEG cut).
    current_cut_dname: bool,
    first_included: Option<(String, SortKey, OwnerClass)>,
    prev_included: Option<(String, SortKey)>,
    held: Option<(OwnerBlock, OwnerClass)>,
    pending_glue: GlueBuffer,
    soa_serial: Option<u32>,
}

impl ZoneScan {
    /// `(first included owner, last included owner)` for segment stitching.
    /// Both are `None` for a segment of only opted-out or below-cut owners.
    #[allow(clippy::type_complexity)] // callback / tuple shape is local to this API
    pub fn segment_boundary(
        &self,
    ) -> (
        Option<(String, SortKey, OwnerClass)>,
        Option<(String, SortKey)>,
    ) {
        (self.first_included.clone(), self.prev_included.clone())
    }
}

/// ENTs between two included owners (segment stitching entry point).
#[allow(clippy::too_many_arguments)]
pub(crate) fn ents_between(
    prev_owner: &str,
    prev_key: &SortKey,
    cur_owner: &str,
    cur_key: &SortKey,
    apex: &str,
    apex_key: &SortKey,
    opt_out: bool,
    cur_is_insecure_delegation: bool,
) -> Vec<(String, SortKey)> {
    empty_non_terminals(
        prev_owner,
        prev_key,
        cur_owner,
        cur_key,
        apex,
        apex_key,
        opt_out,
        cur_is_insecure_delegation,
    )
}

impl ZoneScan {
    pub fn new(cfg: ZoneScanConfig) -> Self {
        Self {
            cfg,
            current_cut: None,
            current_cut_dname: false,
            first_included: None,
            prev_included: None,
            held: None,
            pending_glue: GlueBuffer::default(),
            soa_serial: None,
        }
    }

    /// Use the signer's scratch directory and I/O policy for delayed NSEC glue.
    pub fn with_spill(cfg: ZoneScanConfig, dir: &Path, direct_io: bool) -> Self {
        Self {
            pending_glue: GlueBuffer::new(dir, direct_io),
            ..Self::new(cfg)
        }
    }

    /// Seed a fresh segment with the outermost cut active at its start.
    pub fn set_inherited_cut(&mut self, cut: Option<SortKey>) {
        self.set_inherited_cut_kind(cut, false);
    }

    /// Like [`Self::set_inherited_cut`], recording whether the cut is a DNAME.
    pub fn set_inherited_cut_kind(&mut self, cut: Option<SortKey>, dname: bool) {
        self.current_cut_dname = cut.is_some() && dname;
        self.current_cut = cut;
    }

    /// Whether the active cut is an authoritative DNAME.
    pub fn inherited_cut_is_dname(&self) -> bool {
        self.current_cut_dname
    }

    pub fn push(&mut self, mut block: OwnerBlock) -> Result<Vec<ScanEvent>> {
        let mut events = Vec::new();

        // Apply SOA serial policy at apex
        if block.key == self.cfg.apex_key {
            self.fix_apex_soa(&mut block);
        }

        self.validate_deleg(&block)?;
        let types_at_owner: Vec<_> = block.records.iter().map(|r| r.rtype).collect();
        crate::zone::shape::check_owner_shape(&block.owner, &self.cfg.apex, &types_at_owner)?;
        let ttl_pairs: Vec<_> = block.records.iter().map(|r| (r.rtype, r.ttl)).collect();
        crate::zone::shape::check_rrset_ttls(&block.owner, &ttl_pairs)?;
        let class = self.classify(&block);
        match class {
            OwnerClass::Occluded => {
                if self.current_cut_dname {
                    anyhow::bail!("{}: data below a DNAME is occluded (RFC 6672)", block.owner);
                }
                // Nested delegation below a cut: not part of the zone's
                // authoritative view; dropped.
                return Ok(events);
            }
            OwnerClass::Glue => {
                if self.current_cut_dname {
                    anyhow::bail!("{}: data below a DNAME is occluded (RFC 6672)", block.owner);
                }
                if self.held.is_some() {
                    self.pending_glue.push(block)?;
                } else {
                    events.push(ScanEvent::glue(block));
                }
                return Ok(events);
            }
            _ => {}
        }

        // All descendants of the previous cut returned above. A nested NS
        // must never replace the outer cut, even at a segment boundary.
        let starts_cut = class != OwnerClass::Apex
            && block
                .records
                .iter()
                .any(|r| types::creates_zone_cut(r.rtype));
        if starts_cut {
            self.current_cut = Some(block.key.clone());
            self.current_cut_dname = crate::zone::shape::is_dname_cut(&types_at_owner);
        } else if self
            .current_cut
            .as_ref()
            .is_some_and(|cut| !cut.is_ancestor_of(&block.key))
        {
            self.current_cut = None;
            self.current_cut_dname = false;
        }

        let opted_out = self.cfg.denial_nsec3
            && self.cfg.nsec3_opt_out
            && class == OwnerClass::InsecureDelegation;
        if !opted_out {
            if self.first_included.is_none() {
                self.first_included = Some((block.owner.clone(), block.key.clone(), class));
            }
            if self.cfg.denial_nsec3 {
                if let Some((prev_owner, prev_key)) = &self.prev_included {
                    for (owner, key) in ents_between(
                        prev_owner,
                        prev_key,
                        &block.owner,
                        &block.key,
                        &self.cfg.apex,
                        &self.cfg.apex_key,
                        self.cfg.nsec3_opt_out,
                        class == OwnerClass::InsecureDelegation,
                    ) {
                        events.push(ScanEvent::EmptyNonTerminal { owner, key });
                    }
                }
            }
            self.prev_included = Some((block.owner.clone(), block.key.clone()));
        }

        if self.cfg.denial_nsec3 {
            // Hash order is independent of presentation order. Even an
            // opted-out delegation must be emitted, but never held.
            events.push(self.owner_event(block, class, None));
        } else {
            self.flush_held(Some(&block.owner), &mut events)?;
            self.held = Some((block, class));
        }
        Ok(events)
    }

    fn owner_event(&self, block: OwnerBlock, class: OwnerClass, next: Option<String>) -> ScanEvent {
        ScanEvent::Owner {
            bitmap: bitmap_for_block(&block, class, self.cfg.denial_nsec3, self.cfg.has_zonemd),
            sign_types: sign_types_for(&block, class),
            block,
            class,
            next,
        }
    }

    fn flush_held(&mut self, next: Option<&str>, events: &mut Vec<ScanEvent>) -> Result<()> {
        if let Some((block, class)) = self.held.take() {
            events.push(self.owner_event(block, class, next.map(str::to_owned)));
            self.pending_glue.flush_into(events)?;
        }
        Ok(())
    }

    pub fn finish(&mut self) -> Result<Vec<ScanEvent>> {
        let mut events = Vec::new();
        self.flush_held(None, &mut events)?;
        Ok(events)
    }

    fn classify(&self, block: &OwnerBlock) -> OwnerClass {
        if block.key == self.cfg.apex_key {
            return OwnerClass::Apex;
        }
        // Under a cut?
        if let Some(cut) = &self.current_cut {
            if cut.is_ancestor_of(&block.key) {
                let nested_cut = block
                    .records
                    .iter()
                    .any(|r| matches!(r.rtype, types::T_NS | types::T_DELEG));
                // glue at or below cut
                if nested_cut {
                    // nested delegation under cut — still occluded from parent view
                    return OwnerClass::Occluded;
                }
                return OwnerClass::Glue;
            }
        }
        let has_ns = block.records.iter().any(|r| r.rtype == types::T_NS);
        let has_deleg = block.records.iter().any(|r| r.rtype == types::T_DELEG);
        let has_ds = block.records.iter().any(|r| r.rtype == types::T_DS);
        if has_ns || has_deleg {
            // DELEG is signed at the cut, so opt-out cannot omit it.
            if has_ds || has_deleg {
                OwnerClass::SecureDelegation
            } else {
                OwnerClass::InsecureDelegation
            }
        } else {
            OwnerClass::Auth
        }
    }

    fn validate_deleg(&self, block: &OwnerBlock) -> Result<()> {
        let has_deleg = block.records.iter().any(|r| r.rtype == types::T_DELEG);
        let has_delegparam = block.records.iter().any(|r| r.rtype == types::T_DELEGPARAM);
        if has_deleg && block.key == self.cfg.apex_key {
            anyhow::bail!("{}: DELEG cannot appear at the zone apex", block.owner);
        }
        if has_deleg && block.owner.starts_with("*.") {
            anyhow::bail!("{}: DELEG cannot appear at a wildcard", block.owner);
        }
        if has_delegparam {
            let at_cut = block.key != self.cfg.apex_key
                && block
                    .records
                    .iter()
                    .any(|r| matches!(r.rtype, types::T_NS | types::T_DELEG));
            if at_cut {
                anyhow::bail!("{}: DELEGPARAM cannot appear at a delegation", block.owner);
            }
        }
        Ok(())
    }

    fn fix_apex_soa(&mut self, block: &mut OwnerBlock) {
        for r in &mut block.records {
            if r.rtype != types::T_SOA || r.rdata.len() < 20 {
                continue;
            }
            // serial is last 20 bytes: 5 * u32 after two names
            // Find serial: skip two wire names
            let mut i = 0;
            for _ in 0..2 {
                while i < r.rdata.len() {
                    let len = r.rdata[i] as usize;
                    i += 1;
                    if len == 0 {
                        break;
                    }
                    i += len;
                }
            }
            if i + 4 > r.rdata.len() {
                continue;
            }
            let old =
                u32::from_be_bytes(r.rdata[i..i + 4].try_into().expect("SOA serial is 4 bytes"));
            let new = crate::serial::next_serial(self.cfg.serial_policy, old, self.cfg.now_unix);
            r.rdata[i..i + 4].copy_from_slice(&new.to_be_bytes());
            self.soa_serial = Some(new);
        }
    }

    pub fn soa_serial(&self) -> Option<u32> {
        self.soa_serial
    }
}

/// Merged blocks are in RRset order. Visit each type once, without building
/// per-record RDATA references even for a very large single RRset.
fn rrset_types(block: &OwnerBlock) -> impl Iterator<Item = RrType> + '_ {
    block
        .records
        .chunk_by(|a, b| a.rtype == b.rtype)
        .map(|rrset| rrset[0].rtype)
}

pub fn bitmap_for_block(
    block: &OwnerBlock,
    class: OwnerClass,
    nsec3: bool,
    has_zonemd: bool,
) -> TypeBitmap {
    let at_cut = matches!(
        class,
        OwnerClass::SecureDelegation | OwnerClass::InsecureDelegation
    );
    // Never include glue at a delegation owner in the denial bitmap.
    let mut types: Vec<RrType> = rrset_types(block)
        .filter(|&t| !at_cut || types::bitmap_at_cut(t))
        .collect();
    if has_zonemd && class == OwnerClass::Apex {
        types.push(types::T_ZONEMD);
    }
    // NSEC/NSEC3 and RRSIG will be added by denial/signing layer.
    // For NSEC3, include RRSIG only when something at this owner is signed
    // (insecure cuts have no signed RRsets → bitmap is NS only).
    if matches!(
        class,
        OwnerClass::Apex
            | OwnerClass::Auth
            | OwnerClass::SecureDelegation
            | OwnerClass::InsecureDelegation
    ) {
        if nsec3 {
            if !sign_types_for(block, class).is_empty() {
                types.push(types::T_RRSIG);
            }
        } else {
            types.push(types::T_RRSIG);
            types.push(types::T_NSEC);
        }
    }
    TypeBitmap::from_types(&types)
}

pub fn sign_types_for(block: &OwnerBlock, class: OwnerClass) -> Vec<RrType> {
    let mut out = Vec::new();
    match class {
        OwnerClass::Apex | OwnerClass::Auth => {
            for t in rrset_types(block) {
                if t != types::T_NS || class == OwnerClass::Apex {
                    out.push(t);
                }
            }
        }
        OwnerClass::SecureDelegation | OwnerClass::InsecureDelegation => {
            // DS and DELEG are authoritative at delegations.
            for t in rrset_types(block) {
                if types::signed_at_cut(t) {
                    out.push(t);
                }
            }
        }
        OwnerClass::Occluded | OwnerClass::Glue => {}
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Generate ENTs between prev and cur (owners deeper than common ancestor).
fn empty_non_terminals(
    prev_owner: &str,
    _prev_key: &SortKey,
    cur_owner: &str,
    _cur_key: &SortKey,
    apex: &str,
    _apex_key: &SortKey,
    opt_out: bool,
    cur_is_insecure_delegation: bool,
) -> Vec<(String, SortKey)> {
    // Ancestors of cur (excluding apex and cur itself) that are not ancestors of prev
    let cur_labels = labels_abs(cur_owner);
    let prev_labels = labels_abs(prev_owner);
    let apex_labels = labels_abs(apex);
    let mut ents = Vec::new();

    // If cur is an insecure delegation with opt-out, ENTs that only lead to
    // it are omitted (RFC 5155 opt-out).
    if opt_out && cur_is_insecure_delegation {
        return ents;
    }
    // Ancestors of cur strictly between apex and cur (depth 1..below in
    // labels-below-apex), excluding any that are prev itself or an ancestor
    // of prev (those already exist as owners / were already generated).
    let below = cur_labels.len().saturating_sub(apex_labels.len());
    let prev_below = prev_labels.len().saturating_sub(apex_labels.len());
    for depth in 1..below {
        let take = apex_labels.len() + depth;
        let start = cur_labels.len() - take;
        let owner = format!("{}.", cur_labels[start..].join("."));
        if depth <= prev_below {
            let p_start = prev_labels.len() - take;
            let prev_ancestor = format!("{}.", prev_labels[p_start..].join("."));
            if prev_ancestor == owner {
                continue;
            }
        }
        if owner == prev_owner {
            continue;
        }
        if let Some(key) = crate::name::encode_sort_key(&owner, apex) {
            ents.push((owner, key));
        }
    }
    ents
}

fn labels_abs(name: &str) -> Vec<String> {
    let mut n = name.to_ascii_lowercase();
    if n.ends_with('.') {
        n.pop();
    }
    if n.is_empty() {
        return Vec::new();
    }
    n.split('.').map(|s| s.to_string()).collect()
}

/// How CDS/CDNSKEY should be emitted at the apex.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CdsMode {
    /// No CDS/CDNSKEY RRsets.
    #[default]
    None,
    /// Advertise CDS/CDNSKEY for published SEP keys.
    /// When `include_tags` is `Some`, only those key tags are advertised.
    SepKeys { include_tags: Option<Vec<u16>> },
    /// RFC 8078 §4 delete-all sentinel (`CDS 0 0 0 0` / `CDNSKEY 0 3 0 AA==`).
    DeleteAll,
}

/// Build apex DNSKEY / CDS / CDNSKEY records from keys.
pub fn apex_dnssec_records(
    apex: &str,
    keys: &[DnssecKey],
    now: i64,
    cds_mode: CdsMode,
    emit_cdnskey: bool,
    dnskey_ttl: u32,
    cds_ttl: u32,
    cds_digests: &[crate::crypto::ds::DigestType],
) -> Result<Vec<(RrType, u32, Vec<u8>)>> {
    let mut out = Vec::new();
    for k in keys {
        if k.is_published(now) {
            out.push((types::T_DNSKEY, dnskey_ttl, k.dnskey_rdata()));
        }
    }
    match &cds_mode {
        CdsMode::None => {}
        CdsMode::DeleteAll => {
            // RFC 8078 §4: CDS 0 0 0 00 and CDNSKEY 0 3 0 AA==
            out.push((types::T_CDS, cds_ttl, vec![0, 0, 0, 0]));
            if emit_cdnskey {
                // flags=0, protocol=3, algorithm=0, public key = empty (base64 "AA==" is 0x00)
                out.push((types::T_CDNSKEY, cds_ttl, vec![0, 0, 3, 0, 0]));
            }
        }
        CdsMode::SepKeys { include_tags } => {
            let tag_ok = |tag: u16| match include_tags {
                None => true,
                Some(tags) => tags.contains(&tag),
            };
            if emit_cdnskey {
                for k in keys {
                    if k.is_published(now) && k.signer.is_sep() && tag_ok(k.key_tag) {
                        out.push((types::T_CDNSKEY, cds_ttl, k.dnskey_rdata()));
                    }
                }
            }
            let digests = crate::crypto::ds::cds_digests_or_default(cds_digests);
            for k in keys {
                if k.is_published(now) && k.signer.is_sep() && tag_ok(k.key_tag) {
                    for digest in &digests {
                        let ds = crate::crypto::ds::compute_ds(k, *digest)?;
                        let mut rdata = Vec::new();
                        rdata.extend_from_slice(&ds.key_tag.to_be_bytes());
                        rdata.push(ds.algorithm);
                        rdata.push(ds.digest_type);
                        rdata.extend_from_slice(&ds.digest);
                        out.push((types::T_CDS, cds_ttl, rdata));
                    }
                }
            }
        }
    }
    let _ = apex;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::encode_sort_key;

    fn block(owner: &str, recs: &[RrType]) -> OwnerBlock {
        let mut b = OwnerBlock::new(encode_sort_key(owner, "com.").unwrap(), owner.to_string());
        for &t in recs {
            b.push(t, 3600, vec![0]);
        }
        b
    }

    fn config(denial_nsec3: bool, nsec3_opt_out: bool) -> ZoneScanConfig {
        ZoneScanConfig {
            apex: "com.".into(),
            apex_key: encode_sort_key("com.", "com.").unwrap(),
            serial_policy: SerialPolicy::Keep,
            now_unix: 0,
            nsec3_opt_out,
            denial_nsec3,
            has_zonemd: false,
        }
    }

    #[test]
    fn segment_boundaries_skip_opted_out_owners_and_glue() -> Result<()> {
        let cfg = config(true, true);
        let mut skipped = ZoneScan::new(cfg.clone());
        skipped.push(block("a.branch.com.", &[types::T_NS]))?;
        skipped.push(block("ns.a.branch.com.", &[types::T_A]))?;
        assert!(skipped.finish()?.is_empty());
        assert_eq!(skipped.segment_boundary(), (None, None));

        for (types, class) in [
            (&[types::T_A][..], OwnerClass::Auth),
            (
                &[types::T_NS, types::T_DS][..],
                OwnerClass::SecureDelegation,
            ),
        ] {
            let mut scan = ZoneScan::new(cfg.clone());
            scan.push(block("b.branch.com.", &[types::T_NS]))?;
            let included = block("c.branch.com.", types);
            let key = included.key.clone();
            assert_eq!(scan.push(included)?.len(), 1);
            scan.push(block("d.branch.com.", &[types::T_NS]))?;
            let (first, last) = scan.segment_boundary();
            let (owner, first_key, first_class) = first.unwrap();
            assert_eq!(first_class, class);
            assert_eq!(first_key, key);
            assert_eq!(last, Some(("c.branch.com.".into(), key)));
            let ents = ents_between(
                "com.",
                &cfg.apex_key,
                &owner,
                &first_key,
                "com.",
                &cfg.apex_key,
                true,
                false,
            );
            assert_eq!(
                ents,
                vec![(
                    "branch.com.".into(),
                    encode_sort_key("branch.com.", "com.").unwrap()
                )]
            );
        }
        Ok(())
    }

    #[test]
    fn nsec3_serial_ents_skip_opted_out_branches() -> Result<()> {
        let mut scan = ZoneScan::new(config(true, true));
        scan.push(block("com.", &[types::T_SOA]))?;
        for name in ["a.only.com.", "a.shared.com."] {
            assert_eq!(scan.push(block(name, &[types::T_NS]))?.len(), 1);
        }
        assert!(matches!(
            scan.push(block("b.shared.com.", &[types::T_A]))?.as_slice(),
            [ScanEvent::EmptyNonTerminal { owner, .. }, ScanEvent::Owner { block, .. }]
                if owner == "shared.com." && block.owner == "b.shared.com."
        ));
        assert_eq!(scan.push(block("c.shared.com.", &[types::T_A]))?.len(), 1);
        assert!(scan.finish()?.is_empty());
        Ok(())
    }

    #[test]
    fn nsec3_emits_each_owner_immediately_and_inherits_outer_cut() -> Result<()> {
        for opt_out in [false, true] {
            let mut scan = ZoneScan::new(config(true, opt_out));
            let cut = block("cut.com.", &[types::T_NS]);
            let key = cut.key.clone();
            assert!(matches!(
                scan.push(cut)?.as_slice(),
                [ScanEvent::Owner {
                    class: OwnerClass::InsecureDelegation,
                    next: None,
                    ..
                }]
            ));
            assert_eq!(scan.segment_boundary().0.is_none(), opt_out);
            assert!(scan.finish()?.is_empty());

            let mut next = ZoneScan::new(config(true, opt_out));
            next.set_inherited_cut(Some(key));
            assert!(next
                .push(block("nested.cut.com.", &[types::T_NS]))?
                .is_empty());
            for i in 0..1024 {
                let name = format!("ns{i:04}.cut.com.");
                assert!(matches!(
                    next.push(block(&name, &[types::T_A]))?.as_slice(),
                    [ScanEvent::Owner { class: OwnerClass::Glue, block, sign_types, next: None, .. }]
                        if block.owner == name && sign_types.is_empty()
                ));
            }
            assert_eq!(next.segment_boundary(), (None, None));
            assert!(matches!(
                next.push(block("z.com.", &[types::T_A]))?.as_slice(),
                [ScanEvent::Owner {
                    class: OwnerClass::Auth,
                    next: None,
                    ..
                }]
            ));
            assert!(next.finish()?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn nsec_small_glue_is_inline_after_its_cut() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut scan =
            ZoneScan::with_spill(config(false, false), &dir.path().join("absent"), false);
        assert!(scan.push(block("cut.com.", &[types::T_NS]))?.is_empty());
        assert!(scan.push(block("ns.cut.com.", &[types::T_A]))?.is_empty());
        assert!(matches!(
            scan.push(block("z.com.", &[types::T_A]))?.as_slice(),
            [ScanEvent::Owner { next: Some(next), .. },
             ScanEvent::Owner { class: OwnerClass::Glue, block, .. }]
                if next == "z.com." && block.owner == "ns.cut.com."
        ));
        assert!(matches!(
            scan.finish()?.as_slice(),
            [ScanEvent::Owner { next: None, block, .. }] if block.owner == "z.com."
        ));
        Ok(())
    }

    fn large_glue_group(dir: &Path, direct_io: bool) -> Result<()> {
        let mut scan = ZoneScan::with_spill(config(false, false), dir, direct_io);
        assert!(scan.push(block("a.com.", &[types::T_NS]))?.is_empty());
        for (cut, next) in [("a.com.", Some("b.com.")), ("b.com.", None)] {
            for i in 0..2048 {
                let name = format!("ns{i:04}.{cut}");
                assert!(scan
                    .push(block(&name, &[types::T_A, types::T_AAAA]))?
                    .is_empty());
            }
            let mut events = match next {
                Some(name) => scan.push(block(name, &[types::T_NS]))?,
                None => scan.finish()?,
            };
            let Some(ScanEvent::GlueSpill(mut spill)) = events.pop() else {
                panic!("expected a single glue spill after the cut");
            };
            assert!(matches!(
                events.as_slice(),
                [ScanEvent::Owner { block, next: successor, .. }]
                    if block.owner == cut && successor.as_deref() == next
            ));
            for i in 0..2048 {
                let name = format!("ns{i:04}.{cut}");
                let expected = block(&name, &[types::T_A, types::T_AAAA]);
                assert_eq!(spill.next().unwrap()?.serialize(), expected.serialize());
            }
            assert!(spill.next().is_none());
        }
        assert_eq!(std::fs::read_dir(dir)?.count(), 0);
        Ok(())
    }

    #[test]
    fn nsec_replays_spilled_glue_in_order_at_successor_and_finish() -> Result<()> {
        large_glue_group(tempfile::tempdir()?.path(), false)
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn direct_nsec_glue_when_supported() -> Result<()> {
        for dir in [tempfile::tempdir(), tempfile::tempdir_in(".")] {
            let Ok(dir) = dir else { continue };
            let probe = dir.path().join("probe");
            match crate::mem::SpillWriter::create(&probe, true) {
                Err(err) if err.kind() == std::io::ErrorKind::Unsupported => continue,
                Err(err) => return Err(err.into()),
                Ok(writer) => drop(writer),
            }
            std::fs::remove_file(probe)?;
            return large_glue_group(dir.path(), true);
        }
        eprintln!("skipping direct NSEC glue: no supported filesystem");
        Ok(())
    }

    #[test]
    fn nsec_replays_one_owner_larger_than_a_u16_record_count() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut scan = ZoneScan::with_spill(config(false, false), dir.path(), false);
        scan.push(block("cut.com.", &[types::T_NS]))?;
        let mut glue = block("ns.cut.com.", &[]);
        for i in 0..=u16::MAX as u32 {
            glue.push(types::T_A, 3600, i.to_be_bytes().to_vec());
        }
        scan.push(glue)?;
        let Some(ScanEvent::GlueSpill(mut spill)) = scan.finish()?.pop() else {
            panic!("expected spill for large merged owner");
        };
        let owner = spill.next().unwrap()?;
        assert_eq!(owner.records.len(), u16::MAX as usize + 1);
        for (i, r) in owner.records.iter().enumerate() {
            assert_eq!(r.rdata, (i as u32).to_be_bytes());
        }
        assert!(spill.next().is_none());
        Ok(())
    }

    #[test]
    fn nsec_spills_by_bytes_and_rejects_short_or_trailing_data() -> Result<()> {
        let dir = tempfile::tempdir()?;
        for extra in [false, true] {
            let mut scan = ZoneScan::with_spill(config(false, false), dir.path(), false);
            scan.push(block("a.com.", &[types::T_NS]))?;
            let mut glue = block("ns.a.com.", &[types::T_TXT]);
            glue.records[0].rdata = vec![1; u16::MAX as usize];
            scan.push(glue)?;
            let Some(ScanEvent::GlueSpill(mut spill)) = scan.finish()?.pop() else {
                panic!("one large owner should exceed the inline byte limit");
            };
            let path = std::fs::read_dir(dir.path())?.next().unwrap()?.path();
            let file = std::fs::OpenOptions::new().write(true).open(&path)?;
            let len = file.metadata()?.len();
            file.set_len(if extra { len + 1 } else { len - 1 })?;
            drop(file);
            assert!(spill.next().unwrap().is_err());
            assert!(spill.next().is_none());
            drop(spill);
            assert!(!path.exists());
        }
        Ok(())
    }

    #[test]
    fn delegation_bitmap_excludes_glue_at_cut() {
        let b = block("example.com.", &[types::T_A, types::T_NS, types::T_DS]);
        let bm = bitmap_for_block(&b, OwnerClass::SecureDelegation, true, false);
        assert_eq!(
            bm,
            TypeBitmap::from_types(&[types::T_NS, types::T_DS, types::T_RRSIG])
        );
        assert!(!bm.contains(types::T_A));
    }

    #[test]
    fn insecure_delegation_bitmap_excludes_glue_nsec() {
        let b = block("example.com.", &[types::T_A, types::T_NS]);
        let bm = bitmap_for_block(&b, OwnerClass::InsecureDelegation, false, false);
        assert_eq!(
            bm,
            TypeBitmap::from_types(&[types::T_NS, types::T_RRSIG, types::T_NSEC])
        );
    }

    #[test]
    fn insecure_delegation_bitmap_nsec3_is_ns_only() {
        let b = block("example.com.", &[types::T_A, types::T_NS]);
        let bm = bitmap_for_block(&b, OwnerClass::InsecureDelegation, true, false);
        assert_eq!(bm, TypeBitmap::from_types(&[types::T_NS]));
        assert!(!bm.contains(types::T_RRSIG));
        assert!(!bm.contains(types::T_A));
    }

    #[test]
    fn dname_descendants_are_refused() {
        let mut scan = ZoneScan::new(config(false, false));
        scan.push(block("dn.com.", &[types::T_DNAME, types::T_TXT]))
            .unwrap();
        let err = match scan.push(block("below.dn.com.", &[types::T_A])) {
            Err(e) => e,
            Ok(_) => panic!("DNAME descendant should be refused"),
        };
        assert!(
            err.to_string().contains("occluded"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn cname_with_other_data_is_refused() {
        let mut scan = ZoneScan::new(config(false, false));
        let err = match scan.push(block("www.com.", &[types::T_CNAME, types::T_A])) {
            Err(e) => e,
            Ok(_) => panic!("CNAME with other data should be refused"),
        };
        assert!(
            err.to_string().contains("CNAME"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn mixed_rrset_ttl_is_refused() {
        let mut scan = ZoneScan::new(config(false, false));
        let mut b = block("a.com.", &[types::T_A]);
        b.push(types::T_A, 60, vec![1]);
        let err = match scan.push(b) {
            Err(e) => e,
            Ok(_) => panic!("mixed RRset TTL should be refused"),
        };
        assert!(err.to_string().contains("TTL"), "unexpected error: {err:#}");
    }

    #[test]
    fn auth_bitmap_keeps_all_types() {
        let b = block("www.example.com.", &[types::T_A]);
        let bm = bitmap_for_block(&b, OwnerClass::Auth, true, false);
        assert!(bm.contains(types::T_A) && bm.contains(types::T_RRSIG));
    }

    #[test]
    fn deleg_cut_signs_deleg_and_lists_it_in_the_bitmap() {
        let b = block("child.com.", &[types::T_DELEG, types::T_A]);
        assert_eq!(
            sign_types_for(&b, OwnerClass::SecureDelegation),
            vec![types::T_DELEG]
        );
        let bm = bitmap_for_block(&b, OwnerClass::SecureDelegation, false, false);
        assert!(bm.contains(types::T_DELEG));
        assert!(!bm.contains(types::T_A));
        let mut scan = ZoneScan::new(config(false, false));
        scan.push(block("com.", &[types::T_SOA, types::T_NS]))
            .unwrap();
        scan.push(b).unwrap();
        let flushed = scan.finish().unwrap();
        let class = flushed.iter().find_map(|ev| match ev {
            ScanEvent::Owner { block, class, .. } if block.owner == "child.com." => Some(*class),
            _ => None,
        });
        assert_eq!(class, Some(OwnerClass::SecureDelegation));
    }
}
