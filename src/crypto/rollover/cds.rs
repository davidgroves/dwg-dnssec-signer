//! Phase-aware CDS/CDNSKEY selection shared by offline `sign` and inline.

use super::phase::RolloverPhase;
use super::state::RollState;
use crate::zone::scan::CdsMode;

/// CDS/CDNSKEY overlay for an in-progress parent-DS roll.
///
/// Returns `None` when the roll does not override CDS (caller keeps its base
/// policy — typically no CDS for inline, or all-SEP CDS for offline `--cds`
/// with no active roll). Returns `Some` when the phase gates CDS emission.
pub fn roll_cds_overlay(state: &RollState) -> Option<(CdsMode, bool)> {
    if state.cds_delete_all && !state.phase.is_terminal() {
        return Some((CdsMode::DeleteAll, true));
    }
    if !state.method.requires_parent_ds_ack() {
        return None;
    }
    if matches!(
        state.phase,
        RolloverPhase::Done
            | RolloverPhase::Aborted
            | RolloverPhase::Planned
            | RolloverPhase::Prepublish
            | RolloverPhase::DoubleSign
    ) {
        // Early / terminal: suppress CDS so offline `sign --cds` does not
        // advertise during double_sign. Inline keeps its base (also None).
        return Some((CdsMode::None, false));
    }
    let after_remove = matches!(
        state.phase,
        RolloverPhase::CdsRemoveOld
            | RolloverPhase::WaitParentDsRemove
            | RolloverPhase::RetireOld
            | RolloverPhase::RemoveOld
            | RolloverPhase::Revoking
            | RolloverPhase::WaitTrustAnchor
    );
    let tags = if after_remove {
        state.new_key_tags.clone()
    } else {
        let mut t = state.old_key_tags.clone();
        t.extend(state.new_key_tags.iter().copied());
        t.sort_unstable();
        t.dedup();
        t
    };
    Some((
        CdsMode::SepKeys {
            include_tags: Some(tags),
        },
        true,
    ))
}
