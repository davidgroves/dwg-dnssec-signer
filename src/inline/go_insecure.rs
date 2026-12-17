//! Apply go-insecure strip when a roll advances into `RemoveOld`.

use crate::crypto::rollover::{RollState, RolloverPhase};
use crate::inline::dnssec_mode::DnssecMode;
use crate::inline::ingress;
use crate::inline::serve::ZoneRuntime;
use anyhow::Result;

/// If `roll` just entered `RemoveOld` on a go-insecure method, strip DNSSEC and
/// switch the runtime to durable `unsign`.
pub fn maybe_apply_go_insecure_strip(rt: &mut ZoneRuntime, roll: &RollState) -> Result<bool> {
    if !roll.method.is_go_insecure() || roll.phase != RolloverPhase::RemoveOld {
        return Ok(false);
    }
    if rt.dnssec_mode.is_unsign() {
        // Already stripped (idempotent re-entry).
        return Ok(false);
    }
    ingress::strip_local_dnssec(&mut rt.zone)?;
    rt.dnssec_mode = DnssecMode::Unsign;
    rt.resign.enabled = false;
    rt.zonemd = None;
    rt.merkle3 = None;
    let _ = rt.persist_dnssec_mode();
    crate::inline::observe::emit_lifecycle(
        "zone.go_insecure_strip",
        &[
            ("zone", serde_json::json!(rt.apex())),
            ("roll_id", serde_json::json!(roll.id.as_str())),
            ("phase", serde_json::json!(roll.phase.as_str())),
        ],
    );
    Ok(true)
}
