//! Operator-visible rollover phases.

use super::method::RolloverMethod;
use serde::{Deserialize, Serialize};

/// Named phases shared across methods. Not every method visits every phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloverPhase {
    Planned,
    Prepublish,
    DoubleSign,
    CdsPublish,
    WaitParentDs,
    ActivateNew,
    WaitRrsigDrain,
    RetireOld,
    CdsRemoveOld,
    WaitParentDsRemove,
    RemoveOld,
    Revoking,
    WaitTrustAnchor,
    Done,
    Aborted,
    Diverged,
}

impl RolloverPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Prepublish => "prepublish",
            Self::DoubleSign => "double_sign",
            Self::CdsPublish => "cds_publish",
            Self::WaitParentDs => "wait_parent_ds",
            Self::ActivateNew => "activate_new",
            Self::WaitRrsigDrain => "wait_rrsig_drain",
            Self::RetireOld => "retire_old",
            Self::CdsRemoveOld => "cds_remove_old",
            Self::WaitParentDsRemove => "wait_parent_ds_remove",
            Self::RemoveOld => "remove_old",
            Self::Revoking => "revoking",
            Self::WaitTrustAnchor => "wait_trust_anchor",
            Self::Done => "done",
            Self::Aborted => "aborted",
            Self::Diverged => "diverged",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Done | Self::Aborted)
    }

    /// Human-readable explanation for status UIs.
    pub fn description(self) -> &'static str {
        match self {
            Self::Planned => "Rollover planned; timings not yet applied",
            Self::Prepublish => {
                "Successor published in DNSKEY but not yet signing (live DNSKEY probe when configured)"
            }
            Self::DoubleSign => {
                "Old and new keys both actively signing (live DNSKEY probe when configured)"
            }
            Self::CdsPublish => "Publishing CDS/CDNSKEY for the parent to consume",
            Self::WaitParentDs => {
                "Waiting for new DS at the parent (live probe when configured, then ack / parental agent)"
            }
            Self::ActivateNew => {
                "Successor is (or becomes) the active signer (live DNSKEY probe when configured)"
            }
            Self::WaitRrsigDrain => "Waiting for signatures by the old key to expire",
            Self::RetireOld => "Old key marked Inactive (no longer signing)",
            Self::CdsRemoveOld => "Updating CDS/CDNSKEY to drop the old key",
            Self::WaitParentDsRemove => {
                "Waiting for old DS removal at the parent (live probe when configured, then ack / parental agent)"
            }
            Self::RemoveOld => "Old key Delete/unpublish from DNSKEY",
            Self::Revoking => "REVOKE bit set on the emergency key",
            Self::WaitTrustAnchor => "Waiting for trust-anchor / parent acknowledgement",
            Self::Done => "Rollover completed",
            Self::Aborted => "Rollover aborted",
            Self::Diverged => "Key timings diverge from the recorded roll schedule",
        }
    }
}

/// Happy-path phase sequence for a method (includes Planned … Done).
pub fn phase_path(method: RolloverMethod) -> Vec<RolloverPhase> {
    use RolloverPhase::*;
    let mut out = vec![Planned];
    let mut cur = Planned;
    while let Some(n) = next_phase(method, cur) {
        out.push(n);
        cur = n;
        if n.is_terminal() {
            break;
        }
    }
    out
}

/// Next phase in the method's happy path (ignoring blockers).
pub fn next_phase(method: RolloverMethod, phase: RolloverPhase) -> Option<RolloverPhase> {
    use RolloverPhase::*;
    match method {
        RolloverMethod::ZskPrePublication => match phase {
            Planned => Some(Prepublish),
            Prepublish => Some(ActivateNew),
            ActivateNew => Some(WaitRrsigDrain),
            WaitRrsigDrain => Some(RetireOld),
            RetireOld => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
        RolloverMethod::ZskDoubleSignature => match phase {
            Planned => Some(DoubleSign),
            DoubleSign => Some(RetireOld),
            RetireOld => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
        RolloverMethod::KskDoubleDs => match phase {
            Planned => Some(Prepublish),
            Prepublish => Some(CdsPublish),
            CdsPublish => Some(WaitParentDs),
            WaitParentDs => Some(ActivateNew),
            ActivateNew => Some(CdsRemoveOld),
            CdsRemoveOld => Some(WaitParentDsRemove),
            WaitParentDsRemove => Some(RetireOld),
            RetireOld => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
        RolloverMethod::KskDoubleKsk | RolloverMethod::KskDoubleRrset => match phase {
            Planned => Some(DoubleSign),
            DoubleSign => Some(CdsPublish),
            CdsPublish => Some(WaitParentDs),
            WaitParentDs => Some(CdsRemoveOld),
            CdsRemoveOld => Some(WaitParentDsRemove),
            WaitParentDsRemove => Some(RetireOld),
            RetireOld => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
        RolloverMethod::Csk => match phase {
            Planned => Some(Prepublish),
            Prepublish => Some(CdsPublish),
            CdsPublish => Some(WaitParentDs),
            WaitParentDs => Some(ActivateNew),
            ActivateNew => Some(WaitRrsigDrain),
            WaitRrsigDrain => Some(CdsRemoveOld),
            CdsRemoveOld => Some(WaitParentDsRemove),
            WaitParentDsRemove => Some(RetireOld),
            RetireOld => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
        RolloverMethod::Algorithm => match phase {
            // Liberal path: start already publishes+activates into DoubleSign.
            // Keep Prepublish→DoubleSign so an older/broken start can recover.
            Planned | Prepublish => Some(DoubleSign),
            DoubleSign => Some(CdsPublish),
            CdsPublish => Some(WaitParentDs),
            WaitParentDs => Some(WaitRrsigDrain),
            WaitRrsigDrain => Some(CdsRemoveOld),
            CdsRemoveOld => Some(WaitParentDsRemove),
            WaitParentDsRemove => Some(RetireOld),
            RetireOld => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
        RolloverMethod::EmergencyRevoke => match phase {
            Planned => Some(Revoking),
            Revoking => Some(WaitTrustAnchor),
            WaitTrustAnchor => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
        RolloverMethod::GoInsecure => match phase {
            Planned => Some(CdsPublish),
            CdsPublish => Some(WaitParentDsRemove),
            WaitParentDsRemove => Some(WaitRrsigDrain),
            WaitRrsigDrain => Some(RemoveOld),
            RemoveOld => Some(Done),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_insecure_phase_path() {
        use RolloverPhase::*;
        assert_eq!(
            phase_path(RolloverMethod::GoInsecure),
            vec![
                Planned,
                CdsPublish,
                WaitParentDsRemove,
                WaitRrsigDrain,
                RemoveOld,
                Done
            ]
        );
    }
}
