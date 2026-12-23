//! Poll the parent until the DS set reflects the requested change.

use super::ds::DsSpec;
use crate::inline::parent_ds::{query_parent_ds, ObservedDs, ParentDsConfig};
use crate::inline::tsig::TsigKey;
use anyhow::{bail, Result};
use std::time::{Duration, Instant};

/// Whether `observed` satisfies the expectation (all `present` seen, no `absent` seen).
pub fn ds_expectation_met(observed: &[ObservedDs], present: &[DsSpec], absent: &[DsSpec]) -> bool {
    present
        .iter()
        .all(|p| observed.iter().any(|o| p.matches_observed(o)))
        && absent
            .iter()
            .all(|a| !observed.iter().any(|o| a.matches_observed(o)))
}

/// Block until the parent DS RRset at `child` has every `present` DS and none of
/// `absent`, or `timeout` elapses.
pub fn wait_for_ds(
    parent: &ParentDsConfig,
    child: &str,
    present: &[DsSpec],
    absent: &[DsSpec],
    timeout: Duration,
    interval: Duration,
    tsig: Option<&TsigKey>,
) -> Result<Vec<ObservedDs>> {
    wait_for_ds_with(
        || query_parent_ds(parent, child, tsig),
        child,
        present,
        absent,
        timeout,
        interval,
    )
}

/// [`wait_for_ds`] with a caller-supplied observation (e.g. every parent NS).
pub fn wait_for_ds_with(
    observe: impl Fn() -> Result<Vec<ObservedDs>>,
    child: &str,
    present: &[DsSpec],
    absent: &[DsSpec],
    timeout: Duration,
    interval: Duration,
) -> Result<Vec<ObservedDs>> {
    let deadline = Instant::now() + timeout;
    loop {
        let last: String = match observe() {
            Ok(obs) => {
                if ds_expectation_met(&obs, present, absent) {
                    return Ok(obs);
                }
                format!(
                    "parent DS set = [{}]",
                    obs.iter()
                        .map(|o| format!("{} {} {}", o.key_tag, o.algorithm, o.digest_type))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
            Err(e) => format!("{e:#}"),
        };
        if Instant::now() >= deadline {
            bail!("timed out waiting for parent DS at {child}: {last}");
        }
        std::thread::sleep(interval);
    }
}
