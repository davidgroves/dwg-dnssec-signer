use crate::cli::{RolloverArgs, RolloverCmd};
use crate::crypto::rollover::{
    abort_rollover, ack_rollover, advance_rollover, load_roll_state, project_status,
    start_rollover, suggest_ds_for_roll, AckKind, RolloverMethod, StartRolloverOpts, TimingPolicy,
};
use crate::crypto::keyfile::load_keys_from_dir;
use crate::sign::pipeline::parse_time_arg;
use anyhow::{bail, Context, Result};
use time::OffsetDateTime;

pub fn run(args: RolloverArgs) -> Result<()> {
    let wall = OffsetDateTime::now_utc().unix_timestamp();
    let now = parse_time_arg(args.now.as_deref(), wall)?.unwrap_or(wall);
    match args.cmd {
        RolloverCmd::Status { zone, key_dir } => {
            let keys = load_keys_from_dir(&key_dir, &zone)?;
            let status = project_status(&zone, &keys, now, Some(&key_dir))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        RolloverCmd::Start {
            zone,
            key_dir,
            method,
            successor,
            algorithm,
            bits,
            algorithm_csk,
            timing_ttl_dnskey,
            timing_ttl_ds,
            timing_ttl_data,
            timing_signature_validity,
            timing_propagation_delay,
            timing_publish_safety,
            timing_retire_safety,
            timing_parent_registration_delay,
        } => {
            let keys = load_keys_from_dir(&key_dir, &zone)?;
            let method = Some(
                RolloverMethod::parse(&method)
                    .with_context(|| format!("unknown method {method}"))?,
            );
            let algorithm = algorithm
                .as_deref()
                .map(|s| s.parse())
                .transpose()
                .context("parsing --algorithm")?;
            let timing = timing_policy_from_flags(
                timing_ttl_dnskey,
                timing_ttl_ds,
                timing_ttl_data,
                timing_signature_validity,
                timing_propagation_delay,
                timing_publish_safety,
                timing_retire_safety,
                timing_parent_registration_delay,
            );
            let state = start_rollover(
                &zone,
                &key_dir,
                &keys,
                now,
                StartRolloverOpts {
                    method,
                    successor,
                    algorithm,
                    timing: Some(timing),
                    algorithm_csk,
                    bits,
                    purge_deleted_keys: None,
                    ..Default::default()
                },
                None,
            )?;
            println!("{}", serde_json::to_string_pretty(&state)?);
            println!("recommended: {}", state.recommended_action());
            Ok(())
        }
        RolloverCmd::Advance {
            key_dir,
            resign_percent,
            jfdi,
        } => {
            let state = advance_rollover(&key_dir, now, resign_percent, None, jfdi.as_deref())?;
            if state.jfdi_used {
                eprintln!(
                    "*** JFDI USED *** reason: {}",
                    state.jfdi_reason.as_deref().unwrap_or("?")
                );
            }
            println!("{}", serde_json::to_string_pretty(&state)?);
            println!("recommended: {}", state.recommended_action());
            Ok(())
        }
        RolloverCmd::Ack { key_dir, kind } => {
            let kind = AckKind::parse(&kind).with_context(|| format!("unknown ack kind {kind}"))?;
            let state = ack_rollover(&key_dir, kind, now, None)?;
            println!("{}", serde_json::to_string_pretty(&state)?);
            Ok(())
        }
        RolloverCmd::Abort { key_dir } => {
            let state = abort_rollover(&key_dir, now, None)?;
            println!("{}", serde_json::to_string_pretty(&state)?);
            Ok(())
        }
        RolloverCmd::Ds { key_dir } => {
            let _ = load_roll_state(&key_dir)?.context("no rollover state")?;
            let (infos, ds, cds) = suggest_ds_for_roll(&key_dir)?;
            for line in ds {
                println!("{line}");
            }
            for line in cds {
                println!("{line}");
            }
            for k in infos {
                eprintln!(
                    "; key tag={} alg={} role={}",
                    k.key_tag, k.algorithm, k.role
                );
            }
            Ok(())
        }
        RolloverCmd::Show { key_dir } => {
            let Some(state) = load_roll_state(&key_dir)? else {
                bail!("no rollover state in {}", key_dir.display());
            };
            println!("{}", serde_json::to_string_pretty(&state)?);
            println!("recommended: {}", state.recommended_action());
            Ok(())
        }
    }
}

fn timing_policy_from_flags(
    ttl_dnskey: Option<u32>,
    ttl_ds: Option<u32>,
    ttl_data: Option<u32>,
    signature_validity: Option<u32>,
    propagation_delay: Option<u32>,
    publish_safety: Option<u32>,
    retire_safety: Option<u32>,
    parent_registration_delay: Option<u32>,
) -> TimingPolicy {
    let mut t = TimingPolicy::default();
    if let Some(v) = ttl_dnskey {
        t.ttl_dnskey = v;
    }
    if let Some(v) = ttl_ds {
        t.ttl_ds = v;
    }
    if let Some(v) = ttl_data {
        t.ttl_data = v;
    }
    if let Some(v) = signature_validity {
        t.signature_validity = v;
    }
    if let Some(v) = propagation_delay {
        t.propagation_delay = v;
    }
    if let Some(v) = publish_safety {
        t.publish_safety = v;
    }
    if let Some(v) = retire_safety {
        t.retire_safety = v;
    }
    if let Some(v) = parent_registration_delay {
        t.parent_registration_delay = v;
    }
    t
}
