use crate::cli::SettimeArgs;
use crate::crypto::keyfile::{load_key_pair, parse_bind_time};
use crate::crypto::settime::{set_key_timing, KeyTimingUpdate};
use anyhow::{bail, Context, Result};

fn parse_time(s: &str) -> Result<i64> {
    parse_bind_time(s).with_context(|| format!("invalid time {s} (want YYYYMMDDHHMMSS or unix)"))
}

fn print_timing(key: &crate::crypto::keyfile::DnssecKey) {
    println!(
        "{} tag={} publish={:?} activate={:?} inactive={:?} delete={:?}",
        key.key_file.display(),
        key.key_tag,
        key.publish,
        key.activate,
        key.inactive,
        key.delete
    );
}

pub fn run(args: SettimeArgs) -> Result<()> {
    if args.print {
        print_timing(&load_key_pair(&args.key)?);
        return Ok(());
    }
    let mut update = KeyTimingUpdate::default();
    if let Some(t) = &args.publish {
        update.publish = Some(Some(parse_time(t)?));
    }
    if let Some(t) = &args.activate {
        update.activate = Some(Some(parse_time(t)?));
    }
    if let Some(t) = &args.inactive {
        if t.eq_ignore_ascii_case("none") {
            update = update.clear_inactive();
        } else {
            update.inactive = Some(Some(parse_time(t)?));
        }
    }
    if let Some(t) = &args.delete {
        if t.eq_ignore_ascii_case("none") {
            update = update.clear_delete();
        } else {
            update.delete = Some(Some(parse_time(t)?));
        }
    }
    if update.publish.is_none()
        && update.activate.is_none()
        && update.inactive.is_none()
        && update.delete.is_none()
    {
        bail!("specify --print or at least one of --publish --activate --inactive --delete");
    }
    let key = set_key_timing(&args.key, &update)?;
    print_timing(&key);
    Ok(())
}
