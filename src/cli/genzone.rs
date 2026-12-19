use crate::cli::GenzoneArgs;
use crate::simd::genzone::{emit_com_like_zone, ApexNs, GenZoneOpts};
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::time::Instant;

pub fn run(args: GenzoneArgs) -> Result<()> {
    if !(0.0..=1.0).contains(&args.secure_frac) {
        bail!("--secure-frac must be in [0, 1]");
    }
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }

    let nameservers = parse_nameservers(&args.ns, &args.glue)?;
    let opts = GenZoneOpts {
        owners: args.owners,
        secure_frac: args.secure_frac,
        apex: args.apex.clone(),
        nameservers,
    }
    .normalized();

    let file = File::create(&args.output)
        .with_context(|| format!("creating {}", args.output.display()))?;
    let mut writer = BufWriter::with_capacity(1 << 20, file);

    let t0 = Instant::now();
    let n = emit_com_like_zone(&mut writer, &opts)
        .with_context(|| format!("writing {}", args.output.display()))?;
    writer.flush()?;
    let elapsed = t0.elapsed();

    if args.progress {
        let secure = opts.secure_count();
        eprintln!(
            "genzone: wrote {n} owners ({secure} secure, frac={}) under {} -> {} in {:.3}s",
            opts.secure_frac,
            opts.apex,
            args.output.display(),
            elapsed.as_secs_f64()
        );
    } else {
        eprintln!(
            "wrote {n} owners under {} -> {}",
            opts.apex,
            args.output.display()
        );
    }
    Ok(())
}

fn parse_nameservers(ns_flags: &[String], glue_flags: &[String]) -> Result<Vec<ApexNs>> {
    if ns_flags.is_empty() && glue_flags.is_empty() {
        return Ok(Vec::new());
    }
    if ns_flags.is_empty() {
        bail!("--glue requires at least one --ns");
    }

    let mut order = Vec::new();
    let mut by_name: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    for raw in ns_flags {
        let (name, addr) = split_name_addr(raw, "--ns")?;
        let name = absolute_cli_name(&name);
        if by_name.contains_key(&name) {
            bail!("duplicate --ns {name}");
        }
        order.push(name.clone());
        let mut addrs = Vec::new();
        if let Some(addr) = addr {
            addrs.push(addr);
        }
        by_name.insert(name, addrs);
    }
    for raw in glue_flags {
        let (name, addr) = split_name_addr(raw, "--glue")?;
        let name = absolute_cli_name(&name);
        let Some(addr) = addr else {
            bail!("--glue expects NAME=ADDR, got {raw}");
        };
        let Some(addrs) = by_name.get_mut(&name) else {
            bail!("--glue {name} does not match any --ns");
        };
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }

    Ok(order
        .into_iter()
        .map(|name| ApexNs {
            addrs: by_name.remove(&name).unwrap_or_default(),
            name,
        })
        .collect())
}

fn split_name_addr(raw: &str, flag: &str) -> Result<(String, Option<IpAddr>)> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("{flag} value must not be empty");
    }
    if let Some((name, addr)) = raw.split_once('=') {
        let name = name.trim();
        let addr = addr.trim();
        if name.is_empty() || addr.is_empty() {
            bail!("{flag} expects NAME or NAME=ADDR, got {raw}");
        }
        let ip: IpAddr = addr
            .parse()
            .with_context(|| format!("{flag} glue address {addr}"))?;
        Ok((name.to_string(), Some(ip)))
    } else if flag == "--glue" {
        bail!("--glue expects NAME=ADDR, got {raw}");
    } else {
        Ok((raw.to_string(), None))
    }
}

fn absolute_cli_name(name: &str) -> String {
    let mut out = name.trim().to_ascii_lowercase();
    if !out.ends_with('.') {
        out.push('.');
    }
    out
}
