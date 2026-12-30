use crate::cli::DsArgs;
use crate::crypto::ds::{compute_ds, compute_ds_from_dnskey_rdata};
use crate::crypto::keyfile::{compute_key_tag, load_key_pair};
use anyhow::{bail, Context, Result};
use base64::Engine;
use std::fs::File;
use std::io::{BufRead, BufReader};

pub fn run(args: DsArgs) -> Result<()> {
    if let Some(path) = &args.from_zone {
        return run_from_zone(&args, path);
    }
    let key_path = args.key.as_ref().context("--key is required")?;
    let key = load_key_pair(key_path)?;
    let ds = compute_ds(&key, args.digest)?;
    println!("{}", ds.to_presentation());
    if args.cds {
        println!("{}", ds.to_cds_presentation());
    }
    if args.cdnskey {
        println!("{}", key.to_cdnskey_presentation());
    }
    Ok(())
}

fn run_from_zone(args: &DsArgs, path: &std::path::Path) -> Result<()> {
    let zone = args
        .zone
        .as_deref()
        .context("--zone is required with --from-zone")?;
    let mut zone = zone.to_ascii_lowercase();
    if !zone.ends_with('.') {
        zone.push('.');
    }
    let keys = load_apex_dnskeys(path, &zone, args.all_keys)?;
    if keys.is_empty() {
        bail!(
            "no matching DNSKEY records for {zone} in {}",
            path.display()
        );
    }
    for k in keys {
        let ds =
            compute_ds_from_dnskey_rdata(&zone, k.key_tag, k.algorithm, &k.rdata, args.digest)?;
        println!("{}", ds.to_presentation());
        if args.cds {
            println!("{}", ds.to_cds_presentation());
        }
        if args.cdnskey {
            println!(
                "{zone} 3600 IN CDNSKEY {} {} {} {}",
                k.flags,
                k.protocol,
                k.algorithm,
                base64::engine::general_purpose::STANDARD.encode(&k.public_key)
            );
        }
    }
    Ok(())
}

struct ApexDnskey {
    flags: u16,
    protocol: u8,
    algorithm: u8,
    key_tag: u16,
    public_key: Vec<u8>,
    rdata: Vec<u8>,
}

fn load_apex_dnskeys(
    path: &std::path::Path,
    zone: &str,
    all_keys: bool,
) -> Result<Vec<ApexDnskey>> {
    let file = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in BufReader::new(file).lines().enumerate() {
        let line = line.with_context(|| format!("reading {} line {}", path.display(), n + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        let parts: Vec<&str> = trimmed
            .split(';')
            .next()
            .expect("split always yields at least one item")
            .split_whitespace()
            .collect();
        if parts.len() < 6 {
            continue;
        }
        let mut i = 0;
        let owner = parts[i];
        i += 1;
        if parts.get(i).is_some_and(|p| p.parse::<u32>().is_ok()) {
            i += 1;
        }
        if parts.get(i).is_some_and(|p| p.eq_ignore_ascii_case("IN")) {
            i += 1;
        }
        if !parts
            .get(i)
            .is_some_and(|p| p.eq_ignore_ascii_case("DNSKEY"))
        {
            continue;
        }
        i += 1;
        if parts.len() < i + 4 {
            continue;
        }
        let mut owner_n = owner.to_ascii_lowercase();
        if owner_n == "@" {
            owner_n = zone.to_string();
        } else if !owner_n.ends_with('.') {
            owner_n.push('.');
        }
        if owner_n != zone {
            continue;
        }
        let flags: u16 = parts[i]
            .parse()
            .with_context(|| format!("DNSKEY flags on line {}", n + 1))?;
        let protocol: u8 = parts[i + 1]
            .parse()
            .with_context(|| format!("DNSKEY protocol on line {}", n + 1))?;
        let algorithm: u8 = parts[i + 2]
            .parse()
            .with_context(|| format!("DNSKEY algorithm on line {}", n + 1))?;
        let b64 = parts[i + 3..].join("");
        let public_key = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .with_context(|| format!("DNSKEY public key on line {}", n + 1))?;
        let sep = flags & 1 == 1;
        if !all_keys && !sep {
            continue;
        }
        let key_tag = compute_key_tag(flags, protocol, algorithm, &public_key);
        let mut rdata = Vec::with_capacity(4 + public_key.len());
        rdata.extend_from_slice(&flags.to_be_bytes());
        rdata.push(protocol);
        rdata.push(algorithm);
        rdata.extend_from_slice(&public_key);
        out.push(ApexDnskey {
            flags,
            protocol,
            algorithm,
            key_tag,
            public_key,
            rdata,
        });
    }
    Ok(out)
}
