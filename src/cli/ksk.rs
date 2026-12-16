//! Opt-in air-gapped KSK ceremony commands.

use crate::cli::{KskArgs, KskCmd};
use crate::crypto::keyfile::load_keys_from_dir;
use crate::crypto::offline_ksk::{
    build_ksr, coverage_remaining, export_public_stub, load_skr_store, parse_ksr, parse_skr,
    save_skr_store, sign_ksr, verify_skr_against_keys, zsk_from_key, CeremonyPolicy, SkrStore,
    DEFAULT_SLOT_SECS, DEFAULT_VALIDITY_SECS,
};
use crate::sign::pipeline::parse_time_arg;
use anyhow::{bail, ensure, Context, Result};
use time::OffsetDateTime;

pub fn run(args: KskArgs) -> Result<()> {
    let wall = OffsetDateTime::now_utc().unix_timestamp();
    match args.cmd {
        KskCmd::ExportPublic { key, out_dir } => {
            let base = export_public_stub(&key, &out_dir)?;
            println!("{}", base.display());
            Ok(())
        }
        KskCmd::Request {
            zone,
            key_dir,
            output,
            from,
            to,
            slot_secs,
            validity_secs,
            dnskey_ttl,
            id,
            previous_skr,
        } => {
            let now = wall;
            let from = parse_time_arg(from.as_deref(), now)?.unwrap_or(now);
            let to = parse_time_arg(to.as_deref(), now)?.unwrap_or(now + 90 * 86400);
            let keys = load_keys_from_dir(&key_dir, &zone)?;
            let zsks: Vec<_> = keys
                .iter()
                .filter(|k| !k.signer.is_sep() && k.is_published(from))
                .map(zsk_from_key)
                .collect::<Result<_>>()?;
            ensure!(!zsks.is_empty(), "no published ZSKs in {key_dir:?} at --from");
            let previous_skr_hash = if let Some(path) = previous_skr {
                let txt = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let skr = parse_skr(&txt)?;
                skr.body_hash()?
            } else if let Some(store) = load_skr_store(&key_dir)? {
                store.skr()?.body_hash()?
            } else {
                String::new()
            };
            let id = id.unwrap_or_else(|| {
                format!(
                    "ksr-{}",
                    OffsetDateTime::now_utc()
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_else(|_| now.to_string())
                )
            });
            let policy = CeremonyPolicy {
                dnskey_ttl,
                slot_secs: slot_secs.unwrap_or(DEFAULT_SLOT_SECS),
                validity_secs: validity_secs.unwrap_or(DEFAULT_VALIDITY_SECS),
                algorithms: Vec::new(),
            };
            let ksr = build_ksr(&zone, &id, &previous_skr_hash, policy, from, to, &zsks)?;
            ksr.write(&output)?;
            eprintln!(
                "wrote KSR {} ({} bundles, {} ZSKs) → {}",
                ksr.id,
                ksr.bundles.len(),
                zsks.len(),
                output.display()
            );
            Ok(())
        }
        KskCmd::Sign {
            ksr,
            key_dir,
            zone,
            output,
            id,
            cds,
            cdnskey,
            now,
        } => {
            let now = parse_time_arg(now.as_deref(), wall)?.unwrap_or(wall);
            let txt = std::fs::read_to_string(&ksr)
                .with_context(|| format!("reading KSR {}", ksr.display()))?;
            let ksr_parsed = parse_ksr(&txt)?;
            let zone = zone.unwrap_or_else(|| ksr_parsed.zone.clone());
            ensure!(
                zone.trim_end_matches('.').eq_ignore_ascii_case(
                    ksr_parsed.zone.trim_end_matches('.')
                ),
                "--zone {zone} does not match KSR zone {}",
                ksr_parsed.zone
            );
            let keys = load_keys_from_dir(&key_dir, &zone)?;
            let ksks: Vec<_> = keys
                .iter()
                .filter(|k| k.signer.is_sep() && !k.signer.is_offline())
                .cloned()
                .collect();
            ensure!(
                !ksks.is_empty(),
                "air-gap key_dir needs real KSK private material (not Engine: offline)"
            );
            // Operator review: print fingerprints.
            eprintln!("KSR id: {}", ksr_parsed.id);
            eprintln!("Zone: {}", ksr_parsed.zone);
            eprintln!("Bundles: {}", ksr_parsed.bundles.len());
            for (i, b) in ksr_parsed.bundles.iter().enumerate() {
                eprintln!(
                    "  bundle {}: inception={} expiration={} zsks={}",
                    i + 1,
                    b.inception,
                    b.expiration,
                    b.zsks.len()
                );
                for z in &b.zsks {
                    eprintln!(
                        "    ZSK tag={} alg={} flags={}",
                        z.key_tag, z.algorithm, z.flags
                    );
                }
            }
            for k in &ksks {
                eprintln!(
                    "  KSK tag={} alg={} file={}",
                    k.key_tag,
                    k.algorithm.number(),
                    k.key_file.display()
                );
            }
            let skr_id = id.unwrap_or_else(|| format!("skr-{}", ksr_parsed.id));
            let skr = sign_ksr(
                &ksr_parsed,
                &ksks,
                now,
                cds,
                cdnskey,
                &skr_id,
            )?;
            skr.write(&output)?;
            eprintln!("wrote SKR {} → {}", skr.id, output.display());
            Ok(())
        }
        KskCmd::Import {
            skr,
            key_dir,
            zone,
        } => {
            let txt = std::fs::read_to_string(&skr)
                .with_context(|| format!("reading SKR {}", skr.display()))?;
            let parsed = parse_skr(&txt)?;
            let zone = zone.unwrap_or_else(|| parsed.zone.clone());
            ensure!(
                zone.trim_end_matches('.').eq_ignore_ascii_case(
                    parsed.zone.trim_end_matches('.')
                ),
                "--zone does not match SKR zone"
            );
            let keys = load_keys_from_dir(&key_dir, &zone)?;
            let offline: Vec<_> = keys
                .iter()
                .filter(|k| k.signer.is_offline())
                .cloned()
                .collect();
            ensure!(
                !offline.is_empty(),
                "key_dir has no Engine: offline stubs; run ksk export-public on the air gap first"
            );
            verify_skr_against_keys(&parsed, &offline)?;
            let prev_hash = load_skr_store(&key_dir)?
                .map(|s| s.skr().ok().and_then(|p| p.body_hash().ok()))
                .flatten()
                .unwrap_or_default();
            let store = SkrStore::from_skr(&parsed, &prev_hash)?;
            save_skr_store(&key_dir, &store)?;
            // Also copy presentation next to the store for `sign --skr`.
            let skr_copy = key_dir.join(format!("{}.skr", parsed.id));
            std::fs::write(&skr_copy, &store.skr_text)
                .with_context(|| format!("writing {}", skr_copy.display()))?;
            eprintln!(
                "imported SKR {} ({} bundles); use --skr {}",
                parsed.id,
                parsed.bundles.len(),
                skr_copy.display()
            );
            Ok(())
        }
        KskCmd::Show {
            key_dir,
            skr,
            zone,
            now,
        } => {
            let now = parse_time_arg(now.as_deref(), wall)?.unwrap_or(wall);
            let parsed = if let Some(path) = skr {
                let txt = std::fs::read_to_string(&path)?;
                parse_skr(&txt)?
            } else if let Some(dir) = key_dir {
                let store = load_skr_store(&dir)?.context("no .dwg-skr.json in key_dir")?;
                store.skr()?
            } else {
                bail!("pass --skr or --key-dir");
            };
            if let Some(z) = zone {
                ensure!(
                    z.trim_end_matches('.')
                        .eq_ignore_ascii_case(parsed.zone.trim_end_matches('.')),
                    "zone mismatch"
                );
            }
            println!("skr_id={}", parsed.id);
            println!("zone={}", parsed.zone);
            println!("ksr_id={}", parsed.ksr_id);
            println!("bundles={}", parsed.bundles.len());
            println!("coverage_remaining_secs={}", coverage_remaining(&parsed, now));
            for (i, b) in parsed.bundles.iter().enumerate() {
                println!(
                    "bundle[{}]: inception={} expiration={} dnskeys={} cds={} rrsigs={}",
                    i + 1,
                    b.inception,
                    b.expiration,
                    b.dnskeys.len(),
                    b.cds.len(),
                    b.rrsigs.len()
                );
            }
            Ok(())
        }
    }
}
