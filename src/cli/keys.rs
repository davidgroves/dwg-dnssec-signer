//! Offline `keys` subcommand: list / import / export / migrate / backup / restore.

use crate::cli::{KeysArgs, KeysCmd};
use crate::crypto::store::{
    backup_keys, export_keys_to_dir, generate_x25519_keypair, import_key_pair_files,
    import_keys_from_dir, import_signer_dump_keys, load_x25519_private, migrate_zone, open_store,
    restore_keys, ConflictPolicy, KeyBackend, OpenCredentials, OpenStoreOpts, SealCredentials,
    X25519Public,
};
use anyhow::{bail, Context, Result};
use std::path::PathBuf;

fn conflict_policy(replace: bool, skip: bool) -> Result<ConflictPolicy> {
    if replace && skip {
        bail!("--replace and --skip are mutually exclusive");
    }
    Ok(if replace {
        ConflictPolicy::Replace
    } else if skip {
        ConflictPolicy::Skip
    } else {
        ConflictPolicy::Error
    })
}

fn open_from_args(
    backend: &str,
    key_dir: Option<PathBuf>,
    keys_db: Option<PathBuf>,
    kek_file: Option<PathBuf>,
    kek_passphrase: Option<String>,
    kek_tpm: Option<PathBuf>,
    kek_tpm_server: Option<String>,
) -> Result<std::sync::Arc<dyn crate::crypto::store::KeyStore>> {
    let backend =
        KeyBackend::parse(backend).with_context(|| format!("unknown backend {backend}"))?;
    open_store(&OpenStoreOpts {
        backend,
        key_dir,
        store_path: keys_db,
        kek_file,
        kek_passphrase,
        kek_tpm,
        kek_tpm_server,
    })
}

fn install_hsm_config(path: Option<&PathBuf>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let cfg = crate::crypto::hsm::load_hsm_config_file(path)
        .with_context(|| format!("loading --hsm-config {}", path.display()))?;
    let reg = crate::crypto::hsm::HsmRegistry::from_config(&cfg)?;
    crate::crypto::hsm::set_global_hsm(Some(std::sync::Arc::new(reg)));
    Ok(())
}

pub fn run(args: KeysArgs) -> Result<()> {
    install_hsm_config(args.hsm_config.as_ref())?;
    match args.cmd {
        KeysCmd::List {
            zone,
            backend,
            key_dir,
            keys_db,
            kek_file,
            kek_passphrase,
            kek_tpm,
            kek_tpm_server,
        } => {
            let store = open_from_args(
                &backend,
                key_dir,
                keys_db,
                kek_file,
                kek_passphrase,
                kek_tpm,
                kek_tpm_server,
            )?;
            let keys = store.list(&zone)?;
            for k in keys {
                println!(
                    "{} tag={} alg={} sep={} spare={} engine_hint={}",
                    k.name,
                    k.key_tag,
                    k.algorithm.number(),
                    k.signer.is_sep(),
                    k.spare,
                    k.private_file.display()
                );
            }
            Ok(())
        }
        KeysCmd::Import {
            zone,
            from_dir,
            from_key,
            from_dump,
            backend,
            key_dir,
            keys_db,
            kek_file,
            kek_passphrase,
            kek_tpm,
            kek_tpm_server,
            replace,
            skip,
        } => {
            let policy = conflict_policy(replace, skip)?;
            let store = open_from_args(
                &backend,
                key_dir,
                keys_db,
                kek_file,
                kek_passphrase,
                kek_tpm,
                kek_tpm_server,
            )?;
            let report = if let Some(dir) = from_dir {
                import_keys_from_dir(store.as_ref(), &dir, &zone, policy)?
            } else if let Some(base) = from_key {
                import_key_pair_files(store.as_ref(), &base, policy)?
            } else if let Some(dump_path) = from_dump {
                let txt = std::fs::read_to_string(&dump_path)
                    .with_context(|| format!("reading {}", dump_path.display()))?;
                let v: serde_json::Value = serde_json::from_str(&txt)?;
                let keys = v
                    .get("keys")
                    .and_then(|k| serde_json::from_value(k.clone()).ok())
                    .context("dump JSON missing keys map")?;
                let scratch =
                    std::env::temp_dir().join(format!("dwg-keys-import-{}", std::process::id()));
                let report =
                    import_signer_dump_keys(store.as_ref(), &keys, Some(&zone), policy, &scratch)?;
                let _ = std::fs::remove_dir_all(&scratch);
                report
            } else {
                bail!("specify --from-dir, --from-key, or --from-dump");
            };
            println!(
                "imported={} replaced={} skipped={}",
                report.imported, report.replaced, report.skipped
            );
            Ok(())
        }
        KeysCmd::Export {
            zone,
            out_dir,
            backend,
            key_dir,
            keys_db,
            kek_file,
            kek_passphrase,
            kek_tpm,
            kek_tpm_server,
        } => {
            let store = open_from_args(
                &backend,
                key_dir,
                keys_db,
                kek_file,
                kek_passphrase,
                kek_tpm,
                kek_tpm_server,
            )?;
            let n = export_keys_to_dir(store.as_ref(), &zone, &out_dir)?;
            println!("exported={n} -> {}", out_dir.display());
            Ok(())
        }
        KeysCmd::Migrate {
            zone,
            from_backend,
            from_key_dir,
            from_keys_db,
            to_backend,
            to_key_dir,
            to_keys_db,
            kek_file,
            kek_passphrase,
            kek_tpm,
            kek_tpm_server,
            replace,
        } => {
            let from = open_from_args(
                &from_backend,
                from_key_dir,
                from_keys_db,
                kek_file.clone(),
                kek_passphrase.clone(),
                kek_tpm.clone(),
                kek_tpm_server.clone(),
            )?;
            let to = open_from_args(
                &to_backend,
                to_key_dir,
                to_keys_db,
                kek_file,
                kek_passphrase,
                kek_tpm,
                kek_tpm_server,
            )?;
            let policy = if replace {
                ConflictPolicy::Replace
            } else {
                ConflictPolicy::Error
            };
            let report = migrate_zone(from.as_ref(), to.as_ref(), &zone, policy)?;
            println!(
                "migrated imported={} replaced={} skipped={}",
                report.imported, report.replaced, report.skipped
            );
            Ok(())
        }
        KeysCmd::Backup {
            zone,
            output,
            mode,
            backend,
            key_dir,
            keys_db,
            kek_file,
            kek_passphrase,
            kek_tpm,
            kek_tpm_server,
            operator_a_pub,
            operator_b_pub,
            dest_pub,
            passphrase,
        } => {
            let store = open_from_args(
                &backend,
                key_dir,
                keys_db,
                kek_file,
                kek_passphrase,
                kek_tpm,
                kek_tpm_server,
            )?;
            let creds = match mode.as_str() {
                "a1" | "split" | "split-a1" => {
                    let a = read_pubkey(&operator_a_pub.context("--operator-a-pub required")?)?;
                    let b = read_pubkey(&operator_b_pub.context("--operator-b-pub required")?)?;
                    SealCredentials::SplitA1 {
                        operator_a: a,
                        operator_b: b,
                    }
                }
                "b1" | "dest" | "dest-b1" => {
                    let destination =
                        read_pubkey(&dest_pub.context("--dest-pub required for mode b1")?)?;
                    let passphrase = passphrase.context("--passphrase required for mode b1")?;
                    SealCredentials::DestB1 {
                        destination,
                        passphrase,
                    }
                }
                other => bail!("unknown --mode {other} (use a1 or b1)"),
            };
            let bundle = backup_keys(store.as_ref(), &[&zone], &creds)?;
            let json = serde_json::to_string_pretty(&bundle)?;
            if let Some(path) = output {
                std::fs::write(&path, json)
                    .with_context(|| format!("writing {}", path.display()))?;
                println!("{}", path.display());
            } else {
                println!("{json}");
            }
            Ok(())
        }
        KeysCmd::Restore {
            zone: _,
            bundle,
            mode,
            backend,
            key_dir,
            keys_db,
            kek_file,
            kek_passphrase,
            kek_tpm,
            kek_tpm_server,
            operator_a_priv,
            operator_b_priv,
            dest_priv,
            passphrase,
            replace,
            skip,
        } => {
            let policy = conflict_policy(replace, skip)?;
            let store = open_from_args(
                &backend,
                key_dir,
                keys_db,
                kek_file,
                kek_passphrase,
                kek_tpm,
                kek_tpm_server,
            )?;
            let txt = std::fs::read_to_string(&bundle)
                .with_context(|| format!("reading {}", bundle.display()))?;
            let bundle: crate::crypto::store::KeyBundle =
                serde_json::from_str(&txt).context("parse KeyBundle")?;
            let creds = match mode.as_str() {
                "a1" | "split" | "split-a1" => OpenCredentials::SplitA1 {
                    operator_a: load_x25519_private(
                        &operator_a_priv.context("--operator-a-priv required")?,
                    )?,
                    operator_b: load_x25519_private(
                        &operator_b_priv.context("--operator-b-priv required")?,
                    )?,
                },
                "b1" | "dest" | "dest-b1" => OpenCredentials::DestB1 {
                    destination: load_x25519_private(&dest_priv.context("--dest-priv required")?)?,
                    passphrase: passphrase.context("--passphrase required")?,
                },
                other => bail!("unknown --mode {other} (use a1 or b1)"),
            };
            let report = restore_keys(store.as_ref(), &bundle, &creds, policy)?;
            println!(
                "restored imported={} replaced={} skipped={}",
                report.imported, report.replaced, report.skipped
            );
            Ok(())
        }
        KeysCmd::GenTransportKey { out_priv, out_pub } => {
            let kp = generate_x25519_keypair()?;
            let priv_b64 = crate::crypto::store::b64encode(&kp.private.to_bytes());
            std::fs::write(&out_priv, format!("{priv_b64}\n"))
                .with_context(|| format!("writing {}", out_priv.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&out_priv, std::fs::Permissions::from_mode(0o600));
            }
            std::fs::write(&out_pub, format!("{}\n", kp.public.public_b64))
                .with_context(|| format!("writing {}", out_pub.display()))?;
            println!("private={}", out_priv.display());
            println!("public={}", out_pub.display());
            Ok(())
        }
    }
}

fn read_pubkey(path: &std::path::Path) -> Result<X25519Public> {
    let txt =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(X25519Public {
        public_b64: txt.trim().to_owned(),
    })
}
