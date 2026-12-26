use crate::cli::{KeyRole, KeygenArgs};
use crate::crypto::keygen::{generate_key_format_adt, KeyFormat};
use anyhow::{bail, Context, Result};

pub fn run(args: KeygenArgs) -> Result<()> {
    let sep = matches!(args.role, KeyRole::Ksk | KeyRole::Csk);
    std::fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("creating {}", args.out_dir.display()))?;

    let format: KeyFormat = args.key_format.into();
    if matches!(format, KeyFormat::Pkcs8) && args.engine.is_some() {
        bail!(
            "--key-format pkcs8 is incompatible with --engine (HSM keys use Engine pointer pairs)"
        );
    }

    let base = if let Some(engine) = &args.engine {
        let server = args
            .hsm_server
            .as_deref()
            .context("--hsm-server required with --engine")?;
        if let Some(path) = &args.hsm_config {
            let cfg = crate::crypto::hsm::load_hsm_config_file(path)?;
            let reg = crate::crypto::hsm::HsmRegistry::from_config(&cfg)
                .with_context(|| format!("loading --hsm-config {}", path.display()))?;
            crate::crypto::hsm::set_global_hsm(Some(std::sync::Arc::new(reg)));
        } else if crate::crypto::hsm::global_hsm().is_none() {
            bail!("--engine requires --hsm-config (or an already-installed HSM registry)");
        }
        crate::crypto::hsm::generate_hsm_key_spare_adt(
            &args.zone,
            args.algorithm,
            sep,
            args.bits,
            &args.out_dir,
            engine,
            server,
            args.spare,
            args.adt,
        )?
    } else {
        if args.hsm_server.is_some() || args.hsm_config.is_some() {
            bail!("--hsm-server / --hsm-config require --engine pkcs11|kmip|tpm");
        }
        generate_key_format_adt(
            &args.zone,
            args.algorithm,
            sep,
            args.bits,
            &args.out_dir,
            format,
            args.spare,
            args.adt,
        )?
    };
    println!("{}", base.display());
    Ok(())
}
