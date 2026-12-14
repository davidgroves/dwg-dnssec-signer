use crate::cli::{KeyRole, KeygenArgs};
use crate::crypto::keygen::generate_key;
use anyhow::{Context, Result};

pub fn run(args: KeygenArgs) -> Result<()> {
    let sep = matches!(args.role, KeyRole::Ksk | KeyRole::Csk);
    std::fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("creating {}", args.out_dir.display()))?;

    let base = generate_key(&args.zone, args.algorithm, sep, args.bits, &args.out_dir)?;
    println!("{}", base.display());
    Ok(())
}
