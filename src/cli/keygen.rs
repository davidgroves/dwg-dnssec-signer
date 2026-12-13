use crate::cli::{AlgorithmArg, KeyRole, KeygenArgs};
use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use anyhow::{Context, Result};

pub fn run(args: KeygenArgs) -> Result<()> {
    let alg = match args.algorithm {
        AlgorithmArg::Rsasha256 => Algorithm::Rsasha256,
        AlgorithmArg::Ecdsap256sha256 => Algorithm::Ecdsap256sha256,
        AlgorithmArg::Ecdsap384sha384 => Algorithm::Ecdsap384sha384,
        AlgorithmArg::Ed25519 => Algorithm::Ed25519,
        AlgorithmArg::Ed448 => Algorithm::Ed448,
        AlgorithmArg::Mldsa44 => Algorithm::Mldsa44,
    };

    let sep = matches!(args.role, KeyRole::Ksk | KeyRole::Csk);
    std::fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("creating {}", args.out_dir.display()))?;

    let base = generate_key(&args.zone, alg, sep, args.bits, &args.out_dir)?;
    println!("{}", base.display());
    Ok(())
}
