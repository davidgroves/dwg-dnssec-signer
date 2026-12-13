use crate::cli::{DigestArg, DsArgs};
use crate::crypto::ds::{compute_ds, DigestType};
use crate::crypto::keyfile::load_key_pair;
use anyhow::Result;

pub fn run(args: DsArgs) -> Result<()> {
    let key = load_key_pair(&args.key)?;
    let digest = match args.digest {
        DigestArg::Sha256 => DigestType::Sha256,
        DigestArg::Sha384 => DigestType::Sha384,
    };
    let ds = compute_ds(&key, digest)?;
    println!("{}", ds.to_presentation());
    if args.cds {
        println!("{}", ds.to_cds_presentation());
    }
    if args.cdnskey {
        println!("{}", key.to_cdnskey_presentation());
    }
    Ok(())
}
