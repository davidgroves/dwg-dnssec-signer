use crate::cli::DsArgs;
use crate::crypto::ds::compute_ds;
use crate::crypto::keyfile::load_key_pair;
use anyhow::Result;

pub fn run(args: DsArgs) -> Result<()> {
    let key = load_key_pair(&args.key)?;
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
