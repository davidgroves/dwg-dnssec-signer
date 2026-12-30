use crate::cli::Nsec3HashArgs;
use crate::denial::nsec3::{base32hex_encode, nsec3_hash_owner};
use anyhow::{Context, Result};

pub fn run(args: Nsec3HashArgs) -> Result<()> {
    let salt = if args.salt.is_empty() || args.salt == "-" {
        Vec::new()
    } else {
        hex::decode(args.salt.trim()).context("--salt must be hex (or empty / -)")?
    };
    for name in &args.name {
        let hash = nsec3_hash_owner(name, &salt, args.iterations)
            .with_context(|| format!("hashing {name}"))?;
        println!("{name} {}", base32hex_encode(&hash));
    }
    Ok(())
}
