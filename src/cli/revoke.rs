use crate::cli::RevokeArgs;
use crate::crypto::settime::revoke_key;
use anyhow::Result;

pub fn run(args: RevokeArgs) -> Result<()> {
    let key = revoke_key(&args.key)?;
    println!(
        "{} tag={} flags={}",
        key.key_file.display(),
        key.key_tag,
        key.flags
    );
    Ok(())
}
