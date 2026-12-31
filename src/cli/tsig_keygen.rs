use crate::cli::TsigKeygenArgs;
use crate::inline::tsig::{TsigAlgorithm, TsigKey};
use anyhow::{bail, Context, Result};
use base64::Engine;
use std::fs;
use std::io::Write;
use tempfile::NamedTempFile;

pub fn run(args: TsigKeygenArgs) -> Result<()> {
    let algorithm = TsigAlgorithm::parse(&args.algorithm)?;
    let mut name = args.name.trim().to_ascii_lowercase();
    if name.is_empty() {
        bail!("--name is empty");
    }
    crate::name::wire::to_wire_name(&name)?;
    if !name.ends_with('.') {
        name.push('.');
    }
    let mut secret = vec![0u8; algorithm.mac_len()];
    aws_lc_rs::rand::fill(&mut secret).map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&secret);
    let alg = algorithm.wire_name().trim_end_matches('.');
    let body = format!("key \"{name}\" {{\n\talgorithm {alg};\n\tsecret \"{b64}\";\n}};\n");
    // Round-trip through the existing BIND parser so we never emit a file sign
    // cannot load.
    let loaded = crate::inline::tsig::parse_bind_key_file(&body)?;
    anyhow::ensure!(loaded.len() == 1, "internal TSIG key parse failed");
    let parsed: &TsigKey = &loaded[0];
    anyhow::ensure!(parsed.secret == secret, "internal TSIG secret mismatch");

    if let Some(path) = &args.out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
        }
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut tmp =
            NamedTempFile::new_in(dir).with_context(|| format!("staging {}", path.display()))?;
        tmp.write_all(body.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(path)
            .with_context(|| format!("creating {}", path.display()))?;
        println!("{}", path.display());
    } else {
        print!("{body}");
    }
    Ok(())
}
