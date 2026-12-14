use crate::cli::GenzoneArgs;
use crate::simd::genzone::{emit_com_like_zone, GenZoneOpts};
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::time::Instant;

pub fn run(args: GenzoneArgs) -> Result<()> {
    if !(0.0..=1.0).contains(&args.secure_frac) {
        bail!("--secure-frac must be in [0, 1]");
    }
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
    }

    let opts = GenZoneOpts {
        owners: args.owners,
        secure_frac: args.secure_frac,
        apex: args.apex.clone(),
    }
    .normalized();

    let file = File::create(&args.output)
        .with_context(|| format!("creating {}", args.output.display()))?;
    let mut writer = BufWriter::with_capacity(1 << 20, file);

    let t0 = Instant::now();
    let n = emit_com_like_zone(&mut writer, &opts)
        .with_context(|| format!("writing {}", args.output.display()))?;
    writer.flush()?;
    let elapsed = t0.elapsed();

    if args.progress {
        let secure = opts.secure_count();
        eprintln!(
            "genzone: wrote {n} owners ({secure} secure, frac={}) under {} -> {} in {:.3}s",
            opts.secure_frac,
            opts.apex,
            args.output.display(),
            elapsed.as_secs_f64()
        );
    } else {
        eprintln!(
            "wrote {n} owners under {} -> {}",
            opts.apex,
            args.output.display()
        );
    }
    Ok(())
}
