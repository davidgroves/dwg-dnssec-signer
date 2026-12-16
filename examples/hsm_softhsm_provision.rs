//! Provision SoftHSM ECDSA P-256 key + BIND `.key` / Engine `.private`.
//!
//! ```bash
//! SOFTHSM2_CONF=demo/hsm/softhsm2.conf \
//!   cargo run --features hsm --example hsm_softhsm_provision -- \
//!     --module /usr/lib/softhsm/libsofthsm2.so \
//!     --token-label dwg-demo --pin 1234 \
//!     --zone hsm.example. --out-dir demo/keys/hsm.example
//! ```

#[cfg(not(feature = "hsm-pkcs11"))]
fn main() {
    eprintln!("rebuild with --features hsm (or hsm-pkcs11)");
    std::process::exit(1);
}

#[cfg(feature = "hsm-pkcs11")]
fn main() -> anyhow::Result<()> {
    use base64::Engine;
    use clap::Parser;
    use dwg_dnssec_signer::crypto::hsm::pkcs11::{generate_ecdsa_p256_for_tests, Pkcs11Pool};
    use dwg_dnssec_signer::crypto::hsm::Pkcs11ServerConfig;
    use dwg_dnssec_signer::crypto::keyfile::compute_key_tag;
    use std::path::PathBuf;
    use std::sync::Arc;

    #[derive(Parser)]
    struct Args {
        #[arg(long)]
        module: PathBuf,
        #[arg(long, default_value = "dwg-demo")]
        token_label: String,
        #[arg(long, default_value = "1234")]
        pin: String,
        #[arg(long, default_value = "hsm.example.")]
        zone: String,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value = "hsm.example-csk")]
        label: String,
        #[arg(long, default_value = "softhsm")]
        server: String,
    }

    let args = Args::parse();
    std::fs::create_dir_all(&args.out_dir)?;
    let pool = Arc::new(Pkcs11Pool::open(&Pkcs11ServerConfig {
        id: args.server.clone(),
        module: args.module,
        slot: None,
        token_label: Some(args.token_label),
        pin: Some(args.pin),
        pin_file: None,
    })?);
    let (public_key, _) = generate_ecdsa_p256_for_tests(&pool, &args.label)?;
    let flags = 257u16;
    let key_tag = compute_key_tag(flags, 3, 13, &public_key);
    let zone = args.zone.trim_end_matches('.');
    let base = args.out_dir.join(format!("K{zone}.+013+{key_tag:05}"));
    let b64 = base64::engine::general_purpose::STANDARD.encode(&public_key);
    let name = format!("{zone}.");
    std::fs::write(
        format!("{}.key", base.display()),
        format!("{name} IN DNSKEY {flags} 3 13 {b64}\n"),
    )?;
    std::fs::write(
        format!("{}.private", base.display()),
        format!(
            "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nEngine: pkcs11\nServer: {}\nLabel: {}\n",
            args.server, args.label
        ),
    )?;
    println!(
        "wrote {}.key / .private (key tag {key_tag})",
        base.display()
    );
    Ok(())
}
