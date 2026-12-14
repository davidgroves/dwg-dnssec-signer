//! Generate BIND-compatible key pairs.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::awslc;
use crate::crypto::ed448::Ed448Key;
use crate::crypto::keyfile::{compute_key_tag, with_suffix};
use crate::crypto::traits::Signer;
use anyhow::{bail, Context, Result};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa;
use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_FIXED_SIGNING,
};
use base64::Engine;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use time::OffsetDateTime;

pub fn generate_key(
    zone: &str,
    alg: Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
) -> Result<PathBuf> {
    if zone.contains(std::path::is_separator) || zone.contains(char::is_whitespace) {
        bail!("invalid zone for key file name");
    }
    crate::name::wire::to_wire_name(zone)?;
    let mut name = zone.to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    let flags: u16 = if sep { 257 } else { 256 };

    let (public_key, private_fields, key_tag) = match alg {
        Algorithm::Rsasha256 => gen_rsa(&name, flags, bits)?,
        Algorithm::Ecdsap256sha256 => gen_ecdsa_p256(flags)?,
        Algorithm::Ecdsap384sha384 => gen_ecdsa_p384(flags)?,
        Algorithm::Ed25519 => gen_ed25519(flags)?,
        Algorithm::Ed448 => gen_ed448(flags)?,
        Algorithm::Mldsa44 => gen_mldsa44(flags)?,
        Algorithm::Mtlmldsa44 => gen_mtlmldsa44(flags)?,
    };

    // BIND: for zone "example.com." file is Kexample.com.+013+tag
    let label = name.trim_end_matches('.');
    let base_name = format!("K{label}+{:03}+{key_tag:05}", alg.number());

    let base = out_dir.join(&base_name);
    let now = OffsetDateTime::now_utc();
    let ts = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );

    let b64pub = base64::engine::general_purpose::STANDARD.encode(&public_key);
    let key_body = format!(
        "; This is a {} key, keyid {key_tag}, for {name}\n\
         ; Created: {ts}\n\
         {name} IN DNSKEY {flags} 3 {} {b64pub}\n",
        if sep { "key-signing" } else { "zone-signing" },
        alg.number()
    );
    let mut priv_body = format!(
        "Private-key-format: v1.3\n\
         Algorithm: {} ({})\n",
        alg.number(),
        alg.mnemonic()
    );
    for (k, v) in &private_fields {
        priv_body.push_str(&format!("{k}: {v}\n"));
    }
    priv_body.push_str(&format!("Created: {ts}\nPublish: {ts}\nActivate: {ts}\n"));
    write_pair(&base, key_body.as_bytes(), priv_body.as_bytes())?;
    Ok(base)
}

fn write_pair(base: &Path, public: &[u8], private: &[u8]) -> Result<()> {
    let dir = base.parent().context("key base has no parent")?;
    let key_path = with_suffix(base, ".key");
    let priv_path = with_suffix(base, ".private");
    // NamedTempFile creates exclusively with mode 0600 on Unix. Both writes
    // finish before either name is exposed to key-directory discovery.
    let stage = |bytes: &[u8]| -> Result<NamedTempFile> {
        let mut file = NamedTempFile::new_in(dir)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        Ok(file)
    };
    let secret = stage(private).with_context(|| format!("writing {}", priv_path.display()))?;
    let dnskey = stage(public).with_context(|| format!("writing {}", key_path.display()))?;
    secret
        .persist_noclobber(&priv_path)
        .with_context(|| format!("creating {}", priv_path.display()))?;
    if let Err(e) = dnskey.persist_noclobber(&key_path) {
        // We own only the private half. Never remove the colliding file.
        std::fs::remove_file(&priv_path).with_context(|| {
            format!(
                "creating {} failed ({e}); cannot roll back {}",
                key_path.display(),
                priv_path.display()
            )
        })?;
        return Err(e).with_context(|| format!("creating {}", key_path.display()));
    }
    Ok(())
}

fn gen_rsa(name: &str, flags: u16, bits: u32) -> Result<(Vec<u8>, Vec<(String, String)>, u16)> {
    let _ = name;
    let size = match bits {
        2048 => KeySize::Rsa2048,
        3072 => KeySize::Rsa3072,
        4096 => KeySize::Rsa4096,
        8192 => KeySize::Rsa8192,
        _ => bail!("RSA key size must be 2048, 3072, 4096, or 8192"),
    };
    let pair = rsa::KeyPair::generate(size).context("RSA generate")?;
    let comps: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
    let public_key = rsa_dnskey_from_components(&comps.n, &comps.e);
    let key_tag = compute_key_tag(flags, 3, 8, &public_key);

    let pkcs8 = pair.as_der().context("rsa private export")?;
    let fields = rsa_bind_fields_from_pkcs8(pkcs8.as_ref())?;
    Ok((public_key, fields, key_tag))
}

fn rsa_dnskey_from_components(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if e.len() < 256 {
        out.push(e.len() as u8);
    } else {
        out.push(0);
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(e);
    out.extend_from_slice(n);
    out
}

fn strip_leading_zeros(v: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i + 1 < v.len() && v[i] == 0 {
        i += 1;
    }
    v[i..].to_vec()
}

fn read_der_len(data: &[u8]) -> Option<(usize, usize)> {
    if data.is_empty() {
        return None;
    }
    if data[0] & 0x80 == 0 {
        return Some((data[0] as usize, 1));
    }
    let n = (data[0] & 0x7f) as usize;
    if n == 0 || n > 4 || data.len() < 1 + n {
        return None;
    }
    let mut len = 0usize;
    for b in &data[1..1 + n] {
        len = (len << 8) | *b as usize;
    }
    Some((len, 1 + n))
}

fn read_integer(data: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    if data.first().copied() != Some(0x02) {
        return None;
    }
    let (len, hl) = read_der_len(&data[1..])?;
    let start = 1 + hl;
    if data.len() < start + len {
        return None;
    }
    Some((data[start..start + len].to_vec(), &data[start + len..]))
}

fn rsa_bind_fields_from_pkcs1(der: &[u8]) -> Result<Vec<(String, String)>> {
    // Parse RSAPrivateKey SEQUENCE
    if der.first().copied() != Some(0x30) {
        // might be PKCS#8 — unwrap
        return rsa_bind_fields_from_pkcs8(der);
    }
    let (len, hl) = read_der_len(&der[1..]).context("der len")?;
    let body = &der[1 + hl..1 + hl + len];
    let mut rest = body;
    let mut ints = Vec::new();
    while let Some((v, r)) = read_integer(rest) {
        ints.push(strip_leading_zeros(&v));
        rest = r;
        if ints.len() == 9 {
            break;
        }
    }
    if ints.len() < 9 {
        bail!("expected 9 integers in RSAPrivateKey, got {}", ints.len());
    }
    // version, n, e, d, p, q, dp, dq, qinv
    let enc = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
    Ok(vec![
        ("Modulus".into(), enc(&ints[1])),
        ("PublicExponent".into(), enc(&ints[2])),
        ("PrivateExponent".into(), enc(&ints[3])),
        ("Prime1".into(), enc(&ints[4])),
        ("Prime2".into(), enc(&ints[5])),
        ("Exponent1".into(), enc(&ints[6])),
        ("Exponent2".into(), enc(&ints[7])),
        ("Coefficient".into(), enc(&ints[8])),
    ])
}

fn rsa_bind_fields_from_pkcs8(der: &[u8]) -> Result<Vec<(String, String)>> {
    // Find OCTET STRING containing RSAPrivateKey
    let mut i = 0;
    while i + 2 < der.len() {
        if der[i] == 0x04 {
            if let Some((len, hl)) = read_der_len(&der[i + 1..]) {
                let start = i + 1 + hl;
                let body = &der[start..start + len];
                if body.first().copied() == Some(0x30) {
                    return rsa_bind_fields_from_pkcs1(body);
                }
                i = start + len;
                continue;
            }
        }
        i += 1;
    }
    bail!("RSAPrivateKey not found in PKCS#8")
}

fn gen_ecdsa_p256(flags: u16) -> Result<(Vec<u8>, Vec<(String, String)>, u16)> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .context("P-256 generate")?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref())
        .context("P-256 from_pkcs8")?;
    let pub_bytes = pair.public_key().as_ref();
    let public_key = if pub_bytes.first() == Some(&0x04) && pub_bytes.len() == 65 {
        pub_bytes[1..].to_vec()
    } else {
        pub_bytes.to_vec()
    };
    let key_tag = compute_key_tag(flags, 3, 13, &public_key);
    let priv_scalar = extract_ec_private_scalar(doc.as_ref(), 32)?;
    let fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&priv_scalar),
    )];
    Ok((public_key, fields, key_tag))
}

fn gen_ecdsa_p384(flags: u16) -> Result<(Vec<u8>, Vec<(String, String)>, u16)> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
        .context("P-384 generate")?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, doc.as_ref())
        .context("P-384 from_pkcs8")?;
    let pub_bytes = pair.public_key().as_ref();
    let public_key = if pub_bytes.first() == Some(&0x04) && pub_bytes.len() == 97 {
        pub_bytes[1..].to_vec()
    } else {
        pub_bytes.to_vec()
    };
    let key_tag = compute_key_tag(flags, 3, 14, &public_key);
    let priv_scalar = extract_ec_private_scalar(doc.as_ref(), 48)?;
    let fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&priv_scalar),
    )];
    Ok((public_key, fields, key_tag))
}

fn extract_ec_private_scalar(pkcs8: &[u8], expected: usize) -> Result<Vec<u8>> {
    // Look for OCTET STRING of expected length (possibly with leading zeros)
    let mut i = 0;
    while i + 2 < pkcs8.len() {
        if pkcs8[i] == 0x04 {
            if let Some((len, hl)) = read_der_len(&pkcs8[i + 1..]) {
                let start = i + 1 + hl;
                let body = &pkcs8[start..start + len];
                if body.len() == expected {
                    return Ok(body.to_vec());
                }
                // nested ECPrivateKey
                if body.first() == Some(&0x30) {
                    if let Ok(s) = extract_ec_private_scalar(body, expected) {
                        return Ok(s);
                    }
                }
                i = start + len;
                continue;
            }
        }
        i += 1;
    }
    bail!("EC private scalar not found")
}

fn gen_ed25519(flags: u16) -> Result<(Vec<u8>, Vec<(String, String)>, u16)> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng).context("Ed25519 generate")?;
    let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).context("Ed25519 from_pkcs8")?;
    let public_key = pair.public_key().as_ref().to_vec();
    let key_tag = compute_key_tag(flags, 3, 15, &public_key);
    let seed = extract_ed25519_seed(doc.as_ref())?;
    let fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&seed),
    )];
    Ok((public_key, fields, key_tag))
}

fn extract_ed25519_seed(pkcs8: &[u8]) -> Result<Vec<u8>> {
    let mut i = 0;
    while i + 2 < pkcs8.len() {
        if pkcs8[i] == 0x04 {
            if let Some((len, hl)) = read_der_len(&pkcs8[i + 1..]) {
                let start = i + 1 + hl;
                let body = &pkcs8[start..start + len];
                if body.len() == 32 {
                    return Ok(body.to_vec());
                }
                if body.len() == 34 && body[0] == 0x04 && body[1] == 32 {
                    return Ok(body[2..].to_vec());
                }
                i = start + len;
                continue;
            }
        }
        i += 1;
    }
    bail!("Ed25519 seed not found")
}

fn gen_ed448(flags: u16) -> Result<(Vec<u8>, Vec<(String, String)>, u16)> {
    let (key, seed) = Ed448Key::generate(flags)?;
    let fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&seed),
    )];
    Ok((key.public_key_bytes().to_vec(), fields, key.key_tag()))
}

fn gen_mldsa44(flags: u16) -> Result<(Vec<u8>, Vec<(String, String)>, u16)> {
    let (key, seed) = awslc::MlDsa44Key::generate(flags)?;
    let fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(seed),
    )];
    Ok((key.public_key_bytes().to_vec(), fields, key.key_tag()))
}

fn gen_mtlmldsa44(flags: u16) -> Result<(Vec<u8>, Vec<(String, String)>, u16)> {
    let (key, seed) = crate::crypto::mtl::MtlMlDsa44Key::generate(flags)?;
    let fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(seed),
    )];
    Ok((key.public_key_bytes().to_vec(), fields, key.key_tag()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn collision_preserves_existing_half_and_allows_retry() {
        for suffix in [".key", ".private"] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().join("Kexample.+015+12345");
            let existing = with_suffix(&base, suffix);
            fs::write(&existing, b"old").unwrap();
            assert!(write_pair(&base, b"public", b"secret").is_err());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
            assert_eq!(fs::read(&existing).unwrap(), b"old");
            fs::remove_file(existing).unwrap();
            write_pair(&base, b"public", b"secret").unwrap();
            assert!(write_pair(&base, b"replacement", b"other").is_err());
            assert_eq!(fs::read(with_suffix(&base, ".key")).unwrap(), b"public");
            assert_eq!(fs::read(with_suffix(&base, ".private")).unwrap(), b"secret");
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_owner_only_and_never_follows_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("Kexample.+015+12345");
        let path = with_suffix(&base, ".private");
        let target = dir.path().join("missing");
        symlink(&target, &path).unwrap();
        assert!(write_pair(&base, b"public", b"secret").is_err());
        assert!(!target.exists() && path.is_symlink());
        fs::remove_file(&path).unwrap();
        write_pair(&base, b"public", b"secret").unwrap();
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
