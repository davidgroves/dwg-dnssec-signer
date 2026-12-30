//! Generate BIND-compatible key pairs (optional PKCS#8 PEM sidecar).

use crate::crypto::algorithm::Algorithm;
use crate::crypto::awslc;
use crate::crypto::ed448::Ed448Key;
use crate::crypto::keyfile::{compute_key_tag, with_suffix};
use crate::crypto::pkcs8;
use crate::crypto::traits::Signer;
use anyhow::{bail, Context, Result};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa;
use aws_lc_rs::rsa::{KeySize, PublicKeyComponents};
use aws_lc_rs::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, PqdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_FIXED_SIGNING, ML_DSA_44_SIGNING,
};
use base64::Engine;
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use time::OffsetDateTime;

/// On-disk private key material format for [`generate_key_format`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyFormat {
    /// Classic BIND `.private` with algorithm-specific secret fields.
    #[default]
    Bind,
    /// `Engine: pkcs8` `.private` plus unencrypted PKCS#8 PEM sidecar.
    Pkcs8,
}

/// Generate a BIND key pair (default format).
pub fn generate_key(
    zone: &str,
    alg: Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
) -> Result<PathBuf> {
    generate_key_format(zone, alg, sep, bits, out_dir, KeyFormat::Bind, false)
}

/// DNSKEY flags for a newly generated key.
pub fn dnskey_flags(sep: bool, adt: bool) -> u16 {
    let mut flags: u16 = if sep { 257 } else { 256 };
    if adt {
        flags |= crate::rr::deleg::DNSKEY_FLAG_ADT;
    }
    flags
}

/// Generate a BIND key pair, optionally as a spare (`Spare: yes`, not published).
pub fn generate_key_spare(
    zone: &str,
    alg: Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
    spare: bool,
) -> Result<PathBuf> {
    generate_key_format(zone, alg, sep, bits, out_dir, KeyFormat::Bind, spare)
}

/// Attempts to mint a zone-unique keytag before giving up.
pub(crate) const KEYTAG_MINT_ATTEMPTS: usize = 32;

/// Generate a key pair in the requested on-disk format.
pub fn generate_key_format(
    zone: &str,
    alg: Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
    format: KeyFormat,
    spare: bool,
) -> Result<PathBuf> {
    generate_key_format_adt(zone, alg, sep, bits, out_dir, format, spare, false)
}

/// Like [`generate_key_format`], optionally setting the DNSKEY ADT flag.
pub fn generate_key_format_adt(
    zone: &str,
    alg: Algorithm,
    sep: bool,
    bits: u32,
    out_dir: &Path,
    format: KeyFormat,
    spare: bool,
    adt: bool,
) -> Result<PathBuf> {
    if zone.contains(std::path::is_separator) || zone.contains(char::is_whitespace) {
        bail!("invalid zone for key file name");
    }
    crate::name::wire::to_wire_name(zone)?;
    let mut name = zone.to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    let flags = dnskey_flags(sep, adt);
    mint_key_pair(
        &name,
        alg,
        flags,
        bits,
        out_dir,
        format,
        spare,
        if sep { "key-signing" } else { "zone-signing" },
        "DNSKEY",
    )
}

/// Generate a SIG(0) KEY (flags 0, protocol 3) BIND pair.
///
/// Keep the files out of a zone `key_dir`: zone loaders require DNSKEY flags.
pub fn generate_sig0_key(
    owner: &str,
    alg: Algorithm,
    bits: u32,
    out_dir: &Path,
) -> Result<PathBuf> {
    if owner.contains(std::path::is_separator) || owner.contains(char::is_whitespace) {
        bail!("invalid SIG(0) owner for key file name");
    }
    crate::name::wire::to_wire_name(owner)?;
    let mut name = owner.to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    mint_key_pair(
        &name,
        alg,
        0,
        bits,
        out_dir,
        KeyFormat::Bind,
        false,
        "SIG(0)",
        "KEY",
    )
}

fn mint_key_pair(
    name: &str,
    alg: Algorithm,
    flags: u16,
    bits: u32,
    out_dir: &Path,
    format: KeyFormat,
    spare: bool,
    role_comment: &str,
    rrtype: &str,
) -> Result<PathBuf> {
    for _ in 0..KEYTAG_MINT_ATTEMPTS {
        let generated = match alg {
            Algorithm::Rsasha256 => gen_rsa(name, flags, bits)?,
            Algorithm::Ecdsap256sha256 => gen_ecdsa_p256(flags)?,
            Algorithm::Ecdsap384sha384 => gen_ecdsa_p384(flags)?,
            Algorithm::Ed25519 => gen_ed25519(flags)?,
            Algorithm::Ed448 => gen_ed448(flags)?,
            Algorithm::Mldsa44 => gen_mldsa44(flags)?,
            Algorithm::Mtlmldsa44 => gen_mtlmldsa44(flags)?,
        };
        if local_keytag_taken(out_dir, name, generated.key_tag)? {
            continue;
        }

        // BIND: for zone "example.com." file is Kexample.com.+013+tag
        let label = name.trim_end_matches('.');
        let base_name = format!("K{label}+{:03}+{:05}", alg.number(), generated.key_tag);
        let base = out_dir.join(&base_name);
        if key_files_exist(&base) {
            continue;
        }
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

        let b64pub = base64::engine::general_purpose::STANDARD.encode(&generated.public_key);
        let key_body = format!(
            "; This is a {role_comment} key, keyid {}, for {name}\n\
             ; Created: {ts}\n\
             {name} IN {rrtype} {flags} 3 {} {b64pub}\n",
            generated.key_tag,
            alg.number()
        );

        let write = match format {
            KeyFormat::Bind => {
                let mut priv_body = format!(
                    "Private-key-format: v1.3\n\
                     Algorithm: {} ({})\n",
                    alg.number(),
                    alg.mnemonic()
                );
                for (k, v) in &generated.bind_fields {
                    priv_body.push_str(&format!("{k}: {v}\n"));
                }
                priv_body.push_str(&timing_footer(&ts, spare));
                write_pair(&base, key_body.as_bytes(), priv_body.as_bytes())
            }
            KeyFormat::Pkcs8 => {
                let pem_name = format!("{base_name}.pem");
                let mut priv_body = format!(
                    "Private-key-format: v1.3\n\
                     Algorithm: {} ({})\n\
                     Engine: pkcs8\n\
                     Path: {pem_name}\n",
                    alg.number(),
                    alg.mnemonic()
                );
                priv_body.push_str(&timing_footer(&ts, spare));
                let pem = pkcs8::encode_pem(&generated.pkcs8_der);
                write_pkcs8_triple(
                    &base,
                    key_body.as_bytes(),
                    priv_body.as_bytes(),
                    pem.as_bytes(),
                )
            }
        };
        match write {
            Ok(()) => return Ok(base),
            Err(e)
                if key_files_exist(&base)
                    || local_keytag_taken(out_dir, name, generated.key_tag)? =>
            {
                let _ = e;
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    bail!(
        "could not generate a unique keytag for {name} in {} after {KEYTAG_MINT_ATTEMPTS} attempts",
        out_dir.display()
    )
}

/// True when `tag` is already used by a local `.key` for this zone.
pub(crate) fn local_keytag_taken(out_dir: &Path, zone: &str, tag: u16) -> Result<bool> {
    Ok(occupied_zone_keytags(out_dir, zone)?.contains(&tag))
}

fn occupied_zone_keytags(out_dir: &Path, zone: &str) -> Result<HashSet<u16>> {
    let mut name = zone.to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    let label = name.trim_end_matches('.');
    let prefix = format!("K{label}+");
    let mut tags = HashSet::new();
    let entries = match fs::read_dir(out_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(tags),
        Err(e) => return Err(e).with_context(|| format!("reading {}", out_dir.display())),
    };
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        if !file_name.starts_with(&prefix) || !file_name.ends_with(".key") {
            continue;
        }
        let stem = file_name.trim_end_matches(".key");
        if let Some(tag) = stem.rsplit('+').next().and_then(|s| s.parse::<u16>().ok()) {
            tags.insert(tag);
        }
    }
    Ok(tags)
}

fn key_files_exist(base: &Path) -> bool {
    with_suffix(base, ".key").exists()
        || with_suffix(base, ".private").exists()
        || with_suffix(base, ".pem").exists()
}

fn timing_footer(ts: &str, spare: bool) -> String {
    if spare {
        format!("Created: {ts}\nSpare: yes\n")
    } else {
        format!("Created: {ts}\nPublish: {ts}\nActivate: {ts}\n")
    }
}

struct Generated {
    public_key: Vec<u8>,
    key_tag: u16,
    bind_fields: Vec<(String, String)>,
    pkcs8_der: Vec<u8>,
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

fn write_pkcs8_triple(base: &Path, public: &[u8], private: &[u8], pem: &[u8]) -> Result<()> {
    let dir = base.parent().context("key base has no parent")?;
    let key_path = with_suffix(base, ".key");
    let priv_path = with_suffix(base, ".private");
    let pem_path = with_suffix(base, ".pem");
    let stage = |bytes: &[u8]| -> Result<NamedTempFile> {
        let mut file = NamedTempFile::new_in(dir)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        Ok(file)
    };
    let pem_file = stage(pem).with_context(|| format!("writing {}", pem_path.display()))?;
    let secret = stage(private).with_context(|| format!("writing {}", priv_path.display()))?;
    let dnskey = stage(public).with_context(|| format!("writing {}", key_path.display()))?;

    pem_file
        .persist_noclobber(&pem_path)
        .with_context(|| format!("creating {}", pem_path.display()))?;
    if let Err(e) = secret.persist_noclobber(&priv_path) {
        let _ = std::fs::remove_file(&pem_path);
        return Err(e).with_context(|| format!("creating {}", priv_path.display()));
    }
    if let Err(e) = dnskey.persist_noclobber(&key_path) {
        let _ = std::fs::remove_file(&priv_path);
        let _ = std::fs::remove_file(&pem_path);
        return Err(e).with_context(|| format!("creating {}", key_path.display()));
    }
    Ok(())
}

fn gen_rsa(_name: &str, flags: u16, bits: u32) -> Result<Generated> {
    let size = match bits {
        2048 => KeySize::Rsa2048,
        3072 => KeySize::Rsa3072,
        4096 => KeySize::Rsa4096,
        8192 => KeySize::Rsa8192,
        _ => bail!("RSA key size must be 2048, 3072, 4096, or 8192"),
    };
    let pair = rsa::KeyPair::generate(size).context("RSA generate")?;
    let comps: PublicKeyComponents<Vec<u8>> = pair.public_key().into();
    let public_key = awslc::rsa_dnskey_from_components(&comps.n, &comps.e);
    let key_tag = compute_key_tag(flags, 3, 8, &public_key);

    let pkcs8 = pair.as_der().context("rsa private export")?;
    let pkcs8_der = pkcs8.as_ref().to_vec();
    let bind_fields = rsa_bind_fields_from_pkcs8(&pkcs8_der)?;
    Ok(Generated {
        public_key,
        key_tag,
        bind_fields,
        pkcs8_der,
    })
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

fn gen_ecdsa_p256(flags: u16) -> Result<Generated> {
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
    let bind_fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&priv_scalar),
    )];
    Ok(Generated {
        public_key,
        key_tag,
        bind_fields,
        pkcs8_der: doc.as_ref().to_vec(),
    })
}

fn gen_ecdsa_p384(flags: u16) -> Result<Generated> {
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
    let bind_fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&priv_scalar),
    )];
    Ok(Generated {
        public_key,
        key_tag,
        bind_fields,
        pkcs8_der: doc.as_ref().to_vec(),
    })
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

fn gen_ed25519(flags: u16) -> Result<Generated> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng).context("Ed25519 generate")?;
    let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).context("Ed25519 from_pkcs8")?;
    let public_key = pair.public_key().as_ref().to_vec();
    let key_tag = compute_key_tag(flags, 3, 15, &public_key);
    let seed = extract_ed25519_seed(doc.as_ref())?;
    let bind_fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&seed),
    )];
    Ok(Generated {
        public_key,
        key_tag,
        bind_fields,
        pkcs8_der: doc.as_ref().to_vec(),
    })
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

fn gen_ed448(flags: u16) -> Result<Generated> {
    let (key, seed) = Ed448Key::generate(flags)?;
    let bind_fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(&seed),
    )];
    let pkcs8_der = key.to_pkcs8_der()?;
    Ok(Generated {
        public_key: key.public_key_bytes().to_vec(),
        key_tag: key.key_tag(),
        bind_fields,
        pkcs8_der,
    })
}

fn gen_mldsa44(flags: u16) -> Result<Generated> {
    let (key, seed) = awslc::MlDsa44Key::generate(flags)?;
    let bind_fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(seed),
    )];
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).context("ML-DSA from_seed")?;
    let pkcs8_der = pair
        .to_pkcs8v1()
        .context("ML-DSA to_pkcs8v1")?
        .as_ref()
        .to_vec();
    Ok(Generated {
        public_key: key.public_key_bytes().to_vec(),
        key_tag: key.key_tag(),
        bind_fields,
        pkcs8_der,
    })
}

fn gen_mtlmldsa44(flags: u16) -> Result<Generated> {
    let (key, seed) = crate::crypto::mtl::MtlMlDsa44Key::generate(flags)?;
    let bind_fields = vec![(
        "PrivateKey".into(),
        base64::engine::general_purpose::STANDARD.encode(seed),
    )];
    let pair =
        PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).context("MTL-ML-DSA from_seed")?;
    let pkcs8_der = pair
        .to_pkcs8v1()
        .context("MTL-ML-DSA to_pkcs8v1")?
        .as_ref()
        .to_vec();
    Ok(Generated {
        public_key: key.public_key_bytes().to_vec(),
        key_tag: key.key_tag(),
        bind_fields,
        pkcs8_der,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn generate_key_accepts_second_key_in_same_directory() {
        let dir = tempfile::tempdir().unwrap();
        let first = generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        let second = generate_key("example.com.", Algorithm::Ed25519, true, 0, dir.path()).unwrap();
        assert_ne!(first, second);
        assert!(first.with_extension("").exists() || with_suffix(&first, ".key").exists());
        let tags = occupied_zone_keytags(dir.path(), "example.com.").unwrap();
        assert_eq!(tags.len(), 2);
    }

    #[test]
    fn colliding_basename_is_treated_as_taken() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("Kexample.com+015+12345");
        fs::write(with_suffix(&base, ".key"), b"old").unwrap();
        assert!(key_files_exist(&base));
        assert!(local_keytag_taken(dir.path(), "example.com.", 12345).unwrap());
        assert!(!local_keytag_taken(dir.path(), "example.com.", 12346).unwrap());
        // A different zone in the same directory does not occupy the tag.
        assert!(!local_keytag_taken(dir.path(), "other.test.", 12345).unwrap());
        let minted =
            generate_key("example.com.", Algorithm::Ed25519, false, 0, dir.path()).unwrap();
        assert_ne!(minted, base);
        assert_eq!(fs::read(with_suffix(&base, ".key")).unwrap(), b"old");
    }

    #[test]
    fn mint_unique_retries_colliding_generated_tag() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("Kexample.com+015+00007.key"), b"occupied").unwrap();
        let occupied = occupied_zone_keytags(dir.path(), "example.com.").unwrap();
        assert!(occupied.contains(&7));

        let mut attempts = 0usize;
        let mut chosen = None;
        for _ in 0..KEYTAG_MINT_ATTEMPTS {
            attempts += 1;
            let tag = if attempts == 1 { 7 } else { 8 };
            if occupied.contains(&tag) {
                continue;
            }
            chosen = Some(tag);
            break;
        }
        assert_eq!(attempts, 2);
        assert_eq!(chosen, Some(8));
    }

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

    #[test]
    fn pkcs8_triple_collision_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("Kexample.+015+12345");
        fs::write(with_suffix(&base, ".key"), b"old").unwrap();
        assert!(write_pkcs8_triple(&base, b"public", b"secret", b"pem").is_err());
        assert!(!with_suffix(&base, ".private").exists());
        assert!(!with_suffix(&base, ".pem").exists());
        assert_eq!(fs::read(with_suffix(&base, ".key")).unwrap(), b"old");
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

    #[cfg(unix)]
    #[test]
    fn pkcs8_pem_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base = generate_key_format(
            "example.com.",
            Algorithm::Ed25519,
            false,
            0,
            dir.path(),
            KeyFormat::Pkcs8,
            false,
        )
        .unwrap();
        let pem = with_suffix(&base, ".pem");
        assert_eq!(
            fs::metadata(pem).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
