//! PKCS#8 PEM/DER sidecar secrets for `Engine: pkcs8` BIND `.private` files.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::awslc;
use crate::crypto::ed448 as ed448_mod;
use crate::crypto::traits::Signer;
use anyhow::{bail, Context, Result};
use base64::Engine;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Parse unencrypted PKCS#8 from PEM (`BEGIN PRIVATE KEY`) or raw DER bytes.
pub fn parse_pem_or_der(bytes: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok();
    if let Some(s) = text {
        let trimmed = s.trim();
        if trimmed.contains("BEGIN") {
            return decode_pem(trimmed);
        }
    }
    // Raw DER: must look like a SEQUENCE.
    if bytes.first() == Some(&0x30) {
        return Ok(bytes.to_vec());
    }
    bail!("PKCS#8 file is neither PEM PRIVATE KEY nor DER SEQUENCE");
}

fn decode_pem(s: &str) -> Result<Vec<u8>> {
    let mut label = None;
    let mut b64 = String::new();
    let mut in_body = false;
    for line in s.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            let Some(end) = rest.strip_suffix("-----") else {
                bail!("malformed PEM BEGIN line");
            };
            if in_body {
                bail!("nested PEM BEGIN");
            }
            label = Some(end.to_owned());
            in_body = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----END ") {
            let Some(end) = rest.strip_suffix("-----") else {
                bail!("malformed PEM END line");
            };
            if !in_body {
                bail!("PEM END without BEGIN");
            }
            let expected = label.as_deref().unwrap_or("");
            if end != expected {
                bail!("PEM END label {end:?} does not match BEGIN {expected:?}");
            }
            in_body = false;
            break;
        }
        if in_body && !line.is_empty() {
            b64.push_str(line);
        }
    }
    if in_body {
        bail!("unterminated PEM block");
    }
    let label = label.context("no PEM block found")?;
    match label.as_str() {
        "PRIVATE KEY" => {}
        "ENCRYPTED PRIVATE KEY" => {
            bail!("encrypted PKCS#8 is not supported (use unencrypted PRIVATE KEY)")
        }
        other => bail!("unsupported PEM label {other:?}; expected PRIVATE KEY"),
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .context("PEM base64 decode")
}

/// Encode DER as unencrypted PKCS#8 PEM.
pub fn encode_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        // SAFETY: base64 alphabet is ASCII.
        out.push_str(std::str::from_utf8(chunk).expect("PKCS#8 base64 chunk is UTF-8"));
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

/// Resolve `Path:` from a `.private` file: absolute as-is, else relative to the
/// directory containing the `.private` file.
pub fn resolve_pkcs8_path(private_file: &Path, path_field: &str) -> Result<PathBuf> {
    let p = Path::new(path_field);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }
    let dir = private_file
        .parent()
        .context("private key path has no parent")?;
    Ok(dir.join(p))
}

/// Build a software signer from PKCS#8 DER, verifying the public key against DNSKEY bytes.
pub fn signer_from_pkcs8(
    alg: Algorithm,
    flags: u16,
    public_key: &[u8],
    der: &[u8],
) -> Result<Arc<dyn Signer>> {
    Ok(match alg {
        Algorithm::Rsasha256 => Arc::new(awslc::RsaSha256Key::from_pkcs8(der, flags, public_key)?),
        Algorithm::Ecdsap256sha256 => {
            Arc::new(awslc::EcdsaP256Key::from_pkcs8(der, flags, public_key)?)
        }
        Algorithm::Ecdsap384sha384 => {
            Arc::new(awslc::EcdsaP384Key::from_pkcs8(der, flags, public_key)?)
        }
        Algorithm::Ed25519 => Arc::new(awslc::Ed25519Key::from_pkcs8(der, flags, public_key)?),
        Algorithm::Ed448 => Arc::new(ed448_mod::Ed448Key::from_pkcs8(der, flags, public_key)?),
        Algorithm::Mldsa44 => Arc::new(awslc::MlDsa44Key::from_pkcs8(der, flags, public_key)?),
        Algorithm::Mtlmldsa44 => Arc::new(crate::crypto::mtl::MtlMlDsa44Key::from_pkcs8(
            der, flags, public_key,
        )?),
    })
}

/// Load PKCS#8 bytes referenced by `Engine: pkcs8` / `Path:` in a private map.
pub fn load_signer_from_private_fields(
    private_file: &Path,
    fields: &std::collections::BTreeMap<String, String>,
    alg: Algorithm,
    flags: u16,
    public_key: &[u8],
) -> Result<Arc<dyn Signer>> {
    let path_field = fields
        .get("Path")
        .or_else(|| fields.get("Pkcs8File"))
        .context("Engine: pkcs8 requires Path=")?;
    let pkcs8_path = resolve_pkcs8_path(private_file, path_field)?;
    let bytes = std::fs::read(&pkcs8_path)
        .with_context(|| format!("reading PKCS#8 {}", pkcs8_path.display()))?;
    let der = parse_pem_or_der(&bytes)
        .with_context(|| format!("parsing PKCS#8 {}", pkcs8_path.display()))?;
    signer_from_pkcs8(alg, flags, public_key, &der)
        .with_context(|| format!("loading PKCS#8 signer from {}", pkcs8_path.display()))
}

/// True when `.private` at `base` has `Engine: pkcs8`.
pub fn private_is_pkcs8(base: &Path) -> Result<bool> {
    let priv_path = crate::crypto::keyfile::with_suffix(base, ".private");
    let txt = std::fs::read_to_string(&priv_path)
        .with_context(|| format!("reading {}", priv_path.display()))?;
    let fields = crate::crypto::keyfile::parse_private_file(&txt)?;
    Ok(fields
        .get("Engine")
        .map(|s| s.eq_ignore_ascii_case("pkcs8"))
        .unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_roundtrip() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        let pem = encode_pem(&der);
        assert!(pem.contains("BEGIN PRIVATE KEY"));
        let got = parse_pem_or_der(pem.as_bytes()).unwrap();
        assert_eq!(got, der);
    }

    #[test]
    fn raw_der_accepted() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        assert_eq!(parse_pem_or_der(&der).unwrap(), der);
    }

    #[test]
    fn encrypted_pem_rejected() {
        let pem =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        let err = parse_pem_or_der(pem.as_bytes()).unwrap_err().to_string();
        assert!(err.contains("encrypted"), "{err}");
    }

    #[test]
    fn unknown_pem_label_rejected() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let err = parse_pem_or_der(pem.as_bytes()).unwrap_err().to_string();
        assert!(err.contains("unsupported PEM label"), "{err}");
    }

    #[test]
    fn resolve_relative_to_private_dir() {
        let priv_file = Path::new("/keys/zone/Kex.+015+1.private");
        let p = resolve_pkcs8_path(priv_file, "Kex.+015+1.pem").unwrap();
        assert_eq!(p, PathBuf::from("/keys/zone/Kex.+015+1.pem"));
        let abs = resolve_pkcs8_path(priv_file, "/abs/key.pem").unwrap();
        assert_eq!(abs, PathBuf::from("/abs/key.pem"));
    }
}
