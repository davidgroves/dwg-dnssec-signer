//! AES-256-GCM helpers (aws-lc-rs).

use anyhow::{bail, Context, Result};
use aws_lc_rs::aead::{Aad, RandomizedNonceKey, AES_256_GCM};
use aws_lc_rs::rand;
use zeroize::Zeroizing;

pub const DEK_LEN: usize = 32;

pub fn random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    rand::fill(&mut buf).map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    Ok(buf)
}

pub fn random_dek() -> Result<[u8; DEK_LEN]> {
    let mut dek = [0u8; DEK_LEN];
    rand::fill(&mut dek).map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    Ok(dek)
}

/// Seal plaintext; returns nonce || ciphertext||tag.
pub fn aead_seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if key.len() != DEK_LEN {
        bail!("AEAD key must be {DEK_LEN} bytes");
    }
    let rk = RandomizedNonceKey::new(&AES_256_GCM, key).context("AES-256-GCM key")?;
    let mut in_out = Zeroizing::new(plaintext.to_vec());
    let nonce = rk
        .seal_in_place_append_tag(Aad::from(aad), &mut *in_out)
        .context("AEAD seal")?;
    let nonce_bytes: &[u8] = nonce.as_ref();
    let mut out = Vec::with_capacity(nonce_bytes.len() + in_out.len());
    out.extend_from_slice(nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Open nonce || ciphertext||tag. Plaintext is wiped on drop.
pub fn aead_open(key: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if key.len() != DEK_LEN {
        bail!("AEAD key must be {DEK_LEN} bytes");
    }
    let nonce_len = AES_256_GCM.nonce_len();
    if sealed.len() < nonce_len + AES_256_GCM.tag_len() {
        bail!("sealed blob too short");
    }
    let (nonce_bytes, ct) = sealed.split_at(nonce_len);
    let rk = RandomizedNonceKey::new(&AES_256_GCM, key).context("AES-256-GCM key")?;
    let nonce = aws_lc_rs::aead::Nonce::try_assume_unique_for_key(nonce_bytes)
        .map_err(|_| anyhow::anyhow!("invalid AEAD nonce"))?;
    let mut in_out = Zeroizing::new(ct.to_vec());
    let plain = rk
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| anyhow::anyhow!("AEAD open failed (wrong key or corrupt ciphertext)"))?;
    Ok(Zeroizing::new(plain.to_vec()))
}
