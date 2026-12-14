//! DNSKEY / RRSIG wire parsing and signature verification.

use crate::crypto::algorithm::Algorithm;
use crate::crypto::keyfile::compute_key_tag;
use crate::rr::types::{RrType, T_DNSKEY};
use anyhow::{bail, Context, Result};
use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, ML_DSA_44,
    RSA_PKCS1_2048_8192_SHA256,
};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

pub struct DnskeyInfo {
    pub algorithm: u8,
    pub key_tag: u16,
    pub flags: u16,
    pub public_key: Vec<u8>,
    pub approved: bool,
}

impl DnskeyInfo {
    /// Parse DNSKEY wire RDATA (flags, protocol, algorithm, key).
    pub fn from_rdata(rd: &[u8]) -> Option<Self> {
        if rd.len() < 5 || rd[2] != 3 {
            return None;
        }
        let flags = u16::from_be_bytes([rd[0], rd[1]]);
        let proto = rd[2];
        let alg = rd[3];
        let pk = rd[4..].to_vec();
        Some(Self {
            algorithm: alg,
            key_tag: compute_key_tag(flags, proto, alg, &pk),
            flags,
            public_key: pk,
            approved: false,
        })
    }

    pub fn zone_key(&self) -> bool {
        self.flags & 0x0100 != 0 && self.flags & 0x0080 == 0
    }
}

/// Mark the exact approved keys, not just (algorithm, tag) pairs: tags can
/// collide. A successful DNSKEY signature by a marked key is still required.
pub fn approve_keys(path: &Path, zone: &str, keys: &mut [DnskeyInfo]) -> Result<()> {
    let owner = crate::name::to_wire_name(zone)?;
    let mut input = BufReader::new(std::fs::File::open(path)?);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut input)
            .take(128 * 1024 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if n > 128 * 1024 {
            bail!("trust anchor line too long");
        }
        let Some(anchor) = super::text::parse_line(&line, zone, true)? else {
            continue;
        };
        if anchor.owner != zone {
            bail!("trust anchor owner must be {zone}");
        }
        let rd = anchor.rdata;
        if anchor.rtype == T_DNSKEY {
            let approved = DnskeyInfo::from_rdata(&rd).context("invalid DNSKEY trust anchor")?;
            for k in keys.iter_mut().filter(|k| k.zone_key()) {
                k.approved |= k.algorithm == approved.algorithm
                    && k.flags == approved.flags
                    && k.public_key == approved.public_key;
            }
        } else {
            let alg = match rd.get(3) {
                Some(2) if rd.len() == 36 => &digest::SHA256,
                Some(4) if rd.len() == 52 => &digest::SHA384,
                _ => bail!("invalid or unsupported DS trust anchor (expected SHA-256 or SHA-384)"),
            };
            for k in keys.iter_mut().filter(|k| {
                k.zone_key()
                    && k.algorithm == rd[2]
                    && k.key_tag == u16::from_be_bytes([rd[0], rd[1]])
            }) {
                let mut hash = digest::Context::new(alg);
                hash.update(&owner);
                hash.update(&k.flags.to_be_bytes());
                hash.update(&[3, k.algorithm]);
                hash.update(&k.public_key);
                k.approved |= hash.finish().as_ref() == &rd[4..];
            }
        }
    }
    if !keys.iter().any(|k| k.approved) {
        bail!("no apex DNSKEY matches the trust anchor");
    }
    Ok(())
}

/// RRSIG RDATA fields (wire).
pub struct RrsigWire {
    pub type_covered: RrType,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer_name: String,
    pub signature: Vec<u8>,
}

pub fn parse_rrsig_rdata(rd: &[u8]) -> Result<RrsigWire> {
    if rd.len() < 19 {
        bail!("RRSIG RDATA too short");
    }
    let Some((signer_name, used)) = wire_name_to_string(&rd[18..]) else {
        bail!("bad RRSIG signer name");
    };
    let sig_at = 18 + used;
    Ok(RrsigWire {
        type_covered: u16::from_be_bytes([rd[0], rd[1]]),
        algorithm: rd[2],
        labels: rd[3],
        original_ttl: u32::from_be_bytes([rd[4], rd[5], rd[6], rd[7]]),
        expiration: u32::from_be_bytes([rd[8], rd[9], rd[10], rd[11]]),
        inception: u32::from_be_bytes([rd[12], rd[13], rd[14], rd[15]]),
        key_tag: u16::from_be_bytes([rd[16], rd[17]]),
        signer_name,
        signature: rd[sig_at..].to_vec(),
    })
}

/// Decode an uncompressed wire name to lowercase presentation form.
/// Returns the name and the number of bytes consumed.
pub fn wire_name_to_string(buf: &[u8]) -> Option<(String, usize)> {
    let mut i = 0;
    let mut out = String::new();
    loop {
        let len = *buf.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None; // compression pointers / bad length
        }
        let label = buf.get(i..i + len)?;
        i += len;
        for &b in label {
            let c = b.to_ascii_lowercase();
            match c {
                b'.' | b'\\' => {
                    out.push('\\');
                    out.push(c as char);
                }
                0x21..=0x7e => out.push(c as char),
                _ => out.push_str(&format!("\\{c:03}")),
            }
        }
        out.push('.');
    }
    if out.is_empty() {
        out.push('.');
    }
    Some((out, i))
}

pub fn verify_sig(key: &DnskeyInfo, message: &[u8], signature: &[u8]) -> Result<()> {
    match Algorithm::from_number(key.algorithm)? {
        Algorithm::Rsasha256 => {
            let pk = UnparsedPublicKey::new(
                &RSA_PKCS1_2048_8192_SHA256,
                build_rsa_spki(&key.public_key)?,
            );
            pk.verify(message, signature)
                .map_err(|_| anyhow::anyhow!("RSA verify failed"))?;
        }
        Algorithm::Ecdsap256sha256 => {
            let mut uncompressed = Vec::with_capacity(65);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&key.public_key);
            let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed);
            pk.verify(message, signature)
                .map_err(|_| anyhow::anyhow!("ECDSA P-256 verify failed"))?;
        }
        Algorithm::Ecdsap384sha384 => {
            let mut uncompressed = Vec::with_capacity(97);
            uncompressed.push(0x04);
            uncompressed.extend_from_slice(&key.public_key);
            let pk = UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, uncompressed);
            pk.verify(message, signature)
                .map_err(|_| anyhow::anyhow!("ECDSA P-384 verify failed"))?;
        }
        Algorithm::Ed25519 => {
            let pk = UnparsedPublicKey::new(&ED25519, &key.public_key);
            pk.verify(message, signature)
                .map_err(|_| anyhow::anyhow!("Ed25519 verify failed"))?;
        }
        Algorithm::Ed448 => {
            use ed448_goldilocks::{Signature, VerifyingKey};
            let vk = VerifyingKey::from_bytes(
                key.public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad Ed448 pubkey"))?,
            )
            .map_err(|_| anyhow::anyhow!("bad Ed448 pubkey"))?;
            let sig = Signature::from_bytes(
                signature
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad Ed448 sig"))?,
            );
            vk.verify_raw(&sig, message)
                .map_err(|_| anyhow::anyhow!("Ed448 verify failed"))?;
        }
        Algorithm::Mldsa44 => {
            let pk = UnparsedPublicKey::new(&ML_DSA_44, &key.public_key);
            pk.verify(message, signature)
                .map_err(|_| anyhow::anyhow!("ML-DSA-44 verify failed"))?;
        }
        Algorithm::Mtlmldsa44 => {
            crate::crypto::mtl::verify(&key.public_key, message, signature)?;
        }
    }
    Ok(())
}

fn build_rsa_spki(dnskey_rsa: &[u8]) -> Result<Vec<u8>> {
    // DNSKEY RSA: exp_len | exp | modulus → wrap as SPKI for aws-lc
    if dnskey_rsa.is_empty() {
        bail!("empty RSA key");
    }
    let (len, rest) = if dnskey_rsa[0] != 0 {
        (dnskey_rsa[0] as usize, &dnskey_rsa[1..])
    } else {
        let bytes = dnskey_rsa.get(1..3).context("short RSA exponent length")?;
        (
            u16::from_be_bytes([bytes[0], bytes[1]]) as usize,
            &dnskey_rsa[3..],
        )
    };
    if len == 0 || len >= rest.len() {
        bail!("invalid RSA exponent or modulus");
    }
    let (e, n) = rest.split_at(len);
    // RSAPublicKey SEQUENCE
    let mut rsa_pub = Vec::new();
    rsa_pub.extend(encode_int(n));
    rsa_pub.extend(encode_int(e));
    let rsa_seq = encode_seq(&rsa_pub);
    // AlgorithmIdentifier for rsaEncryption
    let alg_id = hex::decode("300d06092a864886f70d0101010500")?;
    let mut bitstring = vec![0x03];
    let mut bs_content = Vec::with_capacity(1 + rsa_seq.len());
    bs_content.push(0x00);
    bs_content.extend_from_slice(&rsa_seq);
    bitstring.extend(encode_len(bs_content.len()));
    bitstring.extend(bs_content);
    let mut spki = Vec::new();
    spki.extend_from_slice(&alg_id);
    spki.extend_from_slice(&bitstring);
    Ok(encode_seq(&spki))
}

fn encode_int(mut bytes: &[u8]) -> Vec<u8> {
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    let mut v = vec![0x02];
    if bytes[0] & 0x80 != 0 {
        let mut c = Vec::with_capacity(bytes.len() + 1);
        c.push(0);
        c.extend_from_slice(bytes);
        v.extend(encode_len(c.len()));
        v.extend(c);
    } else {
        v.extend(encode_len(bytes.len()));
        v.extend_from_slice(bytes);
    }
    v
}

fn encode_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn encode_seq(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    out.extend(encode_len(body.len()));
    out.extend_from_slice(body);
    out
}
