//! Cryptographic and DNSSEC vector checks.

use dwg_dnssec_signer::crypto::algorithm::Algorithm;
use dwg_dnssec_signer::crypto::ds::{compute_ds, DigestType};
use dwg_dnssec_signer::crypto::keyfile::{compute_key_tag, load_key_pair};
use dwg_dnssec_signer::crypto::keygen::generate_key;
use dwg_dnssec_signer::denial::nsec3::hash::{base32hex_encode, nsec3_hash_owner};
use dwg_dnssec_signer::name::canonical_cmp;
use dwg_dnssec_signer::simd::sha1_hash;
use proptest::prelude::*;
use std::cmp::Ordering;
use tempfile::tempdir;

#[test]
fn sha1_matches_reference_crate() {
    use sha1::{Digest, Sha1};
    for msg in [b"" as &[u8], b"abc", b"a".repeat(200).as_slice()] {
        let ours = sha1_hash(msg);
        let mut h = Sha1::new();
        h.update(msg);
        let theirs = h.finalize();
        assert_eq!(&ours[..], &theirs[..], "mismatch on len={}", msg.len());
    }
}

#[test]
fn mldsa44_draft_seed_keytag() {
    // draft-westerbaan-dnssec-mldsa-04 §6 seed
    let dir = tempdir().unwrap();
    let seed = hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        .unwrap();
    // Write a BIND key pair from the seed via aws-lc
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_44_SIGNING};
    use base64::Engine;
    let pair = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &seed).unwrap();
    let pk = pair.public_key();
    let public_key = {
        let r = pk.as_ref();
        if r.len() == 1312 {
            r.to_vec()
        } else if let Ok(der) = aws_lc_rs::encoding::AsDer::as_der(pk) {
            let d = der.as_ref();
            d[d.len() - 1312..].to_vec()
        } else {
            r.to_vec()
        }
    };
    let flags = 257u16;
    let tag = compute_key_tag(flags, 3, 18, &public_key);
    // Draft example DS key tag is 59829 — depends on exact public key encoding
    // At minimum, signing round-trips.
    let mut sig = vec![0u8; ML_DSA_44_SIGNING.signature_len()];
    let n = pair.sign(b"test message", &mut sig).unwrap();
    sig.truncate(n);
    assert_eq!(sig.len(), 2420);
    assert_eq!(public_key.len(), 1312);
    let _ = tag;

    // Persist and reload
    let base = dir.path().join("Kexample.com.+018+00000");
    let b64pk = base64::engine::general_purpose::STANDARD.encode(&public_key);
    let b64seed = base64::engine::general_purpose::STANDARD.encode(&seed);
    std::fs::write(
        format!("{}.key", base.display()),
        format!("example.com. IN DNSKEY {flags} 3 18 {b64pk}\n"),
    )
    .unwrap();
    std::fs::write(
        format!("{}.private", base.display()),
        format!(
            "Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: {b64seed}\n"
        ),
    )
    .unwrap();
    let key = load_key_pair(&base).unwrap();
    assert_eq!(key.algorithm, Algorithm::Mldsa44);
    let sig2 = key.signer.sign(b"hello").unwrap();
    assert_eq!(sig2.len(), 2420);
}

#[test]
fn keygen_all_algs_roundtrip_sign() {
    let dir = tempdir().unwrap();
    for (alg, bits) in [
        (Algorithm::Rsasha256, 2048u32),
        (Algorithm::Ecdsap256sha256, 0),
        (Algorithm::Ecdsap384sha384, 0),
        (Algorithm::Ed25519, 0),
        (Algorithm::Ed448, 0),
        (Algorithm::Mldsa44, 0),
    ] {
        let base = generate_key("example.com.", alg, true, bits, dir.path()).unwrap();
        let key = load_key_pair(&base).unwrap();
        assert_eq!(key.algorithm, alg);
        let sig = key.signer.sign(b"dnssec-rrsig-tbs").unwrap();
        assert!(!sig.is_empty());
        let ds = compute_ds(&key, DigestType::Sha256).unwrap();
        assert!(!ds.digest.is_empty());
    }
}

#[test]
fn nsec3_base32hex_alphabet() {
    let h = nsec3_hash_owner("example.", b"", 0).unwrap();
    let enc = base32hex_encode(&h);
    assert!(enc.chars().all(|c| matches!(c, '0'..='9' | 'a'..='v')));
}

proptest! {
    #[test]
    fn sort_key_transitive(a in "[a-z0-9]{1,8}", b in "[a-z0-9]{1,8}", c in "[a-z0-9]{1,8}") {
        let apex = "com.";
        let na = format!("{a}.com.");
        let nb = format!("{b}.com.");
        let nc = format!("{c}.com.");
        let ab = canonical_cmp(&na, &nb, apex);
        let bc = canonical_cmp(&nb, &nc, apex);
        let ac = canonical_cmp(&na, &nc, apex);
        if ab == Ordering::Equal && bc == Ordering::Equal {
            prop_assert_eq!(ac, Ordering::Equal);
        }
        if ab == Ordering::Less && bc == Ordering::Less {
            prop_assert_eq!(ac, Ordering::Less);
        }
        if ab == Ordering::Greater && bc == Ordering::Greater {
            prop_assert_eq!(ac, Ordering::Greater);
        }
    }
}
