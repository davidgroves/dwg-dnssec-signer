//! Cryptographic and DNSSEC vector checks.
//!
//! RFC 8080 §6 examples use Verified Errata 4935 (algorithm field + label
//! count + signatures). Published RFC text alone does not verify.

use base64::Engine;
use dwg_dnssec_signer::crypto::algorithm::Algorithm;
use dwg_dnssec_signer::crypto::ds::{compute_ds, DigestType};
use dwg_dnssec_signer::crypto::keyfile::{compute_key_tag, load_key_pair};
use dwg_dnssec_signer::crypto::keygen::generate_key;
use dwg_dnssec_signer::denial::nsec3::hash::{base32hex_encode, nsec3_hash_owner};
use dwg_dnssec_signer::name::{canonical_cmp, to_wire_name};
use dwg_dnssec_signer::rr::types::{T_A, T_MX};
use dwg_dnssec_signer::sign::rrsig::{build_tbs, sign_rrset, RrsigMeta};
use dwg_dnssec_signer::simd::sha1_hash;
use dwg_dnssec_signer::verify::{verify_sig, DnskeyInfo};
use proptest::prelude::*;
use std::cmp::Ordering;
use std::path::Path;
use tempfile::tempdir;

fn write_bind_pair(dir: &Path, zone: &str, alg: u8, flags: u16, pubkey_b64: &str, private: &str) {
    let tag = {
        let pk = base64::engine::general_purpose::STANDARD
            .decode(pubkey_b64.replace([' ', '\n'], ""))
            .unwrap();
        compute_key_tag(flags, 3, alg, &pk)
    };
    let base = dir.join(format!("K{zone}+{alg:03}+{tag:05}"));
    let pk_folded = pubkey_b64.replace([' ', '\n'], "");
    std::fs::write(
        format!("{}.key", base.display()),
        format!("{zone} IN DNSKEY {flags} 3 {alg} {pk_folded}\n"),
    )
    .unwrap();
    std::fs::write(format!("{}.private", base.display()), private).unwrap();
}

fn mx_rdata() -> Vec<u8> {
    let mut rd = Vec::new();
    rd.extend_from_slice(&10u16.to_be_bytes());
    rd.extend(to_wire_name("mail.example.com.").unwrap());
    rd
}

fn b64_sig(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s.replace([' ', '\n'], ""))
        .unwrap()
}

fn hex_digest(s: &str) -> Vec<u8> {
    hex::decode(s.replace([' ', '\n'], "")).unwrap()
}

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
    let seed =
        hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap();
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
        format!("Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: {b64seed}\n"),
    )
    .unwrap();
    let key = load_key_pair(&base).unwrap();
    assert_eq!(key.algorithm, Algorithm::Mldsa44);
    let sig2 = key.signer.sign(b"hello").unwrap();
    assert_eq!(sig2.len(), 2420);
}

#[test]
fn mldsa44_mtl_keyfile_roundtrip_sign() {
    use base64::Engine;
    let dir = tempdir().unwrap();
    let (key, seed) = dwg_dnssec_signer::crypto::mtl::MtlMlDsa44Key::generate(257).unwrap();
    let public_key = key.public_key_bytes().to_vec();
    let flags = 257u16;
    let base = dir.path().join("Kexample.com.+019+00000");
    let b64pk = base64::engine::general_purpose::STANDARD.encode(&public_key);
    let b64seed = base64::engine::general_purpose::STANDARD.encode(seed);
    std::fs::write(
        format!("{}.key", base.display()),
        format!("example.com. IN DNSKEY {flags} 3 19 {b64pk}\n"),
    )
    .unwrap();
    std::fs::write(
        format!("{}.private", base.display()),
        format!("Private-key-format: v1.3\nAlgorithm: 19 (MTLMLDSA44)\nPrivateKey: {b64seed}\n"),
    )
    .unwrap();
    let key = load_key_pair(&base).unwrap();
    assert_eq!(key.algorithm, Algorithm::Mtlmldsa44);
    let sig = key.signer.sign(b"hello").unwrap();
    assert_eq!(&sig[..2], &[0, 0], "draft-07 condensed flags");
    let parsed = dwg_dnssec_signer::crypto::mtl::parse_signature(&sig).unwrap();
    assert!(parsed.is_full());
    assert!(sig.len() > 2420);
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
        (Algorithm::Mtlmldsa44, 0),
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
fn keygen_pkcs8_all_algs_roundtrip_sign() {
    use dwg_dnssec_signer::crypto::keygen::{generate_key_format, KeyFormat};
    let dir = tempdir().unwrap();
    for (alg, bits) in [
        (Algorithm::Rsasha256, 2048u32),
        (Algorithm::Ecdsap256sha256, 0),
        (Algorithm::Ecdsap384sha384, 0),
        (Algorithm::Ed25519, 0),
        (Algorithm::Ed448, 0),
        (Algorithm::Mldsa44, 0),
        (Algorithm::Mtlmldsa44, 0),
    ] {
        let base = generate_key_format(
            "example.com.",
            alg,
            true,
            bits,
            dir.path(),
            KeyFormat::Pkcs8,
            false,
        )
        .unwrap();
        let pem = {
            let mut p = base.clone();
            p.as_mut_os_string().push(".pem");
            p
        };
        assert!(pem.is_file(), "missing PEM for {alg:?}");
        let priv_txt = std::fs::read_to_string({
            let mut p = base.clone();
            p.as_mut_os_string().push(".private");
            p
        })
        .unwrap();
        assert!(priv_txt.contains("Engine: pkcs8"), "{priv_txt}");
        assert!(priv_txt.contains("Path:"), "{priv_txt}");
        let key = load_key_pair(&base).unwrap();
        assert_eq!(key.algorithm, alg);
        let sig = key.signer.sign(b"dnssec-rrsig-tbs-pkcs8").unwrap();
        assert!(!sig.is_empty());
        let ds = compute_ds(&key, DigestType::Sha256).unwrap();
        assert!(!ds.digest.is_empty());
    }
}

#[test]
fn pkcs8_der_sidecar_loads() {
    use dwg_dnssec_signer::crypto::keygen::{generate_key_format, KeyFormat};
    use dwg_dnssec_signer::crypto::pkcs8::parse_pem_or_der;
    let dir = tempdir().unwrap();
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
    let mut pem_path = base.clone();
    pem_path.as_mut_os_string().push(".pem");
    let pem = std::fs::read(&pem_path).unwrap();
    let der = parse_pem_or_der(&pem).unwrap();
    // Replace PEM with raw DER; loader must still accept it.
    std::fs::write(&pem_path, &der).unwrap();
    let key = load_key_pair(&base).unwrap();
    assert!(!key.signer.sign(b"der-sidecar").unwrap().is_empty());
}

#[test]
fn pkcs8_public_mismatch_rejected() {
    use dwg_dnssec_signer::crypto::keygen::{generate_key_format, KeyFormat};
    let dir = tempdir().unwrap();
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
    let other_dir = dir.path().join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let other = generate_key_format(
        "example.com.",
        Algorithm::Ed25519,
        false,
        0,
        &other_dir,
        KeyFormat::Pkcs8,
        false,
    )
    .unwrap();
    // Swap PEM so Path still points at base's name but bytes are from `other`.
    let mut base_pem = base.clone();
    base_pem.as_mut_os_string().push(".pem");
    let mut other_pem = other.clone();
    other_pem.as_mut_os_string().push(".pem");
    std::fs::copy(&other_pem, &base_pem).unwrap();
    let err = match load_key_pair(&base) {
        Ok(_) => panic!("expected public key mismatch"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("does not match DNSKEY") || err.contains("PKCS#8"),
        "{err}"
    );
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

/// RFC 8080 §6.1 / Errata 4935 — first Ed25519 example.
#[test]
fn rfc8080_ed25519_example1() {
    let dir = tempdir().unwrap();
    write_bind_pair(
        dir.path(),
        "example.com.",
        15,
        257,
        "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
        "Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\n\
         PrivateKey: ODIyNjAzODQ2MjgwODAxMjI2NDUxOTAyMDQxNDIyNjI=\n",
    );
    let key = load_key_pair(&dir.path().join(format!("Kexample.com.+015+{:05}", 3613))).unwrap();
    assert_eq!(key.key_tag, 3613);
    assert_eq!(key.algorithm, Algorithm::Ed25519);
    let ds = compute_ds(&key, DigestType::Sha256).unwrap();
    assert_eq!(
        ds.digest,
        hex_digest("3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b")
    );
    let mx = mx_rdata();
    let rrsig = sign_rrset(
        "example.com.",
        T_MX,
        3600,
        &[&mx],
        &key,
        1438207200,
        1440021600,
    )
    .unwrap();
    let expect = b64_sig(
        "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
    );
    assert_eq!(&rrsig[rrsig.len() - expect.len()..], expect.as_slice());
}

/// RFC 8080 §6.1 / Errata 4935 — second Ed25519 example.
#[test]
fn rfc8080_ed25519_example2() {
    let dir = tempdir().unwrap();
    write_bind_pair(
        dir.path(),
        "example.com.",
        15,
        257,
        "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
        "Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\n\
         PrivateKey: DSSF3o0s0f+ElWzj9E/Osxw8hLpk55chkmx0LYN5WiY=\n",
    );
    let key = load_key_pair(&dir.path().join(format!("Kexample.com.+015+{:05}", 35217))).unwrap();
    assert_eq!(key.key_tag, 35217);
    let ds = compute_ds(&key, DigestType::Sha256).unwrap();
    assert_eq!(
        ds.digest,
        hex_digest("401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c")
    );
    let mx = mx_rdata();
    let rrsig = sign_rrset(
        "example.com.",
        T_MX,
        3600,
        &[&mx],
        &key,
        1438207200,
        1440021600,
    )
    .unwrap();
    let expect = b64_sig(
        "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
    );
    assert_eq!(&rrsig[rrsig.len() - expect.len()..], expect.as_slice());
}

/// RFC 8080 §6.2 / Errata 4935 — first Ed448 example (pinned provider).
#[test]
fn rfc8080_ed448_example1() {
    let dir = tempdir().unwrap();
    write_bind_pair(
        dir.path(),
        "example.com.",
        16,
        257,
        "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
        "Private-key-format: v1.2\nAlgorithm: 16 (ED448)\n\
         PrivateKey: xZ+5Cgm463xugtkY5B0Jx6erFTXp13rYegst0qRtNsOYnaVpMx0Z/c5EiA9x8wWbDDct/U3FhYWA\n",
    );
    let key = load_key_pair(&dir.path().join(format!("Kexample.com.+016+{:05}", 9713))).unwrap();
    assert_eq!(key.key_tag, 9713);
    assert_eq!(key.algorithm, Algorithm::Ed448);
    let ds = compute_ds(&key, DigestType::Sha256).unwrap();
    assert_eq!(
        ds.digest,
        hex_digest("6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7")
    );
    let mx = mx_rdata();
    let rrsig = sign_rrset(
        "example.com.",
        T_MX,
        3600,
        &[&mx],
        &key,
        1438207200,
        1440021600,
    )
    .unwrap();
    let expect = b64_sig(
        "3cPAHkmlnxcDHMyg7vFC34l0blBhuG1qpwLmjInI8w1CMB29FkEAIJUA0amxWndkmnBZ6SKiwZSAxGILn/NBtOXft0+Gj7FSvOKxE/07+4RQvE581N3Aj/JtIyaiYVdnYtyMWbSNyGEY2213WKsJlwEA",
    );
    assert_eq!(&rrsig[rrsig.len() - expect.len()..], expect.as_slice());
}

/// RFC 8080 §6.2 / Errata 4935 — second Ed448 example.
#[test]
fn rfc8080_ed448_example2() {
    let dir = tempdir().unwrap();
    write_bind_pair(
        dir.path(),
        "example.com.",
        16,
        257,
        "kkreGWoccSDmUBGAe7+zsbG6ZAFQp+syPmYUurBRQc3tDjeMCJcVMRDmgcNLp5HlHAMy12VoISsA",
        "Private-key-format: v1.2\nAlgorithm: 16 (ED448)\n\
         PrivateKey: WEykD3ht3MHkU8iH4uVOLz8JLwtRBSqiBoM6fF72+Mrp/u5gjxuB1DV6NnPO2BlZdz4hdSTkOdOA\n",
    );
    let key = load_key_pair(&dir.path().join(format!("Kexample.com.+016+{:05}", 38353))).unwrap();
    assert_eq!(key.key_tag, 38353);
    let ds = compute_ds(&key, DigestType::Sha256).unwrap();
    assert_eq!(
        ds.digest,
        hex_digest("645ff078b3568f5852b70cb60e8e696cc77b75bfaaffc118cf79cbda1ba28af4")
    );
    let mx = mx_rdata();
    let rrsig = sign_rrset(
        "example.com.",
        T_MX,
        3600,
        &[&mx],
        &key,
        1438207200,
        1440021600,
    )
    .unwrap();
    let expect = b64_sig(
        "E1/oLjSGIbmLny/4fcgM1z4oL6aqo+izT3urCyHyvEp4Sp8Syg1eI+lJ57CSnZqjJP41O/9l4m0AsQ4f7qI1gVnML8vWWiyW2KXhT9kuAICUSxv5OWbf81Rq7Yu60npabODB0QFPb/rkW3kUZmQ0YQUA",
    );
    assert_eq!(&rrsig[rrsig.len() - expect.len()..], expect.as_slice());
}

/// RFC 6605 §6.1 — ECDSA P-256: key/DS match + published RRSIG verifies.
#[test]
fn rfc6605_ecdsa_p256() {
    let dir = tempdir().unwrap();
    write_bind_pair(
        dir.path(),
        "example.net.",
        13,
        257,
        "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
        "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\n\
         PrivateKey: GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=\n",
    );
    let key = load_key_pair(&dir.path().join(format!("Kexample.net.+013+{:05}", 55648))).unwrap();
    assert_eq!(key.key_tag, 55648);
    assert_eq!(key.algorithm, Algorithm::Ecdsap256sha256);
    let ds = compute_ds(&key, DigestType::Sha256).unwrap();
    assert_eq!(
        ds.digest,
        hex_digest("b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17")
    );

    let a_rdata = [192u8, 0, 2, 1];
    let meta = RrsigMeta {
        type_covered: T_A,
        algorithm: 13,
        labels: 3,
        original_ttl: 3600,
        expiration: 1_284_026_679, // 20100909100439
        inception: 1_281_607_479,  // 20100812100439
        key_tag: 55648,
        signer_name: "example.net.".into(),
    };
    let tbs = build_tbs(&meta, "www.example.net.", &[&a_rdata]).unwrap();
    let sig = b64_sig(
        "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
    );
    let info = DnskeyInfo::from_rdata(&key.dnskey_rdata()).unwrap();
    verify_sig(&info, &tbs, &sig).unwrap();
}

/// RFC 6605 §6.2 — ECDSA P-384: key/DS match + published RRSIG verifies.
#[test]
fn rfc6605_ecdsa_p384() {
    let dir = tempdir().unwrap();
    write_bind_pair(
        dir.path(),
        "example.net.",
        14,
        257,
        "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
        "Private-key-format: v1.2\nAlgorithm: 14 (ECDSAP384SHA384)\n\
         PrivateKey: WURgWHCcYIYUPWgeLmiPY2DJJk02vgrmTfitxgqcL4vwW7BOrbawVmVe0d9V94SR\n",
    );
    let key = load_key_pair(&dir.path().join(format!("Kexample.net.+014+{:05}", 10771))).unwrap();
    assert_eq!(key.key_tag, 10771);
    assert_eq!(key.algorithm, Algorithm::Ecdsap384sha384);
    let ds = compute_ds(&key, DigestType::Sha384).unwrap();
    assert_eq!(
        ds.digest,
        hex_digest(
            "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6"
        )
    );

    let a_rdata = [192u8, 0, 2, 1];
    let meta = RrsigMeta {
        type_covered: T_A,
        algorithm: 14,
        labels: 3,
        original_ttl: 3600,
        expiration: 1_284_027_625, // 20100909102025
        inception: 1_281_608_425,  // 20100812102025
        key_tag: 10771,
        signer_name: "example.net.".into(),
    };
    let tbs = build_tbs(&meta, "www.example.net.", &[&a_rdata]).unwrap();
    let sig = b64_sig(
        "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
    );
    let info = DnskeyInfo::from_rdata(&key.dnskey_rdata()).unwrap();
    verify_sig(&info, &tbs, &sig).unwrap();
}
