//! swtpm integration tests (skipped unless swtpm is present).
//!
//! Force with `DWG_REQUIRE_SWTPM=1`. Soft-skip otherwise.
//! Linux only (`feature = "tpm"`).

#![cfg(all(test, feature = "tpm"))]

use super::{
    generate_hsm_key, generate_hsm_successor, set_global_hsm, HsmRegistry, TpmServerConfig,
};
use crate::crypto::algorithm::Algorithm;
use crate::crypto::keyfile::load_key_pair;
use crate::crypto::store::KeyStore;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

static SWTPM_LOCK: Mutex<()> = Mutex::new(());

struct SwtpmFixture {
    _dir: tempfile::TempDir,
    child: Mutex<Child>,
    tcti: String,
}

impl Drop for SwtpmFixture {
    fn drop(&mut self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn require_swtpm() -> bool {
    std::env::var_os("DWG_REQUIRE_SWTPM").is_some()
}

fn swtpm_bin() -> Option<PathBuf> {
    which("swtpm")
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// swtpm TCTI uses data port N and control port N+1.
fn free_port_pair() -> Option<(u16, u16)> {
    for _ in 0..32 {
        let data = TcpListener::bind("127.0.0.1:0").ok()?;
        let port = data.local_addr().ok()?.port();
        if port == u16::MAX {
            continue;
        }
        if TcpListener::bind(("127.0.0.1", port + 1)).is_ok() {
            drop(data);
            return Some((port, port + 1));
        }
    }
    None
}

fn shared_fixture() -> Option<&'static SwtpmFixture> {
    static FIXTURE: OnceLock<Option<SwtpmFixture>> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let Some(bin) = swtpm_bin() else {
                if require_swtpm() {
                    panic!("DWG_REQUIRE_SWTPM set but swtpm not found");
                }
                eprintln!("skipping swtpm tests: swtpm not found");
                return None;
            };
            let dir = tempfile::tempdir().ok()?;
            let (server_port, ctrl_port) = free_port_pair()?;
            let child = Command::new(bin)
                .args([
                    "socket",
                    "--tpm2",
                    "--tpmstate",
                    &format!("dir={}", dir.path().display()),
                    "--server",
                    &format!("type=tcp,port={server_port}"),
                    "--ctrl",
                    &format!("type=tcp,port={ctrl_port}"),
                    "--flags",
                    "not-need-init,startup-clear",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            let child = match child {
                Ok(c) => c,
                Err(e) => {
                    if require_swtpm() {
                        panic!("DWG_REQUIRE_SWTPM set but swtpm failed to start: {e}");
                    }
                    eprintln!("skipping swtpm tests: {e}");
                    return None;
                }
            };
            let tcti = format!("swtpm:host=127.0.0.1,port={server_port}");
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if std::net::TcpStream::connect(("127.0.0.1", server_port)).is_ok()
                    && std::net::TcpStream::connect(("127.0.0.1", ctrl_port)).is_ok()
                {
                    break;
                }
                if Instant::now() > deadline {
                    if require_swtpm() {
                        panic!("swtpm did not listen on {server_port}");
                    }
                    eprintln!("skipping swtpm tests: emulator did not start");
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Some(SwtpmFixture {
                _dir: dir,
                child: Mutex::new(child),
                tcti,
            })
        })
        .as_ref()
}

fn install_registry(fx: &SwtpmFixture) {
    let cfg = super::HsmConfigFile {
        destroy_on_remove: true,
        pkcs11: vec![],
        kmip: vec![],
        tpm: vec![TpmServerConfig {
            id: "swtpm".into(),
            device: None,
            tcti: Some(fx.tcti.clone()),
            pin: None,
            pin_file: None,
        }],
    };
    let reg = HsmRegistry::from_config(&cfg).expect("open swtpm registry");
    set_global_hsm(Some(Arc::new(reg)));
}

fn verify_sig(alg: Algorithm, public_key: &[u8], message: &[u8], sig: &[u8]) {
    match alg {
        Algorithm::Rsasha256 => {
            use aws_lc_rs::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
            let spki = rsa_dnskey_to_spki(public_key);
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &spki)
                .verify(message, sig)
                .expect("aws-lc verify TPM RSA signature");
        }
        Algorithm::Ecdsap256sha256 => {
            use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
            let mut uncompressed = vec![0x04];
            uncompressed.extend_from_slice(public_key);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &uncompressed)
                .verify(message, sig)
                .expect("aws-lc verify TPM ECDSA signature");
        }
        other => panic!("unexpected alg {}", other.mnemonic()),
    }
}

fn rsa_dnskey_to_spki(dns: &[u8]) -> Vec<u8> {
    // RFC 3110 → PKCS#1 RSAPublicKey, then wrap as SPKI for aws-lc.
    let (e, n) = if dns[0] == 0 {
        let len = u16::from_be_bytes([dns[1], dns[2]]) as usize;
        (&dns[3..3 + len], &dns[3 + len..])
    } else {
        let len = dns[0] as usize;
        (&dns[1..1 + len], &dns[1 + len..])
    };
    let pkcs1 = rsa_pkcs1(n, e);
    // Minimal SPKI: SEQUENCE { AlgorithmIdentifier, BIT STRING }
    let alg = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bit = vec![0x00];
    bit.extend_from_slice(&pkcs1);
    let bit_string = der_tlv(0x03, &bit);
    let mut body = alg.to_vec();
    body.extend_from_slice(&bit_string);
    der_tlv(0x30, &body)
}

fn rsa_pkcs1(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut body = der_tlv(0x02, &der_int(n));
    body.extend_from_slice(&der_tlv(0x02, &der_int(e)));
    der_tlv(0x30, &body)
}

fn der_int(v: &[u8]) -> Vec<u8> {
    let v = match v.iter().position(|&b| b != 0) {
        Some(i) => &v[i..],
        None => &[0],
    };
    if v[0] & 0x80 != 0 {
        let mut out = vec![0];
        out.extend_from_slice(v);
        out
    } else {
        v.to_vec()
    }
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if val.len() < 128 {
        out.push(val.len() as u8);
    } else if val.len() < 256 {
        out.push(0x81);
        out.push(val.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(val);
    out
}

#[test]
fn swtpm_alg13_keygen_load_sign() {
    let _g = SWTPM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = shared_fixture() else {
        return;
    };
    install_registry(fx);
    let dir = tempfile::tempdir().unwrap();
    let base = generate_hsm_key(
        "tpm.example.",
        Algorithm::Ecdsap256sha256,
        true,
        0,
        dir.path(),
        "tpm",
        "swtpm",
    )
    .expect("tpm alg13 keygen");
    let priv_txt =
        std::fs::read_to_string(crate::crypto::keyfile::with_suffix_pub(&base, ".private"))
            .unwrap();
    assert!(priv_txt.contains("Engine: tpm"), "{priv_txt}");
    assert!(priv_txt.contains("Server: swtpm"), "{priv_txt}");
    assert!(priv_txt.contains("Path:"), "{priv_txt}");
    let key = load_key_pair(&base).expect("load Engine: tpm key");
    let msg = b"tpm-alg13-dnssec";
    let sig = key.signer.sign(msg).expect("tpm sign");
    assert_eq!(sig.len(), 64);
    verify_sig(Algorithm::Ecdsap256sha256, &key.public_key, msg, &sig);
    let sig2 = key
        .signer
        .sign(b"tpm-alg13-dnssec-again")
        .expect("tpm sign with cached handle");
    verify_sig(
        Algorithm::Ecdsap256sha256,
        &key.public_key,
        b"tpm-alg13-dnssec-again",
        &sig2,
    );
}

#[test]
fn swtpm_alg8_keygen_load_sign() {
    let _g = SWTPM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = shared_fixture() else {
        return;
    };
    install_registry(fx);
    let dir = tempfile::tempdir().unwrap();
    let base = generate_hsm_key(
        "tpm.example.",
        Algorithm::Rsasha256,
        false,
        2048,
        dir.path(),
        "tpm",
        "swtpm",
    )
    .expect("tpm alg8 keygen");
    let key = load_key_pair(&base).expect("load Engine: tpm RSA key");
    let msg = b"tpm-alg8-dnssec";
    let sig = key.signer.sign(msg).expect("tpm rsa sign");
    assert_eq!(sig.len(), 256);
    verify_sig(Algorithm::Rsasha256, &key.public_key, msg, &sig);
    let sig2 = key
        .signer
        .sign(b"tpm-alg8-dnssec-again")
        .expect("tpm rsa sign with cached handle");
    verify_sig(
        Algorithm::Rsasha256,
        &key.public_key,
        b"tpm-alg8-dnssec-again",
        &sig2,
    );
}

#[test]
fn swtpm_successor_same_server() {
    let _g = SWTPM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = shared_fixture() else {
        return;
    };
    install_registry(fx);
    let dir = tempfile::tempdir().unwrap();
    let old = generate_hsm_key(
        "tpm.example.",
        Algorithm::Ecdsap256sha256,
        true,
        0,
        dir.path(),
        "tpm",
        "swtpm",
    )
    .unwrap();
    let next = generate_hsm_successor(
        "tpm.example.",
        Algorithm::Ecdsap256sha256,
        true,
        0,
        dir.path(),
        &old,
    )
    .expect("tpm successor");
    let txt = std::fs::read_to_string(crate::crypto::keyfile::with_suffix_pub(&next, ".private"))
        .unwrap();
    assert!(txt.contains("Engine: tpm"), "{txt}");
    assert!(txt.contains("Server: swtpm"), "{txt}");
    let key = load_key_pair(&next).unwrap();
    let sig = key.signer.sign(b"successor").unwrap();
    verify_sig(
        Algorithm::Ecdsap256sha256,
        &key.public_key,
        b"successor",
        &sig,
    );
}

#[test]
fn swtpm_seal_unseal_and_keys_db_kek() {
    let _g = SWTPM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = shared_fixture() else {
        return;
    };
    install_registry(fx);
    let pool = crate::crypto::hsm::global_hsm()
        .expect("hsm registry")
        .tpm
        .get("swtpm")
        .cloned()
        .expect("swtpm pool");
    let payload = b"0123456789abcdef0123456789abcdef";
    let sealed_payload = pool.seal_bytes(payload).expect("seal");
    assert_eq!(pool.unseal_bytes(&sealed_payload).expect("unseal"), payload);
    let dir = tempfile::tempdir().unwrap();
    let blob = dir.path().join("keys.kek.tpm");
    let db_path = dir.path().join("keys.redb");
    let store = crate::crypto::store::DbKeyStore::open(
        &db_path,
        crate::crypto::store::DbKeyStoreOpts {
            kek: crate::crypto::store::KekSource::Tpm {
                blob: blob.clone(),
                server: Some("swtpm".into()),
            },
            create: true,
        },
    )
    .expect("open keys.redb with TPM-sealed KEK");
    assert!(blob.exists(), "TPM-sealed KEK blob should be created");
    let sealed = std::fs::read(&blob).unwrap();
    assert!(
        String::from_utf8_lossy(&sealed).starts_with("dwg-tpm-seal-v1"),
        "sealed KEK blob magic"
    );
    drop(store);
    let store = crate::crypto::store::DbKeyStore::open(
        &db_path,
        crate::crypto::store::DbKeyStoreOpts {
            kek: crate::crypto::store::KekSource::Tpm {
                blob,
                server: Some("swtpm".into()),
            },
            create: false,
        },
    )
    .expect("reopen keys.redb by unsealing KEK");
    assert!(store.list("example.com.").unwrap().is_empty());
    drop(store);
    std::fs::remove_file(dir.path().join("keys.kek.tpm")).unwrap();
    match crate::crypto::store::DbKeyStore::open(
        &db_path,
        crate::crypto::store::DbKeyStoreOpts {
            kek: crate::crypto::store::KekSource::Tpm {
                blob: dir.path().join("keys.kek.tpm"),
                server: Some("swtpm".into()),
            },
            create: false,
        },
    ) {
        Ok(_) => panic!("missing TPM blob must not mint a new KEK for an existing DB"),
        Err(err) => {
            let msg = format!("{err:#}");
            assert!(msg.contains("missing"), "{msg}");
        }
    }
}

#[test]
fn missing_tpm_device_is_error() {
    let cfg = super::HsmConfigFile {
        destroy_on_remove: true,
        pkcs11: vec![],
        kmip: vec![],
        tpm: vec![TpmServerConfig {
            id: "missing".into(),
            device: Some("/dev/dwg-no-such-tpm".into()),
            tcti: None,
            pin: None,
            pin_file: None,
        }],
    };
    let err = HsmRegistry::from_config(&cfg).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.to_ascii_lowercase().contains("tpm") || msg.contains("opening"),
        "{msg}"
    );
}

#[test]
fn tpm_refuses_unsupported_algorithm() {
    let _g = SWTPM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(fx) = shared_fixture() else {
        return;
    };
    install_registry(fx);
    let dir = tempfile::tempdir().unwrap();
    let err = generate_hsm_key(
        "tpm.example.",
        Algorithm::Ed25519,
        false,
        0,
        dir.path(),
        "tpm",
        "swtpm",
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("algorithms 8 and 13"), "{msg}");
}
