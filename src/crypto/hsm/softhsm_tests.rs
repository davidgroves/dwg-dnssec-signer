//! SoftHSM integration tests (skipped unless SoftHSM is present).
//!
//! Force with `DWG_REQUIRE_SOFTHSM=1`. Soft-skip otherwise.
//!
//! SoftHSM's `C_Initialize` is process-global and only reads `SOFTHSM2_CONF`
//! once, so all tests share a single token fixture.

#![cfg(all(test, feature = "hsm-pkcs11"))]

use super::pkcs11::{generate_ecdsa_p256_for_tests, Pkcs11Pool, Pkcs11Signer};
use super::{set_global_hsm, HsmRegistry, Pkcs11ServerConfig};
use crate::crypto::algorithm::Algorithm;
use crate::crypto::keyfile::{compute_key_tag, load_key_pair};
use crate::crypto::traits::Signer;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

/// SoftHSM uses process-global PKCS#11 state; serialize these tests.
static SOFTHSM_LOCK: Mutex<()> = Mutex::new(());

struct SoftHsmFixture {
    /// Keeps the token directory + conf alive for the process.
    _dir: tempfile::TempDir,
    module: PathBuf,
    pin: String,
}

fn softhsm_module() -> Option<PathBuf> {
    const CANDIDATES: &[&str] = &[
        "/usr/lib/softhsm/libsofthsm2.so",
        "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
        "/usr/local/lib/softhsm/libsofthsm2.so",
    ];
    CANDIDATES.iter().map(PathBuf::from).find(|p| p.exists())
}

fn require_softhsm() -> bool {
    std::env::var_os("DWG_REQUIRE_SOFTHSM").is_some()
}

fn shared_fixture() -> Option<&'static SoftHsmFixture> {
    static FIXTURE: OnceLock<Option<SoftHsmFixture>> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let Some(module) = softhsm_module() else {
                if require_softhsm() {
                    panic!("DWG_REQUIRE_SOFTHSM set but SoftHSM module not found");
                }
                eprintln!("skipping SoftHSM tests: module not found");
                return None;
            };
            let dir = tempfile::tempdir().ok()?;
            let conf = dir.path().join("softhsm2.conf");
            let tokens = dir.path().join("tokens");
            std::fs::create_dir_all(&tokens).ok()?;
            std::fs::write(
                &conf,
                format!(
                    "directories.tokendir = {}\nobjectstore.backend = file\n",
                    tokens.display()
                ),
            )
            .ok()?;
            // Must set before any C_Initialize in this process.
            std::env::set_var("SOFTHSM2_CONF", &conf);
            let status = std::process::Command::new("softhsm2-util")
                .args([
                    "--init-token",
                    "--slot",
                    "0",
                    "--label",
                    "dwg-test",
                    "--pin",
                    "1234",
                    "--so-pin",
                    "1234",
                ])
                .env("SOFTHSM2_CONF", &conf)
                .status();
            match status {
                Ok(s) if s.success() => Some(SoftHsmFixture {
                    _dir: dir,
                    module,
                    pin: "1234".into(),
                }),
                Ok(s) if require_softhsm() => panic!("softhsm2-util --init-token failed: {s}"),
                Err(e) if require_softhsm() => panic!("softhsm2-util missing: {e}"),
                _ => {
                    eprintln!("skipping SoftHSM tests: softhsm2-util unavailable");
                    None
                }
            }
        })
        .as_ref()
}

fn open_pool(fx: &SoftHsmFixture) -> Result<Arc<Pkcs11Pool>, anyhow::Error> {
    Ok(Arc::new(Pkcs11Pool::open(&Pkcs11ServerConfig {
        id: "softhsm".into(),
        module: fx.module.clone(),
        slot: None,
        token_label: Some("dwg-test".into()),
        pin: Some(fx.pin.clone()),
        pin_file: None,
    })?))
}

#[test]
fn softhsm_ecdsa_p256_sign_and_engine_load() {
    let _guard = SOFTHSM_LOCK.lock().unwrap();
    let Some(fx) = shared_fixture() else {
        return;
    };
    let pool = open_pool(fx).expect("open SoftHSM");

    // Direct signer round-trip + aws-lc verify.
    let label = format!("dwg-csk-{}", std::process::id());
    let (public_key, _id) = generate_ecdsa_p256_for_tests(&pool, &label).expect("generate");
    let flags = 257u16;
    let key_tag = compute_key_tag(flags, 3, 13, &public_key);
    let signer = Pkcs11Signer::new(
        pool.clone(),
        Some(label.clone()),
        None,
        Algorithm::Ecdsap256sha256,
        flags,
        public_key.clone(),
        key_tag,
    )
    .unwrap();
    let msg = b"dnssec-rrsig-tbs-bytes";
    let sig = signer.sign(msg).expect("sign");
    assert_eq!(sig.len(), 64, "raw P-256 signature length");
    {
        use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_FIXED};
        let mut uncompressed = vec![0x04];
        uncompressed.extend_from_slice(&public_key);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &uncompressed)
            .verify(msg, &sig)
            .expect("aws-lc verify SoftHSM signature");
    }

    // Engine: pkcs11 via registry + BIND private file.
    let mut reg = HsmRegistry::default();
    reg.pkcs11.insert("softhsm".into(), pool);
    set_global_hsm(Some(Arc::new(reg)));

    let keys = tempfile::tempdir().unwrap();
    let base = keys.path().join(format!("Kexample.com.+013+{key_tag:05}"));
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&public_key);
    std::fs::write(
        format!("{}.key", base.display()),
        format!("example.com. IN DNSKEY {flags} 3 13 {b64}\n"),
    )
    .unwrap();
    std::fs::write(
        format!("{}.private", base.display()),
        format!(
            "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nEngine: pkcs11\nServer: softhsm\nLabel: {label}\n"
        ),
    )
    .unwrap();

    let key = load_key_pair(&base).expect("load Engine: pkcs11 key");
    assert_eq!(key.algorithm.number(), 13);
    let sig2 = key.signer.sign(b"hello-hsm").expect("sign via loaded key");
    assert_eq!(sig2.len(), 64);
    set_global_hsm(None);
}

#[test]
fn softhsm_csk_rollover_mints_successor() {
    use crate::crypto::hsm::{generate_hsm_key, EngineFields};
    use crate::crypto::keyfile::load_keys_from_dir;
    use crate::crypto::rollover::{
        ack_rollover, advance_rollover, start_rollover, AckKind, RolloverMethod, RolloverPhase,
        StartRolloverOpts, TimingPolicy,
    };
    use crate::crypto::settime::{set_key_timing, KeyTimingUpdate};

    let _guard = SOFTHSM_LOCK.lock().unwrap();
    let Some(fx) = shared_fixture() else {
        return;
    };
    let pool = open_pool(fx).expect("open SoftHSM");
    let mut reg = HsmRegistry::default();
    reg.pkcs11.insert("softhsm".into(), pool);
    set_global_hsm(Some(Arc::new(reg)));

    let keys_dir = tempfile::tempdir().unwrap();
    let zone = "example.com.";
    let now = 1_700_000_000_i64;
    let old_base = generate_hsm_key(
        zone,
        Algorithm::Ecdsap256sha256,
        true,
        0,
        keys_dir.path(),
        "pkcs11",
        "softhsm",
    )
    .expect("mint initial CSK");
    set_key_timing(
        &old_base,
        &KeyTimingUpdate::default()
            .set_publish(now - 3600)
            .set_activate(now - 3600)
            .clear_inactive()
            .clear_delete(),
    )
    .expect("activate CSK");

    // Engine fields survive settime.
    let priv_txt = std::fs::read_to_string(format!("{}.private", old_base.display())).unwrap();
    assert!(priv_txt.contains("Engine: pkcs11"), "{priv_txt}");
    assert!(priv_txt.contains("Label:"), "{priv_txt}");

    let keys = load_keys_from_dir(keys_dir.path(), zone).unwrap();
    assert_eq!(keys.len(), 1);
    let timing = TimingPolicy {
        ttl_dnskey: 1,
        propagation_delay: 1,
        publish_safety: 1,
        signature_validity: 10,
        retire_safety: 1,
        ttl_ds: 1,
        parent_registration_delay: 0,
        ttl_data: 0,
    };
    let state = start_rollover(
        zone,
        keys_dir.path(),
        &keys,
        now,
        StartRolloverOpts {
            method: Some(RolloverMethod::Csk),
            timing: Some(timing),
            ..Default::default()
        },
        None,
    )
    .expect("start CSK roll");
    assert_eq!(state.phase, RolloverPhase::Prepublish);
    assert_eq!(state.new_key_bases.len(), 1);
    let new_base = &state.new_key_bases[0];
    assert_ne!(new_base, &old_base);
    let new_fields = EngineFields::read_from_base(new_base)
        .unwrap()
        .expect("successor is Engine-backed");
    assert_eq!(new_fields.engine, "pkcs11");
    assert_eq!(new_fields.server.as_deref(), Some("softhsm"));
    assert!(new_fields.label.is_some());

    let new_key = load_key_pair(new_base).expect("load successor");
    let sig = new_key.signer.sign(b"roll-successor").expect("sign");
    assert_eq!(sig.len(), 64);

    // Drive through prepublish → cds → wait parent (CSK path).
    let t = now + 3;
    let s = advance_rollover(keys_dir.path(), t, 100, None, None).unwrap();
    assert_eq!(s.phase, RolloverPhase::CdsPublish);
    let s = advance_rollover(keys_dir.path(), t, 100, None, None).unwrap();
    assert_eq!(s.phase, RolloverPhase::WaitParentDs);
    ack_rollover(keys_dir.path(), AckKind::ParentDsSeen, t, None).unwrap();
    let s = advance_rollover(keys_dir.path(), t + 3, 100, None, None).unwrap();
    assert_eq!(s.phase, RolloverPhase::ActivateNew);

    set_global_hsm(None);
}
