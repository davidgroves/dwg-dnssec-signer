//! Offline ZSK pre-publication rollover E2E via `rollover` + `sign --now`.

mod rollover_common;

use rollover_common::*;
use std::fs;

#[test]
fn zsk_prepublication_offline_full_roll() {
    let fx = fixture_split_keys();
    let out = fx.dir.path().join("signed");
    let old_zsk = fx.zsk.clone();
    let ksk = fx.ksk.clone();

    // Baseline: only the original ZSK signs data.
    sign_zone(fx.dir.path(), &fx.keys, &fx.zone_file, &out, T0);
    let baseline = fs::read_to_string(&out).unwrap();
    assert_eq!(rrsig_keytags(&baseline, "A"), vec![old_zsk.key_tag]);
    assert!(zone_has_key_material(&baseline, &old_zsk));
    assert!(zone_has_key_material(&baseline, &ksk));

    let start = rollover_start(&fx.keys, T0);
    assert_eq!(phase_of(&start), "prepublish");
    let new_tag = start["new_key_tags"][0].as_u64().unwrap() as u16;
    assert_ne!(new_tag, old_zsk.key_tag);

    // Prepublish: successor in DNSKEY, data still signed by old ZSK.
    sign_zone(fx.dir.path(), &fx.keys, &fx.zone_file, &out, T0);
    let pre = fs::read_to_string(&out).unwrap();
    assert_eq!(rrsig_keytags(&pre, "A"), vec![old_zsk.key_tag]);
    let keys_now = dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir(&fx.keys, ZONE).unwrap();
    let new_zsk = keys_now
        .iter()
        .find(|k| k.key_tag == new_tag)
        .cloned()
        .expect("successor zsk");
    assert!(zone_has_key_material(&pre, &new_zsk));
    assert!(zone_has_key_material(&pre, &old_zsk));

    // Too early to leave prepublish.
    let early = bin()
        .args([
            "rollover",
            "--now",
            &T0.to_string(),
            "advance",
            "--key-dir",
            &fx.keys.display().to_string(),
            "--resign-percent",
            "100",
        ])
        .output()
        .unwrap();
    assert!(
        !early.status.success(),
        "advance before ipublish should fail"
    );

    let t_activate = T0 + ipublish_secs();
    let s = rollover_advance(&fx.keys, t_activate, 100);
    assert_eq!(phase_of(&s), "activate_new");

    // After activate_new: old ZSK is Inactive; data should be signed by the new ZSK.
    sign_zone(
        fx.dir.path(),
        &fx.keys,
        &fx.zone_file,
        &out,
        t_activate,
    );
    let act = fs::read_to_string(&out).unwrap();
    assert_eq!(rrsig_keytags(&act, "A"), vec![new_tag]);
    assert!(zone_has_key_material(&act, &new_zsk));
    // Old key may still be published until remove_old.
    assert!(zone_has_key_material(&act, &old_zsk));

    // activate_new holds an iretire propagation gate before wait_rrsig_drain.
    let t_drain = t_activate + iretire_secs();
    let s = rollover_advance(&fx.keys, t_drain, 100);
    assert_eq!(phase_of(&s), "wait_rrsig_drain");

    // Eligible already satisfied; resign=100 clears the drain gate.
    let s = rollover_advance(&fx.keys, t_drain, 100);
    assert_eq!(phase_of(&s), "retire_old");

    let s = rollover_advance(&fx.keys, t_drain, 100);
    assert_eq!(phase_of(&s), "remove_old");

    sign_zone(fx.dir.path(), &fx.keys, &fx.zone_file, &out, t_drain);
    let removed = fs::read_to_string(&out).unwrap();
    assert_eq!(rrsig_keytags(&removed, "A"), vec![new_tag]);
    assert!(zone_has_key_material(&removed, &new_zsk));
    assert!(
        !zone_has_key_material(&removed, &old_zsk),
        "old ZSK should be unpublished after remove_old"
    );
    assert!(zone_has_key_material(&removed, &ksk));
    assert_eq!(rrsig_keytags(&removed, "DNSKEY"), vec![ksk.key_tag]);

    let s = rollover_advance(&fx.keys, t_drain, 100);
    assert_eq!(phase_of(&s), "done");
    assert_eq!(phase_of(&rollover_show(&fx.keys)), "done");
}
