//! Offline algorithm rollover E2E via `rollover` + `sign --now`.
//!
//! Liberal RFC 6781 path: new algorithm publishes and signs immediately
//! (DoubleSign), then parent DS exchange, then old algorithm is unpublished
//! when retired so SigningPlan stays valid.

use dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir;
use dwg_dnssec_signer::test_support::rollover_common::*;
use std::fs;

#[test]
fn algorithm_csk_offline_full_roll() {
    let fx = fixture_csk_key();
    let zone_file = fx.dir.path().join("zone");
    fs::write(
        &zone_file,
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n\
         www.example.com. 300 IN A 192.0.2.80\n",
    )
    .unwrap();
    let out = fx.dir.path().join("signed");
    let old = fx.csk.clone();

    sign_zone(fx.dir.path(), &fx.keys, &zone_file, &out, T0);
    let baseline = fs::read_to_string(&out).unwrap();
    assert_eq!(rrsig_keytags(&baseline, "A"), vec![old.key_tag]);
    assert!(zone_has_key_material(&baseline, &old));

    let start = rollover_start_with(&fx.keys, T0, "algorithm", Some("13"));
    assert_eq!(phase_of(&start), "double_sign");
    let new_tag = start["new_key_tags"][0].as_u64().unwrap() as u16;
    assert_ne!(new_tag, old.key_tag);

    // DoubleSign: both algorithms published and signing.
    sign_zone(fx.dir.path(), &fx.keys, &zone_file, &out, T0);
    let dual = fs::read_to_string(&out).unwrap();
    let a_tags = rrsig_keytags(&dual, "A");
    assert_eq!(a_tags, {
        let mut v = vec![old.key_tag, new_tag];
        v.sort_unstable();
        v
    });
    let keys_now = load_keys_from_dir(&fx.keys, ZONE).unwrap();
    let new_csk = keys_now
        .iter()
        .find(|k| k.key_tag == new_tag)
        .cloned()
        .expect("successor csk");
    assert_eq!(new_csk.algorithm.number(), 13);
    assert!(zone_has_key_material(&dual, &old));
    assert!(zone_has_key_material(&dual, &new_csk));

    let t_prop = T0 + ipublish_secs();
    let s = rollover_advance(&fx.keys, t_prop, 100);
    assert_eq!(phase_of(&s), "cds_publish");

    let s = rollover_advance(&fx.keys, t_prop, 100);
    assert_eq!(phase_of(&s), "wait_parent_ds");

    rollover_ack(&fx.keys, t_prop, "parent_ds_seen");
    let t_after_ds = t_prop + ids_secs();
    let s = rollover_advance(&fx.keys, t_after_ds, 100);
    assert_eq!(phase_of(&s), "wait_rrsig_drain");

    // Algorithm rolls start a fresh idrain (prop + data TTL + retire) here.
    let t_drain = t_after_ds + idrain_secs();
    let s = rollover_advance(&fx.keys, t_drain, 100);
    assert_eq!(phase_of(&s), "cds_remove_old");

    let s = rollover_advance(&fx.keys, t_drain, 100);
    assert_eq!(phase_of(&s), "wait_parent_ds_remove");

    rollover_ack(&fx.keys, t_drain, "parent_ds_remove_seen");
    let t_retire = t_drain + ids_secs();
    let s = rollover_advance(&fx.keys, t_retire, 100);
    assert_eq!(phase_of(&s), "retire_old");

    // Old algorithm unpublished with retire; only new alg signs.
    sign_zone(fx.dir.path(), &fx.keys, &zone_file, &out, t_retire);
    let retired = fs::read_to_string(&out).unwrap();
    assert_eq!(rrsig_keytags(&retired, "A"), vec![new_tag]);
    assert!(zone_has_key_material(&retired, &new_csk));
    assert!(
        !zone_has_key_material(&retired, &old),
        "old algorithm DNSKEY must leave the zone at retire_old"
    );

    let s = rollover_advance(&fx.keys, t_retire + FAST_RETIRE_SAFETY as i64, 100);
    assert_eq!(phase_of(&s), "remove_old");

    let s = rollover_advance(&fx.keys, t_retire + FAST_RETIRE_SAFETY as i64, 100);
    assert_eq!(phase_of(&s), "done");
    assert_eq!(phase_of(&rollover_show(&fx.keys)), "done");
}
