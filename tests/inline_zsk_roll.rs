//! Inline daemon ZSK pre-publication rollover E2E (control API + AXFR).

use dwg_dnssec_signer::test_support::inline_common::{
    assert_zone_valid, axfr_pull, wait_until, DaemonBuilder, DenialModeCli,
};
use dwg_dnssec_signer::test_support::rollover_common::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn axfr_text(addr: &str) -> String {
    wire_rrs_presentation(&axfr_pull(addr, ZONE, None))
}

fn wire_rrs_presentation(rrs: &[dwg_dnssec_signer::inline::view::WireRr]) -> String {
    use dwg_dnssec_signer::output::write_presentation_rr;
    use dwg_dnssec_signer::rr::types::{T_NSEC, T_NSEC3, T_RRSIG, T_SOA};
    use dwg_dnssec_signer::sign::rrsig::rrsig_to_presentation;
    let mut out = String::new();
    let mut saw_soa = false;
    for rr in rrs {
        if rr.rtype == T_SOA {
            if saw_soa {
                continue;
            }
            saw_soa = true;
        }
        if rr.rtype == T_RRSIG {
            if let Ok(line) = rrsig_to_presentation(&rr.owner, rr.ttl, &rr.rdata) {
                out.push_str(&line);
                out.push('\n');
                continue;
            }
        }
        if rr.rtype == T_NSEC || rr.rtype == T_NSEC3 {
            // Skip denial presentation complexity; keytag asserts don't need them.
            continue;
        }
        if let Ok(line) = write_presentation_rr(&rr.owner, rr.ttl, rr.rtype, &rr.rdata) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

fn control_post(url: &str, token: &str, path: &str, body: &str) -> serde_json::Value {
    let agent = agent();
    let mut resp = agent
        .post(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send(body)
        .unwrap();
    assert_eq!(
        resp.status().as_u16(),
        200,
        "POST {path} failed: {:?}",
        read_json(&mut resp)
    );
    read_json(&mut resp)
}

fn control_get(url: &str, token: &str, path: &str) -> serde_json::Value {
    let agent = agent();
    let mut resp = agent
        .get(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200, "GET {path}");
    read_json(&mut resp)
}

fn write_inline_config(
    dir: &TempDir,
    zone: &str,
    key_dir: &Path,
    listen_placeholder: &str,
) -> PathBuf {
    let zone = zone.trim_end_matches('.');
    let key_rel = if key_dir.starts_with(dir.path()) {
        key_dir
            .strip_prefix(dir.path())
            .unwrap()
            .to_string_lossy()
            .into_owned()
    } else {
        key_dir.to_string_lossy().into_owned()
    };
    let input = dir.path().join("example.com.zone");
    fs::write(
        &input,
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n\
         www.example.com. 300 IN A 192.0.2.80\n",
    )
    .unwrap();
    let cfg = dir.path().join("inline.toml");
    fs::write(
        &cfg,
        format!(
            r#"
version = 1
[daemon]
listen = "{listen_placeholder}"
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
[[zones]]
name = "{zone}."
key_dir = "{key_rel}"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
resign_enabled = true
resign_interval_secs = 1
resign_window_secs = 86400
resign_examine_budget = 500
resign_limit = 200
[zones.dnskey_evidence]
require_dnskey_evidence = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#
        ),
    )
    .unwrap();
    cfg
}

#[test]
fn zsk_prepublication_inline_full_roll() {
    let fx = fixture_split_keys();
    // Move fixture into a work dir layout DaemonBuilder can own.
    let work = TempDir::new().unwrap();
    let keys = work.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    for entry in fs::read_dir(&fx.keys).unwrap() {
        let entry = entry.unwrap();
        let dest = keys.join(entry.file_name());
        fs::copy(entry.path(), &dest).unwrap();
    }
    let loaded = dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir(&keys, ZONE).unwrap();
    let old_zsk = loaded
        .iter()
        .find(|k| !k.signer.is_sep())
        .cloned()
        .expect("zsk");
    // Capture before remove_old purges the `.key` file.
    let old_b64 = key_public_b64(&old_zsk);
    let ksk = loaded
        .iter()
        .find(|k| k.signer.is_sep())
        .cloned()
        .expect("ksk");

    let cfg = write_inline_config(&work, "example.com", &keys, "127.0.0.1:0");
    let d = DaemonBuilder::new()
        .zone(ZONE)
        .denial(DenialModeCli::Nsec)
        .config(cfg)
        .work_dir(work)
        .control("127.0.0.1:0", "zsk-roll-token")
        .start();
    let url = d.control_url.as_ref().unwrap().clone();
    let token = d.control_token.as_ref().unwrap().clone();

    // Baseline.
    let text = axfr_text(&d.addr);
    assert_eq!(rrsig_keytags(&text, "A"), vec![old_zsk.key_tag]);
    assert!(zone_has_key_material(&text, &old_zsk));
    assert!(zone_has_key_material(&text, &ksk));

    // Start roll via control with compressed timing (real wall-clock waits).
    let start_body = serde_json::json!({
        "method": "zsk_pre_publication",
        "timing_ttl_dnskey": FAST_TTL_DNSKEY,
        "timing_propagation_delay": FAST_PROPAGATION,
        "timing_publish_safety": FAST_PUBLISH_SAFETY,
        "timing_signature_validity": FAST_SIGNATURE_VALIDITY,
        "timing_retire_safety": FAST_RETIRE_SAFETY,
        "timing_ttl_ds": 1,
    });
    let start = control_post(
        &url,
        &token,
        "/v1/zones/example.com./rollover",
        &start_body.to_string(),
    );
    assert_eq!(start["phase"], "prepublish");
    let new_tag = start["new_key_tags"][0].as_u64().unwrap() as u16;

    // Keys already reloaded by start; wait until AXFR shows the successor DNSKEY.
    wait_until(10, || {
        let text = axfr_text(&d.addr);
        let keys_now = dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir(
            &d.dir.path().join("keys"),
            ZONE,
        )
        .unwrap();
        let new_zsk = keys_now.iter().find(|k| k.key_tag == new_tag).unwrap();
        zone_has_key_material(&text, new_zsk) && rrsig_keytags(&text, "A") == vec![old_zsk.key_tag]
    });

    // Wait for ipublish, then advance to activate_new.
    thread::sleep(Duration::from_secs((ipublish_secs() as u64) + 1));
    let s = control_post(
        &url,
        &token,
        "/v1/zones/example.com./rollover/advance",
        r#"{"resign_percent":100}"#,
    );
    assert_eq!(s["phase"], "activate_new");

    // Wait for keyset sweep to move data RRSIGs onto the new ZSK.
    wait_until(30, || {
        let text = axfr_text(&d.addr);
        rrsig_keytags(&text, "A") == vec![new_tag]
    });

    // activate_new holds iretire before wait_rrsig_drain.
    thread::sleep(Duration::from_secs((iretire_secs() as u64) + 1));
    let s = control_post(
        &url,
        &token,
        "/v1/zones/example.com./rollover/advance",
        r#"{"resign_percent":100}"#,
    );
    assert_eq!(s["phase"], "wait_rrsig_drain");

    let s = control_post(
        &url,
        &token,
        "/v1/zones/example.com./rollover/advance",
        r#"{"resign_percent":100}"#,
    );
    assert_eq!(s["phase"], "retire_old");

    let s = control_post(
        &url,
        &token,
        "/v1/zones/example.com./rollover/advance",
        r#"{"resign_percent":100}"#,
    );
    assert_eq!(s["phase"], "remove_old");

    wait_until(20, || {
        let text = axfr_text(&d.addr);
        let keys_now = dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir(
            &d.dir.path().join("keys"),
            ZONE,
        )
        .unwrap();
        let new_zsk = keys_now.iter().find(|k| k.key_tag == new_tag).unwrap();
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let old_compact: String = old_b64.chars().filter(|c| !c.is_whitespace()).collect();
        rrsig_keytags(&text, "A") == vec![new_tag]
            && zone_has_key_material(&text, new_zsk)
            && !compact.contains(&old_compact)
    });

    let s = control_post(
        &url,
        &token,
        "/v1/zones/example.com./rollover/advance",
        r#"{"resign_percent":100}"#,
    );
    assert_eq!(s["phase"], "done");

    let status = control_get(&url, &token, "/v1/zones/example.com./rollover");
    assert_eq!(status["roll"]["phase"], "done");

    // key-rollover event reloads + returns status (no longer 501).
    let ev = control_post(
        &url,
        &token,
        "/v1/zones/example.com./events/key-rollover",
        "{}",
    );
    assert_eq!(ev["ok"], true);
    assert!(ev["detail"]["status"]["roll"]["phase"] == "done");

    let _ = assert_zone_valid(&d.addr, ZONE, None);
}
