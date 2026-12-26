//! KSK double-DS and CSK parent-DS rolls through the inline daemon.
//!
//! Uses an in-process parent authoritative (no BIND named). The parent agent
//! library receives signer hooks, sends RFC 2136 UPDATE (add / delete specific
//! DS), confirms via DS queries, then acks the signer. BIND container is only
//! used for the final `dnssec-verify` of the child zone (hard-required when
//! `DWG_REQUIRE_BIND_CONTAINER=1`, as in `release_integration.sh`).

use dwg_dnssec_signer::crypto::keyfile::load_keys_from_dir;
use dwg_dnssec_signer::crypto::rollover::{load_roll_state, save_roll_state};
use dwg_dnssec_signer::crypto::DnssecKey;
use dwg_dnssec_signer::inline::parent_agent::{
    spawn_hook_server, AgentConfig, HookServer, ParentAgent,
};
use dwg_dnssec_signer::inline::view::WireRr;
use dwg_dnssec_signer::rr::types::{T_A, T_DNSKEY, T_RRSIG};
use dwg_dnssec_signer::test_support::inline_common::{
    assert_zone_valid, axfr_pull, wait_until, Daemon, DaemonBuilder, DenialModeCli,
    ParentUpdateKind, TestParent,
};
use dwg_dnssec_signer::test_support::rollover_common::*;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

const PARENT_ZONE: &str = "com.";
const TOKEN: &str = "parent-roll-token";

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn axfr(addr: &str) -> Vec<WireRr> {
    axfr_pull(addr, ZONE, None)
}

fn dnskey_present(rrs: &[WireRr], key: &DnssecKey) -> bool {
    let rd = key.dnskey_rdata();
    rrs.iter()
        .any(|r| r.rtype == T_DNSKEY && r.owner.eq_ignore_ascii_case(ZONE) && r.rdata == rd)
}

/// Sorted distinct key tags on RRSIGs covering `covered` at `owner`.
fn rrsig_tags(rrs: &[WireRr], owner: &str, covered: u16) -> Vec<u16> {
    let mut tags: Vec<u16> = rrs
        .iter()
        .filter(|r| r.rtype == T_RRSIG && r.owner.eq_ignore_ascii_case(owner))
        .filter(|r| r.rdata.len() >= 18 && u16::from_be_bytes([r.rdata[0], r.rdata[1]]) == covered)
        .map(|r| u16::from_be_bytes([r.rdata[16], r.rdata[17]]))
        .collect();
    tags.sort_unstable();
    tags.dedup();
    tags
}

const HOOK_SECRET: &[u8] = b"parent-roll-hook-secret";

struct RollConfig<'a> {
    hook_url: Option<&'a str>,
    parent_addr: Option<&'a str>,
    require_evidence: bool,
    resign_interval_secs: u64,
    hook_secret_file: Option<&'a Path>,
}

fn write_config(dir: &TempDir, cfg: &RollConfig) -> std::path::PathBuf {
    fs::write(
        dir.path().join("example.com.zone"),
        "example.com. 3600 IN SOA ns.example.com. admin.example.com. 1 7200 3600 1209600 3600\n\
         example.com. 3600 IN NS ns.example.com.\n\
         ns.example.com. 3600 IN A 192.0.2.1\n\
         www.example.com. 300 IN A 192.0.2.80\n",
    )
    .unwrap();
    let hooks = match (cfg.hook_url, cfg.hook_secret_file) {
        (Some(url), Some(secret_path)) => format!(
            r#"
[hooks]
retries = 0
[[hooks.endpoints]]
type = "http"
url = "{url}"
timeout_ms = 5000
secret_file = "{}"
events = ["rollover.parent_ds_needed", "rollover.parent_ds_remove_needed"]
"#,
            secret_path.display()
        ),
        (Some(url), None) => format!(
            r#"
[hooks]
retries = 0
[[hooks.endpoints]]
type = "http"
url = "{url}"
timeout_ms = 5000
events = ["rollover.parent_ds_needed", "rollover.parent_ds_remove_needed"]
"#
        ),
        _ => String::new(),
    };
    let parent_ds = match cfg.parent_addr {
        Some(addr) => format!(
            r#"
[zones.parent_ds]
servers = ["{addr}"]
timeout_ms = 3000
require_parent_evidence = {}
"#,
            cfg.require_evidence
        ),
        None => String::new(),
    };
    let path = dir.path().join("inline.toml");
    fs::write(
        &path,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
log_format = "text"
metrics_listen = ""
[paths]
keys_root = "keys"
{hooks}
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
resign_enabled = true
resign_interval_secs = {interval}
resign_window_secs = 86400
resign_examine_budget = 500
resign_limit = 200
{parent_ds}
[zones.dnskey_evidence]
require_dnskey_evidence = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            interval = cfg.resign_interval_secs
        ),
    )
    .unwrap();
    path
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    KskDoubleDs,
    /// Double-KSK: new KSK activates immediately (double_sign), no activate_new.
    KskDoubleKsk,
    Csk,
}

impl Kind {
    fn method(self) -> &'static str {
        match self {
            Self::KskDoubleDs => "ksk_double_ds",
            Self::KskDoubleKsk => "ksk_double_ksk",
            Self::Csk => "csk",
        }
    }

    fn start_phase(self) -> &'static str {
        match self {
            Self::KskDoubleKsk => "double_sign",
            Self::KskDoubleDs | Self::Csk => "prepublish",
        }
    }
}

struct Lab {
    daemon: Daemon,
    url: String,
    token: String,
    kind: Kind,
    old_sep: DnssecKey,
    /// Full set of non-SEP keys that exist before the roll (KSK roll only).
    zsk: Option<DnssecKey>,
}

/// Fixture keys copied into a fresh daemon work dir; returns `(work, keys, old_sep, zsk)`.
fn lab_keys(kind: Kind) -> (TempDir, std::path::PathBuf, DnssecKey, Option<DnssecKey>) {
    let work = TempDir::new().unwrap();
    let keys = work.path().join("keys");
    let (old_sep, zsk) = match kind {
        Kind::KskDoubleDs | Kind::KskDoubleKsk => {
            let fx = fixture_split_keys();
            copy_keys_dir(&fx.keys, &keys);
            let loaded = load_keys_from_dir(&keys, ZONE).unwrap();
            let ksk = loaded.iter().find(|k| k.signer.is_sep()).cloned().unwrap();
            let zsk = loaded.iter().find(|k| !k.signer.is_sep()).cloned().unwrap();
            (ksk, Some(zsk))
        }
        Kind::Csk => {
            let fx = fixture_csk_key();
            copy_keys_dir(&fx.keys, &keys);
            let csk = load_keys_from_dir(&keys, ZONE)
                .unwrap()
                .into_iter()
                .find(|k| k.signer.is_sep())
                .unwrap();
            (csk, None)
        }
    };
    (work, keys, old_sep, zsk)
}

fn start_lab(
    kind: Kind,
    hook_url: Option<&str>,
    parent_addr: Option<&str>,
    resign_interval_secs: u64,
) -> Lab {
    let (work, _keys, old_sep, zsk) = lab_keys(kind);
    let hook_secret_path = hook_url.map(|_| {
        let p = work.path().join("hook.secret");
        fs::write(&p, HOOK_SECRET).unwrap();
        p
    });
    let cfg = write_config(
        &work,
        &RollConfig {
            hook_url,
            parent_addr,
            require_evidence: parent_addr.is_some(),
            resign_interval_secs,
            hook_secret_file: hook_secret_path.as_deref(),
        },
    );
    let daemon = DaemonBuilder::new()
        .zone(ZONE)
        .denial(DenialModeCli::Nsec)
        .config(cfg)
        .work_dir(work)
        .control("127.0.0.1:0", TOKEN)
        .start();
    let url = daemon.control_url.clone().unwrap();
    Lab {
        daemon,
        url,
        token: TOKEN.to_string(),
        kind,
        old_sep,
        zsk,
    }
}

impl Lab {
    fn keys_dir(&self) -> std::path::PathBuf {
        self.daemon.dir.path().join("keys")
    }

    fn axfr(&self) -> Vec<WireRr> {
        axfr(&self.daemon.addr)
    }

    fn start_roll(&self) -> serde_json::Value {
        ctl_post(
            &self.url,
            &self.token,
            &roll_path(),
            &fast_start_body(self.kind.method()).to_string(),
        )
    }

    fn advance_expect(&self, phase: &str) -> serde_json::Value {
        let v = advance_when_ready(&self.url, &self.token, 40);
        assert_eq!(v["phase"], phase, "advance result: {v:#}");
        v
    }

    fn roll(&self) -> serde_json::Value {
        ctl_roll(&self.url, &self.token)
    }
}

struct Agent {
    agent: Arc<ParentAgent>,
    server: HookServer,
}

fn start_agent(parent: &TestParent) -> Agent {
    // Hook server must exist before the daemon starts. The control URL is
    // filled in after the daemon binds `--control-listen 127.0.0.1:0`.
    let mut cfg = AgentConfig::new(&parent.addr, PARENT_ZONE, "http://127.0.0.1:0", TOKEN);
    cfg.child = Some(ZONE.to_string());
    cfg.confirm_timeout = Duration::from_secs(60);
    cfg.poll_interval = Duration::from_millis(100);
    cfg.hook_secret = Some(HOOK_SECRET.to_vec());
    let agent = ParentAgent::new(cfg);
    let server = spawn_hook_server(Arc::clone(&agent), "127.0.0.1:0").unwrap();
    Agent { agent, server }
}

fn sorted(mut v: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    v.sort();
    v
}

// ---------------------------------------------------------------------------
// full roll with auto-ack by the parent agent
// ---------------------------------------------------------------------------

fn parent_roll_e2e(kind: Kind) {
    let parent = TestParent::start(PARENT_ZONE);
    // Agent first so the hook URL is known; control URL is set after bind.
    let agent = start_agent(&parent);
    let hook_url = agent.server.url();

    let lab = start_lab(kind, Some(&hook_url), Some(&parent.addr), 1);
    agent.agent.set_signer_url(&lab.url);
    let old = lab.old_sep.clone();
    let old_ds = ds_rdata_for_key(&old);
    parent.set_ds(ZONE, vec![old_ds.clone()]);

    // Baseline: old key published, no CDS yet.
    let rrs = lab.axfr();
    assert!(dnskey_present(&rrs, &old));
    assert!(cds_tags(&rrs).is_empty(), "no CDS before roll");
    assert_eq!(rrsig_tags(&rrs, ZONE, T_DNSKEY), vec![old.key_tag]);

    // --- start ---------------------------------------------------------------
    let start = lab.start_roll();
    assert_eq!(start["phase"], kind.start_phase(), "{start:#}");
    let new_tag = start["new_key_tags"][0].as_u64().unwrap() as u16;
    assert_ne!(new_tag, old.key_tag);
    let new = key_by_tag(&lab.keys_dir(), new_tag);
    let new_ds = ds_rdata_for_key(&new);
    assert!(new.signer.is_sep());

    wait_until(10, || {
        let rrs = lab.axfr();
        dnskey_present(&rrs, &new) && dnskey_present(&rrs, &old)
    });
    assert!(
        cds_tags(&lab.axfr()).is_empty(),
        "no CDS before cds_publish"
    );
    if kind == Kind::KskDoubleKsk {
        // Both KSKs already sign DNSKEY in double_sign.
        wait_until(30, || {
            let tags = rrsig_tags(&lab.axfr(), ZONE, T_DNSKEY);
            tags.contains(&old.key_tag) && tags.contains(&new_tag)
        });
    }

    // Parent operator is "slow": hold UPDATE so we can observe waiting_on_parent.
    parent.hold_updates(true);

    // --- → cds_publish → wait_parent_ds --------------------------------------
    if kind != Kind::KskDoubleKsk {
        thread::sleep(Duration::from_secs(ipublish_secs() as u64 + 1));
    }
    lab.advance_expect("cds_publish");

    // CDS at cds_publish: old + new (double-DS).
    let mut want = vec![old.key_tag, new_tag];
    want.sort_unstable();
    wait_until(10, || cds_tags(&lab.axfr()) == want);
    // CDS digest bytes match DS computed from the keys.
    let cds = cds_records(&lab.axfr());
    for (tag, alg, dt, digest) in &cds {
        let ds = if *tag == old.key_tag {
            &old_ds
        } else {
            &new_ds
        };
        assert_eq!(&ds[..2], &tag.to_be_bytes());
        assert_eq!(ds[2], *alg);
        assert_eq!(ds[3], *dt);
        assert_eq!(&ds[4..], digest.as_slice());
    }
    assert_eq!(cdnskey_rdatas(&lab.axfr()).len(), 2, "CDNSKEY old+new");

    // Entering wait_parent_ds fires the hook; the agent starts, parent UPDATE blocks.
    lab.advance_expect("wait_parent_ds");
    let roll = lab.roll();
    let wop = &roll["waiting_on_parent"];
    assert_eq!(wop["blocker"], "waiting_parent_ds", "{roll:#}");
    assert_eq!(wop["action"], "publish");
    assert_eq!(wop["ack_kind"], "parent_ds_seen");
    assert_eq!(roll["parent_ds_acked"], false);
    // Hook HTTP 200 must not have acked anything.
    thread::sleep(Duration::from_millis(400));
    assert_eq!(lab.roll()["parent_ds_acked"], false);
    assert!(agent.agent.outcomes().is_empty());
    assert_eq!(sorted(parent.ds_at(ZONE)), vec![old_ds.clone()]);

    // Advance while waiting is refused (and re-fires the hook; agent dedupes).
    let (s, v) = ctl_post_status(
        &lab.url,
        &lab.token,
        &format!("{}/advance", roll_path()),
        r#"{"resign_percent":100}"#,
        &[],
    );
    assert_eq!(s, 400, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("waiting_parent_ds"));

    // --- parent finally applies the UPDATE; agent confirms and acks ----------
    parent.hold_updates(false);
    wait_roll(&lab.url, &lab.token, 30, |r| r["parent_ds_acked"] == true);
    assert_eq!(
        sorted(parent.ds_at(ZONE)),
        sorted(vec![old_ds.clone(), new_ds.clone()]),
        "parent DS = old + new"
    );
    let ups = parent.updates();
    assert_eq!(ups.len(), 1, "{ups:?}");
    assert_eq!(ups[0].kind, ParentUpdateKind::Add);
    assert_eq!(ups[0].rdata, new_ds);
    wait_until(10, || agent.agent.outcomes().len() == 1);
    let out = &agent.agent.outcomes()[0];
    assert!(out.acked, "{out:?}");
    assert_eq!(out.action.as_str(), "publish");
    // RFC 7583 ids wait starts at ack (advance_when_ready covers the delay).
    let after_ack = lab.roll();
    assert!(
        after_ack["next_eligible_at"].as_i64().is_some(),
        "ids gate must set next_eligible_at after parent_ds_seen: {after_ack:#}"
    );

    // --- post-ack next phase -------------------------------------------------
    match kind {
        Kind::KskDoubleKsk => {
            // Double-KSK skips activate_new; next is cds_remove_old after ids.
        }
        Kind::KskDoubleDs | Kind::Csk => {
            lab.advance_expect("activate_new");
            match kind {
                Kind::Csk => {
                    wait_until(30, || {
                        let rrs = lab.axfr();
                        rrsig_tags(&rrs, "www.example.com.", T_A) == vec![new_tag]
                            && rrsig_tags(&rrs, ZONE, T_DNSKEY) == vec![new_tag]
                    });
                }
                Kind::KskDoubleDs => {
                    let zsk = lab.zsk.as_ref().unwrap();
                    wait_until(30, || {
                        let rrs = lab.axfr();
                        rrsig_tags(&rrs, ZONE, T_DNSKEY).contains(&new_tag)
                            && rrsig_tags(&rrs, "www.example.com.", T_A) == vec![zsk.key_tag]
                    });
                }
                Kind::KskDoubleKsk => unreachable!(),
            }
        }
    }

    // --- (csk: drain) → cds_remove_old ---------------------------------------
    if kind == Kind::Csk {
        lab.advance_expect("wait_rrsig_drain");
    }
    // Parent should only change once the remove hook fires.
    parent.hold_updates(true);
    lab.advance_expect("cds_remove_old");
    wait_until(10, || cds_tags(&lab.axfr()) == vec![new_tag]);
    assert_eq!(cdnskey_rdatas(&lab.axfr()).len(), 1);
    assert_eq!(
        sorted(parent.ds_at(ZONE)),
        sorted(vec![old_ds.clone(), new_ds.clone()]),
        "old DS still at parent before wait_parent_ds_remove"
    );

    lab.advance_expect("wait_parent_ds_remove");
    let roll = lab.roll();
    let wop = &roll["waiting_on_parent"];
    assert_eq!(wop["blocker"], "waiting_parent_ds_remove", "{roll:#}");
    assert_eq!(wop["action"], "remove");
    assert_eq!(wop["ack_kind"], "parent_ds_remove_seen");
    assert_eq!(roll["parent_ds_remove_acked"], false);
    thread::sleep(Duration::from_millis(400));
    assert_eq!(lab.roll()["parent_ds_remove_acked"], false);
    assert_eq!(agent.agent.outcomes().len(), 1);

    parent.hold_updates(false);
    wait_roll(&lab.url, &lab.token, 30, |r| {
        r["parent_ds_remove_acked"] == true
    });
    assert_eq!(
        parent.ds_at(ZONE),
        vec![new_ds.clone()],
        "parent DS = new only"
    );
    let ups = parent.updates();
    assert_eq!(ups.len(), 2, "{ups:?}");
    assert_eq!(
        ups[1].kind,
        ParentUpdateKind::DeleteSpecific,
        "old DS removed with CLASS NONE + RDATA"
    );
    assert_eq!(ups[1].rdata, old_ds);
    wait_until(10, || agent.agent.outcomes().len() == 2);
    let outs = agent.agent.outcomes();
    assert!(
        outs.iter().all(|o| o.acked && o.error.is_none()),
        "{outs:?}"
    );
    assert_eq!(outs[1].action.as_str(), "remove");
    let after_rm = lab.roll();
    assert!(
        after_rm["next_eligible_at"].as_i64().is_some(),
        "ids gate must set next_eligible_at after parent_ds_remove_seen: {after_rm:#}"
    );

    // --- retire_old → remove_old → done ---------------------------------------
    lab.advance_expect("retire_old");
    lab.advance_expect("remove_old");
    wait_until(20, || {
        let rrs = lab.axfr();
        dnskey_present(&rrs, &new) && !dnskey_present(&rrs, &old)
    });
    lab.advance_expect("done");

    let status = ctl_get(&lab.url, &lab.token, &roll_path());
    assert_eq!(status["roll"]["phase"], "done");
    assert_eq!(status["roll"]["jfdi_used"], false);

    let rrs = lab.axfr();
    assert!(rrsig_tags(&rrs, ZONE, T_DNSKEY).contains(&new_tag));
    assert!(
        !rrsig_tags(&rrs, ZONE, T_DNSKEY).contains(&old.key_tag),
        "old key must not sign DNSKEY after removal"
    );

    let _ = assert_zone_valid(&lab.daemon.addr, ZONE, None);
    drop(agent);
}

#[test]
fn ksk_double_ds_parent_agent_auto_ack() {
    parent_roll_e2e(Kind::KskDoubleDs);
}

#[test]
fn ksk_double_ksk_parent_agent_auto_ack() {
    parent_roll_e2e(Kind::KskDoubleKsk);
}

#[test]
fn csk_parent_agent_auto_ack() {
    parent_roll_e2e(Kind::Csk);
}

// ---------------------------------------------------------------------------
// JFDI: force past wait_parent_ds without touching the parent
// ---------------------------------------------------------------------------

fn jfdi_past_parent_wait(kind: Kind) {
    // No hooks, no agent: only the break-glass moves the roll.
    let lab = start_lab(kind, None, None, 3600);
    let start = lab.start_roll();
    assert_eq!(start["phase"], kind.start_phase());
    if kind != Kind::KskDoubleKsk {
        thread::sleep(Duration::from_secs(ipublish_secs() as u64 + 1));
    }
    lab.advance_expect("cds_publish");
    lab.advance_expect("wait_parent_ds");

    let roll = lab.roll();
    assert_eq!(roll["waiting_on_parent"]["blocker"], "waiting_parent_ds");
    assert_eq!(roll["jfdi_used"], false);

    // Plain advance stays blocked.
    let adv = format!("{}/advance", roll_path());
    let (s, _) = ctl_post_status(&lab.url, &lab.token, &adv, "{}", &[]);
    assert_eq!(s, 400);
    assert_eq!(lab.roll()["phase"], "wait_parent_ds");

    // Whitespace-only reason is not a reason.
    let (s, _) = ctl_post_status(&lab.url, &lab.token, &adv, "{}", &[("X-DWG-JFDI", "   ")]);
    assert_eq!(s, 400);
    assert_eq!(lab.roll()["phase"], "wait_parent_ds");

    let expect_next = match kind {
        Kind::KskDoubleKsk => "cds_remove_old",
        Kind::KskDoubleDs | Kind::Csk => "activate_new",
    };

    // JFDI forces the single next phase and is recorded loudly.
    let (s, v) = ctl_post_status(
        &lab.url,
        &lab.token,
        &adv,
        r#"{"resign_percent":100}"#,
        &[("X-DWG-JFDI", "e2e break-glass: parent unreachable")],
    );
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["phase"], expect_next);
    assert_eq!(v["jfdi_used"], true);

    let roll = lab.roll();
    assert_eq!(roll["phase"], expect_next);
    assert_eq!(roll["jfdi_used"], true);
    assert_eq!(roll["jfdi_reason"], "e2e break-glass: parent unreachable");
    assert!(roll["jfdi_at"].as_i64().unwrap() > 0);
    let steps = roll["operator_steps"].to_string();
    assert!(steps.contains("JFDI WAS USED"), "{steps}");
    assert!(roll["waiting_on_parent"].is_null());
}

#[test]
fn ksk_double_ds_jfdi_past_wait_parent_ds() {
    jfdi_past_parent_wait(Kind::KskDoubleDs);
}

#[test]
fn ksk_double_ksk_jfdi_past_wait_parent_ds() {
    jfdi_past_parent_wait(Kind::KskDoubleKsk);
}

#[test]
fn csk_jfdi_past_wait_parent_ds() {
    jfdi_past_parent_wait(Kind::Csk);
}

// ---------------------------------------------------------------------------
// CDS delete-all (RFC 8078) via roll state `cds_delete_all`
// ---------------------------------------------------------------------------

fn load_state_edit(
    keys: &Path,
    f: impl FnOnce(&mut dwg_dnssec_signer::crypto::rollover::RollState),
) {
    let mut st = load_roll_state(keys).unwrap().expect("roll state");
    f(&mut st);
    save_roll_state(keys, &st).unwrap();
}

#[test]
fn cds_delete_all_from_roll_state() {
    // Long resign interval: no background sweep rewriting the state file.
    let lab = start_lab(Kind::KskDoubleDs, None, None, 3600);
    let old = lab.old_sep.clone();
    let start = lab.start_roll();
    let new_tag = start["new_key_tags"][0].as_u64().unwrap() as u16;
    thread::sleep(Duration::from_secs(ipublish_secs() as u64 + 1));
    lab.advance_expect("cds_publish");
    let mut both = vec![old.key_tag, new_tag];
    both.sort_unstable();
    wait_until(10, || cds_tags(&lab.axfr()) == both);

    // Operator / agent asks the child to request DS removal (RFC 8078 §4).
    let keys = lab.keys_dir();
    load_state_edit(&keys, |s| s.cds_delete_all = true);
    ctl_post(
        &lab.url,
        &lab.token,
        &format!("/v1/zones/{ZONE}/keys/reload"),
        "{}",
    );
    wait_until(10, || {
        let rrs = lab.axfr();
        let cds = cds_records(&rrs);
        cds.len() == 1 && cds[0] == (0, 0, 0, Vec::new())
    });
    let rrs = lab.axfr();
    // Delete sentinel is `CDS 0 0 0 0` (+ CDNSKEY 0 3 0 AA==); no key CDS leaks.
    assert_eq!(cdnskey_rdatas(&rrs), vec![vec![0, 0, 3, 0, 0]]);

    // Clearing the flag restores the phase-aware CDS set.
    load_state_edit(&keys, |s| s.cds_delete_all = false);
    ctl_post(
        &lab.url,
        &lab.token,
        &format!("/v1/zones/{ZONE}/keys/reload"),
        "{}",
    );
    wait_until(10, || cds_tags(&lab.axfr()) == both);
}
