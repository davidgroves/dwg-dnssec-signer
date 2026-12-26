//! Spawned-daemon concurrency repros. Assertions describe correct behaviour
//! and are expected to fail on current product code.

use dwg_dnssec_signer::inline::dnsmsg::{parse_message, QTYPE_AXFR, QTYPE_SOA, RCODE_NOERROR};
use dwg_dnssec_signer::rr::types::{T_A, T_NSEC, T_SOA};
use dwg_dnssec_signer::test_support::inline_common::*;
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TOKEN: &str = "concurrency-repro-token";

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(8)))
        .build()
        .into()
}

fn control_post(url: &str, path: &str, body: &str) -> (u16, String) {
    let mut resp = agent()
        .post(&format!("{url}{path}"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .header("Content-Type", "application/json")
        .send(body)
        .unwrap();
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    (status, text)
}

fn write_toml(dir: &Path, body: &str) -> PathBuf {
    let cfg = dir.join("inline.toml");
    fs::write(&cfg, body).unwrap();
    cfg
}

fn start_cfg(dir: TempDir, cfg: PathBuf) -> dwg_dnssec_signer::test_support::inline_common::Daemon {
    DaemonBuilder::new()
        .config(cfg)
        .work_dir(dir)
        .control("127.0.0.1:0", TOKEN)
        .start()
}

fn large_stream_redb_daemon() -> dwg_dnssec_signer::test_support::inline_common::Daemon {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let zone = dir.path().join("example.com.zone");
    write_zone_file_large(&zone, "example.com.", 1, LARGE_ZONE_EXTRA_OWNERS);
    let data = dir.path().join("data");
    DaemonBuilder::new()
        .zone("example.com.")
        .key_dir(keys)
        .input(zone)
        .data_dir(data)
        .work_dir(dir)
        .start()
}

/// T1 spawned: open redb AXFR, UPDATE, drain — one generation.
#[test]
fn t1_spawned_stream_redb_axfr_vs_update() {
    let d = large_stream_redb_daemon();
    assert_zone_valid(&d.addr, "example.com.", None);
    let session = axfr_open_and_read_first(&d.addr, "example.com.");
    assert!(
        session.first.last().map(|r| r.rtype) != Some(T_SOA),
        "first AXFR message already closed; zone is too small to stall the walk"
    );
    thread::sleep(Duration::from_millis(80));
    update_add_a(
        &d.addr,
        "example.com.",
        "race.example.com.",
        [198, 51, 100, 77],
        None,
    );
    let rrs = axfr_drain(session);
    assert_axfr_one_generation("example.com.", &rrs);
}

/// Green control spawned: MemoryStore AXFR overlapping UPDATE still verifies.
#[test]
fn t1_spawned_memory_axfr_vs_update_control() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let zone = dir.path().join("example.com.zone");
    write_zone_file_large(&zone, "example.com.", 1, LARGE_ZONE_EXTRA_OWNERS);
    let d = DaemonBuilder::new()
        .zone("example.com.")
        .key_dir(keys)
        .input(zone)
        .work_dir(dir)
        .start();
    let session = axfr_open_and_read_first(&d.addr, "example.com.");
    assert!(
        session.first.last().map(|r| r.rtype) != Some(T_SOA),
        "first AXFR message already closed; zone is too small to stall the walk"
    );
    thread::sleep(Duration::from_millis(80));
    update_add_a(
        &d.addr,
        "example.com.",
        "race.example.com.",
        [198, 51, 100, 77],
        None,
    );
    let rrs = axfr_drain(session);
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T2 spawned: durable periodic AXFR overlapping publish.
#[test]
fn t2_spawned_periodic_durable_axfr_vs_publish() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    write_zone_file_large(
        &dir.path().join("example.com.zone"),
        "example.com.",
        1,
        LARGE_ZONE_EXTRA_OWNERS,
    );
    fs::create_dir_all(dir.path().join("data")).unwrap();
    let cfg = write_toml(
        dir.path(),
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
memory_limit = "256M"
[paths]
keys_root = "keys"
data_root = "data"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "periodic"
publish_interval = "1h"
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    let d = start_cfg(dir, cfg);
    let session = axfr_open_and_read_first(&d.addr, "example.com.");
    assert!(
        session.first.last().map(|r| r.rtype) != Some(T_SOA),
        "first AXFR message already closed; zone is too small to stall the walk"
    );
    thread::sleep(Duration::from_millis(80));
    update_add_a(
        &d.addr,
        "example.com.",
        "pub.example.com.",
        [198, 51, 100, 12],
        None,
    );
    let url = d.control_url.as_ref().unwrap();
    let (code, body) = control_post(url, "/v1/zones/example.com./publish", "");
    assert_eq!(code, 200, "publish: {body}");
    let rrs = axfr_drain(session);
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T3 spawned: outbound AXFR overlapping inbound AXFR replace.
#[test]
fn t3_spawned_outbound_axfr_vs_inbound_replace() {
    let primary = MockPrimary::start();
    primary.load_zone("example.com.", {
        let mut rrs = basic_zone_rrs("example.com.", 1);
        for i in 0..LARGE_ZONE_EXTRA_OWNERS {
            rrs.push(wire_rr(
                &format!("host{i:04}.example.com."),
                T_A,
                300,
                a_rdata([198, 51, (i / 256) as u8, (i % 256) as u8]),
            ));
        }
        rrs
    });

    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    fs::create_dir_all(dir.path().join("data")).unwrap();
    let cfg = write_toml(
        dir.path(),
        &format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
[paths]
keys_root = "keys"
data_root = "data"
[[zones]]
name = "example.com."
key_dir = "keys"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "stream"
resign_enabled = false
[zones.ingress]
upstream = "{}"
refresh_secs = 3600
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
            primary.addr
        ),
    );
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    wait_until(15, || query_soa(&d.addr, "example.com.", None).1 >= 1);
    assert_zone_valid(&d.addr, "example.com.", None);

    let session = axfr_open_and_read_first(&d.addr, "example.com.");
    assert!(
        session.first.last().map(|r| r.rtype) != Some(T_SOA),
        "first AXFR message already closed; zone is too small to stall the walk"
    );
    thread::sleep(Duration::from_millis(80));
    let mut replaced = basic_zone_rrs("example.com.", 4);
    replaced.push(wire_rr(
        "new.example.com.",
        T_A,
        300,
        a_rdata([203, 0, 113, 4]),
    ));
    primary.replace_zone("example.com.", replaced);
    send_notify_tcp(&d.addr, "example.com.", None, None);
    wait_until(15, || query_soa(&d.addr, "example.com.", None).1 >= 2);
    let rrs = axfr_drain(session);
    assert!(
        axfr_has_rtype(&rrs, T_NSEC),
        "stalled AXFR lost denial records during inbound replace"
    );
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T4 spawned: sibling SOA while zone A holds its mutex in a sleeping review.
#[test]
fn t4_spawned_sibling_zone_stays_live() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen_under_root(&keys, "a.example.");
    keygen_under_root(&keys, "b.example.");
    write_zone_file(&dir.path().join("a.example.zone"), "a.example.", 1);
    write_zone_file(&dir.path().join("b.example.zone"), "b.example.", 1);
    let cfg = write_toml(
        dir.path(),
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
[paths]
keys_root = "keys"
[[zones]]
name = "a.example."
key_dir = "keys/a.example"
bootstrap = "a.example.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
publish_mode = "periodic"
publish_interval = "1h"
resign_enabled = true
[zones.review]
mode = "script"
argv = ["sleep", "4"]
timeout_ms = 10000
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[zones]]
name = "b.example."
key_dir = "keys/b.example"
bootstrap = "b.example.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
resign_enabled = true
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    let d = start_cfg(dir, cfg);
    update_add_a(
        &d.addr,
        "a.example.",
        "busy.a.example.",
        [198, 51, 100, 1],
        None,
    );
    let url = d.control_url.clone().unwrap();
    thread::spawn(move || {
        let _ = control_post(&url, "/v1/zones/a.example./publish", "");
    });
    wait_until(8, || {
        query_soa_timeout(&d.addr, "a.example.", Duration::from_millis(250)).is_err()
    });
    // Maintainer loops tick every 1s and lock ServeState across each zone mutex.
    thread::sleep(Duration::from_millis(1500));
    let start = Instant::now();
    query_soa_timeout(&d.addr, "b.example.", Duration::from_millis(500))
        .expect("zone B SOA must answer while zone A is busy");
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "zone B SOA took {:?}",
        start.elapsed()
    );
}

/// T5: reload that bootstraps a stalled new zone must not freeze existing zones.
#[test]
fn t5_reload_bootstrap_does_not_freeze_existing_zone() {
    let blackhole = TcpListener::bind("127.0.0.1:0").unwrap();
    let bh_addr = blackhole.local_addr().unwrap().to_string();
    let accepted = Arc::new(AtomicBool::new(false));
    let accepted_c = Arc::clone(&accepted);
    thread::spawn(move || {
        if let Ok((stream, _)) = blackhole.accept() {
            accepted_c.store(true, Ordering::SeqCst);
            thread::sleep(Duration::from_secs(40));
            drop(stream);
        }
    });

    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen_under_root(&keys, "a.example.");
    keygen_under_root(&keys, "b.example.");
    write_zone_file(&dir.path().join("a.example.zone"), "a.example.", 1);
    let cfg_path = dir.path().join("inline.toml");
    fs::write(
        &cfg_path,
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
[paths]
keys_root = "keys"
[[zones]]
name = "a.example."
key_dir = "keys/a.example"
bootstrap = "a.example.zone"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    )
    .unwrap();
    let d = start_cfg(dir, cfg_path.clone());
    query_soa(&d.addr, "a.example.", None);

    fs::write(
        &cfg_path,
        format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
[paths]
keys_root = "keys"
[[zones]]
name = "a.example."
key_dir = "keys/a.example"
bootstrap = "a.example.zone"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[zones]]
name = "b.example."
key_dir = "keys/b.example"
[zones.denial]
mode = "nsec"
[zones.ingress]
upstream = "{bh_addr}"
refresh_secs = 3600
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#
        ),
    )
    .unwrap();

    let url = d.control_url.clone().unwrap();
    thread::spawn(move || {
        let _ = control_post(&url, "/v1/reload", "");
    });
    wait_until(8, || accepted.load(Ordering::SeqCst));
    let start = Instant::now();
    query_soa_timeout(&d.addr, "a.example.", Duration::from_millis(500))
        .expect("zone A SOA must answer while reload bootstraps zone B");
    assert!(start.elapsed() < Duration::from_millis(500));
}

/// T6: plaintext TCP idle timeout must free connection slots.
#[test]
fn t6_plaintext_tcp_idle_releases_slots() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    write_zone_file(&dir.path().join("example.com.zone"), "example.com.", 1);
    let cfg = write_toml(
        dir.path(),
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
tcp_idle_secs = 1
max_connections = 2
[paths]
keys_root = "keys"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    // Drain the wait_ready probe so both max_connections slots start free.
    query_soa(&d.addr, "example.com.", None);
    thread::sleep(Duration::from_millis(200));
    let c1 = TcpStream::connect(&d.addr).unwrap();
    let c2 = TcpStream::connect(&d.addr).unwrap();
    thread::sleep(Duration::from_millis(300));
    assert!(
        !tcp_peer_closed(&c1) && !tcp_peer_closed(&c2),
        "silent sockets must stay accepted so they occupy max_connections=2"
    );
    let before = query_soa_timeout(&d.addr, "example.com.", Duration::from_millis(400));
    assert!(
        before.is_err(),
        "third connection must be refused while two silent sockets occupy max_connections=2; got {before:?}"
    );
    thread::sleep(Duration::from_secs(2));
    let _keep = (c1, c2);
    query_soa_timeout(&d.addr, "example.com.", Duration::from_secs(2))
        .expect("third connection must accept and answer SOA after idle silent sockets");
}

/// T7: AXFR error write must not stall other queries.
#[test]
fn t7_axfr_error_write_does_not_stall_soa() {
    let d = DaemonBuilder::new().zone("example.com.").start();
    let mut bad = tcp_connect_small_rcvbuf(&d.addr);
    bad.set_write_timeout(Some(Duration::from_secs(2))).ok();
    let req = query_bytes(9, "missing.example.", QTYPE_AXFR);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_w = Arc::clone(&stop);
    let writer = thread::spawn(move || {
        // Never read the NOTAUTH replies. Once the peer window fills, a
        // ServeState-held write_tcp_msg stalls every other query.
        while !stop_w.load(Ordering::Relaxed) {
            if bad
                .write_all(&(req.len() as u16).to_be_bytes())
                .and_then(|_| bad.write_all(&req))
                .is_err()
            {
                thread::sleep(Duration::from_millis(20));
            }
        }
        bad
    });
    // Fill the unread receive window before probing SOA. A short sleep
    // can still succeed while the error writes are only kernel-buffered.
    thread::sleep(Duration::from_millis(1000));
    let soa = query_soa_timeout(&d.addr, "example.com.", Duration::from_millis(500));
    stop.store(true, Ordering::Relaxed);
    let _ = writer.join();
    soa.expect("SOA must answer while an unread AXFR NOTAUTH write is outstanding");
}

fn memory_capped_udp_daemon() -> dwg_dnssec_signer::test_support::inline_common::Daemon {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    write_zone_file_large(
        &dir.path().join("example.com.zone"),
        "example.com.",
        1,
        LARGE_ZONE_EXTRA_OWNERS,
    );
    fs::create_dir_all(dir.path().join("data")).unwrap();
    let cfg = write_toml(
        dir.path(),
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = true
log_level = "error"
metrics_listen = ""
memory_limit = "256M"
[paths]
keys_root = "keys"
data_root = "data"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 4
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    DaemonBuilder::new().config(cfg).work_dir(dir).udp().start()
}

/// T9: IXFR AXFR-fallback must proceed while another AXFR is live under memory_limit.
#[test]
fn t9_ixfr_fallback_honours_axfr_gate() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    // Snapshot AXFR can finish into kernel TCP buffers on a 400-owner zone
    // even when the client only reads the first message. Use a larger zone so
    // the first AXFR stays live for the IXFR fallback check.
    write_zone_file_large(
        &dir.path().join("example.com.zone"),
        "example.com.",
        1,
        4_000,
    );
    fs::create_dir_all(dir.path().join("data")).unwrap();
    let cfg = write_toml(
        dir.path(),
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
memory_limit = "256M"
[paths]
keys_root = "keys"
data_root = "data"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 4
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    let session = axfr_open_and_read_first(&d.addr, "example.com.");
    assert!(
        session.first.last().map(|r| r.rtype) != Some(T_SOA),
        "first AXFR message already closed; zone is too small to hold inflight"
    );
    let (soa, _) = query_soa(&d.addr, "example.com.", None);
    let req = ixfr_query_raw("example.com.", 0, &soa);
    let (rcode, _rrs) = collect_tcp_answers(&d.addr, &req);
    let _keep = session;
    assert_eq!(
        rcode, RCODE_NOERROR,
        "IXFR AXFR-fallback must not be busy under memory_limit (rcode={rcode})"
    );
}

/// T9: UDP AXFR must not pin the UDP SOA path.
#[test]
fn t9_udp_axfr_does_not_block_udp_soa() {
    let d = memory_capped_udp_daemon();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let axfr = query_bytes(3, "example.com.", QTYPE_AXFR);
    udp.send_to(&axfr, &d.addr).unwrap();
    let start = Instant::now();
    let soa = udp_query(
        &d.addr,
        "example.com.",
        QTYPE_SOA,
        Duration::from_millis(500),
    )
    .expect("UDP SOA must answer while a UDP AXFR is outstanding");
    let p = parse_message(&soa).unwrap();
    assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "UDP SOA blocked behind UDP AXFR for {:?}",
        start.elapsed()
    );
}

fn secondary_with_mock(
    primary: &MockPrimary,
) -> dwg_dnssec_signer::test_support::inline_common::Daemon {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let cfg = write_toml(
        dir.path(),
        &format!(
            r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
[paths]
keys_root = "keys"
[[zones]]
name = "example.com."
key_dir = "keys"
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "stream"
resign_enabled = false
[zones.ingress]
upstream = "{}"
refresh_secs = 3600
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
allow_update = ["127.0.0.1"]
"#,
            primary.addr
        ),
    );
    let d = DaemonBuilder::new().config(cfg).work_dir(dir).start();
    wait_until(15, || {
        query_soa_rcode(&d.addr, "example.com.", None) == RCODE_NOERROR
    });
    d
}

/// T10: acknowledged UPDATE during upstream AXFR fetch must survive apply, or be refused.
#[test]
fn t10_update_during_upstream_axfr_is_kept_or_refused() {
    let primary = MockPrimary::start();
    primary.set_ixfr_mode(IxfrMode::ForceAxfr);
    primary.load_zone("example.com.", basic_zone_rrs("example.com.", 1));
    let d = secondary_with_mock(&primary);

    primary.hold_xfr();
    primary.replace_zone("example.com.", {
        let mut rrs = basic_zone_rrs("example.com.", 2);
        rrs.push(wire_rr(
            "up.example.com.",
            T_A,
            300,
            a_rdata([203, 0, 113, 2]),
        ));
        rrs
    });
    send_notify_tcp(&d.addr, "example.com.", None, None);
    primary.wait_xfr_held(Duration::from_secs(8));

    let rcode = update_add_a_rcode(
        &d.addr,
        "example.com.",
        "local.example.com.",
        [198, 51, 100, 99],
        None,
    );
    primary.release_xfr();
    wait_until(15, || {
        let rrs = axfr_pull(&d.addr, "example.com.", None);
        name_in_axfr(&rrs, "up.example.com.", T_A)
            || query_soa(&d.addr, "example.com.", None).1 >= 2
    });

    if rcode == RCODE_NOERROR {
        let rrs = axfr_pull(&d.addr, "example.com.", None);
        assert!(
            name_in_axfr(&rrs, "local.example.com.", T_A),
            "UPDATE returned NOERROR but the name vanished after upstream AXFR apply"
        );
        assert_axfr_verifies("example.com.", &rrs);
    }
}

/// T11: UPDATE during upstream IXFR must not silently hybridize.
#[test]
fn t11_update_during_upstream_ixfr_does_not_hybridize() {
    let primary = MockPrimary::start();
    primary.load_zone("example.com.", basic_zone_rrs("example.com.", 1));
    let d = secondary_with_mock(&primary);

    primary.hold_xfr();
    primary.bump(
        "example.com.",
        2,
        vec![],
        vec![wire_rr(
            "up.example.com.",
            T_A,
            300,
            a_rdata([203, 0, 113, 2]),
        )],
    );
    send_notify_tcp(&d.addr, "example.com.", None, None);
    primary.wait_xfr_held(Duration::from_secs(8));

    let rcode = update_add_a_rcode(
        &d.addr,
        "example.com.",
        "local.example.com.",
        [198, 51, 100, 88],
        None,
    );
    primary.release_xfr();
    wait_until(15, || {
        let rrs = axfr_pull(&d.addr, "example.com.", None);
        name_in_axfr(&rrs, "up.example.com.", T_A)
    });
    let rrs = axfr_pull(&d.addr, "example.com.", None);
    let local = name_in_axfr(&rrs, "local.example.com.", T_A);
    let up = name_in_axfr(&rrs, "up.example.com.", T_A);
    if rcode == RCODE_NOERROR {
        assert!(
            local,
            "UPDATE returned NOERROR but IXFR apply dropped the acknowledged name"
        );
        assert!(
            !up,
            "UPDATE returned NOERROR and IXFR still applied; local and upstream deltas hybridized"
        );
    } else {
        assert!(
            up,
            "UPDATE was refused, so the upstream IXFR delta must still apply"
        );
        assert!(
            !local,
            "UPDATE was refused but the local name is still present"
        );
    }
    assert_axfr_verifies("example.com.", &rrs);
}

/// T16: review listener must honour a connection cap.
#[test]
fn t16_review_listener_respects_connection_cap() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    write_zone_file(&dir.path().join("example.com.zone"), "example.com.", 1);
    let cfg = write_toml(
        dir.path(),
        r#"
version = 1
[daemon]
listen = "127.0.0.1:0"
listen_udp = false
log_level = "error"
metrics_listen = ""
max_connections = 2
review_listen = "127.0.0.1:0"
[paths]
keys_root = "keys"
[[zones]]
name = "example.com."
key_dir = "keys"
bootstrap = "example.com.zone"
[zones.denial]
mode = "nsec"
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    let mut d = start_cfg(dir, cfg);
    let review = wait_review_addr(&mut d);
    let c1 = TcpStream::connect(&review).expect("first review connection");
    let c2 = TcpStream::connect(&review).expect("second review connection");
    thread::sleep(Duration::from_millis(150));
    assert!(
        !tcp_peer_closed(&c1) && !tcp_peer_closed(&c2),
        "idle review sockets must occupy the connection cap"
    );
    let third = TcpStream::connect_timeout(&review.parse().unwrap(), Duration::from_millis(400));
    // Handshake can complete from the listen backlog before the accept loop
    // drops an over-cap socket; wait briefly for that close.
    let refused = match &third {
        Err(_) => true,
        Ok(s) => {
            let deadline = Instant::now() + Duration::from_millis(400);
            loop {
                if tcp_peer_closed(s) {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    };
    let _keep = (c1, c2, third);
    assert!(
        refused,
        "review listener accepted a third connection while max_connections=2"
    );
    query_soa_timeout(&d.addr, "example.com.", Duration::from_millis(500))
        .expect("DNS SOA must answer while review connections occupy the cap");
}
