//! In-process concurrency repros: capture AXFR, mutate, emit.
//!
//! These tests assert a consistent generation and live sibling zones. They are
//! expected to fail on current product code until the concurrency fixes land.

use super::apply::{apply_rr_delta, UnsignedDelta};
use super::config::load_file;
use super::dnsmsg::{parse_message, Question, CLASS_IN, QTYPE_AXFR, QTYPE_SOA, RCODE_NOERROR};
use super::loader::serve_state_from_config;
use super::publish::PublishedView;
use super::serve::{
    capture_axfr_snapshot, handle_connection, lock_zone, serve_tcp, ConnCtx, ServeOptions,
    ServeState,
};
use super::view::WireRr;
use crate::crypto::algorithm::Algorithm;
use crate::crypto::keygen::generate_key;
use crate::inline::client::soa_serial_from_rdata;
use crate::rr::types::{T_A, T_RRSIG};
use crate::test_support::inline_common::*;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn write_cfg(dir: &Path, body: &str) -> std::path::PathBuf {
    let cfg = dir.join("inline.toml");
    fs::write(&cfg, body).unwrap();
    cfg
}

fn lib_keygen(keys: &Path, zone: &str) {
    fs::create_dir_all(keys).unwrap();
    generate_key(zone, Algorithm::Ed25519, true, 0, keys).unwrap();
}

fn lib_keygen_under_root(keys_root: &Path, zone: &str) {
    let leaf = normalize_apex(zone);
    let dir = keys_root.join(leaf.trim_end_matches('.'));
    lib_keygen(&dir, &leaf);
}

fn load_state(cfg: &Path) -> Arc<Mutex<ServeState>> {
    let resolved = load_file(cfg).unwrap();
    Arc::new(Mutex::new(serve_state_from_config(&resolved).unwrap()))
}

fn zone_rt(state: &Arc<Mutex<ServeState>>, apex: &str) -> Arc<Mutex<super::serve::ZoneRuntime>> {
    state.lock().unwrap().get(apex).expect("zone")
}

fn snapshot_axfr(rt: &super::serve::ZoneRuntime) -> Vec<WireRr> {
    let snap = capture_axfr_snapshot(rt).expect("capture_axfr_snapshot");
    let q = Question {
        name: rt.apex().to_string(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    };
    let msgs = snap.emit_buffered(1, &q).expect("emit AXFR snapshot");
    let mut rrs = Vec::new();
    for m in msgs {
        let p = parse_message(&m).unwrap();
        for a in p.answers {
            rrs.push(a.to_wire_rr());
        }
    }
    rrs
}

fn add_a(rt: &mut super::serve::ZoneRuntime, owner: &str, ip: [u8; 4]) {
    let diff = apply_rr_delta(
        &mut rt.zone,
        &[UnsignedDelta::add(owner, T_A, 300, ip.to_vec())],
    )
    .unwrap();
    rt.after_mutation(super::publish::MutationKind::Diff(diff));
}

fn spawn_handle_loop(state: Arc<Mutex<ServeState>>, n: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for _ in 0..n {
            if let Ok((stream, _)) = listener.accept() {
                let st = Arc::clone(&state);
                thread::spawn(move || {
                    let peer = stream.peer_addr().ok();
                    let mut stream = stream;
                    let ctx = ConnCtx {
                        peer,
                        ..ConnCtx::default()
                    };
                    let _ = handle_connection(&mut stream, ctx, st, Duration::from_secs(60));
                });
            }
        }
    });
    thread::sleep(Duration::from_millis(40));
    addr
}

fn tcp_query(addr: &str, req: &[u8], timeout: Duration) -> std::io::Result<Vec<u8>> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(&(req.len() as u16).to_be_bytes())?;
    s.write_all(req)?;
    s.flush()?;
    let mut lenb = [0u8; 2];
    s.read_exact(&mut lenb)?;
    let mut body = vec![0u8; u16::from_be_bytes(lenb) as usize];
    s.read_exact(&mut body)?;
    Ok(body)
}

fn axfr_req(zone: &str) -> Vec<u8> {
    query_bytes(2, zone, QTYPE_AXFR)
}

fn soa_req(zone: &str) -> Vec<u8> {
    query_bytes(1, zone, QTYPE_SOA)
}

fn materialize_stream_redb(dir: &TempDir, extra: usize) -> Arc<Mutex<ServeState>> {
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    lib_keygen_under_root(&keys, "example.com.");
    let zones = dir.path().join("zones");
    fs::create_dir_all(&zones).unwrap();
    write_zone_file_large(&zones.join("example.com.zone"), "example.com.", 1, extra);
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let cfg = write_cfg(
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
zones_root = "zones"
data_root = "data"
[[zones]]
name = "example.com."
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "stream"
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    load_state(&cfg)
}

fn materialize_periodic_durable(dir: &TempDir, extra: usize) -> Arc<Mutex<ServeState>> {
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    lib_keygen_under_root(&keys, "example.com.");
    let zones = dir.path().join("zones");
    fs::create_dir_all(&zones).unwrap();
    write_zone_file_large(&zones.join("example.com.zone"), "example.com.", 1, extra);
    fs::create_dir_all(dir.path().join("data")).unwrap();
    let cfg = write_cfg(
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
zones_root = "zones"
data_root = "data"
[[zones]]
name = "example.com."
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
    load_state(&cfg)
}

fn materialize_memory(dir: &TempDir, extra: usize) -> Arc<Mutex<ServeState>> {
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    lib_keygen_under_root(&keys, "example.com.");
    let zones = dir.path().join("zones");
    fs::create_dir_all(&zones).unwrap();
    write_zone_file_large(&zones.join("example.com.zone"), "example.com.", 1, extra);
    let cfg = write_cfg(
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
zones_root = "zones"
[[zones]]
name = "example.com."
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 16
publish_mode = "stream"
resign_enabled = false
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    load_state(&cfg)
}

/// T1 in-process: stream + redb AXFR snapshot must stay one generation across UPDATE.
#[test]
fn t1_stream_redb_axfr_snapshot_survives_update() {
    let dir = TempDir::new().unwrap();
    let state = materialize_stream_redb(&dir, LARGE_ZONE_EXTRA_OWNERS);
    let arc = zone_rt(&state, "example.com.");
    let snap = {
        let rt = lock_zone(&arc);
        capture_axfr_snapshot(&rt).unwrap()
    };
    {
        let mut rt = lock_zone(&arc);
        add_a(&mut rt, "mut.example.com.", [198, 51, 100, 9]);
    }
    let q = Question {
        name: "example.com.".into(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    };
    let msgs = snap.emit_buffered(1, &q).unwrap();
    let mut rrs = Vec::new();
    for m in msgs {
        let p = parse_message(&m).unwrap();
        for a in p.answers {
            rrs.push(a.to_wire_rr());
        }
    }
    assert_axfr_one_generation("example.com.", &rrs);
}

/// Green control: MemoryStore stream AXFR freezes at capture, so UPDATE cannot mix.
#[test]
fn t1_memory_store_axfr_overlapping_update_verifies() {
    let dir = TempDir::new().unwrap();
    let state = materialize_memory(&dir, LARGE_ZONE_EXTRA_OWNERS);
    let arc = zone_rt(&state, "example.com.");
    let snap = {
        let rt = lock_zone(&arc);
        capture_axfr_snapshot(&rt).unwrap()
    };
    {
        let mut rt = lock_zone(&arc);
        add_a(&mut rt, "mut.example.com.", [198, 51, 100, 9]);
    }
    let q = Question {
        name: "example.com.".into(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    };
    let msgs = snap.emit_buffered(1, &q).unwrap();
    let mut rrs = Vec::new();
    for m in msgs {
        let p = parse_message(&m).unwrap();
        for a in p.answers {
            rrs.push(a.to_wire_rr());
        }
    }
    assert_axfr_one_generation("example.com.", &rrs);
    assert!(
        !name_in_axfr(&rrs, "mut.example.com.", T_A),
        "frozen MemoryStore AXFR must not include a post-capture UPDATE"
    );
}

fn emit_after_first_message(
    snap: &super::axfr_snap::AxfrSnapshot,
    mut on_first: impl FnMut(),
) -> Vec<WireRr> {
    let q = Question {
        name: "example.com.".into(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    };
    let mut first = true;
    let mut msgs = Vec::new();
    snap.emit(1, &q, &mut |msg| {
        msgs.push(msg);
        if first {
            first = false;
            on_first();
        }
        Ok(())
    })
    .unwrap();
    let mut rrs = Vec::new();
    for m in msgs {
        let p = parse_message(&m).unwrap();
        for a in p.answers {
            rrs.push(a.to_wire_rr());
        }
    }
    rrs
}

/// Deterministic mid-walk mutation: first emitted AXFR message, then UPDATE, then rest.
#[test]
fn t1_redb_axfr_emit_overlaps_update() {
    let dir = TempDir::new().unwrap();
    let state = materialize_stream_redb(&dir, LARGE_ZONE_EXTRA_OWNERS);
    let arc = zone_rt(&state, "example.com.");
    let snap = {
        let rt = lock_zone(&arc);
        capture_axfr_snapshot(&rt).unwrap()
    };
    let rrs = emit_after_first_message(&snap, || {
        let mut rt = lock_zone(&arc);
        add_a(&mut rt, "race.example.com.", [198, 51, 100, 77]);
    });
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T2 in-process: durable periodic AXFR must stay one generation across publish.
#[test]
fn t2_periodic_durable_axfr_snapshot_survives_publish() {
    let dir = TempDir::new().unwrap();
    let state = materialize_periodic_durable(&dir, LARGE_ZONE_EXTRA_OWNERS);
    let arc = zone_rt(&state, "example.com.");
    let snap = {
        let rt = lock_zone(&arc);
        capture_axfr_snapshot(&rt).unwrap()
    };
    {
        let mut rt = lock_zone(&arc);
        add_a(&mut rt, "pub.example.com.", [198, 51, 100, 11]);
        let (published, _) = rt.publish_now_manual().unwrap();
        assert!(published, "periodic publish should cut over");
    }
    let q = Question {
        name: "example.com.".into(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    };
    let msgs = snap.emit_buffered(1, &q).unwrap();
    let mut rrs = Vec::new();
    for m in msgs {
        let p = parse_message(&m).unwrap();
        for a in p.answers {
            rrs.push(a.to_wire_rr());
        }
    }
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T2 mid-walk: durable AXFR emit overlapping publish cutover.
#[test]
fn t2_durable_axfr_emit_overlaps_publish() {
    let dir = TempDir::new().unwrap();
    let state = materialize_periodic_durable(&dir, LARGE_ZONE_EXTRA_OWNERS);
    let arc = zone_rt(&state, "example.com.");
    let snap = {
        let rt = lock_zone(&arc);
        capture_axfr_snapshot(&rt).unwrap()
    };
    let rrs = emit_after_first_message(&snap, || {
        let mut rt = lock_zone(&arc);
        add_a(&mut rt, "pub.example.com.", [198, 51, 100, 11]);
        let (published, _) = rt.publish_now_manual().unwrap();
        assert!(published, "periodic publish should cut over");
    });
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T3 in-process: outbound redb AXFR must not observe an inbound replace mid-walk.
#[test]
fn t3_stream_redb_axfr_snapshot_survives_inbound_replace() {
    let dir = TempDir::new().unwrap();
    let state = materialize_stream_redb(&dir, LARGE_ZONE_EXTRA_OWNERS);
    let arc = zone_rt(&state, "example.com.");
    let snap = {
        let rt = lock_zone(&arc);
        capture_axfr_snapshot(&rt).unwrap()
    };
    {
        let mut rt = lock_zone(&arc);
        let mut incoming = basic_zone_rrs("example.com.", 9);
        incoming.push(wire_rr(
            "replaced.example.com.",
            T_A,
            300,
            a_rdata([203, 0, 113, 9]),
        ));
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        crate::inline::ingress::load_axfr_into_zone(&mut rt.zone, &incoming, now, &[], true)
            .unwrap();
        rt.after_mutation(super::publish::MutationKind::IngressReplace);
    }
    let q = Question {
        name: "example.com.".into(),
        qtype: QTYPE_AXFR,
        qclass: CLASS_IN,
    };
    let msgs = snap.emit_buffered(1, &q).unwrap();
    let mut rrs = Vec::new();
    for m in msgs {
        let p = parse_message(&m).unwrap();
        for a in p.answers {
            rrs.push(a.to_wire_rr());
        }
    }
    assert!(
        axfr_has_rtype(&rrs, crate::rr::types::T_NSEC),
        "AXFR must still carry denial records from the captured generation"
    );
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T3 mid-walk: inbound replace during working-table AXFR emit.
#[test]
fn t3_redb_axfr_emit_overlaps_inbound_replace() {
    let dir = TempDir::new().unwrap();
    let state = materialize_stream_redb(&dir, LARGE_ZONE_EXTRA_OWNERS);
    let arc = zone_rt(&state, "example.com.");
    let snap = {
        let rt = lock_zone(&arc);
        capture_axfr_snapshot(&rt).unwrap()
    };
    let rrs = emit_after_first_message(&snap, || {
        let mut rt = lock_zone(&arc);
        let mut incoming = basic_zone_rrs("example.com.", 9);
        incoming.push(wire_rr(
            "replaced.example.com.",
            T_A,
            300,
            a_rdata([203, 0, 113, 9]),
        ));
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        crate::inline::ingress::load_axfr_into_zone(&mut rt.zone, &incoming, now, &[], true)
            .unwrap();
        rt.after_mutation(super::publish::MutationKind::IngressReplace);
    });
    assert!(
        axfr_has_rtype(&rrs, crate::rr::types::T_NSEC),
        "AXFR must still carry denial records from the captured generation"
    );
    assert_axfr_one_generation("example.com.", &rrs);
}

/// T4: resign/publish maintainer scan must not freeze a sibling zone.
#[test]
fn t4_maintainer_scan_does_not_block_sibling_soa() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();
    lib_keygen_under_root(&keys, "a.example.");
    lib_keygen_under_root(&keys, "b.example.");
    let zones = dir.path().join("zones");
    fs::create_dir_all(&zones).unwrap();
    write_zone_file(&zones.join("a.example.zone"), "a.example.", 1);
    write_zone_file(&zones.join("b.example.zone"), "b.example.", 1);
    let cfg = write_cfg(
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
zones_root = "zones"
[[zones]]
name = "a.example."
[zones.denial]
mode = "nsec"
[zones.signing]
resign_enabled = true
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
[[zones]]
name = "b.example."
[zones.denial]
mode = "nsec"
[zones.signing]
resign_enabled = true
[zones.acl]
allow_transfer = ["0.0.0.0/0", "::/0"]
"#,
    );
    let state = load_state(&cfg);
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let st = Arc::clone(&state);
    let listen_c = listen.clone();
    thread::spawn(move || {
        let opts = ServeOptions {
            listen: listen_c,
            listen_udp: false,
            ..ServeOptions::default()
        };
        let _ = serve_tcp(opts, st);
    });
    wait_until(10, || TcpStream::connect(&listen).is_ok());

    let barrier = Arc::new(Barrier::new(2));
    let state_a = Arc::clone(&state);
    let barrier_a = Arc::clone(&barrier);
    let holder = thread::spawn(move || {
        let arc = state_a.lock().unwrap().get("a.example.").unwrap();
        let _rt = lock_zone(&arc);
        barrier_a.wait();
        barrier_a.wait();
    });
    barrier.wait();
    // Maintainer sleeps 1s, then locks ServeState and each zone mutex.
    thread::sleep(Duration::from_millis(1500));
    let start = Instant::now();
    let resp = tcp_query(&listen, &soa_req("b.example."), Duration::from_millis(500))
        .expect("zone B SOA must answer while A is held and the maintainer scans");
    let elapsed = start.elapsed();
    let p = parse_message(&resp).unwrap();
    assert_eq!(p.flags & 0x0f, RCODE_NOERROR as u16);
    assert!(
        elapsed < Duration::from_millis(500),
        "zone B SOA blocked while A was held and maintainer scanned (elapsed {elapsed:?})"
    );
    barrier.wait();
    holder.join().unwrap();
    let _ = state.lock().unwrap().request_shutdown();
}

/// T9 in-process: IXFR AXFR-fallback must proceed while axfr_inflight is already live.
#[test]
fn t9_ixfr_fallback_proceeds_under_memory_limit() {
    let dir = TempDir::new().unwrap();
    let state = materialize_stream_redb(&dir, LARGE_ZONE_EXTRA_OWNERS);
    {
        let mut st = state.lock().unwrap();
        st.memory_limit = Some(64 << 20);
        // Count a live AXFR the same way a real send would; this must not refuse.
        st.axfr_inflight
            .store(1, std::sync::atomic::Ordering::SeqCst);
    }
    let addr = spawn_handle_loop(Arc::clone(&state), 4);
    let soa = {
        let rrs = snapshot_axfr(&lock_zone(&zone_rt(&state, "example.com.")));
        rrs[0].rdata.clone()
    };
    let ixfr = ixfr_query_raw("example.com.", 0, &soa);
    let resp = tcp_query(&addr, &ixfr, Duration::from_secs(3)).expect("IXFR reply");
    let p = parse_message(&resp).unwrap();
    assert_eq!(
        p.flags & 0x0f,
        RCODE_NOERROR as u16,
        "IXFR AXFR-fallback must not be busy under memory_limit (rcode={})",
        p.flags & 0x0f
    );
}

/// T8: capture failure after axfr_inflight increment must not pin the gate.
///
/// TCP AXFR now decrements on capture error. The buffered `handle_query` path
/// used by UDP still returns with `?` before `fetch_sub`, so this test drives
/// that path.
#[test]
fn t8_axfr_inflight_drops_on_capture_failure() {
    let dir = TempDir::new().unwrap();
    let state = materialize_memory(&dir, 8);
    {
        let mut st = state.lock().unwrap();
        st.memory_limit = Some(64 << 20);
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.published = Some(PublishedView::durable(16));
    }
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let st = Arc::clone(&state);
    let listen_c = listen.clone();
    thread::spawn(move || {
        let opts = ServeOptions {
            listen: listen_c,
            listen_udp: true,
            // serve_tcp copies opts.memory_limit onto ServeState so this path
            // matches the lab daemon's redb / streaming AXFR setup.
            memory_limit: Some(64 << 20),
            ..ServeOptions::default()
        };
        let _ = serve_tcp(opts, st);
    });
    wait_until(10, || TcpStream::connect(&listen).is_ok());
    // Durable MemoryStore view makes SOA itself fail, so wait for the UDP
    // bind rather than a successful query.
    thread::sleep(Duration::from_millis(150));

    // First AXFR: capture fails (durable view, MemoryStore). Inflight must drop.
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(400))).ok();
    let _ = udp.send_to(&axfr_req("example.com."), &listen);
    let mut buf = [0u8; 512];
    let _ = udp.recv_from(&mut buf);
    {
        let st = state.lock().unwrap();
        let arc = st.get("example.com.").unwrap();
        let mut rt = lock_zone(&arc);
        rt.published = None;
    }
    let resp = tcp_query(&listen, &axfr_req("example.com."), Duration::from_secs(3))
        .expect("AXFR after capture failure must still get a DNS reply");
    let p = parse_message(&resp).unwrap();
    assert_eq!(
        p.flags & 0x0f,
        RCODE_NOERROR as u16,
        "AXFR after capture failure must not permanently SERVFAIL (rcode={})",
        p.flags & 0x0f
    );
    let _ = state.lock().unwrap().request_shutdown();
}

/// T13: MemoryStore failed apply must restore the pre-apply zone.
#[test]
fn t13_memory_store_failed_apply_restores_zone() {
    let dir = TempDir::new().unwrap();
    let state = materialize_memory(&dir, 4);
    let arc = zone_rt(&state, "example.com.");
    let before = {
        let rt = lock_zone(&arc);
        snapshot_axfr(&rt)
    };
    let before_serial = soa_serial_from_rdata(&before[0].rdata).unwrap();
    {
        let mut rt = lock_zone(&arc);
        let err = apply_rr_delta(
            &mut rt.zone,
            &[
                UnsignedDelta::add("partial.example.com.", T_A, 300, vec![198, 51, 100, 44]),
                UnsignedDelta::add("partial.example.com.", T_RRSIG, 300, vec![0, 1, 2, 3]),
            ],
        );
        assert!(err.is_err(), "DNSSEC meta delta must fail apply");
    }
    let after = {
        let rt = lock_zone(&arc);
        snapshot_axfr(&rt)
    };
    let after_serial = soa_serial_from_rdata(&after[0].rdata).unwrap();
    assert_eq!(
        after_serial, before_serial,
        "failed apply must not change SOA serial"
    );
    assert!(
        !name_in_axfr(&after, "partial.example.com.", T_A),
        "failed apply left a partial MemoryStore mutation in place"
    );
    assert_axfr_one_generation("example.com.", &after);
}

/// T14: stream ZONEMD failure must roll back so AXFR never serves a serial
/// whose digest does not match the zone.
#[test]
fn t14_stream_zonemd_failure_does_not_publish_mismatched_serial() {
    let dir = TempDir::new().unwrap();
    let state = materialize_memory(&dir, 4);
    let arc = zone_rt(&state, "example.com.");
    {
        let mut rt = lock_zone(&arc);
        rt.zonemd = Some(crate::cli::ZonemdHash::Sha384);
        rt.zonemd_scheme = crate::cli::ZonemdScheme::Merkle3;
        rt.zonemd_ttl = None;
        rt.merkle3 = None;
        if let Ok(snap) = crate::inline::store::snapshot_memory(rt.zone.store.as_ref()) {
            rt.stream_zonemd_good = Some(snap);
        }
        add_a(&mut rt, "good.example.com.", [198, 51, 100, 10]);
    }
    let (before_serial, before) = {
        let rt = lock_zone(&arc);
        let rrs = snapshot_axfr(&rt);
        (soa_serial_from_rdata(&rrs[0].rdata).unwrap(), rrs)
    };
    assert!(
        name_in_axfr(&before, "good.example.com.", T_A),
        "setup mutation must publish"
    );
    crate::inline::zonemd::test_fail::arm();
    {
        let mut rt = lock_zone(&arc);
        add_a(&mut rt, "bad.example.com.", [198, 51, 100, 11]);
    }
    let after = {
        let rt = lock_zone(&arc);
        snapshot_axfr(&rt)
    };
    let after_serial = soa_serial_from_rdata(&after[0].rdata).unwrap();
    assert_eq!(
        after_serial, before_serial,
        "stream ZONEMD failure must not publish a new serial"
    );
    assert!(
        !name_in_axfr(&after, "bad.example.com.", T_A),
        "failed stream ZONEMD left the mutated name in the served zone"
    );
    assert_axfr_one_generation("example.com.", &after);
    {
        let rt = lock_zone(&arc);
        let hash = rt.zonemd.expect("zonemd");
        let apex = rt.apex().to_string();
        let apex_key = crate::name::encode_sort_key(&apex, &apex).unwrap();
        let data = rt.zone.store.get_data(&apex_key).unwrap().expect("apex");
        let zonemd = data
            .records
            .iter()
            .find(|r| r.rtype == crate::rr::types::T_ZONEMD)
            .expect("apex ZONEMD missing after rollback");
        let serial = rt.zone.store.soa_serial().unwrap();
        let digest = crate::inline::zonemd::compute_digest(
            rt.zone.store.as_ref(),
            &apex,
            rt.zone.cfg.denial,
            rt.zone.cfg.nsec3.as_ref(),
            hash,
            rt.zonemd_scheme,
        )
        .unwrap();
        let expect =
            crate::output::ZonemdHasher::rdata_scheme(serial, rt.zonemd_scheme, hash, &digest);
        assert_eq!(
            zonemd.rdata, expect,
            "rolled-back ZONEMD digest does not match the served serial"
        );
    }
}

/// T17: exec hook `timeout_ms` must end a hung child.
#[test]
fn t17_exec_hook_timeout_ends_hung_hook() {
    use crate::crypto::rollover::{
        dispatch_hooks, hook_payload, HookConfig, HookEndpoint, HookEvent,
    };
    let cfg = HookConfig {
        retries: 0,
        endpoints: vec![HookEndpoint::Exec {
            argv: vec!["sleep".into(), "5".into()],
            timeout_ms: 200,
            events: vec![],
        }],
    };
    let payload = hook_payload(
        HookEvent::KeysReloaded,
        "example.com.",
        None,
        &[],
        &[],
        &[],
        None,
        0,
        serde_json::json!({}),
    );
    let start = Instant::now();
    let _ = dispatch_hooks(&cfg, HookEvent::KeysReloaded, &payload);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "exec hook ignored timeout_ms and ran for {:?}",
        start.elapsed()
    );
}
