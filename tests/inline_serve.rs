//! Integration: spawn `dwg-dnssec-signer-inline serve` and exercise TCP DNS.
//!
//! Baseline: bootstrap → SOA → AXFR → UPDATE → IXFR (memory) and redb restart.

use dwg_dnssec_signer::rr::types::T_A;
use dwg_dnssec_signer::test_support::inline_common::*;
use std::fs;
use tempfile::TempDir;

#[test]
fn serve_memory_soa_axfr_update_ixfr() {
    let daemon = DaemonBuilder::new().zone("example.com.").start();
    let addr = &daemon.addr;

    let (soa_rdata, serial) = query_soa(addr, "example.com.", None);
    assert_eq!(serial, 1);

    let rrs = assert_zone_valid(addr, "example.com.", None);
    assert_nsec_denial(&rrs);

    update_add_a(
        addr,
        "example.com.",
        "new.example.com.",
        [198, 51, 100, 50],
        None,
    );
    let (_, serial2) = query_soa(addr, "example.com.", None);
    assert_eq!(serial2, 2);
    assert_zone_valid(addr, "example.com.", None);

    let ixfr = dwg_dnssec_signer::inline::client::ixfr_pull(
        addr.as_str(),
        "example.com.",
        1,
        &soa_rdata,
        None,
    )
    .unwrap();
    match ixfr {
        dwg_dnssec_signer::inline::client::IxfrResult::Diffs(d) => {
            assert!(!d.is_empty(), "expected incremental diffs");
        }
        dwg_dnssec_signer::inline::client::IxfrResult::Axfr(_) => {
            // Acceptable if journal IXFR shape forces AXFR interpret; still progressed.
        }
        dwg_dnssec_signer::inline::client::IxfrResult::UpToDate => {
            panic!("IXFR from serial 1 should not be up-to-date");
        }
    }

    update_delete_rrset(addr, "example.com.", "new.example.com.", T_A, None);
    let (_, serial3) = query_soa(addr, "example.com.", None);
    assert_eq!(serial3, 3);
    assert_zone_valid(addr, "example.com.", None);
}

#[test]
fn serve_redb_soa_persists_across_restart() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();

    {
        let daemon = DaemonBuilder::new()
            .zone("example.com.")
            .data_dir(data.clone())
            .start();
        let (_, serial) = query_soa(&daemon.addr, "example.com.", None);
        assert_eq!(serial, 1);
        update_add_a(
            &daemon.addr,
            "example.com.",
            "persist.example.com.",
            [203, 0, 113, 10],
            None,
        );
        let (_, serial2) = query_soa(&daemon.addr, "example.com.", None);
        assert_eq!(serial2, 2);
    }

    let keys = dir.path().join("keys2");
    fs::create_dir_all(&keys).unwrap();
    keygen(&keys, "example.com.");
    let zone = dir.path().join("example.com.zone");
    write_zone_file(&zone, "example.com.", 1);

    let daemon = DaemonBuilder::new()
        .zone("example.com.")
        .key_dir(keys)
        .input(zone)
        .data_dir(data)
        .work_dir(TempDir::new().unwrap())
        .start();
    let (_, serial) = query_soa(&daemon.addr, "example.com.", None);
    assert_eq!(serial, 2, "redb store should keep serial across restart");
    assert_zone_valid(&daemon.addr, "example.com.", None);
}

fn send_signal(d: &Daemon, sig: libc::c_int) {
    let rc = unsafe { libc::kill(d.child.id() as libc::pid_t, sig) };
    assert_eq!(rc, 0, "kill({sig}) failed");
}

fn wait_exit(d: &mut Daemon) -> std::process::ExitStatus {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        if let Some(st) = d.child.try_wait().unwrap() {
            return st;
        }
        assert!(std::time::Instant::now() < deadline, "daemon did not exit");
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// Restart on an existing `data_dir`, reusing the first run's keys.
fn restart_on(first: &Daemon, data: std::path::PathBuf) -> Daemon {
    let zone = first.dir.path().join("restart.zone");
    write_zone_file(&zone, "example.com.", 1);
    DaemonBuilder::new()
        .zone("example.com.")
        .key_dir(first.dir.path().join("keys"))
        .input(zone)
        .data_dir(data)
        .work_dir(TempDir::new().unwrap())
        .start()
}

/// SIGTERM → clean drain: process exits 0, listener closes, redb state survives.
#[test]
fn serve_redb_sigterm_clean_exit_and_restart() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();

    let mut first = DaemonBuilder::new()
        .zone("example.com.")
        .data_dir(data.clone())
        .start();
    update_add_a(
        &first.addr,
        "example.com.",
        "term.example.com.",
        [203, 0, 113, 20],
        None,
    );
    assert_eq!(query_soa(&first.addr, "example.com.", None).1, 2);

    send_signal(&first, libc::SIGTERM);
    let st = wait_exit(&mut first);
    assert!(st.success(), "SIGTERM should exit cleanly, got {st}");

    let second = restart_on(&first, data);
    assert_eq!(query_soa(&second.addr, "example.com.", None).1, 2);
    let rrs = assert_zone_valid(&second.addr, "example.com.", None);
    assert!(rrs.iter().any(|rr| rr.owner == "term.example.com."));
}

/// SIGKILL mid-life: redb must reopen consistently with every acknowledged
/// UPDATE present (stream mode commits per mutation) and a verifiable chain.
#[test]
fn serve_redb_kill9_restart_is_consistent() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();

    let mut first = DaemonBuilder::new()
        .zone("example.com.")
        .data_dir(data.clone())
        .start();
    for i in 0..5u8 {
        update_add_a(
            &first.addr,
            "example.com.",
            &format!("k{i}.example.com."),
            [203, 0, 113, 100 + i],
            None,
        );
    }
    update_delete_rrset(&first.addr, "example.com.", "k0.example.com.", T_A, None);
    let (_, acked) = query_soa(&first.addr, "example.com.", None);
    assert_eq!(acked, 7);

    send_signal(&first, libc::SIGKILL);
    let st = wait_exit(&mut first);
    assert!(!st.success(), "SIGKILL must not look like a clean exit");

    let second = restart_on(&first, data);
    assert_eq!(query_soa(&second.addr, "example.com.", None).1, acked);
    let rrs = assert_zone_valid(&second.addr, "example.com.", None);
    let owners: Vec<&str> = rrs.iter().map(|r| r.owner.as_str()).collect();
    assert!(
        !owners.contains(&"k0.example.com."),
        "deleted owner resurrected"
    );
    for i in 1..5 {
        let o = format!("k{i}.example.com.");
        assert!(owners.contains(&o.as_str()), "lost acknowledged owner {o}");
    }
    // Still writable after recovery.
    update_add_a(
        &second.addr,
        "example.com.",
        "after.example.com.",
        [203, 0, 113, 200],
        None,
    );
    assert_eq!(query_soa(&second.addr, "example.com.", None).1, acked + 1);
    assert_zone_valid(&second.addr, "example.com.", None);
}

#[test]
fn serve_memory_limit_redb_axfr() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let daemon = DaemonBuilder::new()
        .zone("example.com.")
        .data_dir(data)
        .memory_limit("512M")
        .start();
    let (_, serial) = query_soa(&daemon.addr, "example.com.", None);
    assert_eq!(serial, 1);
    assert_zone_valid(&daemon.addr, "example.com.", None);
}

#[test]
fn serve_tiny_memory_limit_still_serves_axfr() {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    let daemon = DaemonBuilder::new()
        .zone("example.com.")
        .data_dir(data)
        .memory_limit("1M")
        .start();
    let rss = daemon_rss_bytes(&daemon);
    assert!(
        rss > 1024 * 1024,
        "fixture daemon RSS {rss} should exceed the 1M cap"
    );
    let (_, serial) = query_soa(&daemon.addr, "example.com.", None);
    assert_eq!(serial, 1);
    let rrs = axfr_pull(&daemon.addr, "example.com.", None);
    assert!(
        !rrs.is_empty(),
        "AXFR must succeed even when current RSS exceeds the cap"
    );
}

fn daemon_rss_bytes(daemon: &Daemon) -> usize {
    let status = fs::read_to_string(format!("/proc/{}/status", daemon.child.id())).unwrap();
    let line = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .expect("VmRSS");
    let kib: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib.saturating_mul(1024)
}
