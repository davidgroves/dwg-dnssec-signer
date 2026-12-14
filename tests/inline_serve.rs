//! Integration: spawn `dwg-dnssec-signer-inline serve` and exercise TCP DNS.
//!
//! Baseline: bootstrap → SOA → AXFR → UPDATE → IXFR (memory) and redb restart.

mod inline_common;

use dwg_dnssec_signer::rr::types::T_A;
use inline_common::*;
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

    update_add_a(addr, "example.com.", "new.example.com.", [198, 51, 100, 50], None);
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
