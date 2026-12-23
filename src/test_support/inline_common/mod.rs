//! Shared helpers for inline daemon integration tests.

pub mod bind_container;
mod child;
mod daemon;
mod mock;
mod parent;
mod validate;
mod wire;

pub use bind_container::*;
pub use child::*;
pub use daemon::*;
pub use mock::*;
pub use parent::*;
pub use validate::*;
pub use wire::*;

use crate::inline::tsig::TsigKey;
use crate::inline::view::WireRr;
use crate::name::wire::to_wire_name;
use crate::rr::types::{T_A, T_NS, T_NSEC, T_NSEC3, T_NSEC3PARAM, T_PTR, T_RRSIG, T_SOA, T_TXT};
use std::fs;
use std::path::Path;

pub const TSIG_NAME: &str = "xfer.example.com.";
pub const TSIG_SECRET_B64: &str = "dGVzdC1zZWNyZXQtaG1hYy1zaGE1MTItZm9yLWludGVn"; // 32+ bytes as b64
pub const CLASS_ANY: u16 = 255;
pub const CLASS_NONE: u16 = 254;

/// Default HMAC-SHA512 key used across the intensive suite.
pub fn test_tsig_key() -> TsigKey {
    TsigKey::parse_cli(&format!("{TSIG_NAME}:hmac-sha512:{TSIG_SECRET_B64}")).unwrap()
}

pub fn tsig_cli_spec() -> String {
    format!("{TSIG_NAME}:hmac-sha512:{TSIG_SECRET_B64}")
}

pub fn write_zone_file(path: &Path, apex: &str, serial: u32) {
    let apex = normalize_apex(apex);
    let bare = apex.trim_end_matches('.');
    fs::write(
        path,
        format!(
            "\
{apex} 3600 IN SOA ns.{apex} admin.{apex} {serial} 7200 3600 1209600 3600
{apex} 3600 IN NS ns.{apex}
ns.{apex} 3600 IN A 192.0.2.1
"
        ),
    )
    .unwrap_or_else(|e| panic!("write zone {bare}: {e}"));
}

pub fn write_zone_file_large(path: &Path, apex: &str, serial: u32, extra_owners: usize) {
    let apex = normalize_apex(apex);
    let mut body = format!(
        "\
{apex} 3600 IN SOA ns.{apex} admin.{apex} {serial} 7200 3600 1209600 3600
{apex} 3600 IN NS ns.{apex}
ns.{apex} 3600 IN A 192.0.2.1
"
    );
    for i in 0..extra_owners {
        body.push_str(&format!(
            "host{i:04}.{apex} 300 IN A 198.51.{}.{}\n",
            (i / 256) % 256,
            i % 256
        ));
    }
    fs::write(path, body).unwrap();
}

pub fn write_catalog_zone(
    path: &Path,
    catalog_apex: &str,
    serial: u32,
    members: &[(&str, &str, Option<&str>)],
) {
    // members: (unique_label, member_apex, optional group name)
    let cat = normalize_apex(catalog_apex);
    let mut body = format!(
        "\
{cat} 3600 IN SOA ns.{cat} admin.{cat} {serial} 7200 3600 1209600 3600
{cat} 3600 IN NS ns.{cat}
ns.{cat} 3600 IN A 192.0.2.1
version.{cat} 3600 IN TXT \"2\"
"
    );
    for (label, member, group) in members {
        let member = normalize_apex(member);
        body.push_str(&format!("{label}.zones.{cat} 3600 IN PTR {member}\n"));
        if let Some(g) = group {
            body.push_str(&format!("group.{label}.zones.{cat} 3600 IN TXT \"{g}\"\n"));
        }
    }
    fs::write(path, body).unwrap();
}

pub fn normalize_apex(name: &str) -> String {
    let mut n = name.trim().to_ascii_lowercase();
    if !n.ends_with('.') {
        n.push('.');
    }
    n
}

pub fn soa_rdata(mname: &str, rname: &str, serial: u32) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend(to_wire_name(mname).unwrap());
    r.extend(to_wire_name(rname).unwrap());
    r.extend_from_slice(&serial.to_be_bytes());
    r.extend_from_slice(&7200u32.to_be_bytes());
    r.extend_from_slice(&3600u32.to_be_bytes());
    r.extend_from_slice(&1_209_600u32.to_be_bytes());
    r.extend_from_slice(&3600u32.to_be_bytes());
    r
}

pub fn a_rdata(octets: [u8; 4]) -> Vec<u8> {
    octets.to_vec()
}

pub fn ns_rdata(ns: &str) -> Vec<u8> {
    to_wire_name(ns).unwrap()
}

pub fn ptr_rdata(target: &str) -> Vec<u8> {
    to_wire_name(target).unwrap()
}

pub fn txt_rdata(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    assert!(b.len() <= 255);
    let mut out = Vec::with_capacity(1 + b.len());
    out.push(b.len() as u8);
    out.extend_from_slice(b);
    out
}

pub fn wire_rr(owner: &str, rtype: u16, ttl: u32, rdata: Vec<u8>) -> WireRr {
    WireRr {
        owner: normalize_apex(owner),
        rtype,
        ttl,
        rdata,
    }
}

pub fn basic_zone_rrs(apex: &str, serial: u32) -> Vec<WireRr> {
    let apex = normalize_apex(apex);
    let ns = format!("ns.{apex}");
    vec![
        wire_rr(
            &apex,
            T_SOA,
            3600,
            soa_rdata(&ns, &format!("admin.{apex}"), serial),
        ),
        wire_rr(&apex, T_NS, 3600, ns_rdata(&ns)),
        wire_rr(&ns, T_A, 3600, a_rdata([192, 0, 2, 1])),
    ]
}

pub fn catalog_zone_rrs(
    catalog_apex: &str,
    serial: u32,
    members: &[(&str, &str, Option<&str>)],
) -> Vec<WireRr> {
    let cat = normalize_apex(catalog_apex);
    let mut rrs = basic_zone_rrs(&cat, serial);
    rrs.push(wire_rr(
        &format!("version.{cat}"),
        T_TXT,
        3600,
        txt_rdata("2"),
    ));
    for (label, member, group) in members {
        let member = normalize_apex(member);
        rrs.push(wire_rr(
            &format!("{label}.zones.{cat}"),
            T_PTR,
            3600,
            ptr_rdata(&member),
        ));
        if let Some(g) = group {
            rrs.push(wire_rr(
                &format!("group.{label}.zones.{cat}"),
                T_TXT,
                3600,
                txt_rdata(g),
            ));
        }
    }
    rrs
}

pub fn axfr_has_rtype(rrs: &[WireRr], rtype: u16) -> bool {
    rrs.iter().any(|r| r.rtype == rtype)
}

pub fn axfr_owners(rrs: &[WireRr], rtype: u16) -> Vec<String> {
    rrs.iter()
        .filter(|r| r.rtype == rtype)
        .map(|r| r.owner.clone())
        .collect()
}

pub fn assert_axfr_bookends(rrs: &[WireRr]) {
    assert!(rrs.len() >= 2, "AXFR too short: {} RRs", rrs.len());
    assert_eq!(rrs[0].rtype, T_SOA, "AXFR must start with SOA");
    assert_eq!(rrs.last().unwrap().rtype, T_SOA, "AXFR must end with SOA");
}

pub fn assert_nsec_denial(rrs: &[WireRr]) {
    assert!(axfr_has_rtype(rrs, T_NSEC), "expected NSEC in AXFR");
    assert!(axfr_has_rtype(rrs, T_RRSIG), "expected RRSIG in AXFR");
    assert!(
        !axfr_has_rtype(rrs, T_NSEC3) && !axfr_has_rtype(rrs, T_NSEC3PARAM),
        "NSEC zone must not emit NSEC3"
    );
}

pub fn assert_nsec3_denial(rrs: &[WireRr]) {
    assert!(
        axfr_has_rtype(rrs, T_NSEC3PARAM),
        "expected NSEC3PARAM in AXFR"
    );
    assert!(axfr_has_rtype(rrs, T_NSEC3), "expected NSEC3 in AXFR");
    assert!(axfr_has_rtype(rrs, T_RRSIG), "expected RRSIG in AXFR");
    assert!(
        !axfr_has_rtype(rrs, T_NSEC),
        "NSEC3 zone must not emit NSEC"
    );
}

pub fn wait_until(deadline_secs: u64, mut pred: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(deadline_secs);
    while std::time::Instant::now() < deadline {
        if pred() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    panic!("condition not met within {deadline_secs}s");
}

/// Extra owners so a signed AXFR spills past the first 12 000-byte TCP message.
pub const LARGE_ZONE_EXTRA_OWNERS: usize = 400;
