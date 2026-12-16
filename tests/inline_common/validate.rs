//! Pull AXFR and validate with our verifier plus BIND in a container.

use dwg_dnssec_signer::denial::nsec3::base32hex_encode;
use dwg_dnssec_signer::inline::tsig::TsigKey;
use dwg_dnssec_signer::inline::view::WireRr;
use dwg_dnssec_signer::name::wire::from_wire_name;
use dwg_dnssec_signer::output::write_presentation_rr;
use dwg_dnssec_signer::rr::types::{T_NSEC, T_NSEC3, T_RRSIG, T_SOA};
use dwg_dnssec_signer::rr::TypeBitmap;
use dwg_dnssec_signer::sign::rrsig::rrsig_to_presentation;
use dwg_dnssec_signer::verify::{verify_with_policy, VerifyPolicy};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

use super::{
    assert_axfr_bookends, axfr_pull, bind_tools, bind_verify_zonefile, normalize_apex,
};

/// AXFR the zone and run both in-tree and BIND container verifiers.
pub fn assert_zone_valid(addr: &str, zone: &str, tsig: Option<&TsigKey>) -> Vec<WireRr> {
    let rrs = axfr_pull(addr, zone, tsig);
    assert_axfr_verifies(zone, &rrs);
    rrs
}

/// Structural + cryptographic validation:
/// 1. In-tree `verify_with_policy`
/// 2. ISC BIND container `named-checkzone` + `dnssec-verify -z` (when available)
pub fn assert_axfr_verifies(zone: &str, rrs: &[WireRr]) {
    assert_axfr_bookends(rrs);
    let zone = normalize_apex(zone);
    let text = wire_rrs_to_zonefile(rrs).unwrap_or_else(|e| panic!("AXFR→text for {zone}: {e:#}"));
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("signed.zone");
    fs::write(&path, &text).unwrap();
    let tmp = dir.path().join("verify-tmp");
    fs::create_dir_all(&tmp).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    verify_with_policy(
        &zone,
        &path,
        64 << 20,
        &tmp,
        2,
        VerifyPolicy {
            now,
            algorithm_coverage: dwg_dnssec_signer::verify::AlgorithmCoverage::Any,
            trust_anchor: None,
            // Inline denial TTL follows SOA minimum in fixtures; keep permissive
            // so catalog/member edge cases don't flake on RFC 9077 warnings.
            allow_nonstandard_denial_ttl: true,
            direct_io: false,
        },
    )
    .unwrap_or_else(|e| {
        let preview: String = text.lines().take(40).collect::<Vec<_>>().join("\n");
        panic!("in-tree verify failed for {zone}: {e:#}\n--- zone preview ---\n{preview}\n...");
    });

    if let Some(tools) = bind_tools() {
        bind_verify_zonefile(tools, &zone, &path);
    }
}

fn wire_rrs_to_zonefile(rrs: &[WireRr]) -> anyhow::Result<String> {
    // Drop the trailing AXFR SOA bookend; keep the leading SOA once.
    let mut out = String::new();
    let mut saw_soa = false;
    for rr in rrs {
        if rr.rtype == T_SOA {
            if saw_soa {
                continue;
            }
            saw_soa = true;
        }
        out.push_str(&wire_rr_to_line(rr)?);
        out.push('\n');
    }
    Ok(out)
}

fn wire_rr_to_line(rr: &WireRr) -> anyhow::Result<String> {
    match rr.rtype {
        T_RRSIG => rrsig_to_presentation(&rr.owner, rr.ttl, &rr.rdata),
        T_NSEC => nsec_to_presentation(&rr.owner, rr.ttl, &rr.rdata),
        T_NSEC3 => nsec3_to_presentation(&rr.owner, rr.ttl, &rr.rdata),
        _ => write_presentation_rr(&rr.owner, rr.ttl, rr.rtype, &rr.rdata),
    }
}

fn nsec_to_presentation(owner: &str, ttl: u32, rdata: &[u8]) -> anyhow::Result<String> {
    let (next, n) = from_wire_name(rdata)?;
    let bm = TypeBitmap(rdata[n..].to_vec());
    let types = bm.to_presentation_list().join(" ");
    Ok(format!("{owner} {ttl} IN NSEC {next} {types}"))
}

fn nsec3_to_presentation(owner: &str, ttl: u32, rdata: &[u8]) -> anyhow::Result<String> {
    anyhow::ensure!(rdata.len() >= 5, "short NSEC3");
    let hash_alg = rdata[0];
    let flags = rdata[1];
    let iterations = u16::from_be_bytes([rdata[2], rdata[3]]);
    let salt_len = rdata[4] as usize;
    anyhow::ensure!(rdata.len() >= 5 + salt_len + 1, "short NSEC3 salt");
    let salt = &rdata[5..5 + salt_len];
    let i = 5 + salt_len;
    let next_len = rdata[i] as usize;
    anyhow::ensure!(rdata.len() >= i + 1 + next_len, "short NSEC3 next");
    let next = &rdata[i + 1..i + 1 + next_len];
    let bm = TypeBitmap(rdata[i + 1 + next_len..].to_vec());
    let salt_txt = if salt.is_empty() {
        "-".to_string()
    } else {
        hex::encode(salt)
    };
    let next_txt = base32hex_encode(next);
    let types = bm.to_presentation_list().join(" ");
    Ok(format!(
        "{owner} {ttl} IN NSEC3 {hash_alg} {flags} {iterations} {salt_txt} {next_txt} {types}"
    ))
}
