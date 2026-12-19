//! Integration: Prometheus scrape (`[daemon].metrics_listen`) exposes the metric
//! families the demo benches read (`demo/scripts/bench-0*.sh`).

use dwg_dnssec_signer::test_support::inline_common::*;
use std::time::Duration;

fn scrape(addr: &str) -> String {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .into();
    let mut resp = agent.get(&format!("http://{addr}/metrics")).call().unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    resp.body_mut().read_to_string().unwrap()
}

/// Value of the first sample line starting with `prefix` (name or name{labels}).
fn sample(text: &str, prefix: &str) -> Option<f64> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .find(|l| l.starts_with(prefix))
        .and_then(|l| l.rsplit_once(' '))
        .and_then(|(_, v)| v.parse().ok())
}

fn wait_for_metrics(addr: &str) -> String {
    let mut last = String::new();
    wait_until(10, || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        match agent.get(&format!("http://{addr}/metrics")).call() {
            Ok(mut r) if r.status().as_u16() == 200 => {
                last = r.body_mut().read_to_string().unwrap_or_default();
                !last.is_empty()
            }
            _ => false,
        }
    });
    last
}

#[test]
fn metrics_scrape_exposes_bench_families() {
    let d = DaemonBuilder::new().zone("example.com.").metrics().start();
    let maddr = d.metrics_addr.clone().expect("metrics listen");
    let _ = wait_for_metrics(&maddr);

    // Drive the paths the benches measure: SOA query, AXFR, UPDATE.
    let (_, serial) = query_soa(&d.addr, "example.com.", None);
    assert_eq!(serial, 1);
    assert!(!axfr_pull(&d.addr, "example.com.", None).is_empty());
    update_add_a(
        &d.addr,
        "example.com.",
        "obs.example.com.",
        [198, 51, 100, 77],
        None,
    );
    let (_, serial2) = query_soa(&d.addr, "example.com.", None);
    assert_eq!(serial2, 2);

    let text = scrape(&maddr);

    // Families used by demo/scripts/bench-0*.sh (namespace `inline_`).
    for family in [
        "inline_dns_requests_total",
        "inline_dns_request_duration_seconds_bucket",
        "inline_dns_request_duration_seconds_count",
        "inline_xfr_out_total",
        "inline_soa_serial",
        "inline_zones",
    ] {
        assert!(
            text.lines()
                .any(|l| !l.starts_with('#') && l.starts_with(family)),
            "missing metric family {family}\n{text}"
        );
    }

    // Bench 01/02 latency histograms are keyed by opcode.
    assert!(
        text.contains("inline_dns_request_duration_seconds_count{")
            && text.contains("opcode=\"UPDATE\""),
        "UPDATE latency histogram missing:\n{text}"
    );
    let updates = text
        .lines()
        .filter(|l| l.starts_with("inline_dns_requests_total{") && l.contains("opcode=\"UPDATE\""))
        .filter_map(|l| l.rsplit_once(' ').and_then(|(_, v)| v.parse::<f64>().ok()))
        .sum::<f64>();
    assert!(
        updates >= 1.0,
        "expected >=1 UPDATE counted, got {updates}\n{text}"
    );

    // SOA serial gauge tracks the zone (zone label as the benches scrape it).
    let serial_gauge = sample(&text, "inline_soa_serial{").expect("soa serial gauge");
    assert_eq!(serial_gauge as u32, 2, "{text}");

    // Counters are monotonic across scrapes.
    update_add_a(
        &d.addr,
        "example.com.",
        "obs2.example.com.",
        [198, 51, 100, 78],
        None,
    );
    let text2 = scrape(&maddr);
    let updates2 = text2
        .lines()
        .filter(|l| l.starts_with("inline_dns_requests_total{") && l.contains("opcode=\"UPDATE\""))
        .filter_map(|l| l.rsplit_once(' ').and_then(|(_, v)| v.parse::<f64>().ok()))
        .sum::<f64>();
    assert!(updates2 > updates, "{updates} -> {updates2}");
}

#[test]
fn metrics_disabled_by_default_in_harness() {
    let d = DaemonBuilder::new().zone("example.com.").start();
    assert!(d.metrics_addr.is_none());
}
