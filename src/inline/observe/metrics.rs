//! Prometheus metrics registry and scrape HTTP endpoint.

use anyhow::{Context, Result};
use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Opts,
    Registry, TextEncoder,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

#[derive(Clone)]
pub struct MetricsHandle {
    pub registry: Registry,
    pub dns_requests: IntCounterVec,
    pub dns_duration: HistogramVec,
    pub update_rr_changes: HistogramVec,
    pub xfr_out: IntCounterVec,
    pub xfr_in: IntCounterVec,
    pub notify_in: IntCounterVec,
    pub notify_out: IntCounterVec,
    pub ddns_out: IntCounterVec,
    pub resign_examined: IntCounterVec,
    pub resign_resigned: IntCounterVec,
    pub resign_duration: HistogramVec,
    pub catalog_members: IntGaugeVec,
    pub zones: IntGaugeVec,
    pub soa_serial: IntGaugeVec,
    pub working_soa_serial: IntGaugeVec,
    pub unsigned_soa_serial: IntGaugeVec,
    pub apex_txt_rewrites: IntCounterVec,
    pub publish_dirty: IntGaugeVec,
    pub journal_depth: IntGaugeVec,
    pub publish_total: IntCounterVec,
    pub publish_guard_warnings: IntCounterVec,
    pub zonemd_duration: HistogramVec,
    pub zonemd_last_milliseconds: IntGaugeVec,
    pub rss_bytes: IntGaugeVec,
    pub rss_limit_bytes: IntGauge,
    pub otlp_export_errors: IntCounter,
    pub otlp_dropped: IntCounter,
    /// Spare (for-later) key inventory per zone and role (`zsk` / `ksk`).
    pub spare_keys: IntGaugeVec,
    /// 1 when spare count is below configured `min_spare_*` for the zone.
    pub spare_under_stocked: IntGaugeVec,
    pub xfr_inflight: IntGaugeVec,
    pub xfr_bytes: IntCounterVec,
    pub xfr_duration: HistogramVec,
    pub connections: IntGauge,
}

impl MetricsHandle {
    pub fn record_dns(
        &self,
        zone: &str,
        opcode: &str,
        rcode: &str,
        outcome: &str,
        duration_secs: f64,
    ) {
        self.dns_requests
            .with_label_values(&[zone, opcode, rcode, outcome])
            .inc();
        self.dns_duration
            .with_label_values(&[opcode])
            .observe(duration_secs);
    }

    pub fn record_update_rr_changes(&self, zone: &str, n: f64) {
        self.update_rr_changes.with_label_values(&[zone]).observe(n);
    }

    pub fn record_xfr_out(&self, zone: &str, xfr_type: &str, outcome: &str) {
        self.xfr_out
            .with_label_values(&[zone, xfr_type, outcome])
            .inc();
    }

    pub fn record_xfr_in(&self, zone: &str, xfr_type: &str, outcome: &str) {
        self.xfr_in
            .with_label_values(&[zone, xfr_type, outcome])
            .inc();
    }

    pub fn set_xfr_inflight(&self, direction: &str, n: i64) {
        self.xfr_inflight.with_label_values(&[direction]).set(n);
    }

    pub fn record_xfr_bytes(&self, direction: &str, xfr_type: &str, bytes: u64) {
        self.xfr_bytes
            .with_label_values(&[direction, xfr_type])
            .inc_by(bytes);
    }

    pub fn record_xfr_duration(&self, direction: &str, xfr_type: &str, secs: f64) {
        self.xfr_duration
            .with_label_values(&[direction, xfr_type])
            .observe(secs);
    }

    pub fn set_connections(&self, n: i64) {
        self.connections.set(n);
    }

    pub fn record_notify_in(&self, zone: &str, outcome: &str) {
        self.notify_in.with_label_values(&[zone, outcome]).inc();
    }

    pub fn record_notify_out(&self, zone: &str, outcome: &str) {
        self.notify_out.with_label_values(&[zone, outcome]).inc();
    }

    pub fn record_ddns_out(&self, zone: &str, outcome: &str) {
        self.ddns_out.with_label_values(&[zone, outcome]).inc();
    }

    pub fn record_resign(&self, zone: &str, examined: u64, resigned: u64, duration_secs: f64) {
        self.resign_examined
            .with_label_values(&[zone])
            .inc_by(examined);
        self.resign_resigned
            .with_label_values(&[zone])
            .inc_by(resigned);
        self.resign_duration
            .with_label_values(&[zone])
            .observe(duration_secs);
    }

    pub fn set_catalog_members(&self, catalog: &str, n: i64) {
        self.catalog_members.with_label_values(&[catalog]).set(n);
    }

    pub fn set_zones(&self, role: &str, n: i64) {
        self.zones.with_label_values(&[role]).set(n);
    }

    pub fn set_soa_serial(&self, zone: &str, serial: u32) {
        self.soa_serial
            .with_label_values(&[zone])
            .set(i64::from(serial));
    }

    pub fn set_working_soa_serial(&self, zone: &str, serial: u32) {
        self.working_soa_serial
            .with_label_values(&[zone])
            .set(i64::from(serial));
    }

    pub fn set_unsigned_soa_serial(&self, zone: &str, serial: u32) {
        self.unsigned_soa_serial
            .with_label_values(&[zone])
            .set(i64::from(serial));
    }

    pub fn record_apex_txt_rewrite(&self, zone: &str) {
        self.apex_txt_rewrites.with_label_values(&[zone]).inc();
    }

    pub fn set_publish_dirty(&self, zone: &str, dirty: bool) {
        self.publish_dirty
            .with_label_values(&[zone])
            .set(if dirty { 1 } else { 0 });
    }

    pub fn set_journal_depth(&self, zone: &str, depth: usize) {
        self.journal_depth
            .with_label_values(&[zone])
            .set(depth as i64);
    }

    pub fn record_publish(&self, zone: &str) {
        self.publish_total.with_label_values(&[zone]).inc();
    }

    pub fn record_publish_guard_warning(&self, zone: &str) {
        self.publish_guard_warnings.with_label_values(&[zone]).inc();
    }

    pub fn record_zonemd(&self, zone: &str, duration_secs: f64) {
        self.zonemd_duration
            .with_label_values(&[zone])
            .observe(duration_secs);
        self.zonemd_last_milliseconds
            .with_label_values(&[zone])
            .set((duration_secs * 1000.0).round() as i64);
    }

    pub fn set_rss_bytes(&self, bytes: i64) {
        self.rss_bytes.with_label_values(&["self"]).set(bytes);
    }

    pub fn set_rss_limit(&self, bytes: i64) {
        self.rss_limit_bytes.set(bytes);
    }

    pub fn otlp_error(&self) {
        self.otlp_export_errors.inc();
    }

    pub fn otlp_drop(&self) {
        self.otlp_dropped.inc();
    }

    pub fn set_spare_keys(&self, zone: &str, zsk: usize, ksk: usize, under_stocked: bool) {
        self.spare_keys
            .with_label_values(&[zone, "zsk"])
            .set(zsk as i64);
        self.spare_keys
            .with_label_values(&[zone, "ksk"])
            .set(ksk as i64);
        self.spare_under_stocked
            .with_label_values(&[zone])
            .set(if under_stocked { 1 } else { 0 });
    }
}

static METRICS: std::sync::OnceLock<MetricsHandle> = std::sync::OnceLock::new();

pub fn metrics() -> Option<&'static MetricsHandle> {
    METRICS.get()
}

pub fn install_metrics() -> Result<MetricsHandle> {
    let registry = Registry::new_custom(Some("inline".into()), None)?;

    let dns_requests = IntCounterVec::new(
        Opts::new(
            "dns_requests_total",
            "DNS messages handled (query/update/notify)",
        ),
        &["zone", "opcode", "rcode", "outcome"],
    )?;
    let dns_duration = HistogramVec::new(
        HistogramOpts::new(
            "dns_request_duration_seconds",
            "DNS message handling latency",
        )
        .buckets(vec![
            0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
        ]),
        &["opcode"],
    )?;
    let update_rr_changes = HistogramVec::new(
        HistogramOpts::new("update_rr_changes", "RR changes per successful UPDATE")
            .buckets(vec![1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0]),
        &["zone"],
    )?;
    let xfr_out = IntCounterVec::new(
        Opts::new("xfr_out_total", "Outbound AXFR/IXFR answers"),
        &["zone", "type", "outcome"],
    )?;
    let xfr_in = IntCounterVec::new(
        Opts::new("xfr_in_total", "Inbound upstream AXFR/IXFR pulls"),
        &["zone", "type", "outcome"],
    )?;
    let notify_in = IntCounterVec::new(
        Opts::new("notify_in_total", "Inbound NOTIFY messages"),
        &["zone", "outcome"],
    )?;
    let notify_out = IntCounterVec::new(
        Opts::new("notify_out_total", "Outbound NOTIFY messages"),
        &["zone", "outcome"],
    )?;
    let ddns_out = IntCounterVec::new(
        Opts::new("ddns_out_total", "Outbound DDNS UPDATE pushes"),
        &["zone", "outcome"],
    )?;
    let resign_examined = IntCounterVec::new(
        Opts::new("resign_examined", "RRSIG RRsets examined by resign ticks"),
        &["zone"],
    )?;
    let resign_resigned = IntCounterVec::new(
        Opts::new("resign_resigned", "RRSIG RRsets resigned by resign ticks"),
        &["zone"],
    )?;
    let resign_duration = HistogramVec::new(
        HistogramOpts::new("resign_tick_duration_seconds", "Resign shard tick duration")
            .buckets(vec![0.001, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 15.0]),
        &["zone"],
    )?;
    let catalog_members = IntGaugeVec::new(
        Opts::new(
            "catalog_members",
            "Member zones currently loaded per catalog",
        ),
        &["catalog"],
    )?;
    let zones = IntGaugeVec::new(Opts::new("zones", "Loaded zones by role"), &["role"])?;
    let soa_serial = IntGaugeVec::new(
        Opts::new(
            "soa_serial",
            "Published SOA serial per zone (secondary-visible)",
        ),
        &["zone"],
    )?;
    let working_soa_serial = IntGaugeVec::new(
        Opts::new(
            "working_soa_serial",
            "Working-store SOA serial per zone (may lead published in periodic mode)",
        ),
        &["zone"],
    )?;
    let unsigned_soa_serial = IntGaugeVec::new(
        Opts::new(
            "unsigned_soa_serial",
            "Last unsigned upstream SOA serial used for apex TXT annotations",
        ),
        &["zone"],
    )?;
    let apex_txt_rewrites = IntCounterVec::new(
        Opts::new(
            "apex_txt_rewrites_total",
            "Signer-owned apex TXT annotation rewrites (ingest or soft reload)",
        ),
        &["zone"],
    )?;
    let publish_dirty = IntGaugeVec::new(
        Opts::new(
            "publish_dirty",
            "1 when periodic mode has unpublished working changes",
        ),
        &["zone"],
    )?;
    let journal_depth = IntGaugeVec::new(
        Opts::new("journal_depth", "IXFR journal entry count per zone"),
        &["zone"],
    )?;
    let publish_total = IntCounterVec::new(
        Opts::new("publish_total", "Coalesced periodic publishes"),
        &["zone"],
    )?;
    let publish_guard_warnings = IntCounterVec::new(
        Opts::new(
            "publish_guard_warnings_total",
            "Stream publish attempted while publish_mode=periodic",
        ),
        &["zone"],
    )?;
    let zonemd_duration = HistogramVec::new(
        HistogramOpts::new(
            "zonemd_seconds",
            "Wall time spent computing and signing ZONEMD at periodic publish",
        )
        .buckets(vec![
            0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0,
        ]),
        &["zone"],
    )?;
    let zonemd_last_milliseconds = IntGaugeVec::new(
        Opts::new(
            "zonemd_last_milliseconds",
            "Most recent ZONEMD compute+sign duration in milliseconds per zone",
        ),
        &["zone"],
    )?;
    let rss_bytes = IntGaugeVec::new(
        Opts::new("rss_bytes", "Process RSS bytes (sampled)"),
        &["scope"],
    )?;
    let rss_limit_bytes = IntGauge::new(
        "rss_limit_bytes",
        "Configured peak RSS limit (0 = uncapped)",
    )?;
    let otlp_export_errors = IntCounter::new("otlp_export_errors_total", "OTLP export failures")?;
    let otlp_dropped = IntCounter::new(
        "otlp_dropped_total",
        "Wide events dropped from OTLP backlog",
    )?;
    let spare_keys = IntGaugeVec::new(
        Opts::new(
            "dnssec_spare_keys",
            "Spare (for-later) DNSSEC keys available per zone and role",
        ),
        &["zone", "role"],
    )?;
    let spare_under_stocked = IntGaugeVec::new(
        Opts::new(
            "dnssec_spare_under_stocked",
            "1 when spare inventory is below min_spare_zsk / min_spare_ksk",
        ),
        &["zone"],
    )?;
    let xfr_inflight = IntGaugeVec::new(
        Opts::new("xfr_inflight", "Live AXFR/IXFR sessions by direction"),
        &["direction"],
    )?;
    let xfr_bytes = IntCounterVec::new(
        Opts::new("xfr_bytes_total", "Application bytes transferred by XFR"),
        &["direction", "type"],
    )?;
    let xfr_duration = HistogramVec::new(
        HistogramOpts::new("xfr_duration_seconds", "Completed AXFR/IXFR wall time").buckets(vec![
            0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0,
        ]),
        &["direction", "type"],
    )?;
    let connections = IntGauge::new("connections", "Live DNS TCP/TLS/QUIC connections")?;

    registry.register(Box::new(dns_requests.clone()))?;
    registry.register(Box::new(dns_duration.clone()))?;
    registry.register(Box::new(update_rr_changes.clone()))?;
    registry.register(Box::new(xfr_out.clone()))?;
    registry.register(Box::new(xfr_in.clone()))?;
    registry.register(Box::new(notify_in.clone()))?;
    registry.register(Box::new(notify_out.clone()))?;
    registry.register(Box::new(ddns_out.clone()))?;
    registry.register(Box::new(resign_examined.clone()))?;
    registry.register(Box::new(resign_resigned.clone()))?;
    registry.register(Box::new(resign_duration.clone()))?;
    registry.register(Box::new(catalog_members.clone()))?;
    registry.register(Box::new(zones.clone()))?;
    registry.register(Box::new(soa_serial.clone()))?;
    registry.register(Box::new(working_soa_serial.clone()))?;
    registry.register(Box::new(unsigned_soa_serial.clone()))?;
    registry.register(Box::new(apex_txt_rewrites.clone()))?;
    registry.register(Box::new(publish_dirty.clone()))?;
    registry.register(Box::new(journal_depth.clone()))?;
    registry.register(Box::new(publish_total.clone()))?;
    registry.register(Box::new(publish_guard_warnings.clone()))?;
    registry.register(Box::new(zonemd_duration.clone()))?;
    registry.register(Box::new(zonemd_last_milliseconds.clone()))?;
    registry.register(Box::new(rss_bytes.clone()))?;
    registry.register(Box::new(rss_limit_bytes.clone()))?;
    registry.register(Box::new(otlp_export_errors.clone()))?;
    registry.register(Box::new(otlp_dropped.clone()))?;
    registry.register(Box::new(spare_keys.clone()))?;
    registry.register(Box::new(spare_under_stocked.clone()))?;
    registry.register(Box::new(xfr_inflight.clone()))?;
    registry.register(Box::new(xfr_bytes.clone()))?;
    registry.register(Box::new(xfr_duration.clone()))?;
    registry.register(Box::new(connections.clone()))?;

    let handle = MetricsHandle {
        registry,
        dns_requests,
        dns_duration,
        update_rr_changes,
        xfr_out,
        xfr_in,
        notify_in,
        notify_out,
        ddns_out,
        resign_examined,
        resign_resigned,
        resign_duration,
        catalog_members,
        zones,
        soa_serial,
        working_soa_serial,
        unsigned_soa_serial,
        apex_txt_rewrites,
        publish_dirty,
        journal_depth,
        publish_total,
        publish_guard_warnings,
        zonemd_duration,
        zonemd_last_milliseconds,
        rss_bytes,
        rss_limit_bytes,
        otlp_export_errors,
        otlp_dropped,
        spare_keys,
        spare_under_stocked,
        xfr_inflight,
        xfr_bytes,
        xfr_duration,
        connections,
    };
    let _ = METRICS.set(handle.clone());
    Ok(handle)
}

/// Serve Prometheus text exposition on `listen` (GET /metrics).
pub fn serve_metrics(listen: &str, handle: MetricsHandle) -> Result<()> {
    let listener = TcpListener::bind(listen).with_context(|| format!("bind metrics {listen}"))?;
    let handle = Arc::new(handle);
    let addr = listener.local_addr()?;
    crate::inline::observe::emit_lifecycle(
        "daemon.metrics_listen",
        &[("listen", serde_json::json!(addr.to_string()))],
    );
    thread::spawn(move || {
        for conn in listener.incoming() {
            match conn {
                Ok(stream) => {
                    let h = Arc::clone(&handle);
                    thread::spawn(move || {
                        let _ = handle_metrics_conn(stream, &h);
                    });
                }
                Err(_) => continue,
            }
        }
    });
    Ok(())
}

fn handle_metrics_conn(mut stream: TcpStream, handle: &MetricsHandle) -> Result<()> {
    let mut buf = [0u8; 1024];
    let _ = stream.read(&mut buf);
    let req = std::str::from_utf8(&buf).unwrap_or("");
    if !req.starts_with("GET /metrics") && !req.starts_with("GET / ") {
        let body = b"not found\n";
        write_http(&mut stream, 404, "text/plain", body)?;
        return Ok(());
    }
    let encoder = TextEncoder::new();
    let metric_families = handle.registry.gather();
    let mut buffer = Vec::new();
    encoder.encode(&metric_families, &mut buffer)?;
    write_http(&mut stream, 200, encoder.format_type(), &buffer)?;
    Ok(())
}

fn write_http(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> Result<()> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.0 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpStream;
    use std::time::Duration;

    #[test]
    fn metrics_scrape_contains_counters() {
        let handle = install_metrics().expect("install");
        handle.record_dns("example.com.", "QUERY", "NOERROR", "ok", 0.001);
        handle.set_soa_serial("example.com.", 42);
        handle.record_zonemd("example.com.", 1.5);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = handle.clone();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_metrics_conn(stream, &h);
            }
        });
        std::thread::sleep(Duration::from_millis(20));
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        assert!(buf.contains("200 OK"), "{buf}");
        assert!(
            buf.contains("inline_dns_requests_total"),
            "missing counter in {buf}"
        );
        assert!(
            buf.contains("inline_zonemd_seconds") || buf.contains("zonemd_seconds"),
            "missing zonemd histogram in {buf}"
        );
        assert!(
            buf.contains("zonemd_last_milliseconds"),
            "missing zonemd gauge in {buf}"
        );
        assert!(buf.contains("example.com."), "{buf}");
    }
}
