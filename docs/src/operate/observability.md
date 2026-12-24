# Logs and metrics

Inline observability lives in three sinks. There is no OpenTelemetry SDK —
OTLP is a hand-rolled HTTP logs exporter.

## Stdout wide events

One JSON object per unit of work by default (`log_format = "json"`; `text`
also supported).

```toml
[daemon]
log_level = "info"
log_format = "json"
```

Level precedence: `--log-level`, then `DWG_LOG_LEVEL` / `RUST_LOG`, then TOML.
`log_level` can change live (`ctl log-level` / soft reload). `log_format`
needs a process restart.

Representative `event` names: `dns.request`, `zone.refresh`, `zone.resign`,
`zone.publish`, `catalog.sync`, `daemon.start`, `rollover.phase`, plus
lifecycle helpers (`zone.loaded`, `notify.out`, `ddns.out`, …). Common fields:
`ts`, `level`, `outcome`, `duration_ms`, `zone`, `peer`, `rcode` / `opcode`.

Ship stdout to your log agent (journald, Vector, Fluent Bit, Loki, …). The
demo lab scrapes into Grafana LGTM — that wiring is an example, not a
dependency. Full name list: [Metrics and wide events](../reference/metrics-events.md).

## Prometheus

```toml
[daemon]
metrics_listen = "127.0.0.1:9100"   # empty string disables
```

`GET /metrics` on that listen address (plain HTTP). Series are prefixed
`inline_` (registry namespace). Useful series include request rates, XFR in/out,
`inline_xfr_inflight`, `inline_xfr_bytes_total`, `inline_xfr_duration_seconds`,
`inline_connections`, resign counters, SOA serials, `publish_dirty`, `rss_bytes` /
`rss_limit_bytes`, and OTLP error/drop counters.

Changing `metrics_listen` requires a restart.

## OTLP/HTTP logs

```toml
[daemon.otlp]
endpoint = "http://127.0.0.1:4318"
service_name = "dwg-dnssec-signer-inline"
```

Also: `--otlp-endpoint`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`.
Best-effort POST to `{endpoint}/v1/logs` (appended unless already present).
Bounded queue; failures show up as `inline_otlp_export_errors_total` and
`inline_otlp_dropped_total`. OTLP config changes need a restart.

## Control-plane snapshots

With control enabled:

- `GET /v1/metrics/snapshot` (tenant callers see only in-scope `per_zone` rows).
  `xfr_in_total` / `xfr_out_total` are summed from the Prometheus counters.
- `GET /v1/events` / `GET /v1/zones/{apex}/events/{name}`
- SSE: `/v1/zones/{apex}/stream`, `…/rollover/stream`, `/v1/rollover/stream`
- Transfers: `GET /v1/transfers`, `GET /v1/transfers/{id}`,
  `GET /v1/zones/{apex}/transfers`, SSE `GET /v1/transfers/stream`.
  Filter with `type=axfr|ixfr` (AXFR includes IXFR fallbacks), plus
  `direction`, `zone`, `outcome`, and `live`. Tenant callers see only
  in-scope zones.

The Web UI **Transfers** view lists live and recent AXFR/IXFR sessions with
phase, counters, and start/end times. A live row leaves the end time empty.
Operators can **Cancel** a live outbound row (`POST /v1/transfers/{id}/cancel`
or `ctl transfer-cancel`). The UI asks for confirmation unless the button is
Shift-clicked. Cancel shuts down the peer socket; the session finishes as
`cancelled`. A stalled flag after 10 seconds without progress does
not cancel the transfer by itself.
Use the green **DETAIL** button on the left of a row to open that transfer
on its own page (`/?view=transfers&id=…`); copy that URL to share or reload
the same session. The list refreshes once per second. Throughput, RTT, and
loss sparklines appear only when the session lasts 10 seconds or more;
shorter transfers show a note instead of empty charts. Hover a chart to read
the nearest sample, or click it for a full-screen view with units. Each
connection keeps up to `[daemon].transfer_sample_cap` samples (default 3600,
about one hour). **Pause view** freezes the list so rows stay put while you
inspect them; **Resume view** starts live updates again. This pauses the page
only. Transfers themselves keep running.
Inbound refreshes that only compare SOA serials are omitted; a row appears
once an IXFR or AXFR actually starts.
Incoming transfers never show a percent. Outbound percent
appears only when the local signed RR count is known. Path stats: Linux
`TCP_INFO` plus `TCP_CONGESTION` (algorithm name such as `cubic` or `bbr`)
for TCP/XoT; Quinn connection stats for DoQ. TCP `cwnd` is shown as packets
× MSS (the segment-size multiplier) and the resulting byte window.
`SND_WSCALE` and `RCV_WSCALE` are the TCP Window Scale shifts, shown with
the ×2ⁿ multiplier. QUIC `cwnd` is already in bytes. macOS TCP/XoT still
shows application rates and progress. History is in-memory and does not
survive a restart.

Prometheus `metrics_listen` stays an unauthenticated scrape of every zone.
Keep it on a management network; tenant groups do not filter that socket.

## Parent-agent metrics

`dwg-dnssec-parent-agent` serves Prometheus `GET /metrics` on the same
`--listen` address as `/health` and `/status` (series prefix `parent_agent_`).
The demo lab scrapes every agent and ships a **Parent agents** Grafana
dashboard. Series and CDS/CSYNC state names:
[Parent DS and parent-agent](../guides/parent-ds.md).

## Lab example

`demo/config/lgtm/` provisions Prometheus + dashboards. Assert with
`demo/scripts/26-observability-assert.sh`. Use that as a pattern for your own
scrape configs, not as a required stack.
