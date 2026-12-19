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
resign counters, SOA serials, `publish_dirty`, `rss_bytes` /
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

- `GET /v1/metrics/snapshot` (tenant callers see only in-scope `per_zone` rows)
- `GET /v1/events` / `GET /v1/zones/{apex}/events/{name}`
- SSE: `/v1/zones/{apex}/stream`, `…/rollover/stream`, `/v1/rollover/stream`

Prometheus `metrics_listen` stays an unauthenticated scrape of every zone.
Keep it on a management network; tenant groups do not filter that socket.

## Lab example

`demo/config/lgtm/` provisions Prometheus + dashboards. Assert with
`demo/scripts/26-observability-assert.sh`. Use that as a pattern for your own
scrape configs, not as a required stack.
