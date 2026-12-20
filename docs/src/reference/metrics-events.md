# Metrics and wide events

Prometheus registry namespace: `inline_`. Scrape `GET /metrics` on
`metrics_listen`. See [Conventions](conventions.md) for how this book relates
to the control OpenAPI docs.

## Prometheus series

| Metric | Type | Labels / notes |
|--------|------|----------------|
| `inline_dns_requests_total` | counter | `zone`, `opcode`, `rcode`, `outcome` |
| `inline_dns_request_duration_seconds` | histogram | `opcode` |
| `inline_update_rr_changes` | histogram | `zone` |
| `inline_xfr_out_total` | counter | `zone`, `type`, `outcome` |
| `inline_xfr_in_total` | counter | `zone`, `type`, `outcome` |
| `inline_xfr_inflight` | gauge | `direction` (`in` / `out`) |
| `inline_xfr_bytes_total` | counter | `direction`, `type` |
| `inline_xfr_duration_seconds` | histogram | `direction`, `type`; buckets past 5s |
| `inline_connections` | gauge | live DNS TCP/TLS/QUIC connections |
| `inline_notify_in_total` / `inline_notify_out_total` | counter | `zone`, `outcome` |
| `inline_ddns_out_total` | counter | `zone`, `outcome` |
| `inline_resign_examined` / `inline_resign_resigned` | counter | `zone` |
| `inline_resign_tick_duration_seconds` | histogram | `zone` |
| `inline_catalog_members` | gauge | `catalog` |
| `inline_zones` | gauge | `role` |
| `inline_soa_serial` | gauge | published serial |
| `inline_working_soa_serial` | gauge | working store |
| `inline_unsigned_soa_serial` | gauge | upstream unsigned serial |
| `inline_apex_txt_rewrites_total` | counter | `zone` |
| `inline_publish_dirty` | gauge | periodic unpublished dirty |
| `inline_journal_depth` | gauge | `zone` |
| `inline_publish_total` | counter | coalesced periodic publishes |
| `inline_publish_guard_warnings_total` | counter | stream publish while periodic |
| `inline_zonemd_seconds` | histogram | ZONEMD wall time |
| `inline_zonemd_last_milliseconds` | gauge | last ZONEMD duration |
| `inline_rss_bytes` | gauge | `scope`; current process RSS |
| `inline_rss_limit_bytes` | gauge | 0 = uncapped; `[daemon].memory_limit` |
| `inline_otlp_export_errors_total` | counter | |
| `inline_otlp_dropped_total` | counter | |

Source of truth: `src/inline/observe/metrics.rs`. Regenerate notes via
`./scripts/docs_generate_reference.sh` when metrics change.

## Wide event names (constants)

From `src/inline/observe/wide.rs` and related call sites:

| Event | Meaning |
|-------|---------|
| `dns.request` | DNS message handling (`transfer_id`, `bytes`, `records`, `transport`, `tsig_key` on AXFR/IXFR completion) |
| `zone.refresh` | Upstream refresh / XFR (`transfer_id`, `records`, `bytes`) |
| `zone.resign` | Resign tick |
| `zone.publish` | Publish cutover |
| `zone.review_rejected` | Review gate rejected |
| `catalog.sync` | Catalog membership sync |
| `catalog.member_clash` | WARN: a catalog advertised a member already owned by another catalog or a static zone; the new instance was ignored |
| `daemon.start` | Daemon start |
| `daemon.shutdown_complete` | Clean shutdown finished |
| `daemon.reload_skipped` | Soft reload skipped a setting |
| `memory.limit_exceeded` | WARN: current RSS over `[daemon].memory_limit`; `action=serving` (daemon keeps answering) |
| `keys.reloaded` | Keys reloaded |
| `keys.sweep_progress` | Key sweep progress |
| `rollover.phase` | Rollover phase change |
| `rollover.jfdi` | Break-glass advance |
| `rollover.parent_ds_needed` / `…_remove_needed` | Hook-oriented parent DS |

Additional lifecycle names appear in logs (`zone.loaded`, `notify.out`,
`ddns.out`, `zone.apex_txt`, …). Prefer grepping `event` / `EVENT_` in
`src/inline/` when extending dashboards.
