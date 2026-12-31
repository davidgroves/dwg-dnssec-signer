# Soft reload

With `--config`, `POST /v1/reload`, `ctl reload`, and **SIGHUP** re-read the
TOML and soft-apply changes. Parse/load failure leaves running state unchanged.
CLI-only `serve` (no `--config`) returns **409** for reload.

Soft reload never rebinds listen / control / metrics sockets.

| Class | Examples | Soft reload | How to apply |
|-------|----------|-------------|--------------|
| Soft | add/remove static zones, templates, TSIG keys, SIG(0) keys, GSS principals, refresh/notify/DDNS peers, ACLs, resign timers, `signing.serial_policy`, `signing.publish_interval` (same periodic mode), `signing.jitter` / `dnskey_ttl` / `cds_ttl` / `cds_digest_types`, log level, `[daemon.proxy_auth]`, `[daemon.authz]`, `[[authz.groups]]`, `[daemon].hostname_target_dnssec`, `[daemon].ignore_bad_import_zonemd`, `[daemon].transfer_sample_cap`, and the other `[daemon]` timeout / size / history knobs except the restart list | Applied live | — |
| Daemon restart | `listen`, `control_listen`, `metrics_listen`, `memory_limit`, `single_outgoing_xfr`, `max_connections`, `tcp_idle_secs`, `tcp_keepalive_secs`, `xfr_keepalive`, `xfr_pad_block`, `udp_recv_bytes`, `quic_idle_secs`, `log_format`, OTLP | Skipped (WARN) | Restart `serve` |
| Zone-disruptive | `data_dir`, denial/NSEC3 params, `key_dir`, `publish_mode`, `rebootstrap` on non-empty store | Skipped (WARN) | Restart; for denial/store rebuild set `rebootstrap = true` (or clear `data_dir`) first |

Skipped settings appear in the reload JSON (`skipped[].class` / `setting` /
`action`) and as WARNING `daemon.reload_skipped` wide events.

Strategy **overrides** in `state.redb` are kept across soft reload; configured
TOML strategy is refreshed underneath them.

Catalog member ownership is also kept: reordering `[[catalogs]]` does not
move a member to a catalog that advertised it later. Duplicate advertisements
stay WARNING `catalog.member_clash`. When `state.redb` is on disk
(`paths.data_root` or `[daemon.control_store].data_dir`), that ownership
also survives a process restart.
