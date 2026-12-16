# Inline TOML reference

Authoritative annotated example:
[`examples/inline-multizone.toml`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/examples/inline-multizone.toml).
This page is a condensed key map — prefer the example for comments and shape.

`version = 1` is required.

## Flag ↔ TOML ↔ env (common)

| Flag / config | Notes |
|------|--------|
| `--config` | TOML: `[[zones]]` / `[[templates]]` / `[[catalogs]]`, TSIG, paths |
| `--listen` / `[daemon].listen` | TCP+UDP NOTIFY listen; use `[::]:port` for dual-stack |
| `--data-dir` / `data_dir` / `paths.data_root` | Durable redb; omit = memory |
| `--memory-limit` / `[daemon].memory_limit` | Peak RSS cap; requires redb for all zones |
| `[daemon].max_connections` | Max concurrent TCP DNS connections (default `256`; `0` = unlimited) |
| `[daemon].tcp_idle_secs` | TCP read/write idle timeout (default `60`) |
| `[zones.acl]` / `[templates.acl].allow_update` | Peer IP/CIDR list, `any`, or `none` (default: loopback) |
| `[….acl].allow_notify` | Peer IP/CIDR list, `any`, or `none` (default: `any`) |
| `--rebootstrap` / `rebootstrap` | Force bootstrap even when store has data |
| `--upstream` / `[….ingress]` | Upstream for IXFR/AXFR |
| `--refresh-secs` / `ingress.refresh_secs` | SOA poll (`0` = NOTIFY only) |
| `--notify` / `[….egress].notify` | Outbound NOTIFY peers |
| `[….egress].notify_transport` | `udp` (default) \| `tcp` \| `udp_then_tcp` |
| `[….egress].notify_wait_ack` | Wait for NOTIFY response (default false) |
| `[….egress].notify_tls` | TLS on TCP leg (ALPN `dot`) |
| `--ddns-peer` / `egress.ddns` | Outbound DDNS UPDATE peers |
| `--tsig-key` / `[[tsig.keys]]` | Listen (and default upstream/egress) TSIG |
| `--journal` / `signing.journal` | Bounded signed-diff journal depth (default 64) |
| `signing.publish_mode` | `stream` (default) or `periodic`. **Highly recommend** `periodic` with a short interval for production / distributor-fed zones |
| `signing.publish_interval` | Required when periodic (`1s`, `60s`, `5m`, …). Short coalesce (e.g. `1s`) calms IXFR/NOTIFY and fits `unixtime` serials |
| `signing.serial_policy` | `increment` (default) \| `unixtime` \| `yyyymmdd` \| `keep`. Prefer `unixtime` with short periodic coalesce; `unixtime`+`stream` warns |
| `signing.zonemd` | `sha384` / `sha512`; SIMPLE requires periodic publish |
| `signing.zonemd_scheme` | `simple` (default) or `merkle3` |
| `signing.zonemd_ttl` | Optional; default matches SOA TTL |
| `signing.inception` / `expiration` / `refresh` / `budget` / `resign_limit` | Timing + resign budgets |
| `[review]` / `[zones.review]` | Signed-publish gate (`mode=script\|hold`); needs periodic |
| `[daemon].review_listen` | Roll-candidate AXFR listen |
| `[daemon].review_allow_transfer` | Peer CIDRs (default loopback) |
| `[daemon].review_tls` / `review_tls_names` | mTLS wrap for candidate AXFR |
| `[zones.rollover]` | Strategy preset / schedule / timing / gates / `history_max` |
| `[daemon].resign_interval_secs` | Default seconds between resign ticks |
| `--log-level` / `[daemon].log_level` | `error\|warn\|info\|debug` |
| `--log-format` / `[daemon].log_format` | `json` (default) or `text` |
| `--metrics-listen` / `[daemon].metrics_listen` | Prometheus; empty disables |
| `--control-listen` / `[daemon].control_listen` | Control REST; empty disables |
| `--control-token` / `control_token` / `DWG_CONTROL_TOKEN` | Bearer (required when control listen set) |
| `--control-token-file` / `control_token_file` | Token from file |
| `--otlp-endpoint` / `[daemon.otlp].endpoint` | OTLP/HTTP logs |
| `[daemon.proxy_auth]` / `[daemon.authz]` | Trusted proxy headers → privileges |
| `[daemon.tls]` / `[daemon.tls.acme]` / `[daemon.quic]` | XoT / ACME / DoQ |
| `[hooks]` | Parent / lifecycle HTTP hooks |
| `[hsm]` | PKCS#11 / KMIP servers |

Denial defaults: NSEC3 opt-out true, iterations `0`, ttl `3600`. Signing
defaults include `journal = 64`, `inception = now-1h`, `expiration = now+14d`,
`refresh = 7d`, `budget = 500`, `resign_limit = 50`, `publish_mode = stream`,
`serial_policy = increment`.
