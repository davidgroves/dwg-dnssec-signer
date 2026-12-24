# daemon and paths

Top-level `[daemon]` and `[paths]` tables. At most one of each per file.

## `[daemon]`

Controls global listeners, observability, control plane, and resource caps.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `listen` | string | `127.0.0.1:5353` | Plaintext DNS TCP(+UDP) listen. Dual-stack: `[::]:5353` |
| `listen_udp` | bool | `true` | UDP listener on/off |
| `log_level` | string | `info` | Wide-event level (`error` \| `warn` \| `info` \| `debug`) |
| `log_format` | string | `json` | `json` or `text` (stdout) |
| `metrics_listen` | string | `127.0.0.1:9100` | Prometheus scrape; `""` disables |
| `control_listen` | string | `""` (off) | Control REST listen (recommend `127.0.0.1:9101`) |
| `control_token` | string | `""` | Bearer token. Prefer `control_token_file` or env `DWG_CONTROL_TOKEN` |
| `control_token_file` | path | — | File containing token (trimmed). Missing file is auto-created when auto-mint applies |
| `control_token_auto` | bool? | unset | Auto-mint break-glass file when no token is found. Unset = loopback-only; `true` allows any bind; `false` disables |
| `resign_interval_secs` | u64 | `60` | Default seconds between signature-refresh ticks |
| `memory_limit` | string | `""` (uncapped) | Current-RSS serving bound (`auto`, `8G`, …). Requires redb `data_dir` for all zones; catalogs need `paths.data_root`. Exceeding the cap logs `memory.limit_exceeded` (`action=serving`) and keeps answering SOA / IXFR / AXFR. This is not a peak-RSS kill switch and does not serialize outbound AXFR; the cgroup / container limit must stay above `memory_limit`. |
| `max_connections` | usize | `256` | Concurrent TCP DNS connections; `0` = unlimited |
| `transfer_sample_cap` | usize | `3600` | Max 1 Hz samples kept per transfer connection (about one hour at the default). Must be at least 1. Soft reload applies a new cap and drops older samples. |
| `tcp_idle_secs` | u64 | `60` | TCP idle timeout (clamped ≥ 1) |
| `tcp_keepalive_secs` | u64 | `60` | RFC 7828 idle timeout advertised on TCP/TLS when the client sends edns-tcp-keepalive; `0` disables the option |
| `xfr_keepalive` | bool | `true` | Send edns-tcp-keepalive on outbound AXFR/IXFR |
| `xfr_pad_block` | u16 | `468` | RFC 7830 pad XFR messages on TLS and QUIC to this block size; `0` disables. Plain TCP stays unpadded |
| `gss_keytab` | path | — | Keytab for GSS-TSIG (RFC 3645). Requires a `--features gssapi` build |
| `gss_principal` | string | — | Acceptor / initiator principal (`DNS/ns.example@REALM`) |
| `gss_service` | string | — | Host-based GSS target name (`dns@ns.example`) |
| `single_outgoing_xfr` | bool | `false` | At most one live outbound data AXFR/IXFR per zone. A second request gets SERVFAIL (`busy`). Restart `serve` to change. |
| `review_listen` | string | `""` | TCP listener for roll-candidate AXFR |
| `review_allow_transfer` | [string] | `[]` → loopback | CIDR ACL for candidate AXFR |
| `review_tls` | bool | `false` | Wrap review listener in TLS (needs `[daemon.tls]`) |
| `review_tls_names` | [string] | `[]` | mTLS SAN/CN allowlist for review listener |
| `hostname_target_dnssec` | string | `off` | Hostname DNS-target lookups: `off` or `require` (DNSSEC Secure only). See [Hostname DNS targets](../../guides/hostname-targets.md) |
| `ignore_bad_import_zonemd` | bool | `false` | Accept inbound XFR even when a present ZONEMD fails RFC 8976 verification. Default: reject the transfer. CLI `--ignore-bad-import-zonemd` |

Related CLI overrides: see [Inline daemon CLI](../inline-daemon-cli.md) (`serve`).

```toml
[daemon]
listen = "127.0.0.1:5353"
listen_udp = true
resign_interval_secs = 60
log_format = "json"
metrics_listen = "127.0.0.1:9100"
# memory_limit = "8G"
# control_listen = "127.0.0.1:9101"
# control_token_file = "control/break-glass.token"  # or omit: auto-mint under paths.data_root
```

Loopback `control_listen` with no token auto-mints
`{paths.data_root}/control/break-glass.token` (or `{config_dir}/control/break-glass.token`
when `data_root` is unset), mode `0600`. Explicit provisioning:
`dwg-dnssec-signer-inline control-keygen -a`. `ctl` discovers the same default
path (and `DWG_CONTROL_TOKEN_FILE`). Non-loopback binds need an explicit token
or `control_token_auto = true`.

<details>
<summary>`[daemon.proxy_auth]` / `[daemon.authz]` / `[daemon.control_store]`</summary>

**`[daemon.proxy_auth]`** — trust reverse-proxy identity headers (enable only
behind a header-rewriting proxy). Wiring:
[IdP recipe](../../examples/idp-proxy.md),
[reverse proxy](../../deploy/reverse-proxy.md).

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `false` | Master switch |
| `user_header` | `X-Auth-Request-Email` | User id header |
| `name_header` | `X-Auth-Request-Preferred-Username` | Display name |
| `groups_header` | `X-Auth-Request-Groups` | Groups header |

**`[daemon.authz]`** — IdP group → privilege (each a string list, default `[]`):

| Key | Description |
|-----|-------------|
| `read_groups` | Read privilege |
| `operator_groups` | Operator privilege |
| `admin_groups` | Admin privilege |

Empty `[daemon.authz]` lists grant **read and operator** to any proxied
identity. Fill the group lists before exposing the control plane through a
proxy.

Tenant catalog/zone groups live in top-level `[[authz.groups]]`, not in
`[daemon.authz]`. See [Multi-tenant control authz](../../guides/multi-tenant-authz.md).

**`[daemon.control_store]`**:

| Key | Description |
|-----|-------------|
| `data_dir` | Durable store for API keys. Empty → `{paths.data_root}` (`state.redb`) |

</details>

<details>
<summary>`[daemon.otlp]`</summary>

| Key | Default | Description |
|-----|---------|-------------|
| `endpoint` | env `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP logs URL |
| `protocol` | `http` | Transport |
| `service_name` | env `OTEL_SERVICE_NAME` | Service name (e.g. `dwg-dnssec-signer-inline`) |

```toml
[daemon.otlp]
endpoint = "http://collector:4318"
service_name = "dwg-dnssec-signer-inline"
```

</details>

<details>
<summary>`[daemon.tls]` / `[daemon.tls.acme]` / `[daemon.quic]`</summary>

**`[daemon.tls]`** — XFR-over-TLS (RFC 9103):

| Key | Default | Description |
|-----|---------|-------------|
| `listen` | `""` (off) | TLS listen address |
| `cert_file` / `key_file` | — | Separate PEM cert and key |
| `pem_file` | — | Combined PEM (mutually exclusive with cert/key pair) |
| `client_ca_file` | — | Required when `client_auth` ≠ `none` |
| `client_auth` | `none` | `none` \| `optional` \| `required` (aliases: `request`, `require`, `mandatory`) |

**`[daemon.tls.acme]`** — HTTP-01 ACME (needs separate `cert_file` + `key_file`, not `pem_file`):

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `false` | Master switch |
| `domain` | required when enabled | Certificate name |
| `email` | — | ACME contact |
| `directory` | Let's Encrypt production URL | ACME directory |
| `listen` | `0.0.0.0:80` | HTTP-01 listener |
| `storage_dir` | `{data_root}/tls/acme` or `./tls/acme` | Persistence |

**`[daemon.quic]`**:

| Key | Default | Description |
|-----|---------|-------------|
| `listen` | `""` (off) | DoQ / XoQ listen; requires `[daemon.tls]` material |

See also [XFR-over-TLS and mTLS](../../deploy/xfr-tls.md) and the
[ACME for XoT certs](../../examples/acme-tls.md) recipe.

</details>

## `[paths]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `data_root` | path | — | Base for per-zone `data_dir` (`{data_root}/<zone>`), state, redb |
| `keys_root` | path | — | Base for `key_dir` (`{keys_root}/<zone without trailing dot>`) |
| `zones_root` | path | — | Base for bootstrap (`{zones_root}/<zone>.zone`) |

```toml
[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"
```
