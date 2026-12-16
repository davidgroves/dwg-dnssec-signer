# Listeners and addressing

Applies to **`dwg-dnssec-signer-inline`** (experimental).

## Sockets

| Listener | Config | Default | Notes |
|----------|--------|---------|-------|
| DNS TCP (+ UDP NOTIFY) | `[daemon].listen` / `--listen` | `127.0.0.1:5353` | One listen string; shared by TCP and UDP NOTIFY |
| UDP NOTIFY | `[daemon].listen_udp` / `--no-udp` | `true` | |
| Prometheus | `[daemon].metrics_listen` | `127.0.0.1:9100` | Empty string disables; plain HTTP |
| Control API + Web UI | `[daemon].control_listen` | off | Requires Bearer token; plain HTTP |
| XoT (DoT) | `[daemon.tls].listen` | off | Typically `:853`, ALPN `dot` |
| DoQ / XoQ | `[daemon.quic].listen` | off | UDP 853; reuses `[daemon.tls]` certs |
| Roll-candidate AXFR | `[daemon].review_listen` | off | Periodic publish + propose flow |
| ACME HTTP-01 | `[daemon.tls.acme].listen` | `0.0.0.0:80` | Only when ACME enabled |

Metrics and control have **no built-in TLS**. Bind them to loopback or put a
proxy in front ([reverse proxy](reverse-proxy.md)).

## Address forms

| Form | Example |
|------|---------|
| IPv4 | `192.0.2.53:53` |
| IPv6 | `[2001:db8::1]:53`, `[::1]:5353` |
| Hostname | `ns1.example.com:53` |

**Dual-stack:** set a single IPv6 wildcard. The daemon does **not** open
separate `0.0.0.0` and `::` sockets.

```toml
[daemon]
listen = "[::]:5353"
metrics_listen = "[::]:9100"
```

That works when the kernel maps IPv4 onto the IPv6 wildcard (Linux default:
`net.ipv6.bindv6only = 0`). If `bindv6only` is `1`, `[::]:…` is IPv6-only —
use either `0.0.0.0:…` or `[::]:…`, not both, unless you run two processes.

Peers and upstream: prefer `[ipv6]:port`. Upstream XFR uses the first resolved
address; NOTIFY expands each peer to all resolved addresses. OTLP may use
`http://[::1]:4318`.

## Soft reload

Listen / control / metrics / OTLP / `memory_limit` changes are **not** applied
on soft reload — restart the process. See [Soft reload](../configure/soft-reload.md).
