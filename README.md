# dwg-dnssec-signer

DNSSEC zone signer for large text master files. Signs from scratch under an
explicit peak-RSS limit (`--memory-limit`). Strips existing RRSIG / NSEC /
NSEC3 / NSEC3PARAM before resigning.

## Install

| Method | Command / artifact |
|--------|--------------------|
| crates.io | `cargo install dwg-dnssec-signer --locked` (Rust 1.89+, C toolchain + Make) |
| Binary | [GitHub Releases](https://github.com/davidgroves/dwg-dnssec-signer/releases): `linux-x86_64`, `linux-aarch64`, `macos-aarch64` |
| Container | `docker pull ghcr.io/davidgroves/dwg-dnssec-signer:latest` |

```bash
cargo install dwg-dnssec-signer --locked

# or binary
curl -fsSL -o signer.tgz \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/latest/download/dwg-dnssec-signer-linux-x86_64.tar.gz
tar -xzf signer.tgz

# or container (linux/amd64 + linux/arm64)
docker run --rm ghcr.io/davidgroves/dwg-dnssec-signer:latest --version
```

On Apple Silicon, prefer the macOS binary for host-native runs. The container
image is Linux only; use `linux/arm64` under Docker Desktop, Colima, or Podman
Machine if you want the image path.

```bash
dwg-dnssec-signer --setup-autocomplete
```

That installs bash or zsh completions for the current shell (`$SHELL`). Open a
new shell afterwards.

## Quick start

```bash
dwg-dnssec-signer keygen \
  --zone example.com. --algorithm ecdsap256sha256 --role csk --out-dir keys/

dwg-dnssec-signer sign \
  --zone example.com. --input example.com.zone --output example.com.signed \
  --key-dir keys/ --denial nsec3 --nsec3-opt-out \
  --memory-limit 8G --tmpdir /var/tmp/signer --stats

dwg-dnssec-signer verify \
  --zone example.com. --input example.com.signed --memory-limit 8G
```

## What it supports

- Algorithms: 8 (RSASHA256), 13/14 (ECDSA), 15 (Ed25519), 16 (Ed448), 18 (ML-DSA-44); `--algorithm` / `--digest` accept name or number
- NSEC and NSEC3 (opt-out, salt, iterations)
- Text masters: `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`
- BIND `K*.key` / `K*.private` keys
- Subcommands: `sign`, `verify`, `keygen`, `ds`
- Multi-algorithm signing, ZONEMD, CDS/CDNSKEY
- Progress: `--progress-lines`, `--tui`, or `--quiet`
- Experimental incremental daemon: `dwg-dnssec-signer-inline` (multi-zone,
  RFC 9432 catalogs, redb store, resign, wide JSON / Prometheus / OTLP)

## Sign (essentials)

`sign` needs one apex SOA, apex NS, and usable keys for the chosen algorithms.
Output is written beside the destination and renamed into place on success.
Destination must be a writable regular file or absent (not a symlink).

| Flag | Notes |
|------|--------|
| `--memory-limit` | Peak process RSS. Default `auto` ≈ half of RAM (cgroup-aware on Linux). Below 1 GiB warns once; untested |
| `--tmpdir` | Scratch for spill. Must be empty, or pass `--start-clean`. Removed at end unless `--skip-clean` |
| `--direct-io` | Linux only; aligned `O_DIRECT` for scratch. Fails on unsupported FS (e.g. tmpfs) |
| `--denial nsec\|nsec3` | Default `nsec3` |
| `--nsec3-opt-out` | Skip insecure delegations in the NSEC3 chain |
| `--nsec3-salt` / `--nsec3-iterations` | Hex salt; iterations default `0` |
| `--key-dir` / `--key` | BIND key directory and/or explicit key bases |
| `--serial keep\|increment\|unixtime` | SOA serial policy |
| `--dnskey keep\|drop-foreign` | Zone DNSKEYs already present |
| `--cds` / `--cdnskey` | Emit CDS / CDNSKEY for KSK/CSK |
| `--zonemd sha384\|sha512` | Implies `--order canonical` |
| `--order sectioned\|canonical` | Default `sectioned` |
| `--presorted` | Input already in canonical owner order; skip external sort |
| `--inception` / `--expiration` / `--now` | Absolute (`YYYYMMDDHHMMSS` / unixtime) or relative (`+30d`, `now+1w`; units `s`/`mi`/`h`/`d`/`w`/`mo`/`y`). Default inception=now, expiration=now+30d |
| `--verify-after` | Run publication checks on the staged output before replace |
| `--trust-anchor FILE` | Apex DNSKEY or parent DS (SHA-256/SHA-384); implies `--verify-after` on `sign` |

TTL flags (`--nsec-ttl`, `--dnskey-ttl`, …): `negative`, `soa`, `soa-minimum`,
`key` (DNSKEY/CDS only), or a number / `5m` / `1h` / `2d` / `1w`.
NSEC/NSEC3 TTL must equal `min(SOA TTL, SOA.MINIMUM)` unless
`--allow-nonstandard-denial-ttl`.

Require `inception <= now < expiration`. `--jitter` adds a deterministic
nonnegative offset to expiration (exclusive upper bound); total interval
including jitter must be under 2³¹ seconds.

```bash
dwg-dnssec-signer keygen --zone com. --algorithm mldsa44 --role ksk --out-dir keys/
dwg-dnssec-signer ds --key keys/Kcom.+018+12345 --digest sha256 --cds --cdnskey
```

## Verify

`verify` checks local consistency only (signatures, coverage, denial, ZONEMD).
No recursive trust. `--publication` requires every published algorithm on every
authoritative RRset. Input must be expanded text: one RR per line, absolute
owners, numeric TTLs.

## Inline signer (experimental)

Separate binary `dwg-dnssec-signer-inline` for **incremental** signing of
small deltas (UPDATE, upstream IXFR/AXFR, catalog membership). It does not
replace offline `sign` for TLD-scale from-scratch work under `--memory-limit`.
ZONEMD is not on the hot path.

```bash
# Multi-zone / catalogs (recommended)
dwg-dnssec-signer-inline serve --config examples/inline-multizone.toml

# Single-zone CLI
dwg-dnssec-signer-inline serve \
  --zone example.com. --input example.com.zone --key-dir keys/ \
  --data-dir /var/lib/inline-example --listen 127.0.0.1:5353 \
  --upstream 192.0.2.53:53 --refresh-secs 60 \
  --notify 192.0.2.54:53 --ddns-peer 192.0.2.55:53 \
  --tsig-key 'xfer.example.com.:hmac-sha256:BASE64SECRET'
```

### Zone store

Indexes live behind a `ZoneStore`: in-memory by default, or durable **redb**
under `--data-dir` / per-zone `data_dir` / `paths.data_root` (`zone.redb`
holds data, denial, RRSIGs, and the IXFR journal). With redb, RSS holds hot
pages rather than the whole zone. Empty stores bootstrap from a zonefile
and/or upstream AXFR; `--rebootstrap` / `rebootstrap` forces a reload.

### Multi-zone serve

One listen socket demuxes by QNAME across a map of loaded zones. Each zone
has a role: static `[[zones]]`, catalog apex, or catalog member. TCP serves
AXFR/IXFR, DNS UPDATE (prerequisites + CLASS ANY deletes), and NOTIFY; UDP
accepts NOTIFY unless `--no-udp` / `listen_udp = false`.

### Addressing (IPv4 / IPv6)

Listen, metrics, upstream, NOTIFY, and DDNS peers all take socket addresses
(or hostnames). Defaults are IPv4 loopback (`127.0.0.1:…`).

| Form | Example |
|------|---------|
| IPv4 | `192.0.2.53:53` |
| IPv6 | `[2001:db8::1]:53`, `[::1]:5353` |
| Hostname | `ns1.example.com:53` |

**Bind both IPv4 and IPv6 (dual-stack):** set a single wildcard IPv6 address.
The daemon binds **one** listen string (shared by TCP and UDP NOTIFY); it does
not open separate `0.0.0.0` and `::` sockets.

```toml
[daemon]
# Dual-stack on typical Linux (IPv4-mapped + native IPv6):
listen = "[::]:5353"
metrics_listen = "[::]:9100"
```

```bash
dwg-dnssec-signer-inline serve --config … \
  --listen '[::]:5353' --metrics-listen '[::]:9100'
```

That works when the kernel accepts IPv4 connections on an IPv6 wildcard socket
(Linux default: `net.ipv6.bindv6only = 0`). If `bindv6only` is `1` (or on some
BSDs), `[::]:…` is IPv6-only — use `0.0.0.0:…` **or** `[::]:…`, not both, unless
you run two processes. Loopback-only dual-stack is `[::1]:…` with the same caveat
(IPv4 clients then use `127.0.0.1` only if mapped/`bindv6only=0`).

Peers and upstream: prefer `[ipv6]:port`. Upstream XFR uses the first resolved
address; NOTIFY expands each peer to all resolved addresses and sends on an
IPv4 or IPv6 UDP socket as needed. OTLP may use `http://[::1]:4318`.

### Templates and catalogs (RFC 9432)

Named `[[templates]]` carry denial mode, signing timers, listen TSIG,
ingress upstream, and egress NOTIFY/DDNS peers. `[[catalogs]]` each pick a
default template; optional `groups` map catalog group TXT values to another
template. Member PTR RRs (`<unique>.zones.$CATZ`) add/remove member zones at
load and after catalog updates. Multiple catalogs may use different defaults.
See `examples/inline-multizone.toml`.

### Transfers, UPDATE, NOTIFY, DDNS

| Direction | Behaviour |
|-----------|-----------|
| Outbound AXFR/IXFR | Answers from the signed store + bounded journal |
| Inbound XFR | Unsigned pull from `ingress.upstream` on NOTIFY or `refresh_secs`; IXFR with AXFR fallback; re-sign locally |
| UPDATE | Apply RR deltas, maintain NSEC/NSEC3, journal the signed diff |
| Outbound NOTIFY | UDP to `egress.notify` after local UPDATE or successful refresh |
| Outbound DDNS | Push signed changes as UPDATE to `egress.ddns` peers |
| TSIG | `[[tsig.keys]]` / `--tsig-key`; required on listen when configured |

### Background RRSIG refresh

A per-zone sharded sweep walks the RRSIG index. RRsets whose remaining
lifetime is under `signing.refresh` are resigned, subject to per-tick
`budget` (examine) and `resign_limit` (resign). Interval defaults from
`[daemon].resign_interval_secs` (overridable per zone/template).

### Observability

Wide events (one JSON object per unit of work) go to **stdout** by default
(`log_format = "json"`; `text` is also supported). Level via
`[daemon].log_level`, `--log-level`, or `DWG_LOG_LEVEL` / `RUST_LOG`.

Representative `event` names: `dns.request`, `zone.refresh`, `zone.resign`,
`catalog.sync`, `daemon.start`, plus lifecycle helpers (`zone.loaded`,
`notify.out`, `ddns.out`, …). Common fields include `ts`, `level`, `outcome`,
`duration_ms`, `zone`, `peer`, `rcode` / `opcode` where applicable.

| Sink | Config | Notes |
|------|--------|--------|
| Stdout wide events | `log_format` | Always on once the daemon starts observe |
| Prometheus | `metrics_listen` / `--metrics-listen` | `GET /metrics`; empty string disables; default `127.0.0.1:9100` |
| OTLP/HTTP logs | `[daemon.otlp].endpoint` / `--otlp-endpoint` / `OTEL_EXPORTER_OTLP_ENDPOINT` | Best-effort POST to `…/v1/logs`; bounded queue |

Prometheus names are prefixed `inline_` (registry namespace). Useful series:
`dns_requests_total`, `dns_request_duration_seconds`, `xfr_in_total` /
`xfr_out_total`, `notify_in_total` / `notify_out_total`, `ddns_out_total`,
`resign_examined` / `resign_resigned`, `catalog_members`, `zones`,
`soa_serial`, `journal_depth`, `otlp_export_errors_total`, `otlp_dropped_total`.

### Config / CLI reference

| Flag / config | Notes |
|------|--------|
| `--config` | TOML: `[[zones]]` / `[[templates]]` / `[[catalogs]]`, TSIG, paths |
| `--listen` / `[daemon].listen` | TCP+UDP NOTIFY listen; use `[::]:port` for dual-stack (see Addressing) |
| `--data-dir` / `data_dir` / `paths.data_root` | Durable redb; omit = memory |
| `--rebootstrap` / `rebootstrap` | Force bootstrap even when store has data |
| `--upstream` / `[….ingress]` | Upstream `host:port` / `[ipv6]:port` for IXFR/AXFR |
| `--refresh-secs` / `ingress.refresh_secs` | SOA poll interval (`0` = NOTIFY only) |
| `--notify` / `[….egress].notify` | Outbound NOTIFY peers (`host:port` / `[ipv6]:port`) |
| `--ddns-peer` / `egress.ddns` | Outbound DDNS UPDATE peers (same address forms) |
| `--tsig-key` / `[[tsig.keys]]` | Listen (and default upstream/egress) TSIG |
| `--journal` / `signing.journal` | Bounded signed-diff journal depth |
| `signing.refresh` / `budget` / `resign_limit` | Resign window + per-tick budgets |
| `[daemon].resign_interval_secs` | Default seconds between resign ticks |
| `--log-level` / `[daemon].log_level` | `error\|warn\|info\|debug` |
| `--log-format` / `[daemon].log_format` | `json` (default) or `text` |
| `--metrics-listen` / `[daemon].metrics_listen` | Prometheus scrape; empty disables |
| `--otlp-endpoint` / `[daemon.otlp].endpoint` | Optional OTLP/HTTP logs collector |

## Limits (v1)

- No PKCS#8/PKCS#11, or BIND raw/compressed I/O
- Inline daemon: experimental; ZONEMD not on the hot path; use `--data-dir`
  for large zones; not an OpenTelemetry SDK integration
- RSA below 2048 bits rejected
- No 32-bit ARM
- Keep key directories private and separate from scratch/output; `keygen`
  creates owner-only private files on Unix and will not overwrite a key pair
