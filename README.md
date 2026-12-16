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

Installs three binaries: offline `dwg-dnssec-signer` (supported), plus
**experimental** `dwg-dnssec-signer-inline` and `dwg-dnssec-parent-agent`.
Release tarballs and the GHCR image include all three (image default entrypoint
is the offline signer).

```bash
cargo install dwg-dnssec-signer --locked

# or binary
curl -fsSL -o signer.tgz \
  https://github.com/davidgroves/dwg-dnssec-signer/releases/latest/download/dwg-dnssec-signer-linux-x86_64.tar.gz
tar -xzf signer.tgz

# or container (linux/amd64 + linux/arm64)
docker run --rm ghcr.io/davidgroves/dwg-dnssec-signer:latest --version
docker run --rm --entrypoint dwg-dnssec-signer-inline \
  ghcr.io/davidgroves/dwg-dnssec-signer:latest --help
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

- Algorithms: 8 (RSASHA256), 13/14 (ECDSA), 15 (Ed25519), 16 (Ed448), 18 (ML-DSA-44), 19 (MTL-ML-DSA-44); `--algorithm` / `--digest` accept name or number
- NSEC and NSEC3 (opt-out, salt, iterations)
- Text masters: `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`
- BIND `K*.key` / `K*.private` keys; optional PKCS#8 PEM sidecar via `Engine: pkcs8` (`keygen --key-format pkcs8`)
- Subcommands: `sign`, `verify`, `keygen`, `ds`, `settime`, `rollover`, `genzone`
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
| `--key-dir` / `--key` | Key directory and/or explicit key bases (BIND pairs; PKCS#8 via `Engine: pkcs8`) |
| `--serial keep\|increment\|unixtime` | SOA serial policy |
| `--dnskey keep\|drop-foreign` | Zone DNSKEYs already present |
| `--cds` / `--cdnskey` | Emit CDS / CDNSKEY for KSK/CSK |
| `--zonemd sha384\|sha512` | Implies `--order canonical` |
| `--zonemd-scheme simple\|merkle3` | Collation (`simple` = RFC 8976; `merkle3` = experimental draft-aklpdw, private-use scheme 240) |
| `--apex-txt SPEC` | Signer-owned apex TXT (`match=REGEX;template=TEXT`; optional `;ttl=N`; `{serial}` = input SOA; repeatable) |
| `--backend-version` | Publish `_backend-version` TXT with the input SOA serial (draft-ubbink carrier) |
| `--order sectioned\|canonical` | Default `sectioned` |
| `--presorted` | Input already in canonical owner order; skip external sort |
| `--inception` / `--expiration` / `--now` | Absolute (`YYYYMMDDHHMMSS` / unixtime) or relative (`+30d`, `now+1w`; units `s`/`mi`/`h`/`d`/`w`/`mo`/`y`). Default inception=now, expiration=now+30d |
| `--verify-after` | Run publication checks on the staged output before replace |
| `--trust-anchor FILE` | Apex DNSKEY or parent DS (SHA-256/SHA-384); implies `--verify-after` on `sign` |
| `--review-unsigned PROG` | External gate before signing (exit 0 = approve); env `DWG_ZONE`, `DWG_STAGE=unsigned`, `DWG_ZONEFILE` |
| `--review-signed PROG` | External gate after stage / verify, before publish; also sets `DWG_SERIAL` when known |
| `--review-timeout SECS` | Timeout for review programs (default `60`) |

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

## Algorithm rollover

Use **`method=algorithm`** to change the zone’s DNSSEC algorithm (not a
same-algorithm ZSK/KSK/CSK roll with a different `--algorithm`). The liberal
RFC 6781 path publishes and dual-signs the new algorithm immediately, then
drives parent DS add/remove like a KSK/CSK roll:

`double_sign → cds_publish → wait_parent_ds → wait_rrsig_drain → cds_remove_old → wait_parent_ds_remove → retire_old → remove_old → done`

### Offline

```bash
# Start (mints a new-alg CSK by default; split KSK+ZSK zones mint a pair unless
# --algorithm-csk). Pass --successor / --bits 2048 for pre-made or RSA keys.
dwg-dnssec-signer rollover start \
  --zone example.com. --key-dir keys/ \
  --method algorithm --algorithm 13

# Re-sign so both algorithms appear in DNSKEY + RRSIGs.
dwg-dnssec-signer sign … --key-dir keys/ --cds

# After ipublish (propagation + max(DNSKEY, data) TTL + safety):
dwg-dnssec-signer rollover advance --key-dir keys/ --resign-percent 100
# → cds_publish → wait_parent_ds

dwg-dnssec-signer rollover ds --key-dir keys/
# Submit new DS at the parent, then:
dwg-dnssec-signer rollover ack --key-dir keys/ --kind parent_ds_seen

# After ids, advance through wait_rrsig_drain (data-TTL drain) → cds_remove_old
# → wait_parent_ds_remove; remove old DS; ack parent_ds_remove_seen; advance to
# retire_old; re-sign; advance through remove_old → done.
```

With an active roll, `sign --cds` follows the roll phase (no CDS during
`double_sign`; old+new at `cds_publish`; new only from `cds_remove_old`).
Timing flag `--timing-ttl-data` sets the longest authoritative data RR TTL used
for algorithm-roll publish/drain waits (defaults to the DNSKEY TTL).

### Inline

```bash
dwg-dnssec-signer-inline ctl rollover-start example.com. \
  --method algorithm --algorithm 13
# RSA target: add --bits 2048. Pre-made key: --successor /path/to/K….
# Force a CSK on a split-key zone: --algorithm-csk.

# Or raw REST:
curl -sS -X POST -H "Authorization: Bearer $DWG_CONTROL_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"method":"algorithm","algorithm":"13"}' \
  "$CONTROL/v1/zones/example.com./rollover"
```

After start, the daemon resigns, emits phase-aware CDS, and can auto-advance
timer/resign gates (`[zones.rollover]`). Parent DS still needs a human ack or
`dwg-dnssec-parent-agent`. Watch with `ctl rollover-watch` / the Web UI Key roll
view (algorithm + optional bits/successor on start).

## Verify

`verify` checks local consistency only (signatures, coverage, denial, ZONEMD).
No recursive trust. `--publication` requires every published algorithm on every
authoritative RRset. Input must be expanded text: one RR per line, absolute
owners, numeric TTLs.

## Inline signer (experimental)

Separate binary `dwg-dnssec-signer-inline` for **incremental** signing of
small deltas (UPDATE, upstream IXFR/AXFR, catalog membership). It does not
replace offline `sign` for TLD-scale from-scratch work under `--memory-limit`.
ZONEMD is available only with periodic publish (`signing.zonemd`); it is not
updated on the stream mutation path.

Optional `[[zones.apex_txt]]` / `[[templates.apex_txt]]` injects
**signer-owned** apex TXT RRs (separate RRset members), e.g.
`#Unsigned_Serial: {serial}`. They are rewritten on unsigned ingest
(AXFR/IXFR/bootstrap) using the persisted upstream SOA serial, signed like
other apex data, and left alone during resign-only activity. UPDATE cannot
remove them. Soft reload that changes these rules re-applies (and bumps the
local SOA) immediately using that same unsigned serial — not a resign-advanced
working serial. Catalog members pick up template `apex_txt` changes on soft
reload too.

**ZONEVERSION (RFC 9660):** when a query carries an empty EDNS ZONEVERSION
option, authoritative SOA/AXFR/IXFR replies include TYPE 0 (SOA-SERIAL) with
the **serving** SOA serial (`provide_zoneversion`, default on). Opt-in
`provide_backend_version` also emits Private Use TYPE 246 (BACKEND-SERIAL from
[draft-ubbink](https://datatracker.ietf.org/doc/html/draft-ubbink-dnsop-backend-serial-zoneversion-00))
from `unsigned_soa_serial`, and by default publishes
`_backend-version.<apex> TXT "<serial>"` (`backend_version_rr`). Offline
`--backend-version` writes the same RR from the input SOA. **Nothing released
consumes BACKEND-SERIAL yet** (BIND/Knot only do SOA-SERIAL); keep `apex_txt`
for a portable unsigned-serial signal through ordinary secondaries.

Under `publish_mode = "periodic"`, dig/AXFR see the **published** view: an
ingest or soft-reload rewrite lands in the working store first and becomes
query-visible only after the publish timer or `ctl publish`. Watch
`zone.apex_txt` wide events and Prometheus `inline_unsigned_soa_serial` /
`inline_apex_txt_rewrites_total`.

**Interactive lab:** see [`demo/README.md`](demo/README.md) (docker-compose:
BIND primary → inline signer → BIND distribution + validating resolver + tools).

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
holds data, denial, RRSIGs, published generation tables, and the IXFR
journal). With redb, RSS holds hot pages rather than the whole zone; NSEC
predecessor, SortKey descendant prefixes, and per-owner RRSIG lookups use
table **range** ops (O(log n + k)) on the incremental path — not whole-table
scans.

Optional `[daemon].memory_limit` / `--memory-limit` (`auto` / `8G` / …) caps
peak process RSS (same metric as offline `sign`). When set, every zone must
use redb; MemoryStore is refused. AXFR streams from disk (may be slower);
IXFR still uses the bounded in-RAM journal. Under the cap, periodic publish
uses durable published tables instead of an in-RAM zone clone.

Empty stores bootstrap from a zonefile and/or upstream AXFR;
`--rebootstrap` / `rebootstrap` forces a reload.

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

Each `[[catalogs]]` may set its own `[catalogs.xfr_properties]` (TOML nests
that table on the preceding catalog only). With `enabled = true`, that catalog
consumes
[draft-axu-dnsop-catalog-zone-xfr-properties-02](https://www.ietf.org/archive/id/draft-axu-dnsop-catalog-zone-xfr-properties-02.txt)
RRs (`primaries`, `notify`, `allow-transfer`, `allow-query`, apex `groups`);
other catalogs stay template-only unless they enable it too. Member overrides
group overrides apex overrides the template. Without an `allow-transfer`
property, member AXFR/IXFR is denied. Set `allow_override = false` to ignore
catalog overlays (logged). TLSA under a labeled `primaries` name selects
XFR-over-TLS (XoT) on TCP port 853 and DNS-over-QUIC / XoQ (RFC 9250) on UDP
port 853 when `[daemon.quic]` is enabled (shares `[daemon.tls]` certificate
material). Catalog TLSA still maps to XoT. On `allow-transfer`,
plain TXT values are TSIG key names; `tls:`-prefixed TXT values are mTLS
client identities (DNS SAN / CN).

### Transfers, UPDATE, NOTIFY, DDNS

| Direction | Behaviour |
|-----------|-----------|
| Outbound AXFR/IXFR | Answers from the **published** signed view + bounded journal (plaintext TCP, or XoT when configured) |
| Inbound XFR | Unsigned pull from `ingress.upstream` on NOTIFY or `refresh_secs`; IXFR with AXFR fallback; re-sign locally |
| UPDATE | Apply RR deltas, maintain NSEC/NSEC3; stream mode journals immediately |
| Outbound NOTIFY | To `egress.notify` after a published change; transport `udp` (default) / `tcp` / `udp_then_tcp`, optional `notify_wait_ack`, optional TLS (`notify_tls`) on the TCP leg |
| Outbound DDNS | Push signed changes as UPDATE to `egress.ddns` peers |
| TSIG | `[[tsig.keys]]` / `--tsig-key`; per-zone `listen.tsig_required` and/or `transfer_auth` |
| XoT (RFC 9103) | Optional `[daemon.tls]` listen (typically `:853`, ALPN `dot`); PEM via `cert_file`+`key_file` or combined `pem_file`. Optional client CA for mTLS. Optional `[daemon.tls.acme]` HTTP-01. Upstream: `ingress.upstream_tls` (+ SNI / CA / client cert). |
| Transfer auth | Per-zone `listen.transfer_auth`: `open` \| `tsig` \| `mtls` \| `either` \| `both` (default `open`). mTLS identity = client cert DNS SAN (else CN). |

#### XFR-over-TLS

```toml
[daemon.tls]
listen = "0.0.0.0:853"
cert_file = "/etc/ssl/xfr/fullchain.pem"
key_file = "/etc/ssl/xfr/privkey.pem"
# Or: pem_file = "/etc/ssl/xfr/combined.pem"
# Optional mTLS (handshake): request/require a client cert signed by this CA.
# client_ca_file = "/etc/ssl/xfr/clients-ca.pem"
# client_auth = "optional"   # or "required"; omit / "none" = no client auth

# Optional — omit for operator-managed certs (certbot, enterprise CA, …).
# [daemon.tls.acme]
# enabled = true
# domain = "xfr.example.net"
# email = "ops@example.net"
# listen = "0.0.0.0:80"   # HTTP-01 only; needs public A/AAAA + bind on :80
```

Per-zone transfer ACL (TSIG and/or mTLS):

```toml
[zones.listen]
transfer_auth = "both"                 # open|tsig|mtls|either|both
transfer_tls_names = ["ns2.example.net."]
tsig = ["xfer.key."]
# tsig_required = false               # do not force TSIG on mTLS paths; use transfer_auth

[zones.acl]
allow_transfer = ["192.0.2.0/24"]      # optional IP CIDRs for static zones
```

Catalog `allow-transfer` TXT values prefixed `tls:` (case-insensitive) are TLS client identities; plain TXT remains TSIG key names.

Upstream pull over TLS:

```toml
[zones.ingress]
upstream = "primary.example.net:853"
upstream_tls = true
# upstream_tls_server_name = "primary.example.net"  # required if upstream is an IP
# upstream_tls_ca = "certs/primary-ca.pem"
# upstream_tls_cert = "certs/client.pem"            # outbound mTLS
# upstream_tls_key = "certs/client-key.pem"
```

### Publish mode

Default `signing.publish_mode = "stream"`: each UPDATE, resign tick, or
successful upstream refresh advances the secondary-visible SOA, journal,
and NOTIFY/DDNS immediately.

Optional `publish_mode = "periodic"` with `publish_interval` (e.g. `"60s"`):
mutations apply to a working store, but SOA / AXFR / IXFR and egress wait
until the interval elapses, then one coalesced publish (one serial step,
one journal entry when continuity allows, one NOTIFY/DDNS). Upstream AXFR
replace still clears IXFR history at publish time. Without a memory cap,
periodic mode keeps an in-RAM published snapshot (warns with redb). With
`memory_limit`, published content is copied into durable redb tables.

Optional `signing.zonemd = "sha384"` / `"sha512"`. Default collation is
RFC 8976 SIMPLE (`signing.zonemd_scheme = "simple"`), which requires
periodic publish (stream + SIMPLE is a fatal config error). Experimental
`zonemd_scheme = "merkle3"` (draft-aklpdw-dnsop-zonemd-incremental, private-use
scheme 240) supports incremental updates and may be used with stream or
periodic publish; leaf digests are persisted in redb when `--data-dir` is set.
Offline ZONEMD (SIMPLE or MERKLE3) emits a wire spill only during sign—no
presentation scratch—then hashes that spill and renders the final zone in one
wire→presentation pass. MERKLE3 cold builds hash RRsets in parallel (rayon)
then fold L1 buckets concurrently under an RSS budget; the first inline publish
after bootstrap/AXFR uses the same parallel rebuild before switching to
incremental refreshes. At each publish (or stream mutation for MERKLE3) the daemon updates
the digest under that zone’s mutex, then publishes apex ZONEMD + RRSIG. The
interval is a **minimum between publish starts for that zone** — while ZONEMD
runs, that zone’s schedule stretches, but other zones keep serving. Prometheus
`zonemd_seconds` / `zonemd_last_milliseconds` and `zone.publish` field
`zonemd_ms` show the cost. On `.com`-scale zones SIMPLE expect on the order of
minutes per publish; MERKLE3 keeps churn updates cheap after the cold build.

Optional `[review]` / `[zones.review]` runs a blocking external program after
SOA/ZONEMD prep and before the published cutover (`mode = "script"`,
`argv = […]`, `on_reject = "discard"`). Exit 0 approves; non-zero discards
the publish and restores the working store (previous published view stays
live). **Incompatible with streaming publish** (same family as ZONEMD).
Review temporarily clones the working zone in RAM for rollback and holds the
zone lock for the script timeout. Env: `DWG_ZONE`, `DWG_SERIAL`,
`DWG_STAGE=signed`, `DWG_ZONEFILE`. See `examples/review/`.

### Background RRSIG refresh

A per-zone sharded sweep walks the RRSIG index. RRsets whose remaining
lifetime is under `signing.refresh` are resigned, subject to per-tick
`budget` (examine) and `resign_limit` (resign). Interval defaults from
`[daemon].resign_interval_secs` (overridable per zone/template). Under
periodic publish, resign changes stay unpublished until the publish timer.

### Observability

Wide events (one JSON object per unit of work) go to **stdout** by default
(`log_format = "json"`; `text` is also supported). Level via
`[daemon].log_level`, `--log-level`, or `DWG_LOG_LEVEL` / `RUST_LOG`.

Representative `event` names: `dns.request`, `zone.refresh`, `zone.resign`,
`zone.publish`, `catalog.sync`, `daemon.start`, plus lifecycle helpers
(`zone.loaded`, `notify.out`, `ddns.out`, …). Common fields include `ts`,
`level`, `outcome`, `duration_ms`, `zone`, `peer`, `rcode` / `opcode` where
applicable.

| Sink | Config | Notes |
|------|--------|--------|
| Stdout wide events | `log_format` | Always on once the daemon starts observe |
| Prometheus | `metrics_listen` / `--metrics-listen` | `GET /metrics`; empty string disables; default `127.0.0.1:9100` |
| Control REST API | `control_listen` / `--control-listen` | axum; empty disables; Bearer token required when enabled |
| OTLP/HTTP logs | `[daemon.otlp].endpoint` / `--otlp-endpoint` / `OTEL_EXPORTER_OTLP_ENDPOINT` | Best-effort POST to `…/v1/logs`; bounded queue |

### Control API (`ctl`) and Web UI

Optional management plane (rndc-style) plus an embedded Alpine.js ops UI on the
same listen address. Enable with `[daemon].control_listen = "127.0.0.1:9101"`
plus `control_token` / `control_token_file` / `DWG_CONTROL_TOKEN`.

**Auth (combined, first match wins):**

1. Trusted reverse-proxy headers when `[daemon.proxy_auth].enabled` (`X-Auth-Request-Email` / groups → `[daemon.authz]` privileges).
2. Per-user API key (`X-API-Key` or `Authorization: Bearer dwg_…`) stored hashed in `{paths.data_root}/state.redb` (or `[daemon.control_store].data_dir`). Legacy `{data_root}/control/control.redb` is migrated on open.
3. Shared break-glass Bearer (`control_token`).

Enable proxy auth **only** when control is not reachable except via a proxy that overwrites identity headers. Mint keys from the Web UI (or `POST /v1/api-keys`) while proxy-/break-glass-authenticated; minted keys cannot mint further keys.

**Config layers:** GitOps TOML (declared) + catalog DNS (derived) + `state.redb` live state (strategy overrides, roll state/history/schedule, publish block/freeze, API keys). Key material stays in each zone’s `key_dir`. Zone RR/denial/RRSIG/journal stay in per-zone `zone.redb` and are omitted from backups by default.

```bash
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" status
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" zones
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" refresh example.com. --force
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" notify example.com.
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" log-level debug
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" event example.com. key-rollover
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" reload
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" backup -o signer.dump
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" restore signer.dump
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" shutdown --wait
```

`GET /health` and `GET /ui/config` are open. Web UI is `/` (embed `ui/dist`; override with `--ui-dir` / `DWG_UI_DIR`). Demo lab: plain `docker compose up -d` then open `http://127.0.0.1:19180/` (user `demo` / `demo`); Grafana remains at `:13000`.

Extra routes: `POST …/resign/pause|resume`, `GET /v1/metrics/snapshot`, `POST /v1/shutdown`, API key CRUD under `/v1/api-keys`, `GET /v1/backup` / `POST /v1/restore` (admin), `GET /v1/config/effective`, `GET|PUT …/live-config`.

#### Clean shutdown vs crash recovery

**Clean shutdown** (preferred): `SIGTERM` / `SIGINT`, or `POST /v1/shutdown` /
`ctl shutdown`. Sequence:

1. Stop accepting new TCP/UDP DNS connections (and wake refresh threads).
2. Drain in-flight TCP handlers (budget ≈ `max(2 × tcp_idle, 60s)`).
3. Force-publish every dirty **periodic** zone (best-effort NOTIFY after unlock).
4. Persist the secondary-visible IXFR journal to redb.
5. Emit `daemon.shutdown_complete` and exit the serve loop.

`ctl shutdown --wait` blocks until step 5 (or `--timeout-secs`). Without
`--wait`, the API returns immediately after step 1 while drain continues.

**Unclean shutdown** (kill -9, OOM, power loss):

| Store / mode | What survives | What is lost | Recovery on restart |
|--------------|---------------|--------------|---------------------|
| **redb** working tables | Last **committed** write txn (UPDATE/resign/ingress) | In-flight staging (aborted by redb) | Reopen `zone.redb`; committed owners/denial/RRSIGs intact |
| **redb** published (`pdata`/…) | Last successful periodic publish | Unpublished dirty window | Working SOA may be ahead of published; loader marks zone dirty (`zone.publish_recover`) so publish resumes promptly |
| **IXFR journal** (redb) | Last `save_journal` (stream: each mutation; periodic: each publish / clean shutdown) | Unsaved journal window | Distributions may need AXFR if journal gap |
| **MemoryStore** | Nothing | Entire zone | Must re-bootstrap from zonefile/upstream |
| **state.redb** live state / API keys | Committed rows (gates, roll, strategy, keys) | Uncommitted mint | Reopen; migrate legacy `control.redb` once |
| In-RAM `pending` / cursors | — | Dirty flags, resign cursors | See durable publish recover above; cursors restart from beginning |

Do **not** rely on MemoryStore for anything you cannot rebuild. Prefer redb
(`data_dir` / `paths.data_root`) for production inline. Clean shutdown
minimizes “working ahead of published” windows and journal gaps.
Manual event `key-rollover` reloads keys and returns roll/key status.
Dedicated routes: `POST …/keys/reload`, `POST …/keys` (mint disk/HSM key),
`GET|POST …/rollover`, `POST …/rollover/advance` (optional header
`X-DWG-JFDI: <reason>`), `POST …/rollover/propose`,
`GET|POST|DELETE …/rollover/candidate` (propose / commit / discard),
`POST …/rollover/ack`, `POST …/rollover/abort`,
`POST …/rollover/reconcile`, `GET …/rollover/ds`,
`GET|PUT|DELETE …/rollover/strategy` (also via `ctl keys-reload` /
`keys-mint` / `rollover-*`). Web UI Key roll view drives the same surfaces
(start/advance/ack/abort, strategy override, mint, reviews) and follows
progress live.

**Roll candidate (propose → AXFR → commit):** under `publish_mode = periodic`,
`POST …/rollover/propose` (or `ctl rollover-propose`) builds a **point-in-time
snapshot** of the zone that *would* result from the next roll step — without
writing key timings yet. Enable `[daemon].review_listen` and AXFR that
snapshot for external audit (`dig @… AXFR`), then `rollover-commit` to write
timings and promote the exact reviewed bytes (or `rollover-discard`).
Set `review_tls = true` to wrap the review listener with `[daemon.tls]`
(same cert / client CA as XoT); optional `review_tls_names` restricts which
client identities may pull the candidate.

The candidate is intentionally a frozen snapshot. Background resign, UPDATE,
upstream XFR, and any other working-zone mutation **invalidate** it
immediately (and commit refuses a stale fingerprint). Re-propose after the
zone settles if you need a fresh preview. Direct `rollover-advance` and
strategy auto-advance are blocked while a candidate is parked. Under
`memory_limit` the candidate lives in `{data_dir}/candidate/*.redb` (streaming
build); orphans are deleted on restart.

**SSE streams** (read privilege; poll-and-diff ≈250 ms, override with
`?interval_ms=` clamped 100–5000):

- `GET /v1/zones/{apex}/stream` — `event: zone` with the same JSON as
  `GET /v1/zones/{apex}` whenever key states, serials, or gate flags change
  (Zones detail UI)
- `GET /v1/zones/{apex}/rollover/stream` — `event: rollover` with the same JSON
  body as `GET …/rollover` whenever phase / resign % / parent gates change
- `GET /v1/rollover/stream` — `event: rollover_index` listing non-terminal
  active rolls (for the Key roll index)

```bash
curl -N -H "Authorization: Bearer $DWG_CONTROL_TOKEN" \
  "$CONTROL/v1/zones/child.fastroll.example./stream"
curl -N -H "Authorization: Bearer $DWG_CONTROL_TOKEN" \
  "$CONTROL/v1/zones/child.fastroll.example./rollover/stream"
dwg-dnssec-signer-inline ctl --token "$DWG_CONTROL_TOKEN" \
  rollover-watch --zone child.fastroll.example.
# omit --zone to watch the active-rolls index
```

The Zones detail and Key roll UIs open these streams automatically (Live pill
while connected).

**Rollover strategies** (`[zones.rollover]` / presets `manual` |
`supervised` | `automatic` | `lab_fast`): control auto-advance, per-gate
manual vs auto, scheduled ZSK/KSK starts, and default timing.
`history_max` (default **10**) caps finished rolls kept in zone history
(newest first; oldest dropped) so continuous lab rolls cannot grow forever.
TOML is the **configured** baseline; `PUT …/rollover/strategy` writes a durable
operator **override** in `state.redb` (survives reload; offline CLI still
uses `{key_dir}/.dwg-strategy.json`; `DELETE` clears it). Soft reload
refreshes configured but keeps overrides.

KSK/CSK rolls that need a parent DS change emit
`rollover.parent_ds_needed` / `rollover.parent_ds_remove_needed` hooks
(`[hooks]` in TOML). Status JSON includes a **`waiting_on_parent`** block
with the exact ack command. HTTP 200 from a hook is **not** an ack — use
`ctl rollover-ack --zone … --kind parent_ds_seen` (or the companion
`dwg-dnssec-parent-agent`, which UPDATEs the parent, confirms via DS query,
then acks). Break-glass: `ctl rollover-advance … --jfdi '<reason>'` forces
the **single next** phase ignoring gates and is persisted loudly on the
roll (`jfdi_used` / wide event `rollover.jfdi`).

`[zones.parent_ds]` can gate those acks with **content evidence**: with
`require_parent_evidence = true`, every address in `servers` (or every
discovered parent NS via `bootstrap` when `servers` is empty) must return
the expected DS RRset. Once content matches, ack stays blocked until
`timing.ttl_ds` has elapsed since first match (DS TTL soak). Status/UI
polls are throttled (~5s); `GET …/rollover?refresh_ds=true` (UI **Refresh DS
check**) forces a probe. Optional `require_aa = true` rejects non-AA
answers (default off so insecure paths work). Optional
`validation = "not_bogus"` plus `resolvers = [...]` asks a validating
recursive with DO — Secure or Insecure pass; SERVFAIL fails. This is not
a full internet vantage check (anycast can still hide a bad site).

`[zones.dnskey_evidence]` gates **DNSKEY-publish** phases (`prepublish`,
`double_sign`, `activate_new`): advance waits for both the usual
`ipublish` timer **and** live DNSKEY observations that include every
successor key tag. Default `require_dnskey_evidence = true`. Set
`servers = ["host:port", …]` to probe explicit auth addresses (preferred
for anycast / lab secondaries); when `servers` is empty, NS/glue is
discovered via `bootstrap`. Optional `tsig` / `require_aa` as for
parent DS. Status attaches `roll.dnskey_evidence`;
`GET …/rollover?refresh_dnskey=true` (UI **Refresh DNSKEY check**) forces a
probe. Observing one address does **not** prove every anycast edge has
the new keyset — list representative vantages in `servers`.

**Review hold:** `[review] mode = "hold"` (periodic publish) parks a signed
candidate for `GET /v1/reviews` + approve/reject in the UI/`ctl` instead of
running an external script (`mode = "script"` still supported).

#### Soft config reload

With `--config`, `POST /v1/reload`, `ctl reload`, and Unix **SIGHUP** re-read
the TOML and soft-apply changes. Parse/load failure leaves the running state
unchanged. Soft reload never rebinds listen/control/metrics sockets.

| Class | Examples | Soft reload | How to apply |
|-------|----------|-------------|--------------|
| Soft | add/remove static zones, templates, TSIG keys, refresh/notify/DDNS peers, `allow_update`/`allow_notify`, resign timers, log level | Applied live | — |
| Daemon restart | `listen`, `control_listen`, `metrics_listen`, `memory_limit`, `max_connections`, `tcp_idle_secs`, `log_format`, OTLP | Skipped (WARN) | Restart the `serve` process |
| Zone-disruptive | `data_dir`, denial/NSEC3 params, `key_dir`, `publish_mode`, `rebootstrap` on non-empty store | Skipped (WARN) | Restart; for denial/store rebuild set `rebootstrap = true` (or clear `data_dir`) first |

Skipped settings are listed in the reload JSON (`skipped[].class` /
`setting` / `action`) and logged as WARNING `daemon.reload_skipped` events.
CLI-only `serve` (no `--config`) returns **409** for reload.

Interactive OpenAPI docs (utoipa + Swagger UI / ReDoc), no auth required:

| URL | Purpose |
|-----|---------|
| `http://127.0.0.1:9101/docs` | Swagger UI (try-it-out; use **Authorize** for Bearer) |
| `http://127.0.0.1:9101/redoc` | ReDoc |
| `http://127.0.0.1:9101/openapi.json` | OpenAPI 3 document |

Prometheus names are prefixed `inline_` (registry namespace). Useful series:
`dns_requests_total`, `dns_request_duration_seconds`, `xfr_in_total` /
`xfr_out_total`, `notify_in_total` / `notify_out_total`, `ddns_out_total`,
`resign_examined` / `resign_resigned`, `catalog_members`, `zones`,
`soa_serial` (published), `working_soa_serial`, `publish_dirty`,
`publish_total`, `publish_guard_warnings_total`, `rss_bytes`,
`rss_limit_bytes`, `journal_depth`, `otlp_export_errors_total`,
`otlp_dropped_total`.

### Config / CLI reference

| Flag / config | Notes |
|------|--------|
| `--config` | TOML: `[[zones]]` / `[[templates]]` / `[[catalogs]]`, TSIG, paths |
| `--listen` / `[daemon].listen` | TCP+UDP NOTIFY listen; use `[::]:port` for dual-stack (see Addressing) |
| `--data-dir` / `data_dir` / `paths.data_root` | Durable redb; omit = memory |
| `--memory-limit` / `[daemon].memory_limit` | Peak RSS cap; requires redb for all zones |
| `[daemon].max_connections` | Max concurrent TCP DNS connections (default `256`; `0` = unlimited) |
| `[daemon].tcp_idle_secs` | TCP read/write idle timeout (default `60`) |
| `[zones.acl]` / `[templates.acl].allow_update` | Peer IP/CIDR list, `any`, or `none` (default: loopback) |
| `[….acl].allow_notify` | Peer IP/CIDR list, `any`, or `none` (default: `any`) |
| `--rebootstrap` / `rebootstrap` | Force bootstrap even when store has data |
| `--upstream` / `[….ingress]` | Upstream `host:port` / `[ipv6]:port` for IXFR/AXFR |
| `--refresh-secs` / `ingress.refresh_secs` | SOA poll interval (`0` = NOTIFY only) |
| `--notify` / `[….egress].notify` | Outbound NOTIFY peers (`host:port` / `[ipv6]:port`) |
| `[….egress].notify_transport` | `udp` (default) \| `tcp` \| `udp_then_tcp` |
| `[….egress].notify_wait_ack` | Wait for NOTIFY response (default false) |
| `[….egress].notify_tls` | TLS on TCP leg (ALPN `dot`); needs tcp / udp_then_tcp; optional SNI/CA/client cert |
| `--ddns-peer` / `egress.ddns` | Outbound DDNS UPDATE peers (same address forms) |
| `--tsig-key` / `[[tsig.keys]]` | Listen (and default upstream/egress) TSIG |
| `--journal` / `signing.journal` | Bounded signed-diff journal depth |
| `signing.publish_mode` | `stream` (default) or `periodic` |
| `signing.publish_interval` | Required when periodic (`60s`, `5m`, …) |
| `signing.zonemd` | `sha384` / `sha512`; SIMPLE requires periodic publish |
| `signing.zonemd_scheme` | `simple` (default) or `merkle3` (allows stream publish) |
| `signing.zonemd_ttl` | Optional; default matches SOA TTL |
| `[review]` / `[zones.review]` | Signed-publish gate (`mode=script\|hold`); requires periodic publish |
| `[daemon].review_listen` | TCP listen for roll-candidate AXFR; empty disables |
| `[daemon].review_allow_transfer` | Peer CIDRs for candidate AXFR (default loopback) |
| `[daemon].review_tls` | Wrap review listener with `[daemon.tls]` (requires TLS material) |
| `[daemon].review_tls_names` | Optional mTLS SAN/CN allowlist for candidate AXFR |
| `[zones.rollover]` | Strategy preset / schedule / timing / gates / `history_max` (default 10) |
| `signing.refresh` / `budget` / `resign_limit` | Resign window + per-tick budgets |
| `[daemon].resign_interval_secs` | Default seconds between resign ticks |
| `--log-level` / `[daemon].log_level` | `error\|warn\|info\|debug` |
| `--log-format` / `[daemon].log_format` | `json` (default) or `text` |
| `--metrics-listen` / `[daemon].metrics_listen` | Prometheus scrape; empty disables |
| `--control-listen` / `[daemon].control_listen` | Control REST API; empty disables |
| `--control-token` / `control_token` / `DWG_CONTROL_TOKEN` | Bearer token (required when control listen is set) |
| `--control-token-file` / `control_token_file` | Read Bearer token from file |
| `ctl` subcommand | Client for the control API (`--url`, `--token`) |
| `--otlp-endpoint` / `[daemon.otlp].endpoint` | Optional OTLP/HTTP logs collector |

## HSM keys (optional)

Build with `--features hsm` (or `hsm-pkcs11` / `hsm-kmip`). Private BIND files may
set `Engine: pkcs11` or `Engine: kmip` instead of software key material; the public
`.key` (and timing fields) stay on disk.

```text
Engine: pkcs11
Server: softhsm          # matches [[hsm.pkcs11]] id= / --hsm-config
Label: hsm.example-csk
```

```text
Engine: kmip
Server: cosmian
PrivateId: <kmip-unique-id>
```

Inline TOML uses `[hsm]` / `[[hsm.pkcs11]]` / `[[hsm.kmip]]` (optional
`destroy_on_remove`, default true). Offline signing accepts `--hsm-config path.toml`.

**Keygen / rollover:** `keygen --engine pkcs11|kmip --hsm-server <id> --hsm-config …`
mints inside the token and writes Engine `.key`/`.private` pairs. Starting a
rollover without `--successor` on an HSM-backed active key calls CreateKeyPair on
the same `Server=`; pre-provisioned successors and file↔HSM switches use
`--successor` only. Lab zones: `pkcs11.example` (SoftHSM PKCS#11) and `kmip.example` (Cosmian KMIP);
see `demo/config/hsm/README.md`, `demo/scripts/11-hsm-pkcs11.sh`,
`demo/scripts/12-hsm-kmip.sh`.

**PKCS#8 file keys:** `keygen --key-format pkcs8` keeps the BIND `.key` DNSKEY
and writes a `.private` with `Engine: pkcs8` / `Path: ….pem` plus an unencrypted
PKCS#8 PEM sidecar (mode 0600). Discovery is still by `*.key` (no bare-PEM
scan). Encrypted PKCS#8 is rejected. Classic BIND material fields remain the
default (`--key-format bind`).

## Limits (v1)

- No BIND raw/compressed I/O
- Inline daemon: experimental; SIMPLE ZONEMD needs periodic publish (MERKLE3
  may use stream); use `--data-dir` and optional `--memory-limit` for large
  zones; not an OpenTelemetry SDK integration
- RSA below 2048 bits rejected
- No 32-bit ARM
- Keep key directories private and separate from scratch/output; `keygen`
  creates owner-only private files on Unix and will not overwrite a key pair

## Security

Not expected for production use at present. Report issues (ideally with a fix
PR) via [SECURITY.md](SECURITY.md).
