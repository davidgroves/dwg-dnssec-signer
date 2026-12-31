# zones

## `[[zones]]`

Static zone definition. Keys may also appear under `[[templates]]` /
`[[catalogs]]` where noted on those pages.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `name` | string | required | Zone apex |
| `enabled` | bool | `true` | Skip if false |
| `data_dir` | path | `{paths.data_root}/<zone>` | Store, denial, RRSIG, journal. Required for redb under `memory_limit` |
| `key_dir` | path | `{paths.keys_root}/<zone>` | Key directory (required unless `keys_root` set) |
| `bootstrap` | path | `{paths.zones_root}/<zone>.zone` | Initial zonefile |
| `rebootstrap` | bool | `false` | Re-bootstrap from file even when store has data |
| `provide_zoneversion` | bool | `true` | Honour EDNS ZONEVERSION (RFC 9660) SOA-SERIAL |
| `provide_backend_version` | bool | `false` | Opt-in BACKEND-SERIAL (draft-ubbink) |
| `backend_version_rr` | bool | `true` | With the above, also publish `_backend-version` TXT |

Nested tables: `denial`, `signing`, `listen`, `ingress`, `egress`, `acl`,
`hooks`, `review`, `parent_ds`, `dnskey_evidence`, `dsync`, `signals`, `apex_txt`,
`rollover`, `multi_signer`, `offline_ksk`. Rollover / parent / multi-signer /
offline KSK: [Rollover and key linkage](rollover-and-keys.md). Hooks / review:
[hooks, review, HSM](hooks-review-hsm.md).

```toml
[[zones]]
name = "demo.example."
bootstrap = "zones/demo.example.zone"

[zones.acl]
allow_transfer = ["127.0.0.0/8", "::1/128"]
```

---

## `[zones.signals]`

RFC 9615 bootstrap publication. For each child, this zone copies the child's
CDS and CDNSKEY to `_dsboot.<child>._signal.<ns>` for every apex nameserver
that sits inside this zone. A child loaded on the same daemon is read locally;
otherwise `sources` lists authoritative `host:port` servers. `ctl signals-set`
replaces the child list.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `children` | string list | `[]` | Child zones whose CDS/CDNSKEY are republished |
| `sources` | string list | `[]` | Servers queried when the child is not local |
| `interval_secs` | u64 | `30` | Seconds between refreshes |
| `ttl` | u32 | `3600` | TTL of published `_dsboot` signal RRsets |

---

## `[zones.denial]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `mode` | string | `nsec3optout` | `nsec` \| `nsec3` \| `nsec3optout` (aliases `nsec3-optout`, `nsec3-opt-out`) |
| `iterations` | u16 | `0` | NSEC3 iterations |
| `salt` | hex string | `""` | Empty or `-` = no salt |
| `ttl` | u32 | `3600` | TTL for NSEC/NSEC3/NSEC3PARAM (`0` → 3600) |

```toml
[zones.denial]
mode = "nsec3optout"
iterations = 0
```

---

## `[zones.signing]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `journal` | usize | `64` | IXFR journal depth (min 1) |
| `inception` | string | `now-1h` | New RRSIG inception offset |
| `expiration` | string | `now+14d` | New RRSIG expiration offset |
| `refresh` | string | `7d` | Resign when less than this remains |
| `resign_interval_secs` | u64 | `0` | Per-zone tick; `0` = daemon default |
| `budget` | usize | `500` | Max RRsets examined per tick |
| `resign_limit` | usize | `50` | Max resigns per tick |
| `mtl_batch` | usize | `512` | Max RRsets per alg 19 MTL node set / signed ladder |
| `resign` | bool | `true` | Background refresh on/off |
| `publish_mode` | `stream` \| `periodic` | `stream` | Stream = each mutation publishes; periodic = timer coalesce |
| `publish_interval` | duration | — | Required for periodic (`1s`, `5m`, …). Short intervals warn under 900s |
| `serial_policy` | `keep` \| `increment` \| `unixtime` \| `yyyymmdd` | `increment` | Prefer `unixtime` with short periodic; `unixtime`+`stream` warns |
| `zonemd` | `sha384` \| `sha512` \| off | off | Apex ZONEMD. SIMPLE scheme requires periodic |
| `zonemd_scheme` | `simple` \| `merkle3` | `simple` | Merkle3 may be used in stream; requires `zonemd` |
| `zonemd_ttl` | duration | SOA TTL | Requires `zonemd` |
| `multi_alg_policy` | `all` \| `multi-alg-rules` | `all` | RRSIG coverage policy |
| `rrsig_algorithms` | list string | `""` | Explicit signing set (`13` or `13,18`). Setting while `all` switches to `multi-alg-rules` |
| `ds_algorithms` | list string | `""` | DS/TA algorithm set for multi-alg-rules |
| `jitter` | u32 | `0` | Per-RRset expiration jitter in seconds |
| `dnskey_ttl` | u32 | `3600` | Apex DNSKEY TTL when rollover timing does not set `ttl_dnskey` |
| `cds_ttl` | u32 | `0` | CDS/CDNSKEY TTL; `0` matches DNSKEY TTL |
| `cds_digest_types` | string | `""` / `sha256` | CDS digests: `sha256`, `sha384`, or `sha256,sha384` |

**Operator tip:** prefer `publish_mode = "periodic"` with a short
`publish_interval` (e.g. `1s`) for distributor-fed zones.

```toml
[zones.signing]
journal = 64
publish_mode = "periodic"
publish_interval = "1s"
serial_policy = "unixtime"
inception = "now-1h"
expiration = "now+14d"
refresh = "7d"
```

---

## `[zones.listen]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `tsig` | [string] | `[]` | TSIG key names allowed for inbound transfer/update |
| `tsig_required` | bool | `false` | Require TSIG on transfers |
| `transfer_auth` | enum | `open` | `open` \| `tsig` \| `mtls` \| `either` \| `both` (aliases: `ip`/`none`→open, `tls`→mtls, `any`/`or`→either, `all`/`and`→both) |
| `transfer_tls_names` | [string] | `[]` | Allowed TLS client identities (SAN DNS / CN) |
| `transfer_sig0_keys` | [string] | `[]` | SIG(0) signer names required for AXFR/IXFR when non-empty |

---

## `[zones.ingress]`

Upstream XFR pull. When the transfer includes a ZONEMD record, the daemon
verifies that digest before stripping DNSSEC material and re-signing. A bad
digest rejects the transfer unless `[daemon].ignore_bad_import_zonemd` or
`--ignore-bad-import-zonemd` is set. IXFR that carries ZONEMD is re-fetched as
AXFR so the digest can be checked against the full zone.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `upstream` | `host:port` | — | Primary. `host` may be a DNS name (**not recommended**; warning; see [Hostname DNS targets](../../guides/hostname-targets.md)) |
| `upstream_tsig` | string | — | TSIG key name |
| `upstream_sig0_key` | string | — | SIG(0) key name from `[[sig0.keys]]` (exclusive with `upstream_tsig`) |
| `upstream_gss` | bool | `false` | Negotiate GSS-TSIG for outbound XFR using `[daemon] gss_keytab` |
| `refresh_secs` | u64 | `0` | SOA poll interval; `0` = NOTIFY-driven |
| `upstream_tls` | bool | `false` | XoT (RFC 9103) |
| `upstream_tls_server_name` | string | — | SNI / cert name (required when upstream is an IP) |
| `upstream_tls_ca` | path | — | PEM CA |
| `upstream_tls_insecure` | bool | `false` | Lab only |
| `upstream_tls_cert` / `upstream_tls_key` | path | — | Outbound mTLS client cert/key |

```toml
[zones.ingress]
upstream = "192.0.2.53:53"          # preferred; IP literal
# upstream = "primary.example.net:53"  # accepted, not recommended
upstream_tsig = "xfer.example."
refresh_secs = 60
```

---

## `[zones.egress]`

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `notify` | [`host:port`] | `[]` | NOTIFY peers. Names allowed, **not recommended** ([hostname targets](../../guides/hostname-targets.md)); all A/AAAA are notified |
| `ddns` | [`host:port`] | `[]` | DDNS forwarding targets (**UNRECOMMENDED**; prefer NOTIFY + AXFR/IXFR). Names allowed, **not recommended** |
| `notify_tsig` | string | — | Default NOTIFY TSIG |
| `notify_gss` | bool | `false` | Sign outbound NOTIFY with GSS-TSIG (TCP; uses `[daemon] gss_keytab`) |
| `ddns_tsig` | string | — | DDNS TSIG |

**UNRECOMMENDED:** `[zones.egress].ddns` pushes signed RFC 2136 UPDATEs. Prefer
NOTIFY plus AXFR/IXFR: a secondary that falls behind recovers with a full
AXFR. DDNS egress here is fire-and-log (`src/inline/egress.rs`); a missed or
failed push leaves the peer diverged with no catch-up path. The feature
remains available and is covered by Track B tests.
| `notify_transport` | enum | `udp` | `udp` \| `tcp` \| `udp_then_tcp` (aliases `udp-then-tcp`, `fallback`) |
| `notify_wait_ack` | bool | `false` | Wait for NOTIFY response |
| `notify_tls` | bool | `false` | TLS on TCP leg (ALPN `dot`); rejected with UDP-only transport |
| `notify_tls_server_name` | string | — | SNI |
| `notify_tls_ca` | path | — | PEM CA |
| `notify_tls_insecure` | bool | `false` | Lab only |
| `notify_tls_cert` / `notify_tls_key` | path | — | Client cert/key |

---

## `[zones.acl]`

Each value is a list of `any`, `*`, `none`, IPs, or CIDRs. ACL entries stay
IP/CIDR-only (inbound peers).

| Key | Default when omitted | Description |
|-----|----------------------|-------------|
| `allow_update` | loopback (`127.0.0.1`, `::1`) | DDNS UPDATE peers (**UNRECOMMENDED** ingest; prefer upstream AXFR/IXFR) |
| `allow_update_sig0` | `[]` | SIG(0) signer names allowed to UPDATE; empty = SIG(0) is not an UPDATE credential |
| `allow_gss_principals` | `[]` | GSS principals allowed to UPDATE, transfer, and NOTIFY when non-empty |
| `allow_notify` | `any` | Inbound NOTIFY peers |
| `allow_transfer` | **required** | Inbound AXFR/IXFR. Use `["none"]` to deny, or `["0.0.0.0/0", "::/0"]` (or `["any"]`) to allow any peer |

```toml
[zones.acl]
allow_update = ["127.0.0.1", "::1"]
allow_notify = ["192.0.2.0/24"]
allow_transfer = ["10.0.0.0/8"]
```

Omitting `allow_transfer` is a config error on zones, templates, and
catalogs. Catalog members with `xfr_properties` still deny transfer until
the catalog publishes `allow-transfer`.

**UNRECOMMENDED:** inbound DNS UPDATE (`allow_update`) is a supported ingest
path, but AXFR/IXFR from an unsigned (or strip-and-resign) primary is the
preferred recovery model. A secondary or restarted signer can re-pull the
zone; DDNS has no equivalent catch-up if a mutation is missed.

---

## `[[zones.apex_txt]]`

Signer-owned apex TXT records.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `match` | regex string | required | Matched against decoded TXT text to identify owned RRs |
| `template` | string | required | `{serial}` → last unsigned upstream SOA serial |
| `ttl` | u32 | SOA TTL | Record TTL |

```toml
[[zones.apex_txt]]
match = "^#Unsigned_Serial:"
template = "#Unsigned_Serial: {serial}"
ttl = 3600
```
