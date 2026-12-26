# TSIG, SIG(0), GSS-TSIG, templates, and catalogs

## `[[tsig.keys]]`

Named TSIG keys for listen, upstream, and egress. One of `secret_file` or
`secret_base64` is required.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `name` | string | required | Key name (normalized to FQDN) |
| `algorithm` | string | `hmac-sha256` | `hmac-sha256` / `384` / `512` |
| `secret_file` | path | — | Raw base64, `name:alg:b64` one-liner, or `secret "…"` |
| `secret_base64` | string | — | Inline base64 secret |

```toml
[[tsig.keys]]
name = "xfer.example."
algorithm = "hmac-sha256"
secret_file = "secrets/xfer.tsig"
```

## `[[sig0.keys]]`

Named SIG(0) keys (RFC 2931) for inbound verify and outbound signing.
`key_file` is a BIND `.key` / `.private` path (or the base name). Protocol
must be 3; algorithms 8, 13, 14, 15, 16, 18, and 19. A request may carry TSIG or
SIG(0), not both.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `name` | string | required | Signer name (normalized to FQDN); must match the KEY owner used on the wire |
| `key_file` | path | required | BIND KEY/DNSKEY file; matching `.private` is required to sign |

```toml
[[sig0.keys]]
name = "update.example."
key_file = "keys/Kupdate.example.+015+12345.key"
```

## Choosing TSIG, SIG(0), or GSS-TSIG

| Mechanism | When to use |
|-----------|-------------|
| TSIG (`[[tsig.keys]]`) | Shared HMAC secret with a peer you already provision (XFR, NOTIFY, UPDATE). Default lab and most operator setups. |
| SIG(0) (`[[sig0.keys]]`) | Asymmetric request signatures (RFC 2931) when you do not want a shared HMAC. Algorithms 8/13/14/15/16/18/19. A message may carry TSIG **or** SIG(0), not both. |
| GSS-TSIG | Kerberos/AD environments (RFC 3645). Requires a `--features gssapi` build; release packages and GHCR omit that feature. |

## GSS-TSIG (RFC 3645)

TKEY negotiation (RFC 2930, mode 3) plus per-message TSIG with algorithm
`gss-tsig.` (inbound also accepts `gss.microsoft.com.`). Compile with
`--features gssapi`. Configure `[daemon] gss_keytab` / `gss_principal`
and, per zone, `[zones.acl] allow_gss_principals`. Outbound XFR uses
`[zones.ingress] upstream_gss`; NOTIFY uses `[zones.egress] notify_gss`.

## `[[templates]]`

Named settings applied to catalog members. Templates do **not** carry
`hooks`, `review`, `parent_ds`, `dnskey_evidence`, `dsync`, `multi_signer`,
`offline_ksk`, `key_dir`, or `data_dir`.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `name` | string | required | Unique template name |
| `denial` | table | | Same shape as `[zones.denial]` |
| `signing` | table | | Same shape as `[zones.signing]` |
| `listen` | table | | Same shape as `[zones.listen]` |
| `ingress` | table | | Same shape as `[zones.ingress]` |
| `egress` | table | | Same shape as `[zones.egress]` |
| `acl` | table | | Same shape as `[zones.acl]` |
| `apex_txt` | array | `[]` | Same shape as `[[zones.apex_txt]]` |
| `provide_zoneversion` | bool | `true` | Honour EDNS ZONEVERSION (RFC 9660) |
| `provide_backend_version` | bool | `false` | Opt-in BACKEND-SERIAL |
| `backend_version_rr` | bool | `true` | With the above, publish `_backend-version` TXT |
| `rollover` | table | | `[templates.rollover]` — same shape as `[zones.rollover]` |

```toml
[[templates]]
name = "signed-secondary"

[templates.denial]
mode = "nsec3optout"

[templates.signing]
journal = 64
inception = "now-1h"
expiration = "now+14d"
refresh = "7d"
budget = 500
resign_limit = 50
mtl_batch = 512           # alg 19 MTL node-set / ladder batch size
publish_mode = "stream"   # or "periodic" + publish_interval = "1s"

[templates.listen]
tsig = ["xfer.example."]

[templates.ingress]
upstream = "192.0.2.53:53"          # preferred; names are accepted with a warning
upstream_tsig = "xfer.example."
refresh_secs = 60

[templates.acl]
allow_transfer = ["192.0.2.0/24"]
```

Zone field details: [zones](zones.md). Rollover: [Rollover and key linkage](rollover-and-keys.md).
Catalogs guide: [Catalogs and templates](../../guides/catalogs.md).

## `[[catalogs]]`

RFC 9432 catalog zones. Expand members via a named template; optional
`groups` map selects alternate templates.

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `name` | string | required | Catalog zone apex |
| `enabled` | bool | `true` | Skip if false |
| `template` | string | required | Default template name (must exist) |
| `groups` | map | `{}` | RFC 9432 `group` TXT value → template name |
| `data_dir` / `key_dir` / `bootstrap` | path | derived from `[paths]` | As for zones |
| `rebootstrap` | bool | `false` | Force re-bootstrap from file |
| `denial` / `signing` / `listen` / `ingress` / `egress` / `acl` | tables | | Same as zones |
| `hooks` / `review` / `parent_ds` / `dnskey_evidence` / `dsync` | | | Same as zones |
| `xfr_properties` | table | off | draft-axu XFR properties |

If more than one catalog lists the same member apex, the oldest catalog that
advertised that member keeps it; later claims are ignored and logged as
WARNING `catalog.member_clash`. A static `[[zones]]` entry wins over any
catalog claim. That claim order is stored on disk in `state.redb` when
`paths.data_root` or `[daemon.control_store].data_dir` is set, so a restart
keeps the same owner. See [Catalogs and templates](../../guides/catalogs.md).

Catalogs do **not** accept `rollover`, `multi_signer`, `offline_ksk`,
`apex_txt`, or `provide_*` / `backend_version_rr` at the catalog level.
Synthesized members get `provide_zoneversion = true`,
`provide_backend_version = false`, `backend_version_rr = true`, default
rollover / multi_signer / offline_ksk, and empty `apex_txt`.

### `[catalogs.xfr_properties]`

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `false` | Consume catalog `primaries` / `notify` / `allow-transfer` / `allow-query` / `groups` |
| `allow_override` | `true` | Catalog RRs override template defaults |

A missing section means draft XFR property RRs are ignored.

```toml
[[catalogs]]
name = "catalog-east.example."
template = "signed-secondary"
bootstrap = "zones/catalog-east.example.zone"

[catalogs.xfr_properties]
enabled = true
allow_override = true

[catalogs.groups]
"unsigned" = "unsigned-secondary"
[catalogs.acl]
allow_transfer = ["192.0.2.0/24"]
```
