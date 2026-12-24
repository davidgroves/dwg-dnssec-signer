# ctl

Client for a running daemon’s control plane.

## Synopsis

```text
dwg-dnssec-signer-inline ctl [OPTIONS] <COMMAND> [ARGS]
```

## Description

Talks to the control REST API. **Request and response JSON shapes are
documented by the daemon** (`/docs`, `/redoc`, `/openapi.json`) — this page
documents the `ctl` client only.

Auth order for the daemon itself: [Control plane and reverse proxy](../deploy/reverse-proxy.md).

Token resolution for `ctl`: `--api-key` / env `DWG_CONTROL_API_KEY` (sent as
`X-API-Key`), then `--token-file`, then env
`DWG_CONTROL_TOKEN_FILE`, then `--token` / env `DWG_CONTROL_TOKEN`, then
`~/.config/dwg-dnssec-signer/ctl.toml` (`token_file = "…"` or `token = "…"`),
then cwd `control/break-glass.token` and `data/control/break-glass.token`
(daemon auto-mint / `control-keygen` defaults). A minted `dwg_…` secret is
also valid as `--token` (Bearer). Missing credentials → error.

HTTP status ≥ 400 exits `1`. `--quiet` suppresses the response body on success
(backup still writes its file). JSON control commands default to
`--output-format json` (the raw API body). `--output-format text` prints
key/value lists and compact tables. Nested arrays such as transfer `peers`
are shown as counts. `zonefile`, `config`, `config-effective`,
`config-fmt`, and `backup` keep their native TOML, zone, or dump output.

## Global options

{{#include generated/cli/inline-ctl.md}}

```bash
dwg-dnssec-signer-inline ctl \
  --url http://127.0.0.1:9101 \
  --token-file /run/secrets/control.token \
  status
```

Raw top-level help: [Generated help](generated/README.md) (`inline-ctl-help.txt`).
Per-command clap inventory: [below](#clap-option-inventory) or
`dwg-dnssec-signer-inline ctl <cmd> --help`.

---

## Inspect and observe

### `status`

```text
dwg-dnssec-signer-inline ctl status
```

Daemon status.

### `zones`

```text
dwg-dnssec-signer-inline ctl zones
```

List zones.

### `zone`

```text
dwg-dnssec-signer-inline ctl zone <APEX>
```

Zone detail.

### `transfers` / `transfer-watch` / `transfer-cancel`

```text
dwg-dnssec-signer-inline ctl transfers [--type axfr|ixfr] [--direction in|out] [--zone APEX] [--live | --in-flight | --recent]
dwg-dnssec-signer-inline ctl transfer-watch [--type axfr|ixfr] [--interval-ms N] [--live | --in-flight | --recent]
dwg-dnssec-signer-inline ctl transfer-cancel <ID>
```

List live and recent AXFR/IXFR sessions, or stream the same list until Ctrl-C.
`--live` / `--in-flight` keeps only sessions that are still running. `--recent`
keeps only completed sessions still held in history.
`transfer-cancel` aborts a live **outbound** session so a stalled peer cannot
keep that send (and, with `[daemon].single_outgoing_xfr`, the zone) busy.
Inbound SOA-only refreshes are omitted. `type=axfr` includes IXFR fallbacks
that became a full transfer. Incoming rows
never include a percent. Each row includes `started_unix_ms`; completed rows
also include `ended_unix_ms`. Live rows omit the end time. On Linux, TCP/XoT
rows include `congestion_control` from `getsockopt(TCP_CONGESTION)` when the
session still has a socket sample.

### `zonefile`

```text
dwg-dnssec-signer-inline ctl zonefile <APEX> [-o PATH] [--compress none|gzip|zstd] [--view published|working|candidate]
dwg-dnssec-signer-inline ctl zonefile --all [-o PATH] [--compress none|gzip|zstd] [--view published|working|candidate]
```

Dump a zone as RFC 1035 presentation text (what AXFR serves by default:
`view=published`). The control API streams the body so large zones are not
buffered as JSON. `--all` streams a ustar of `{apex}.zone` members; `compress`
wraps the single file or the whole tar (`.gz` / `.zst` / `.tar.gz` / `.tar.zst`).
`view=candidate` dumps a pending rollover propose snapshot (404 if none).
Full-zone dumps (especially `--all`) can take a long time and a lot of disk for
`-o`; wall time is an operator concern. A mid-stream failure truncates the
client body rather than inventing an error member inside the archive.

### `log-level`

```text
dwg-dnssec-signer-inline ctl log-level [LEVEL]
```

Get (no argument) or set (`error` \| `warn` \| `info` \| `debug`) log level.

### `events` / `event`

```text
dwg-dnssec-signer-inline ctl events
dwg-dnssec-signer-inline ctl event <APEX> <NAME>
```

List manual events, or trigger one (e.g. `key-rollover`).

### `config` / `config-effective` / `config-fmt` / `config-summary` / `live-config`

```text
dwg-dnssec-signer-inline ctl config [-o FILE]
dwg-dnssec-signer-inline ctl config-effective [-o FILE]
dwg-dnssec-signer-inline ctl config-fmt <FILE> [--outfile PATH] [--inplace]
dwg-dnssec-signer-inline ctl config-summary
dwg-dnssec-signer-inline ctl live-config <APEX>
```

`config` dumps the last loaded config as redacted TOML. `config-effective`
crystallises CLI/boot overrides into a redacted TOML that would recreate the
running daemon (operator privilege; requires `serve --config`).
`config-fmt` pretty-prints an on-disk inline TOML file with nested tables
indented. It is offline (no daemon or token). Default writes to stdout;
`--outfile` writes a new file; `--inplace` replaces `<FILE>`. Comments and
key order are kept. Invalid TOML or a file that does not deserialize as the
inline signer schema is logged to stderr and exits non-zero.
`config-summary` is a shallow zone/path listing. `live-config` is per-zone
gates / strategy / roll.

### `authz-me` / `groups` / `group` / `api-keys`

```text
dwg-dnssec-signer-inline ctl authz-me
dwg-dnssec-signer-inline ctl groups
dwg-dnssec-signer-inline ctl group <NAME>
dwg-dnssec-signer-inline ctl api-keys list [--all]
dwg-dnssec-signer-inline ctl api-keys mint <NAME> [--privilege …] [--group name:priv,priv]
dwg-dnssec-signer-inline ctl api-keys revoke <ID>
```

`authz-me` is any authenticated caller. Group CRUD is platform admin.
`api-keys mint` requires proxy or break-glass (keys cannot mint keys). Tenant
`tenant_admin` mints keys bound to their groups. Scoped callers see only their
zones on `ctl zones`.

---

## Ingest, egress, publish

### `refresh`

```text
dwg-dnssec-signer-inline ctl refresh <APEX> [--force] [--axfr]
```

Queue upstream refresh / transfer (`--force`, `--axfr`).

### `notify`

```text
dwg-dnssec-signer-inline ctl notify <APEX>
```

Send outbound NOTIFY.

### `publish`

```text
dwg-dnssec-signer-inline ctl publish <APEX>
```

Flush periodic publish.

---

## Publish gates

| Command | Synopsis | Description |
|---------|----------|-------------|
| `block` | `ctl block <APEX>` | No NOTIFY/DDNS; XFR REFUSED with EDE 18 |
| `unblock` | `ctl unblock <APEX>` | Clear block (may publish if due + NOTIFY) |
| `freeze` | `ctl freeze <APEX>` | Freeze published serial (dirty may accumulate; XFR still served) |
| `unfreeze` | `ctl unfreeze <APEX>` | Unfreeze (timer / manual publish decides next release) |

---

## Lifecycle

### `reload`

```text
dwg-dnssec-signer-inline ctl reload
```

Soft-reload TOML (keep running state on parse failure). See
[Soft reload](../configure/soft-reload.md).

### `shutdown`

```text
dwg-dnssec-signer-inline ctl shutdown [--wait] [--timeout-secs <N>]
```

Clean shutdown: stop accept, drain TCP, flush periodic publish. Optional
`--wait` / `--timeout-secs` block until drain completes.

---

## Keys

### `keys-reload`

```text
dwg-dnssec-signer-inline ctl keys-reload <APEX>
```

Reload zone keys from `key_dir` and sync apex DNSKEY.

### `keys-mint`

```text
dwg-dnssec-signer-inline ctl keys-mint <APEX> --algorithm <ALG> --role <ROLE> [OPTIONS]
```

Mint a key into the zone’s `key_dir` (disk or HSM) and reload keys. See the
[clap inventory](#clap-option-inventory) for `--engine` / `--hsm-server` /
`--size` / `--spare`.

```bash
dwg-dnssec-signer-inline ctl keys-mint example. \
  --algorithm 13 --role zsk
```

### `keys-import` / `keys-export`

Import BIND pairs from a directory into the zone `key_dir`, or export store keys
to a `key_dir`. Refuses zone-wide keytag clashes (use `replace` only for the
same zone+algorithm+tag).

### `keys-backup` / `keys-restore`

Write or restore a sealed dual-credential [`KeyBundle`](../guides/key-store.md)
(`--mode a1` or `b1`). Prefer this over cleartext `SignerDump` key maps for
transport between signers.

---

## Rollover

### `rollover-status`

```text
dwg-dnssec-signer-inline ctl rollover-status <APEX>
```

### `rollover-watch`

```text
dwg-dnssec-signer-inline ctl rollover-watch [--zone <APEX>] [--interval-ms <N>]
```

Stream rollover progress (SSE) until Ctrl-C. Omit `--zone` to watch the
active-rolls index (`--interval-ms` 100–5000).

### `rollover-start`

```text
dwg-dnssec-signer-inline ctl rollover-start <APEX> --method <METHOD> [OPTIONS]
```

Start a roll (`--method` required). Timing and successor flags are listed in
the [clap inventory](#clap-option-inventory).

### `rollover-advance` / `rollover-propose`

```text
dwg-dnssec-signer-inline ctl rollover-advance <APEX> [--resign-percent <N>] [--jfdi <REASON>]
dwg-dnssec-signer-inline ctl rollover-propose <APEX> [--resign-percent <N>] [--jfdi <REASON>]
```

`propose` parks an AXFR-able candidate without writing key files. `--jfdi`
forces past safety gates (non-empty reason; logged).

### Candidate review

| Command | Synopsis | Description |
|---------|----------|-------------|
| `rollover-candidate` | `ctl rollover-candidate <APEX>` | Show parked candidate |
| `rollover-commit` | `ctl rollover-commit <APEX>` | Commit candidate (timings + promote zone bytes) |
| `rollover-discard` | `ctl rollover-discard <APEX>` | Discard candidate |

### Parent / cleanup

| Command | Synopsis | Description |
|---------|----------|-------------|
| `rollover-ack` | `ctl rollover-ack --zone <APEX> --kind <KIND>` | Ack parent DS / TA. Kind: `parent_ds_seen` \| `parent_ds_remove_seen` \| `trust_anchor_seen` |
| `rollover-abort` | `ctl rollover-abort --zone <APEX>` | Abort in-progress rollover |
| `rollover-ds` | `ctl rollover-ds --zone <APEX>` | Show DS / CDS candidates for the parent |
| `rollover-reconcile` | `ctl rollover-reconcile --zone <APEX>` | Drop terminal roll / clear diverge marker; reload keys |

### Strategy overrides

#### `rollover-strategy`

```text
dwg-dnssec-signer-inline ctl rollover-strategy --zone <APEX>
```

Show configured + effective strategy (and override metadata).

#### `rollover-strategy-set`

```text
dwg-dnssec-signer-inline ctl rollover-strategy-set --zone <APEX> --reason <REASON> [OPTIONS]
```

`--reason` is required. Preset / interval flags: [clap inventory](#clap-option-inventory).

#### `rollover-strategy-clear`

```text
dwg-dnssec-signer-inline ctl rollover-strategy-clear --zone <APEX>
```

---

## Multi-signer

| Command | Synopsis | Description |
|---------|----------|-------------|
| `peer-dnskey-list` | `ctl peer-dnskey-list <APEX>` | List peer DNSKEYs (RFC 8901 Model 2) |
| `peer-dnskey-add` | `ctl peer-dnskey-add <APEX> [--key PATH] [--presentation TEXT] [--provider LABEL] [--publish-cds true\|false]` | Add peer public ZSK/SEP (path **or** presentation). `--publish-cds false` keeps a SEP in DNSKEY and omits its CDS/CDNSKEY |
| `peer-dnskey-remove` | `ctl peer-dnskey-remove <APEX> --key-tag <N>` | Remove API-managed peer by key tag |
| `csync-get` | `ctl csync-get <APEX>` | Show signer-owned apex CSYNC |
| `csync-set` | `ctl csync-set <APEX> [OPTIONS]` | Publish apex CSYNC |
| `csync-clear` | `ctl csync-clear <APEX>` | Clear signer-owned apex CSYNC |
| `signals-get` | `ctl signals-get <APEX>` | Show RFC 9615 signal children |
| `signals-set` | `ctl signals-set <APEX> --child NAME` | Set children republished as `_dsboot` signals |

`peer-dnskey-add` and `csync-set` flags: [clap inventory](#clap-option-inventory).
`--publish-cds` defaults to true. Use `false` when the peer has withdrawn CDS
but the SEP DNSKEY is still published.

```bash
dwg-dnssec-signer-inline ctl peer-dnskey-add example. \
  --key peers/other.key --provider peer-a
dwg-dnssec-signer-inline ctl peer-dnskey-add example. \
  --presentation "257 3 13 <base64…>" --provider peer-a --publish-cds false
dwg-dnssec-signer-inline ctl csync-set example. --types NS,A,AAAA
```

---

## Offline KSK

| Command | Synopsis | Description |
|---------|----------|-------------|
| `skr-show` | `ctl skr-show <APEX>` | SKR coverage / id |
| `skr-import` | `ctl skr-import <APEX> [--path FILE] [--text TEXT]` | Import SKR (requires `[zones.offline_ksk]` enabled) |

---

## Review hold

| Command | Synopsis | Description |
|---------|----------|-------------|
| `reviews` | `ctl reviews` | List held signed publishes (`review.mode = hold`) |
| `review-approve` | `ctl review-approve <ID>` | Approve (re-runs publish with gate bypassed once) |
| `review-reject` | `ctl review-reject <ID>` | Reject (discard candidate; changes stay dirty) |

---

## Backup and restore

Client-side: [Backup and restore](../operate/backup-restore.md).

### `backup`

```text
dwg-dnssec-signer-inline ctl backup [-o FILE] [--no-toml] [--include-secrets]
```

### `restore`

```text
dwg-dnssec-signer-inline ctl restore <FILE> [--apply-toml] [--force]
```

---

## Clap option inventory

Generated from clap short help (one subsection per `ctl` subcommand). Extended
operator notes can live in
[fragments](fragments/README.md) under `inline-ctl-<cmd>/`.

{{#include generated/cli/inline-ctl-subcommands.md}}

---

## Web UI

Embedded Alpine app at `/` on the control address (`ui/dist`; override with
`--ui-dir` / `DWG_UI_DIR`). Zones, Transfers (AXFR/IXFR list and
`?view=transfers&id=` detail), key roll (SSE), reviews, API key minting.

## REST shapes

OpenAPI on a running daemon:

| URL | Purpose |
|-----|---------|
| `/docs` | Swagger UI |
| `/redoc` | ReDoc |
| `/openapi.json` | OpenAPI 3 document |

Optional frozen snapshot: [Generated help](generated/README.md).
