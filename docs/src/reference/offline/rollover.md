# `rollover`

DNSSEC key rollover orchestration (status / start / advance / ack / …).

## Synopsis

```text
dwg-dnssec-signer rollover [--now <NOW>] <COMMAND> [OPTIONS]
```

## Description

Operates on BIND key directories and durable state (`.dwg-rollover.json`).
Methods follow RFC 6781 / 7583 style flows; see the
[rollover guide](../../guides/rollover.md) for operator workflow.

`--now` is a **global** option for this command tree (valid before or after the
subcommand) and overrides “now” for timing gates.

## Global option

{{#include ../generated/cli/offline-rollover.md}}

## Subcommands

### `status`

```text
dwg-dnssec-signer rollover status --zone <ZONE> --key-dir <KEY_DIR> [--now <NOW>]
```

Show keys and active roll status as JSON.

{{#include ../generated/cli/offline-rollover-status.md}}

### `show`

```text
dwg-dnssec-signer rollover show --key-dir <KEY_DIR> [--now <NOW>]
```

Show durable roll state only (JSON plus a `recommended:` line). Errors if no
roll state exists.

{{#include ../generated/cli/offline-rollover-show.md}}

### `start`

```text
dwg-dnssec-signer rollover start --zone <ZONE> --key-dir <KEY_DIR> --method <METHOD> [OPTIONS]
```

Start a rollover (writes timings + `.dwg-rollover.json`). Prints roll state JSON
and `recommended: <action>`.

{{#include ../generated/cli/offline-rollover-start.md}}

**`--method` values** (aliases in parentheses):

| Method | Notes |
|--------|-------|
| `zsk_pre_publication` | (`zsk-pre-publication`, `zsk_prepublish`) |
| `zsk_double_signature` | (`zsk-double-signature`, `zsk_double`) |
| `ksk_double_ds` | (`ksk-double-ds`, `ksk_double-ds`) |
| `ksk_double_ksk` | (`ksk-double-ksk`) |
| `ksk_double_rrset` | (`ksk-double-rrset`) |
| `csk` | |
| `algorithm` | (`alg`) |
| `emergency_revoke` | (`revoke`); requires `--successor` |
| `go_insecure` | (`go-insecure`, `unsign`); no successor; see [Go insecure](../../guides/rollover.md#go-insecure-methodgo_insecure) |

When timing overrides are omitted, defaults come from `TimingPolicy::default()`:
`ttl_dnskey=3600`, `ttl_ds=86400`, `signature_validity=14d`,
`propagation_delay=3600`, `publish_safety=3600`, `retire_safety=3600`,
`parent_registration_delay=0`, `ttl_data=0` (mirror `ttl_dnskey`).

### `advance`

```text
dwg-dnssec-signer rollover advance --key-dir <KEY_DIR> [--resign-percent <N>] [--jfdi <REASON>] [--now <NOW>]
```

Advance one phase when local gates pass.

{{#include ../generated/cli/offline-rollover-advance.md}}

### `ack`

```text
dwg-dnssec-signer rollover ack --key-dir <KEY_DIR> --kind <KIND> [--now <NOW>]
```

Acknowledge an external gate.

{{#include ../generated/cli/offline-rollover-ack.md}}

**`--kind` values** (hyphenated aliases accepted):

- `parent_ds_seen`
- `parent_ds_remove_seen`
- `trust_anchor_seen`
- `parent_ds_rollback_seen`

### `abort`

```text
dwg-dnssec-signer rollover abort --key-dir <KEY_DIR> [--now <NOW>]
```

Abort the active rollover.

{{#include ../generated/cli/offline-rollover-abort.md}}

### `ds`

```text
dwg-dnssec-signer rollover ds --key-dir <KEY_DIR> [--now <NOW>]
```

Print suggested DS/CDS for the roll’s new key(s). DS/CDS on stdout; key info on
stderr. Errors if no roll state exists.

{{#include ../generated/cli/offline-rollover-ds.md}}

## Examples

```bash
dwg-dnssec-signer rollover start \
  --zone example. \
  --key-dir keys/ \
  --method zsk_pre_publication

dwg-dnssec-signer rollover status --zone example. --key-dir keys/
dwg-dnssec-signer rollover advance --key-dir keys/
dwg-dnssec-signer rollover ack --key-dir keys/ --kind parent_ds_seen
```
