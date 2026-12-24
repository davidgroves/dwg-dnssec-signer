# Inline daemon CLI

Binary: `dwg-dnssec-signer-inline`. Incremental multi-zone daemon (experimental).
See [Conventions](conventions.md) and the [Inline TOML](inline-toml.md)
reference for the preferred multi-zone config path.

## Synopsis

```text
dwg-dnssec-signer-inline <COMMAND>

dwg-dnssec-signer-inline smoke [OPTIONS]
dwg-dnssec-signer-inline load --zone <NAME> --input <FILE> --key-dir <DIR> [OPTIONS]
dwg-dnssec-signer-inline serve [--config <FILE>] [OPTIONS]
dwg-dnssec-signer-inline control-keygen [-a] [-f <FILE>] [OPTIONS]
dwg-dnssec-signer-inline ctl [OPTIONS] <CTL-COMMAND> …
```

## Global options

| Option | Description |
|--------|-------------|
| `-h`, `--help` | Print help |
| `-V`, `--version` | Print version |

Commands: `smoke`, `load`, `serve`, `control-keygen`, `ctl`, `help`.

`ctl` is documented separately: [ctl](ctl.md).

Raw clap help: [Generated help](generated/README.md) (`inline-help.txt`).
Clap option inventories: [generated/cli](generated/cli/README.md).

---

## `smoke`

Self-check against a synthetic tiny zone (generates an Ed25519 key in a temp
dir).

### Synopsis

```text
dwg-dnssec-signer-inline smoke [--zone <NAME>] [--denial <MODE>] [--updates <N>]
```

### Options

{{#include generated/cli/inline-smoke.md}}

### Example

```bash
dwg-dnssec-signer-inline smoke --denial nsec3 --updates 20
```

---

## `load`

Load an unsigned zonefile, apply N synthetic A updates, verify the chain.

### Synopsis

```text
dwg-dnssec-signer-inline load --zone <NAME> --input <FILE> --key-dir <DIR> [OPTIONS]
```

### Options

{{#include generated/cli/inline-load.md}}

### Example

```bash
dwg-dnssec-signer-inline load \
  --zone example. \
  --input zones/example.zone \
  --key-dir keys/ \
  --denial nsec3 \
  --updates 10
```

---

## `serve`

Load zonefile(s) and serve AXFR/IXFR / UPDATE / NOTIFY (optional TSIG).

### Synopsis

```text
# Multi-zone TOML (preferred)
dwg-dnssec-signer-inline serve --config <FILE> [OVERRIDES…]

# Single-zone CLI mode
dwg-dnssec-signer-inline serve \
  --zone <NAME> --input <FILE> --key-dir <DIR> [OPTIONS]
```

### Description

**Config mode** (`--config`): per-zone CLI flags are ignored. These flags still
override TOML when set: `--listen`, `--no-udp`, `--metrics-listen`,
`--control-listen`, `--control-token` / `--control-token-file`,
`--otlp-endpoint`, `--log-level`, `--log-format`, `--memory-limit`,
`--hostname-target-dnssec`, `--ignore-bad-import-zonemd`, `--ui-dir`.

**CLI-only mode**: requires `--zone`, `--input`, and `--key-dir` at runtime.
Defaults include listen `127.0.0.1:5353`, metrics `127.0.0.1:9100`, log
`info`/`json`, journal `64`, denial `nsec`. Control listen is off unless set;
loopback control without a token auto-mints a break-glass file.

Control token resolution: `--control-token-file`, then `--control-token`, then
env `DWG_CONTROL_TOKEN` / `DWG_CONTROL_TOKEN_FILE`. Loopback
`--control-listen` with no token auto-mints `control/break-glass.token`
(under `--data-dir` when set).

Inline `--denial` is `nsec` \| `nsec3`; opt-out is the separate
`--nsec3-opt-out` flag (default on).

### Options

{{#include generated/cli/inline-serve.md}}

### Examples

```bash
# Preferred: multi-zone TOML (loopback control auto-mints a token file)
dwg-dnssec-signer-inline serve --config examples/inline-multizone.toml

# Single-zone lab
dwg-dnssec-signer-inline serve \
  --zone example. \
  --input zones/example.zone \
  --key-dir keys/ \
  --listen 127.0.0.1:5353 \
  --denial nsec3 \
  --control-listen 127.0.0.1:9101
```

---

## `control-keygen`

Mint a break-glass Bearer token file (BIND `rndc-confgen -a` analogue).

### Synopsis

```text
dwg-dnssec-signer-inline control-keygen [-a] [-f <FILE>] [--listen <ADDR>] [--force]
```

### Options

{{#include generated/cli/inline-control-keygen.md}}

### Example

```bash
dwg-dnssec-signer-inline control-keygen -a
# wrote control/break-glass.token (mode 0600, 64 bytes)
# [daemon]
# control_listen = "127.0.0.1:9101"
# control_token_file = "control/break-glass.token"
```
