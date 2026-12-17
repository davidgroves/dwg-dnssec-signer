# `ksk`

Opt-in air-gapped KSK ceremony (KSR / SKR).

## Synopsis

```text
dwg-dnssec-signer ksk <COMMAND> [OPTIONS]
```

## Description

Splits online ZSK material (KSR) from offline KSK signing (SKR). See the
[offline KSK guide](../../guides/offline-ksk.md) for the ceremony flow.
Subcommands: `export-public`, `request`, `sign`, `import`, `show`.

## Subcommands

### `export-public`

```text
dwg-dnssec-signer ksk export-public --key <KEY> --out-dir <OUT_DIR>
```

Air gap: write an `Engine: offline` public stub for the online host. The key
must be a SEP (KSK) key.

{{#include ../generated/cli/offline-ksk-export-public.md}}

### `request`

```text
dwg-dnssec-signer ksk request --zone <ZONE> --key-dir <KEY_DIR> -o <OUTPUT> [OPTIONS]
```

Online: build a KSR (ZSK DNSKEYs only) for the air gap.

{{#include ../generated/cli/offline-ksk-request.md}}

### `sign`

```text
dwg-dnssec-signer ksk sign --ksr <KSR> --key-dir <KEY_DIR> -o <OUTPUT> [OPTIONS]
```

Air gap: sign a KSR into an SKR with local KSK private material.

{{#include ../generated/cli/offline-ksk-sign.md}}

### `import`

```text
dwg-dnssec-signer ksk import --skr <SKR> --key-dir <KEY_DIR> [--zone <ZONE>]
```

Online: verify SKR against `Engine: offline` stubs and store it.

{{#include ../generated/cli/offline-ksk-import.md}}

### `show`

```text
dwg-dnssec-signer ksk show [--key-dir <KEY_DIR>] [--skr <SKR>] [--zone <ZONE>] [--now <NOW>]
```

Show SKR coverage / bundles. All flags are optional.

{{#include ../generated/cli/offline-ksk-show.md}}

## Examples

```bash
# Air-gap host: export public stub
dwg-dnssec-signer ksk export-public \
  --key offline-keys/Kexample.+013+11111 \
  --out-dir transfer/

# Online: build KSR
dwg-dnssec-signer ksk request \
  --zone example. \
  --key-dir keys/ \
  -o transfer/request.ksr

# Air-gap: sign → SKR
dwg-dnssec-signer ksk sign \
  --ksr transfer/request.ksr \
  --key-dir offline-keys/ \
  -o transfer/response.skr

# Online: import
dwg-dnssec-signer ksk import \
  --skr transfer/response.skr \
  --key-dir keys/
```
