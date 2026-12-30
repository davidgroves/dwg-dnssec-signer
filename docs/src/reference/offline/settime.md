# `settime`

Set BIND Publish / Activate / Inactive / Delete times on a key.

## Synopsis

```text
dwg-dnssec-signer settime [OPTIONS] --key <KEY>
```

## Description

Updates timing metadata in the key’s `.private` / state. At least one of
`--publish`, `--activate`, `--inactive`, or `--delete` is required unless
`--print` is set.

`--print` shows the current times and does not rewrite the key. It conflicts
with the mutation flags.

Times are BIND `YYYYMMDDHHMMSS` or Unix seconds. For `--inactive` and
`--delete`, the token `none` (case-insensitive) clears the field.

On success, prints the key path, key tag, and resulting times.

## Options

{{#include ../generated/cli/offline-settime.md}}

## Examples

```bash
dwg-dnssec-signer settime \
  --key keys/Kexample.+013+12345 \
  --publish 20260101000000 \
  --activate 20260101010000
```

```bash
dwg-dnssec-signer settime \
  --key keys/Kexample.+013+12345 \
  --inactive none \
  --delete none
```

```bash
dwg-dnssec-signer settime --key keys/Kexample.+013+12345 --print
```
