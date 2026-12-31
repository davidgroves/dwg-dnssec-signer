# `tsig-keygen`

Generate a BIND TSIG `key` block.

## Synopsis

```text
dwg-dnssec-signer tsig-keygen --name <NAME> [--algorithm hmac-sha256] [--out <FILE>]
```

## Description

Writes a BIND `key` block with a fresh HMAC secret. Default algorithm is
`hmac-sha256`. `--out` writes mode `0600` and refuses to overwrite; omit
`--out` to print the block on stdout. `hmac-md5` is unsupported.

Use the file with `sign --tsig-file` or inline TSIG configuration.

## Options

{{#include ../generated/cli/offline-tsig-keygen.md}}

## Examples

```bash
dwg-dnssec-signer tsig-keygen --name transfer.example. --out keys/transfer.key
```
