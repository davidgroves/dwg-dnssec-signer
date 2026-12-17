# `ds`

Print DS / CDS / CDNSKEY for a key.

## Synopsis

```text
dwg-dnssec-signer ds [OPTIONS] --key <KEY>
```

## Description

Reads a BIND key base path (without `.key` / `.private` suffix) and prints DS
(and optionally CDS / CDNSKEY) presentation lines on stdout.

## Options

{{#include ../generated/cli/offline-ds.md}}

## Examples

```bash
dwg-dnssec-signer ds --key keys/Kexample.+013+12345 --digest sha256
```

```bash
dwg-dnssec-signer ds \
  --key keys/Kexample.+018+54321 \
  --digest sha256 \
  --cds --cdnskey
```
