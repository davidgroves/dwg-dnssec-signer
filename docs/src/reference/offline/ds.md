# `ds`

Print DS / CDS / CDNSKEY for a key or zone DNSKEYs.

## Synopsis

```text
dwg-dnssec-signer ds [OPTIONS] --key <KEY>
dwg-dnssec-signer ds [OPTIONS] --from-zone <FILE> --zone <ZONE>
```

## Description

Reads a BIND key base path (without `.key` / `.private` suffix) and prints DS
(and optionally CDS / CDNSKEY) presentation lines on stdout.

`--from-zone` streams apex DNSKEY records from a zone file. By default only
SEP keys (KSK/CSK) are used; `--all-keys` includes ZSKs. `--zone` names the
apex. `--key` and `--from-zone` are mutually exclusive.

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

```bash
dwg-dnssec-signer ds \
  --from-zone zones/example.signed \
  --zone example. \
  --digest sha256 \
  --cds
```
