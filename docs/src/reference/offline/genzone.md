# `genzone`

Generate a synthetic com-like unsigned zone (SIMD emit).

## Synopsis

```text
dwg-dnssec-signer genzone --output <OUTPUT> [OPTIONS]
```

## Description

Writes an unsigned zone suitable for benches and tests: apex SOA/NS plus
delegation owners (and a configurable secure fraction with DS). Not a
production zone generator.

## Options

{{#include ../generated/cli/offline-genzone.md}}

## Examples

```bash
dwg-dnssec-signer genzone \
  -o /tmp/example.zone \
  --owners 100000 \
  --secure-frac 0.1 \
  --apex example. \
  --progress
```
