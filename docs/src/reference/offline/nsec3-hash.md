# `nsec3-hash`

Hash owner names with NSEC3 (SHA-1, RFC 5155).

## Synopsis

```text
dwg-dnssec-signer nsec3-hash --name <NAME> [--salt <HEX>] [--iterations <N>]
```

## Description

Prints `name hash` for each `--name`. Salt is hex (empty or `-` means no
salt). `--iterations` is the extra hash count; RFC 9276 recommends `0`.

The hash is lowercase base32hex without padding.

## Options

{{#include ../generated/cli/offline-nsec3-hash.md}}

## Examples

```bash
dwg-dnssec-signer nsec3-hash --name example. --salt aabbccdd --iterations 12
```
