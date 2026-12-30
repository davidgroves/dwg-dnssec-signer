# `revoke`

Set the RFC 5011 REVOKE bit on a DNSKEY.

## Synopsis

```text
dwg-dnssec-signer revoke --key <KEY>
```

## Description

Reads a BIND key base path (without `.key` / `.private` suffix), sets DNSKEY
flag bit `0x80`, and rewrites the `.key` file in place. Reloading afterwards
yields a new key tag. The file name keeps the original tag; do not rename
unless you also update operator notes that use the old path.

Revoking a key that already has the REVOKE bit is an error.

After revoke, re-sign the zone so the revoked DNSKEY and its self-signature
are published. Emergency rollover already uses the same rewrite.

## Options

{{#include ../generated/cli/offline-revoke.md}}

## Examples

```bash
dwg-dnssec-signer revoke --key keys/Kexample.+013+12345
```
