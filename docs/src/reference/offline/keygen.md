# `keygen`

Generate a DNSSEC or SIG(0) key pair.

## Synopsis

```text
dwg-dnssec-signer keygen [OPTIONS] --zone <ZONE> --algorithm <NAME|NUM>
```

## Description

Writes BIND-style `K<zone>.+<alg>+<tag>.key` / `.private` (or PKCS#8 sidecar /
HSM engine stubs). On success, prints the key base path on stdout.

`--key-format pkcs8` is incompatible with `--engine`. `--hsm-server` /
`--hsm-config` without `--engine` is an error. HSM engines need a build with
`--features hsm-pkcs11` or `--features hsm-kmip`. TPM needs `--features tpm`
(**Linux only; unsupported on macOS**).

`--adt` sets DNSKEY flag bit 14 (Authoritative Delegation Types). Zones that
publish DELEG need at least one ADT DNSKEY. Set the flag when generating a
new key: changing flags on an existing key changes its key tag.

`--rrtype key` writes a SIG(0) KEY (flags 0, protocol 3) BIND pair. Keep
those files out of a zone `key_dir`: zone loaders require DNSKEY flags.
`--rrtype key` is software BIND format only (no `--engine`, `--key-format
pkcs8`, `--spare`, or `--adt`).

Algorithm names: see [Offline CLI](../offline-cli.md#algorithms).

## Options

{{#include ../generated/cli/offline-keygen.md}}

## Examples

```bash
dwg-dnssec-signer keygen \
  --zone example. \
  --algorithm 13 \
  --role zsk \
  --out-dir keys/
```

```bash
dwg-dnssec-signer keygen \
  --zone example. \
  --algorithm mldsa44 \
  --role ksk \
  --out-dir keys/
```

```bash
dwg-dnssec-signer keygen \
  --zone update.example. \
  --algorithm 13 \
  --rrtype key \
  --out-dir sig0/
```

<details>
<summary>PKCS#8 sidecar</summary>

```bash
dwg-dnssec-signer keygen \
  --zone example. \
  --algorithm ed25519 \
  --role csk \
  --key-format pkcs8 \
  --out-dir keys/
```

</details>
