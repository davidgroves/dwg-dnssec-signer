# Offline CLI

Binary: `dwg-dnssec-signer`. Memory-bounded DNSSEC zone signer for very large
zones. See [Conventions](conventions.md) for typography, units, and exit codes.

## Synopsis

```text
dwg-dnssec-signer <COMMAND>
```

Running with no arguments prints help (`arg_required_else_help`).

## Commands

| Command | Role |
|---------|------|
| [`sign`](offline/sign.md) | Sign a zone file or AXFR |
| [`verify`](offline/verify.md) | Verify a signed zone |
| [`checkzone`](offline/checkzone.md) | Check unsigned or signed zone validity, signatures, and stats |
| [`keygen`](offline/keygen.md) | Generate a DNSSEC or SIG(0) key pair |
| [`ds`](offline/ds.md) | Print DS / CDS / CDNSKEY for a key or zone DNSKEYs |
| [`settime`](offline/settime.md) | Set BIND Publish/Activate/Inactive/Delete times |
| [`revoke`](offline/revoke.md) | Set the RFC 5011 REVOKE bit on a DNSKEY |
| [`nsec3-hash`](offline/nsec3-hash.md) | Hash owner names with NSEC3 |
| [`tsig-keygen`](offline/tsig-keygen.md) | Generate a BIND TSIG key block |
| [`rollover`](offline/rollover.md) | Key rollover orchestration |
| [`ksk`](offline/ksk.md) | Air-gapped KSK ceremony (KSR / SKR) |
| [`keys`](offline/keys.md) | Key store import/export and sealed KeyBundle transport |
| [`genzone`](offline/genzone.md) | Synthetic com-like unsigned zone |
| [`completion`](offline/completion.md) | Install bash/zsh completions for all shipped programs |

Raw clap help: [Generated help](generated/README.md) (`offline-help.txt`).

## Algorithms

Accepted by `--algorithm` / related flags (name or number, case-insensitive):

| Number | Names |
|--------|-------|
| 8 | `RSASHA256` (RSA below 2048 bits unsupported) |
| 13 | `ECDSAP256SHA256`, `ECDSAP256` |
| 14 | `ECDSAP384SHA384`, `ECDSAP384` |
| 15 | `ED25519` |
| 16 | `ED448` |
| 18 | `MLDSA44`, `ML-DSA-44` |
| 19 | `MTLMLDSA44`, `MTL-ML-DSA-44`, `ML-DSA-44-MTL-SHAKE-128` |

Digest names for [`ds`](offline/ds.md): `2` / `sha256` / `SHA-256`; `4` /
`sha384` / `SHA-384`.

## Examples

```bash
# Completions for offline + inline + parent-agent (bash or zsh)
dwg-dnssec-signer completion

# Typical offline sign (see sign page for full flags)
dwg-dnssec-signer sign \
  --zone com. --input zones/com.unsigned --output zones/com.signed \
  --key-dir keys/ --memory-limit 8G --denial nsec3optout
```
