# Offline CLI

Binary: `dwg-dnssec-signer`. Memory-bounded DNSSEC zone signer for very large
zones. See [Conventions](conventions.md) for typography, units, and exit codes.

## Synopsis

```text
dwg-dnssec-signer [OPTIONS] <COMMAND>
```

## Global options

{{#include generated/cli/offline.md}}

`--setup-autocomplete` installs bash/zsh completions for **all shipped
programs** (`dwg-dnssec-signer`, `dwg-dnssec-signer-inline`,
`dwg-dnssec-parent-agent`). Cannot be combined with a subcommand. Uses `$SHELL`
/ `$HOME`; writes under `~/.local/share/…` and updates `~/.bashrc` /
`~/.zshrc` idempotently (see [Native install](../install/native.md#shell-completions)).

Running with no arguments prints help (`arg_required_else_help`).

## Commands

| Command | Role |
|---------|------|
| [`sign`](offline/sign.md) | Sign a zone file |
| [`verify`](offline/verify.md) | Verify a signed zone |
| [`keygen`](offline/keygen.md) | Generate a DNSSEC key pair |
| [`ds`](offline/ds.md) | Print DS / CDS / CDNSKEY for a key |
| [`settime`](offline/settime.md) | Set BIND Publish/Activate/Inactive/Delete times |
| [`rollover`](offline/rollover.md) | Key rollover orchestration |
| [`ksk`](offline/ksk.md) | Air-gapped KSK ceremony (KSR / SKR) |
| [`genzone`](offline/genzone.md) | Synthetic com-like unsigned zone |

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
dwg-dnssec-signer --setup-autocomplete

# Typical offline sign (see sign page for full flags)
dwg-dnssec-signer sign \
  --zone com. --input zones/com.unsigned --output zones/com.signed \
  --key-dir keys/ --memory-limit 8G --denial nsec3optout
```
