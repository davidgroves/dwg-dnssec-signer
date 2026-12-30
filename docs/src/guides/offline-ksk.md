# Offline (air-gapped) KSK

**Strict opt-in.** Default signing is unchanged: CSK or online KSK/ZSK with
private keys (or HSM handles) on the signer. This guide is only for operators
who keep the KSK private material on an air-gapped machine so a compromise of
the online signer cannot steal the KSK or force it to sign an attacker-chosen
DNSKEY set.

## Threat model

| Attacker controls | Cannot | Can still |
|-------------------|--------|-----------|
| Online signer host | Steal KSK private key; request signatures from the KSK | Forge zone data with the ZSK until the next ZSK roll; replay still-valid SKR bundles; push a malicious ZSK through a ceremony if review misses it |

Network HSMs reachable from the online host are **not** this model — the
online process must never be able to invoke the KSK.

## Opt-in checklist

1. Generate the KSK on the **air gap** (`keygen --role ksk`).
2. `ksk export-public` → copy the `Engine: offline` stub into the online
   `key_dir` (never copy the real `.private`).
3. Keep ZSK pairs on the online host as usual.
4. Ceremony: `ksk request` (online) → carry KSR → `ksk sign` (air gap) →
   carry SKR → `ksk import` (online).
5. Offline sign with `--skr <file>` (and matching `--dnskey-ttl` / CDS TTLs).
6. Inline: set `[zones.offline_ksk] enabled = true` **and** import an SKR.
   Presence of `.dwg-skr.json` alone does **not** enable the mode.

Without `--skr` / `enabled = true`, an `Engine: offline` stub is a hard error.
Use the same DNSKEY/CDS TTL as the ceremony policy (`--dnskey-ttl` on
`ksk request`), or SKR matching fails closed.

Runnable ceremony (directories, bash, inline TOML, `ctl skr-*`):
[Air-gapped KSK example](../examples/offline-ksk.md). Host-local dry-run:
`./demo/scripts/34-offline-ksk-ceremony.sh`. Compose lab zone `offline-ksk.`:
`./demo/scripts/47-offline-ksk-inline.sh` (provisioned by bootstrap).

## Rollover notes

With offline KSKs active:

- `csk` / `algorithm` / `emergency_revoke` rolls are refused
- KSK successors must be minted on the air gap and passed with `--successor`
- Prefer `ksk_double_ds` (or `ksk_double_ksk`) and pre-sign upcoming apex
  variants in one ceremony window
- Advances without a covering SKR set `AwaitingSkr` (fail-closed; not JFDI-able)

## What is deliberately not in v1

- BIND / Knot KSR format interop
- Carrying RRSIGs through the zone file / AXFR / UPDATE path (always strip)
- Network-reachable KSK or remote signing from the online host
- Multi-signer combined with offline KSK
