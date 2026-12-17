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

Ceremony recipe with directory layout:
[Air-gapped KSK example](../examples/offline-ksk.md).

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

## Ceremony commands

```bash
# Air gap — after keygen of the real KSK:
dwg-dnssec-signer ksk export-public --key /air/Kexample.com.+015+… --out-dir /media/online-keys/

# Online — build a KSR (ZSK DNSKEYs only):
dwg-dnssec-signer ksk request \
  --zone example.com. --key-dir /var/lib/signer/keys \
  -o /media/req.ksr --from now --to now+90d

# Air gap — review fingerprints, then sign:
dwg-dnssec-signer ksk sign \
  --ksr /media/req.ksr --key-dir /air/keys -o /media/resp.skr

# Online — verify against stubs and store:
dwg-dnssec-signer ksk import \
  --skr /media/resp.skr --key-dir /var/lib/signer/keys --zone example.com.

# Offline sign (opt-in):
dwg-dnssec-signer sign … --key-dir /var/lib/signer/keys \
  --skr /var/lib/signer/keys/<id>.skr --cds --cdnskey \
  --dnskey-ttl 3600 --cds-ttl 3600
```

Use the same DNSKEY/CDS TTL as the ceremony policy (`--dnskey-ttl` on
`ksk request`), or SKR matching will fail closed.

## Inline daemon

Strict opt-in in TOML:

```toml
[zones.offline_ksk]
enabled = true
# skr_path = "/var/lib/signer/keys/current.skr"  # optional; else .dwg-skr.json
# warn_before_secs = 1814400
# min_coverage_secs = 0
```

Import / inspect via control:

```bash
dwg-dnssec-signer-inline ctl skr-import example.com. --path /media/resp.skr
dwg-dnssec-signer-inline ctl skr-show example.com.
# REST: GET/POST /v1/zones/{apex}/skr
```

Host-local dry-run (no docker): `./demo/scripts/34-offline-ksk-ceremony.sh`.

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
