# Tutorial: sign a zone offline

Goal: generate a CSK, sign a text master, and verify local consistency.

## Prerequisites

- `dwg-dnssec-signer` on `PATH` ([Native install](../install/native.md))
- A zone file with one apex SOA and apex NS (e.g. `example.com.zone`)

## Steps

```bash
dwg-dnssec-signer keygen \
  --zone example.com. --algorithm ecdsap256sha256 --role csk --out-dir keys/

dwg-dnssec-signer sign \
  --zone example.com. --input example.com.zone --output example.com.signed \
  --key-dir keys/ --denial nsec3optout \
  --memory-limit 8G --tmpdir /var/tmp/signer --stats

dwg-dnssec-signer verify \
  --zone example.com. --input example.com.signed --memory-limit 8G
```

`sign` writes beside the destination and renames into place on success.
Destination must be a writable regular file or absent (not a symlink).

## What just happened

- Existing RRSIG / NSEC / NSEC3 / NSEC3PARAM were stripped; the zone was
  re-signed from scratch.
- Peak process RSS stayed under `--memory-limit` (default `auto` ≈ half of
  RAM, cgroup-aware on Linux). Scratch spilled under `--tmpdir`.
- `verify` checks local consistency only (signatures, coverage, denial,
  ZONEMD). It is not recursive trust validation.

## Optional next steps

- Emit CDS/CDNSKEY: add `--cds` / `--cdnskey` on `sign`, or use `ds`.
- Publication checks: `--verify-after` and/or `--trust-anchor FILE`.
- External gates: `--review-unsigned` / `--review-signed` (see `examples/review/`).
- Recipes: [KSK+ZSK+CDS](../examples/offline-split-keys.md),
  [large zone / spill](../examples/offline-large-zone.md),
  [air-gapped KSK](../examples/offline-ksk.md),
  [Model 2 offline](../examples/multi-signer.md#offline-model-2-no-daemon).
- Flag reference: [Offline CLI](../reference/offline-cli.md) /
  [`sign`](../reference/offline/sign.md).
- Algorithm change: [Key and algorithm rollover](../guides/rollover.md).
