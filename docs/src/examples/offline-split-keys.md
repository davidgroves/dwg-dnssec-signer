# Example: offline KSK + ZSK with CDS and ZONEMD

Split KSK/ZSK (not a single CSK), emit parent-facing CDS, add ZONEMD, and
verify before the output lands.

## Layout

```text
work/
  zones/example.zone          # unsigned master
  keys/                       # BIND K*.key / K*.private
  out/example.signed
```

## Keys

```bash
mkdir -p work/keys work/out
dwg-dnssec-signer keygen \
  --zone example. --algorithm 13 --role ksk --out-dir work/keys/
dwg-dnssec-signer keygen \
  --zone example. --algorithm 13 --role zsk --out-dir work/keys/
```

Inspect DS for the parent (and optional CDS preview):

```bash
KSK=$(ls work/keys/Kexample.+013+*.key | head -1 | sed 's/\.key$//')
dwg-dnssec-signer ds --key "$KSK" --digest sha256 --cds --cdnskey
```

## Sign

```bash
dwg-dnssec-signer sign \
  --zone example. \
  --input work/zones/example.zone \
  --output work/out/example.signed \
  --key-dir work/keys/ \
  --denial nsec3optout \
  --memory-limit 8G \
  --tmpdir /var/tmp/dwg-spill --start-clean \
  --serial unixtime \
  --cds --cdnskey \
  --zonemd sha384 \
  --verify-after \
  --stats
```

Notes:

- `--zonemd` forces canonical output order.
- `--verify-after` checks the staged file before rename.
- Add `--trust-anchor work/keys/K….key` (or a parent DS file) if you want the
  apex DNSKEY authenticated during that check.

## Verify later

```bash
dwg-dnssec-signer verify \
  --zone example. \
  --input work/out/example.signed \
  --publication \
  --memory-limit 8G
```

See also: [`sign`](../reference/offline/sign.md), [rollover](../guides/rollover.md).
