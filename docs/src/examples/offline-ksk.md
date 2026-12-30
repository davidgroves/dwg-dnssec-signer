# Example: air-gapped KSK ceremony

Strict opt-in. Threat model and checklist:
[Offline (air-gapped) KSK](../guides/offline-ksk.md).

## Layout

```text
air/keys/          # real KSK .key + .private (air gap only)
online/keys/       # ZSKs + Engine: offline KSK stub + SKR
media/             # USB / transfer directory
```

## Air gap — mint KSK and export stub

```bash
dwg-dnssec-signer keygen \
  --zone example. --algorithm 13 --role ksk --out-dir air/keys/

KSK=$(ls air/keys/Kexample.+013+*.key | head -1 | sed 's/\.key$//')
dwg-dnssec-signer ksk export-public --key "$KSK" --out-dir media/online-keys/
# Copy media/online-keys/* into online/keys/  (stub only — no real .private)
```

## Online — ZSK + KSR

```bash
dwg-dnssec-signer keygen \
  --zone example. --algorithm 13 --role zsk --out-dir online/keys/

dwg-dnssec-signer ksk request \
  --zone example. --key-dir online/keys/ \
  -o media/request.ksr \
  --from now --to now+90d \
  --dnskey-ttl 3600
```

## Air gap — sign KSR → SKR

```bash
dwg-dnssec-signer ksk sign \
  --ksr media/request.ksr \
  --key-dir air/keys/ \
  -o media/response.skr
```

## Online — import and sign

```bash
dwg-dnssec-signer ksk import \
  --skr media/response.skr \
  --key-dir online/keys/ \
  --zone example.

dwg-dnssec-signer sign \
  --zone example. \
  --input zones/example.zone \
  --output zones/example.signed \
  --key-dir online/keys/ \
  --skr online/keys/<id>.skr \
  --denial nsec3optout \
  --cds --cdnskey \
  --dnskey-ttl 3600 --cds-ttl 3600
```

Use the **same** DNSKEY/CDS TTL as the ceremony (`--dnskey-ttl` on `ksk request`)
or SKR matching fails closed.

## Inline opt-in

```toml
[zones.offline_ksk]
enabled = true
```

```bash
dwg-dnssec-signer-inline ctl skr-import example. --path /media/response.skr
dwg-dnssec-signer-inline ctl skr-show example.
```

Host dry-run (no docker): `./demo/scripts/34-offline-ksk-ceremony.sh`.
Compose lab standing zone: `offline-ksk.` (`[zones.offline_ksk]`;
`./demo/scripts/47-offline-ksk-inline.sh`).
