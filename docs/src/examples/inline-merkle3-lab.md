# Example: lab zone `zonemd-merkle3.`

The compose lab serves `zonemd-merkle3.` as a standing ~100,000-owner zone
with experimental MERKLE3 ZONEMD (private-use scheme 240) and
`publish_mode = "stream"`. Compose service `zonemd-merkle3-driver` sends one
unsigned UPDATE per second to the primary. The signer IXFRs, re-signs, and
refreshes the apex digest on each mutation.

SIMPLE ZONEMD on `demo.` stays periodic; see
[Periodic publish + ZONEMD](inline-periodic-zonemd.md). Scheme and publish
rules: [zones TOML](../reference/inline-toml/zones.md).

## Signer TOML (lab)

```toml
[[zones]]
name = "zonemd-merkle3."

[zones.denial]
mode = "nsec3optout"
ttl = 900                      # genzone SOA TTL / MINIMUM

[zones.signing]
journal = 256
publish_mode = "stream"
zonemd = "sha384"
zonemd_scheme = "merkle3"
```

Bootstrap writes ~100k unsigned owners into `demo/zones/primary/zonemd-merkle3.zone`.
Pause the 1 Hz changer with `docker compose stop zonemd-merkle3-driver`.

## AXFR a copy and validate (tools container)

From the repository:

```bash
./demo/scripts/00-bootstrap.sh
cd demo && docker compose up --build -d
# wait until distribution answers SOA, then:
./scripts/43-zonemd-merkle3-axfr.sh
```

Manual path in the tools shell (`docker compose exec tools bash`).
Distribution AXFR needs no TSIG. Dump the signed zone to a writable path
(`/zones` is mounted read-only):

```bash
lab-dig distribution zonemd-merkle3 SOA
lab-dig distribution zonemd-merkle3 ZONEMD +dnssec
# ZONEMD RDATA is serial, scheme 240, hash alg 1 (SHA-384), digest

dig @distribution zonemd-merkle3. AXFR +noall +answer +onesoa \
  > /tmp/zonemd-merkle3.signed

dwg-dnssec-signer verify \
  --zone zonemd-merkle3. \
  --input /tmp/zonemd-merkle3.signed \
  --publication
```

In-tree `verify` recomputes the MERKLE3 digest and checks signatures,
coverage, and NSEC3. BIND `dnssec-verify` still checks DNSSEC; scheme 240
is unknown to BIND, so RFC 8976 treats that ZONEMD RR as ignorable:

```bash
dnssec-verify -o zonemd-merkle3 -z -q /tmp/zonemd-merkle3.signed
named-checkzone zonemd-merkle3 /tmp/zonemd-merkle3.signed
```

Signer AXFR (TSIG) is the same signed generation:

```bash
lab-dig signer zonemd-merkle3 AXFR +noall +answer +onesoa \
  > /tmp/zonemd-merkle3.signer.signed
dwg-dnssec-signer verify --zone zonemd-merkle3. \
  --input /tmp/zonemd-merkle3.signer.signed --publication
```

The 1 Hz UPDATE keeps advancing the serial. Each AXFR is a point-in-time
copy; verify that dumped file.
