# `verify`

Verify a signed zone for local consistency.

## Synopsis

```text
dwg-dnssec-signer verify [OPTIONS] --zone <ZONE> --input <INPUT>
```

## Description

Checks signatures, coverage, denial of existence, and ZONEMD. This is **local
consistency only** — no recursive trust path to a root TA unless you supply
`--trust-anchor`. For unsigned zones, or a combined zone-validity plus
signature check with `--stats`, use [`checkzone`](checkzone.md).

Input must be expanded text: one RR per line, absolute owners, numeric TTLs.

`verify` reports the same CNAME/DNAME shape errors and mixed RRset TTL errors
as `sign`, including data that remains below a DNAME. HTTPS, SVCB, and NAPTR
presentation is accepted.

`--publication` and `--multi-alg-rules` conflict. When neither is set, coverage
checks follow the zone’s published algorithms in a permissive local mode;
prefer an explicit policy for automation.

`--max-errors` (default 100) caps printed problems. `--max-line` (default
327680) caps accepted zonefile line length.

`--expire-in` fails the run if any currently valid RRSIG has less than the
given remaining lifetime (`7d`, `12h`, or bare seconds). Expired signatures
still fail the usual validity check first.

## Options

{{#include ../generated/cli/offline-verify.md}}

## Examples

```bash
dwg-dnssec-signer verify \
  --zone example. \
  --input zones/example.signed \
  --publication
```

```bash
dwg-dnssec-signer verify \
  --zone example. \
  --input zones/example.signed \
  --multi-alg-rules \
  --trust-anchor parent-ds.txt
```
