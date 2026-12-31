# `checkzone`

Check that a zone is RFC-valid and, when it is signed, that every signature
and the denial chain are valid.

## Synopsis

```text
dwg-dnssec-signer checkzone [OPTIONS] --zone <ZONE> --input <INPUT>
```

## Description

`checkzone` is the operator check for both unsigned and signed zones. Input
may be `text/master` (`$ORIGIN`, relative names, parentheses) or the expanded
`text/signed` form emitted by `sign`.

If the zone has no DNSKEY, RRSIG, NSEC, NSEC3, or NSEC3PARAM records, only
zone-validity rules run. Any of those records means the zone is treated as
signed: signatures, coverage, denial of existence, and ZONEMD must all be
valid. A partially signed zone fails.

`--tui` opens the same full-screen progress dashboard as `sign` (parse, sort,
zone checks, joins, signatures). `--progress-lines` prints one update per
line. `--quiet` suppresses progress.

`--stats` writes a TOML document on stderr, including the soonest-to-expire
signature, a remaining-lifetime histogram, and the percentage of signed
delegations. Stats are printed even when the check fails.

`--expire-in`, `--publication`, `--multi-alg-rules`, `--trust-anchor`, and
`--now` apply to the signed path and match `verify`.

## Options

{{#include ../generated/cli/offline-checkzone.md}}

## Examples

```bash
dwg-dnssec-signer checkzone \
  --zone example. \
  --input zones/example.zone
```

```bash
dwg-dnssec-signer checkzone \
  --zone example. \
  --input zones/example.signed \
  --stats \
  --tui
```
