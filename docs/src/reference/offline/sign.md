# `sign`

Sign a zone file from scratch under an explicit peak-RSS limit.

## Synopsis

```text
dwg-dnssec-signer sign [OPTIONS] --zone <ZONE> --output <OUTPUT> (--input <INPUT> | --axfr-from <ADDRESS:PORT>)
```

## Description

Needs one apex SOA, apex NS, and usable keys for the chosen algorithms. The
signer strips existing RRSIG / NSEC / NSEC3 / NSEC3PARAM and re-signs. Output is
written beside the destination and renamed into place on success. The
destination must be a writable regular file or absent (not a symlink).

`sign` refuses illegal zone shape: a CNAME at the apex, more than one CNAME,
a CNAME beside other data, a second DNAME, or any owner below a DNAME.
NS-cut glue stays unsigned and published. Mixed TTLs in one RRset also fail
(RFC 2181). HTTPS, SVCB, and NAPTR may use native presentation; names in
those records are lowercased.

Unsigned input is either `--input` (zone file) or `--axfr-from` (TCP AXFR of
`--zone`). Those two sources are mutually exclusive. AXFR streams into a scratch
master under `--tmpdir` and then follows the same parse/sign path as a file.
`--tsig-file` is the preferred way to authenticate the transfer (BIND `key`
blocks). `--tsig-algo` / `--tsig-name` / `--tsig-value` also work but are hidden
from `--help`: secrets on argv are visible in process lists. TSIG flags require
`--axfr-from`. IPv6 sources use `[ADDRESS]:PORT`. IXFR is not used.

When the AXFR includes a ZONEMD record, `sign` verifies that digest (RFC 8976)
before stripping DNSSEC material. A mismatch rejects the transfer unless
`--ignore-bad-import-zonemd` is set.

Require `inception <= now < expiration`. `--jitter` adds a deterministic
nonnegative offset to expiration; the total interval including jitter must be
under 2³¹ seconds.

`--max-zonefile-text` (default 524288) caps a logical master-file record.
`--max-include-depth` (default 16) caps `$INCLUDE` nesting.

See also [Standards](../../appendix/standards.md) for multi-algorithm coverage
rules.

Option tables below are generated from clap short help. Longer notes for
selected flags appear in collapsible “Extended” blocks (see
[fragments](../fragments/README.md)).

## Options

{{#include ../generated/cli/offline-sign.md}}

## Examples

```bash
dwg-dnssec-signer sign \
  --zone example. \
  --input zones/example.zone \
  --output zones/example.signed \
  --key-dir keys/ \
  --denial nsec3optout \
  --memory-limit 8G \
  --serial unixtime \
  --cds --cdnskey \
  --cds-digest sha256 \
  --tui
```

`--cds-digest` selects CDS digest types (`sha256`, `sha384`, or
`sha256,sha384`). Default is SHA-256 only. Offline-KSK SKR CDS stays SHA-256.

`--tui` opens a full-screen progress dashboard for the signing process. See
the [offline sign tutorial](../../tutorials/offline-sign.md) for a prerecorded
`.com` example.

```bash
dwg-dnssec-signer sign \
  --zone example. \
  --axfr-from 192.0.2.53:53 \
  --tsig-file keys/transfer.key \
  --output zones/example.signed \
  --key-dir keys/
```

<details>
<summary>ZONEMD + verify-after + trust anchor</summary>

```bash
dwg-dnssec-signer sign \
  --zone example. \
  --input zones/example.zone \
  --output zones/example.signed \
  --key-dir keys/ \
  --zonemd sha384 \
  --trust-anchor keys/Kexample.+013+12345.key \
  --stats
```

</details>

<details>
<summary>Forced spill / debug scratch</summary>

```bash
dwg-dnssec-signer sign \
  --zone example. \
  --input zones/example.zone \
  --output zones/example.signed \
  --key-dir keys/ \
  --memory-limit 64M \
  --tmpdir /var/tmp/dwg-spill \
  --start-clean \
  --skip-clean \
  --direct-io
```

</details>
