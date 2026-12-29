# Zone text and binary formats

This page names the zone-data formats used by `dwg-dnssec-signer` and
`dwg-dnssec-signer-inline`, freezes the RFC 1035 text contracts that the
current parsers already implement, and specifies a project binary layout
(`dwgz` v1) for later convert / bootstrap / export work.

**Status:** text formats below describe current I/O. `dwgz`, format
sniffing, `convert`, and inline signed passthrough are specified here and
are **not implemented** in this tree yet. BIND / ldns / `named-checkzone`
remain the interop consumers of the expanded text forms.

See also [Offline vs inline](../appendix/offline-vs-inline.md),
[sign](offline/sign.md), [verify](offline/verify.md),
[`ctl zonefile`](ctl.md), and [Limits](../appendix/limits.md).

## Purpose

Zone files move between humans, offline sign, inline bootstrap, review
dumps, AXFR scratch, and backup. Today every public path is RFC 1035
presentation. Internal pipelines already convert that text to uncompressed
wire RDATA. A named text family plus a streamed binary file lets later
work:

- keep a stable human / interop form
- skip presentation decode on large reloads
- import an offline-signed zone into the inline daemon (default re-sign,
  or opt-in passthrough)

Readers of both text and `dwgz` use bounded sequential reads. The signer
does not `mmap` the input zone.

## Non-goals

- BIND raw / compressed zone files
- stdin / stdout zone streaming
- mmap of the input zone
- Replacing redb as the live inline store
- IXFR journal as a public file format
- Changing the default strip-and-re-sign rule

Scratch encodings (`DWGRUN01` sort spill, AXFR spool, ZONEMD wire spill,
inline redb codecs) stay internal. They are not `dwgz`.

## Current parsers and emitters

Three text parsers already exist:

| Parser | Accepts | Used by |
|--------|---------|---------|
| Master-file reader (`ZoneReader`) | `text/master` (and expanded text as a subset) | `sign`, inline zonefile bootstrap |
| Verify loader | `text/signed` only | `verify` |
| Signed-line ingest | `text/signed` | Inline fill of a locally signed master after bulk sign |

Emit is always expanded presentation: absolute lowercase owner, numeric
TTL, class `IN`, type mnemonic or `TYPE####` / `\#`. No `$ORIGIN` /
`$TTL`. `verify` and `ctl zonefile` already depend on this form.

`sign` ingest strips RRSIG / NSEC / NSEC3 / NSEC3PARAM and re-signs from
scratch. Inline ingress also drops ZONEMD and apex DNSKEY / CDS / CDNSKEY
/ CSYNC before local signing (or before unsigned serve).

## Text formats

These three names describe syntax already in the tree. They do not add a
fourth master-file dialect.

### Master (`text/master`)

RFC 1035 §5.1 plus the BIND extensions the parser already accepts. This is
the human / source format for unsigned or previously signed input.

Accepted:

- `$ORIGIN`, `$TTL`, `$INCLUDE`, `$GENERATE`
- comments (`;` to end of line outside quotes)
- parentheses and multi-line records
- quoted strings and escapes
- blank owner (leading space / tab reuses the previous owner)
- `@` and relative names (resolved against the current origin, lowercased,
  trailing dot)
- class `IN` only, before or after TTL
- TTL units `s` / `m` / `h` / `d` / `w`
- RFC 3597 `TYPE####` / `\#` for types without a native parser
- UTF-8; CRLF is accepted

`$INCLUDE` restores owner and origin after the nested file; TTL state
carries on. Nesting is capped by `--max-include-depth` (default 16). A
logical record is capped by `--max-zonefile-text` (default 524288).

Parallel parse is legal only when every line is independent (absolute
owner, no quotes / parentheses / directives). One stateful line forces the
serial general parser for the whole file.

Native presentation parse: A, AAAA, NS, CNAME, DNAME, PTR, MX, SRV, SOA,
TXT, APL, DS, CDS, DNSKEY, CDNSKEY, CAA, TLSA, SSHFP, ZONEMD, DELEG,
DELEGPARAM, DSYNC, NAPTR, SVCB, HTTPS. Other types use `TYPE####` / `\#`.

`text/master` is valid `sign` and inline bootstrap input. `verify` rejects
directives, relative names, and parentheses.

### Expanded unsigned (`text/unsigned`)

One RR per line:

```text
owner ttl IN type rdata
```

Rules:

- absolute lowercase owner with trailing dot
- numeric TTL in seconds
- class `IN`
- no `$` directives, no inherited owner / TTL, no parentheses required

Producers today: [`genzone`](offline/genzone.md), and `ctl zonefile` of a
zone served with `ingress.dnssec = "unsign"`. Inline bulk ingest also
writes this form after stripping a signed AXFR.

`text/unsigned` is valid `sign` and inline bootstrap input. SOA serial is
whatever the producer kept. DS at delegations, glue, and ordinary zone
data stay. DNSSEC signing material does not belong in this form: RRSIG,
NSEC, NSEC3, NSEC3PARAM, ZONEMD, DNSKEY, CDS, CDNSKEY, CSYNC.

### Expanded signed (`text/signed`)

Same line shape as `text/unsigned`, plus native RRSIG, NSEC, NSEC3,
NSEC3PARAM, DNSKEY, CDS, CDNSKEY, and ZONEMD.

Producers today: `sign` output, `ctl zonefile` of a signing zone (default
published view), and review-hold dumps.

Order:

- **sectioned** (default `sign` output): signed body in canonical owner
  order, then NSEC3 appended
- **canonical** (`--order canonical`, and whenever `--zonemd` is set):
  NSEC3 merged into owner order

`verify` requires this expanded form: one RR per line, absolute owners,
numeric TTLs, no `$` directives.

Signed native presentation: A, AAAA, NS, CNAME, DNAME, PTR, MX, SRV, SOA,
TXT, DS, CDS, DNSKEY, CDNSKEY, NSEC, NSEC3, NSEC3PARAM, RRSIG, ZONEMD,
DELEG, DELEGPARAM, NAPTR, SVCB, HTTPS. CAA, TLSA, SSHFP, CSYNC, DSYNC, and
APL also have native emitters. Remaining types emit `\#`.

### Known text gaps

These are current limitations. Later convert / sniff work should close
them:

- Signed AXFR dump (`sign --axfr-from`) presents records with the unsigned
  RR writer, which refuses RRSIG. File ingest of a signed master works
  because DNSSEC meta is stripped before presentation. A signed AXFR that
  still carries RRSIG is not a reliable `text/signed` dump today.
- `verify` rejects `text/master` directives.
- There is no documented sniff between `text/master` and expanded text.
  Expanded files are a subset of master syntax, so a master-file reader
  can load them; `verify` cannot load a master that still has directives.

## Binary format (`dwgz` v1)

A project format for compact, streamed zone snapshots. File suffix
`.dwgz`. Magic `DWGZONE1`. Integers are big-endian (DNS wire order).
Internal sort spill may stay little-endian; the public file does not copy
that scratch layout.

`dwgz` stores the same canonical RR form used after parse: owner, type,
TTL, uncompressed wire RDATA. Class is implicit `IN`. Sort keys are
recomputed on read from the wire owner. The file does not embed internal
sort-key bytes.

The RR payload is packed DNS records, not BIND raw, CBOR, or protobuf.
Optional compression wraps that RR stream in a standard zstd frame. gzip
remains a text-dump wrapper (`ctl zonefile --compress`), not a `dwgz`
body codec.

Signed and unsigned snapshots share one layout. The header flag says
whether DNSSEC meta RRs are present. The same `.dwgz` suffix is used for
compressed and uncompressed files.

### File layout

```text
+------------------+
| header           |  uncompressed DWGZONE1; magic sniff reads this first
+------------------+
| body             |  RR stream, or one zstd frame of that stream
+------------------+
| footer           |  SHA-256 of stored header+body (uncompressed)
+------------------+
```

The header is never compressed, so a reader can distinguish `dwgz` from
text with a short magic read and without mapping the file. Compression is
optional: the body is either the raw RR stream or one zstd frame of that
stream.

### Header

| Field | Type | Value |
|-------|------|-------|
| magic | 8 bytes | `DWGZONE1` |
| version | `u16` | `1` |
| flags | `u16` | bit 0: `1` = signed, `0` = unsigned; other bits reserved `0` |
| order | `u8` | `0` = input, `1` = sectioned, `2` = canonical |
| compression | `u8` | `0` = none, `1` = zstd |
| apex_len | `u8` | uncompressed wire length of the apex (1–255) |
| apex | `apex_len` bytes | uncompressed wire apex, labels lowercased |
| soa_serial | `u32` | SOA serial of this snapshot |
| record_count | `u64` | number of RR records in the decompressed stream |
| meta_len | `u16` | byte length of the metadata block |
| metadata | `meta_len` bytes | zero or more TLVs |

Reserved flag bits, unknown `order` / `compression` values, and a version
other than `1` fail closed.

Metadata TLVs:

| Field | Type |
|-------|------|
| type | `u16` |
| length | `u16` |
| value | `length` bytes |

| Type | Name | Value |
|------|------|-------|
| 1 | `denial_mode` | `u8`: `0` = NSEC, `1` = NSEC3, `2` = NSEC3 opt-out |
| 2 | `nsec3param` | NSEC3PARAM RDATA (uncompressed wire) |
| 3 | `zonemd` | ZONEMD RDATA (uncompressed wire) |
| 4 | `producer` | UTF-8: `offline-sign`, `inline-export`, or `convert` |
| 5 | `created_at` | `i64` Unix seconds |

Unknown TLV types are skipped. A truncated TLV fails closed. Optional
ZONEMD in metadata is a copy of the apex digest for a quick check; the
ZONEMD RR itself remains a zone record when present. Metadata is not a
substitute for the file checksum.

### Body: RR records

Uncompressed body, or the RR stream recovered from the zstd frame:

| Field | Type |
|-------|------|
| owner_len | `u8` (1–255) |
| owner | uncompressed wire name, labels lowercased |
| type | `u16` |
| ttl | `u32` |
| rdlen | `u16` |
| rdata | `rdlen` bytes, uncompressed wire |

Unknown types travel as wire RDATA (RFC 3597). Name-bearing RDATA uses
uncompressed names, lowercased per RFC 4034 §6.2. Compression pointers
are illegal.

`record_count` must equal the number of records in the decompressed RR
stream. The apex in the header must match the SOA owner. Every owner must
be at or below the apex.

Signed flag `1` means the snapshot is a signed zone: DNSKEY, denial, and
RRSIGs must be present, and a verifier can treat the body as
`text/signed` after presentation. Unsigned flag `0` means those signing
types must be absent. DS at delegations may appear in either form.

Canonical order (`order = 2`) is RFC 4034 owner order, then type, then
RDATA. A later reader may skip the external sort (the `--presorted`
equivalent) only when the header declares canonical order and the stream
checks out.

Input order (`order = 0`) preserves producer order. Sectioned order
(`order = 1`) matches default `sign` text output.

### zstd body

When `compression = 1`, the body is one standard zstd frame whose
decompressed content is the RR stream above. There is no project frame
header around that stream. A truncated frame, a frame that does not
decode, or a decompressed stream that ends mid-record fails closed.

zstd is already used by `ctl zonefile --compress`. Text dumps may keep
gzip / zstd wrappers as that command does today. Those wrappers are not
`dwgz`.

When `compression = 0`, the body is the raw RR stream with no compressor.

### Footer

| Field | Type | Value |
|-------|------|-------|
| sha256 | 32 bytes | SHA-256 of the stored header and stored body |

The footer is uncompressed and follows the body. The digest covers the
stored header and stored body (the zstd frame included as stored). A
mismatch fails closed.

For an uncompressed file, the reader consumes `record_count` records and
then the 32-byte footer. For a zstd file, the decoder finishes the zstd
frame, then reads the footer. Truncation before the footer, or extra
bytes after it, fails closed.

### Decode constraints

- Sequential bounded reads; no mmap of the input
- Honour `--memory-limit` / `[daemon].memory_limit` the same way text
  ingest does: large allocations come from the budgeted pools
- Peak RSS remains the memory metric; page cache is excluded

## Conversion and round-trips

Format conversion must preserve RR semantics: owner, type, class `IN`,
TTL, and RDATA. Presentation case of owners is lowercase on emit.

| From | To | Rule |
|------|----|------|
| `text/master` | `sign` | Strip RRSIG / NSEC / NSEC3 / NSEC3PARAM; emit `text/signed` (later also signed `dwgz`) |
| `text/signed` | `sign` | Same strip; re-sign from scratch |
| `text/signed` | strip unsigned | Drop RRSIG, NSEC, NSEC3, NSEC3PARAM, ZONEMD, DNSKEY, CDS, CDNSKEY, CSYNC; keep DS, glue, SOA serial; emit `text/unsigned` |
| `text/unsigned` | `sign` / inline bootstrap | Legal unsigned input |
| `text/signed` | `verify` | Expanded signed text only |
| any text form | `dwgz` | Parse to wire RRs; write header + body + footer |
| `dwgz` | expanded text | Present each RR; signed files use RRSIG-aware presentation |
| signed `dwgz` / `text/signed` | unsigned `dwgz` / `text/unsigned` | Same unsigned strip set |

BIND / ldns / `named-checkzone` consume the expanded text forms. They are
not expected to read `dwgz`.

`text/master` → expanded text expands directives, `$INCLUDE`, and
`$GENERATE`, lowercases owners, and writes numeric TTLs. The reverse
direction is not required: expanded text is already valid master input.

## Use cases

```mermaid
flowchart LR
  master[textMaster]
  unsigned[textUnsigned]
  signed[textSigned]
  binU[dwgzUnsigned]
  binS[dwgzSigned]
  offline[offlineSign]
  inlineResign[inlineStripResign]
  inlinePass[inlinePassthrough]
  master --> offline
  unsigned --> offline
  binU --> offline
  signed --> offline
  offline --> signed
  offline --> binS
  signed --> inlineResign
  binS --> inlineResign
  unsigned --> inlineResign
  binU --> inlineResign
  signed --> inlinePass
  binS --> inlinePass
```

- **Faster large-zone ingest.** Text parse of a TLD-scale master is a
  real cost. `dwgz` skips presentation decode. Size and parse-speed
  numbers belong to implementation measurement, not this spec.
- **Lossless interchange.** Convert master, expanded text, and `dwgz`
  without changing RR semantics. Text stays the BIND / ldns interop form;
  `dwgz` is the compact project form.
- **Offline sign output.** `sign` emits `text/signed` today. A later
  `--output-format dwgz` writes a signed snapshot `verify` can also
  accept.
- **Inline bootstrap.** An empty store or `rebootstrap` can load text
  today. Later it can load `dwgz` as well. The default path remains strip
  DNSSEC and re-sign with local keys.
- **Inline export / backup.** `ctl zonefile` stays presentation by
  default. A later binary dump fills the current backup gap:
  [`SignerDump`](../operate/backup-restore.md) stores state and keys;
  zone RRs are re-fetched from the primary after restore.
- **Review and AXFR scratch.** Review hold already writes expanded signed
  text. `dwgz` is optional for large review artifacts.
- **Presorted / canonical archives.** A canonical `dwgz` is a stable
  snapshot for compare, ZONEMD, and skip-sort reload.
- **Offline-to-inline cutover.** Offline signs a large zone once. Inline
  loads that snapshot. Default import re-signs with inline keys. Opt-in
  passthrough serves the imported RRSIGs and denial, then continues as a
  normal incremental signer.

## Inline import

Default stays the settled product rule: strip RRSIG / NSEC / NSEC3 /
NSEC3PARAM and re-sign from scratch.

Today inline bootstrap and AXFR already follow that rule for text / XFR.
The modes below are the intended contract once `dwgz` ingest and
passthrough exist. Until then, bootstrap remains a zonefile path or
upstream AXFR, and `ingress.dnssec` remains `strip_resign` or `unsign`.

### Default import (`strip_resign`)

- Input may be signed or unsigned, text or `dwgz`.
- Strip inbound RRSIG / NSEC / NSEC3 / NSEC3PARAM / ZONEMD and apex
  DNSKEY / CDS / CDNSKEY / CSYNC.
- Run the existing bulk path: write an unsigned master, sign with local
  keys, fill the store.
- Local `key_dir` keys publish. Imported RRSIGs are discarded.
- This is the supported way to load an offline-signed zone into a live
  inline signer that will keep signing.

### Unsigned serve (`unsign`)

- Same unsigned strip set as the signed → unsigned conversion above.
- Binary or text; no keys required.
- Matches current `ingress.dnssec = "unsign"`. See
  [Strip and serve unsigned](../examples/inline-unsign.md).

### Opt-in passthrough (cutover)

Purpose: offline signs a large zone once; inline takes over incremental
maintenance without a full resign at cutover.

Later surface (not implemented): `[zones.ingress].dnssec = "passthrough"`
or an equivalent bootstrap flag. Never the default.

Rules:

- Input must be signed (`text/signed` or signed `dwgz`) and include
  DNSKEY, denial, and RRSIGs.
- Verify before serve: `verify`-equivalent checks, ZONEMD if present,
  RRSIG windows still valid, denial mode matches `[zones.denial]`.
- Local private keys must match the published DNSKEY set that refresh
  will need. A mismatch fails closed.
- Fill the store through the signed ingest path, skipping the from-scratch
  sign pipeline.
- Keep the imported SOA serial.
- After load, the daemon is a normal signer: IXFR / UPDATE, RRSIG
  refresh, rollover, and publish proceed with local keys.
- `rebootstrap` of a passthrough zone re-runs the same checks.
- Catalog members inherit the template mode.
- Passthrough is refused for `unsign` zones.

## Future CLI and TOML

Named here so later implementation has a target. None of these surfaces
exist yet.

```text
dwg-dnssec-signer convert --input <INPUT> --output <OUTPUT> [--strip resign|unsign|keep]
dwg-dnssec-signer sign --output-format text|dwgz ...
dwg-dnssec-signer verify --input <INPUT>   # text/signed or signed dwgz
dwg-dnssec-signer-inline ctl zonefile <APEX> --format text|dwgz
```

- `sign` / `unsign` (when present) / `verify` / inline bootstrap sniff
  magic `DWGZONE1` versus text. A short magic read is enough; sniffing
  does not mmap the file.
- `convert --strip resign` drops the sign strip set; `unsign` drops the
  unsigned strip set; `keep` preserves every RR.
- Inline `[zones.ingress].dnssec = "strip_resign" | "unsign" | "passthrough"`.

## Open measurements

Implementation should record, without inventing numbers here:

- `dwgz` size versus expanded text for a com-like zone
- uncompressed versus zstd `dwgz` size and decode cost
- parse / decode throughput versus `text/master` and expanded text
- peak RSS of streamed `dwgz` ingest under `--memory-limit`
