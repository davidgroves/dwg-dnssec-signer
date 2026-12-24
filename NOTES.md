# Notes

Design rationale for the signers in this package. Operator docs:
[docs book](docs/src/SUMMARY.md). Build, layout, and tests:
[DEVELOPMENT.md](DEVELOPMENT.md).

## Purpose

The package ships three related binaries:

1. **Offline signer** (`dwg-dnssec-signer`, experimental) — batch from-scratch
   signing of text master files under an explicit peak-RSS limit. A practical
   replacement for BIND’s `dnssec-signzone` when the zone is enormous and
   the machine is not.
2. **Inline signer** (`dwg-dnssec-signer-inline`, experimental) — a
   **bump-in-the-wire** daemon. It sits between an unsigned primary and
   signed secondaries / validators: ingest via AXFR/IXFR or UPDATE, keep
   denial and RRSIGs current for small deltas, and serve AXFR/IXFR (plus
   NOTIFY, catalogs, control API, and related operator plumbing).
3. **Parent-agent** (`dwg-dnssec-parent-agent`, experimental) — parent DS
   automation. Pusher mode applies signer rollover hooks; parental mode
   polls child CDS/CDNSKEY/CSYNC and never calls the signer.

They share crypto, key formats, denial rules, and much of the DNSSEC
vocabulary, but they are separate binaries with separate runtime models.
Offline `sign` is the bulk / RSS path for TLD-scale resigns. Inline is for
continuous incremental signing of live zones. The rest of this note is about
why the offline path can stay within `--memory-limit`.

Signing a TLD-scale zone offline is not hard because of cryptography. It is
hard because classical signers build NSEC/NSEC3 denial-of-existence chains by
holding large portions of the zone — or the whole sorted name set — in RAM.
On a host with an 8 GiB RSS budget, that approach fails long before the first
RRSIG is written.

The offline goal is to **sign the largest zones from scratch under an
explicit peak-RSS limit**, with wall-clock performance good enough for
operational use.

## How memory stays bounded

The process RSS limit excludes the kernel page cache. Input uses bounded
reads, never a mapping of the whole zone. At 1 GiB and above the working
budget is 75% of `--memory-limit`; the rest is headroom for allocator
overhead, stacks and crypto scratch. Reservations follow allocations across
worker handoffs. A sampler tracks current RSS (`VmRSS` on Linux,
`PROC_PIDTASKINFO` on macOS). The final pre-publication check also requires
a nonzero kernel peak, even if the allocation has since been freed: Linux
`VmHWM` in KiB or Darwin `getrusage().ru_maxrss` in bytes. Linux uses jemalloc
to limit arena growth across workers; macOS uses its system allocator. Below
1 GiB the CLI warns once; the functional spill path has a working-set floor
and does not certify the requested RSS.

The pipeline never needs the whole zone in memory at once:

```
Parse → external canonical sort (spill sorted runs)
     → streaming scan (NSEC lookahead / NSEC3 tuple emission)
     → parallel RRSIG signing
     → sectioned or canonical output
```

### External sort (shard, spill, merge)

Owner RRs are grouped into **owner blocks** (one sort key per name, not per
record). Independent flat dumps can be divided into byte ranges after
checking every line. If a line depends on parser state, one streaming parser
carries the origin, owner and TTL through the entire master file. Presorted
input uses a rendezvous channel and checks owner order before grouping.

Each sort arena allows one outstanding spill, with space for both fragments.
Runs declare physical entry counts; each reader checks frame lengths, LZ4
decoding, entries, order and EOF. The heap merge limits fan-in by the
remaining bytes and available file descriptors. Intermediate passes preserve
entries; only the final pass coalesces records from equal owners. This keeps
the number of resident frames bounded even when input needs many runs.

### NSEC vs NSEC3

- **NSEC** needs one authoritative name of lookahead. While a cut waits for
  its successor, deferred glue beyond a small inline allowance goes to a
  sequential spool. Replay streams one owner at a time after the cut.
- **NSEC3** cannot do that. Hashed owners must be ordered by hash, not by
  name. The signer emits compact **24-byte tuples** (20-byte hash + bitmap id)
  into up to 256 buckets by hash prefix. A full bucket spills a sorted
  fragment. Bounded merges handle skew without reloading a whole bucket.
  The chain iterator holds one successor and saves the first hash for
  wraparound. The verifier independently joins actual and expected hashes
  from sorted fragments, including checks for omitted ancestors.

Opt-out omits insecure delegations and empty non-terminals (ENTs) leading
only to them. Each scan segment inherits the outermost active cut, so a
single large subtree can span many segments. Stitching connects the last
included name to the next included name, skipping entire opted-out segments.
Verification checks the predecessor's opt-out bit for each omission, including
the interval that wraps around the end of the chain.

## How it stays fast

Bounded memory alone would be useless if signing `.com` took overnight.
Several choices keep the path hot:

- **Owner blocks** shrink the sort index (~158M entries for `.com` instead of
  ~392M records).
- **Compressed spill runs** cut disk bandwidth. Optional Linux direct I/O
  uses aligned 16 KiB buffers for scratch files, truncating padded writes
  to the logical length.
- **Parallelism** across parse, sort, and especially RRSIG signing (Rayon /
  bounded job batches sized by owners, bytes, and task count). Ordered
  results occupy their slots until handed off, even if later jobs finish
  first. A two-batch writer queue applies backpressure.
- **Parsing** on little-endian AArch64 uses NEON to find the first structural
  character in a flat record, lowercase ASCII owners and check label boundaries.
  A semicolon ends the record; earlier quoting, escapes or parentheses require
  fallback. Admission and parsing use the same check. Short inputs, tails and
  other targets use the portable implementation.
- **NSEC3 hashing** uses AWS-LC's own CPU dispatch. A four-worker x86_64
  Criterion sample on a Ryzen AI 7 350 illustrates why batch tuning depends
  on the device and parameters: at 16 names without salt or extra iterations,
  serial took 0.92 µs versus 3.62 µs with Rayon; with four salt bytes and
  12 iterations it took 14.31 µs versus 8.63 µs. At 512 names Rayon won both
  comparisons. These are quick samples, not ARM tuning data. Keep the current
  batch threshold and codecs until native profiles show repeatable gains.
- **Sort-key layout** chosen so `memcmp` matches RFC 4034 canonical order —
  no expensive name comparisons in the hot sort/merge path.
- **Streaming output**: sectioned layout by default. Canonical order merges
  presentation streams by owner. Only ZONEMD generation needs the additional
  wire merge ordered by owner, type and RDATA. The CLI stages the result
  beside the destination and publishes by rename after checks and sync.
