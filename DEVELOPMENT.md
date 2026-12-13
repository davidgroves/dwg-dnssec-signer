# Development

Operator docs live in [README.md](README.md). Conventions for AI agents are in
[AGENTS.md](AGENTS.md).

## Build

The locked dependencies require Rust 1.89 or newer, including `keccak`
through the pinned Ed448 provider. Install a native C toolchain and Make
(`build-essential` on Debian/Raspberry Pi OS, Xcode Command Line Tools on
macOS). Use the ARM64 host toolchain on M-series Macs and 64-bit Pi 4/5
systems. Build on each Pi so Linux jemalloc sees the kernel page size;
a binary built for 4 KiB pages need not work on a 16 KiB Pi 5 kernel.
macOS uses the system allocator. No `target-cpu=native` or global SHA
extension is required.

```bash
cargo check --all-targets --locked
cargo build --release --locked
cargo build --release --locked --bin dwg-dnssec-signer-inline
cargo test --release --locked
cargo test --lib inline::
cargo bench --locked --bench sort_bench
```

Release profile uses thin LTO, `codegen-units = 1`, and `opt-level = 3`.
The inline daemon binary is auto-discovered from
`src/bin/dwg-dnssec-signer-inline.rs`.

### Native ARM validation

Run on each device, on the same filesystem and with the same worker count
for both builds. `force-scalar` disables only the signer's explicit NEON
parser kernels, not compiler vectorization or AWS-LC's own CPU dispatch.

```bash
rustc -vV
cargo test --release --locked --features force-scalar --lib
export RAYON_NUM_THREADS=4
cargo bench --locked --features force-scalar --bench parse_bench -- --save-baseline scalar
cargo bench --locked --bench parse_bench -- --baseline scalar
cargo bench --locked --bench sha1_bench
python3 -B scripts/stress_rss.py --quick
```

The parser cases cover hot flat records, master-file fallback and name
lengths around vector boundaries. The hash benchmark compares serial and
dispatched batches around 16 names, with and without extra iterations.
Repeat on each chip before changing thresholds. Profile signature and
digest conversion before switching codecs; require identical padding,
case and rejection behavior as well as a repeatable end-to-end gain.

The quick run needs Python 3.9+ and `cmp`. It builds both releases, signs
4,098 owners with a public Ed25519 test fixture and fixed clock, and checks
publication against its DNSKEY. It compares complete signed files at one
and four threads for NSEC and opt-out NSEC3 with SHA-384 ZONEMD, including
an 8 MiB forced-spill NSEC3 case. Only the 1 GiB cases gate RSS. Save the
CPU model, worker counts, wall time, owners/s, peak bytes and output hashes
from each run. This workload does not replace either Linux scale gate.

### Validation snapshot

On x86_64 Linux (AMD Ryzen AI 7 350, 16 logical CPUs), the locked
all-targets check passed with Rust 1.89.0 and the release suite passed on
stable. A four-worker Criterion `--quick` run measured 2.73 million flat
records/s and 2.42 million records/s with fallback. Both builds use the
portable parser on this host; differences here do not measure NEON.

One quick release run on that host, four workers, NSEC3 opt-out, 1 GiB:

- Default: sign 60 ms (67,911 owners/s, 202.7 MiB peak), verify 88 ms
  (46,222 owners/s, 33.3 MiB peak).
- `force-scalar`: sign 61 ms (67,031 owners/s, 204.7 MiB peak), verify
  79 ms (51,836 owners/s, 34.6 MiB peak).

Both ARM targets passed locked all-targets cross-checks. Linux ARM64 under
QEMU passed 86 library tests and produced byte-identical signed files with
one scalar worker and four NEON workers (NSEC and forced-spill NSEC3).
Both SHA-256 hashes matched the x86_64 run. Native Apple Silicon, Pi 4 and
Pi 5 runs are **unverified**.
Cross-checks do not test Darwin linking, APFS, native CPU dispatch, kernel
RSS accounting or performance. Run the commands above on each device.

## Tests

| Suite | Path | Role |
|-------|------|------|
| Unit / module | `src/**` | Sort keys, SIMD, crypto, denial helpers |
| Inline daemon | `src/inline/**` (`cargo test --lib inline::`) | Store parity, NSEC incr, resign shards, catalog parse, TOML config, serve TCP UPDATE/AXFR/IXFR, observe smoke |
| RFC / draft vectors | `tests/vectors.rs` | NSEC3, ECDSA/Ed25519/Ed448, ZONEMD, ML-DSA-44 |
| End-to-end sign | `tests/e2e_sign.rs` | Small zones through the full pipeline |
| Input fidelity | `tests/master_file.rs` | Expected wire records, BIND normalization, presorted order and stats |
| Signing and publication | `tests/signing_plan.rs`, `tests/publication.rs` | Lifecycle, roles, workspace safety, failed writes and preservation of existing output |
| Verification policy | `tests/verify_policy.rs`, `tests/denial_ttl.rs` | Clock, offline anchors, algorithm coverage, per-interval opt-out, generated and covering TTLs |
| Forced spill | `tests/forced_spill.rs` | Tiny `--memory-limit` → multi-run merge / tuple spill |
| Delegation matrix | `tests/delegation_matrix.rs` | Cuts, glue, ENTs, DNAME × denial modes; `verify` negative tests; BIND / dnspython when present |
| BIND interop | `tests/interop_bind.rs` | Local `dnssec-verify` / `ldns-verify-zone` when present |

Synthetic zones for local scale checks:

```bash
python3 scripts/gen_synthetic_zone.py --help
```

## Linux release gates

Run the locked release suite with `named-compilezone`, `dnssec-verify`,
`ldns-verify-zone` and Python `dnspython` installed for independent checks.
Optional interop tests skip when their tools are missing. The ordinary suite
does not require a `.com` snapshot or a BIND version supporting algorithm 18.

```bash
python3 -B scripts/stress_rss.py
```

Allow 12 GiB free under `OUT_DIR` (default `tmp/stress`). This generates six
million owners per case: full NSEC3, then one large delegation subtree with
NSEC and NSEC3. It signs and verifies with a fixed clock and Ed25519 key at
4 GiB and 1 GiB, checks counts and compares the complete signed files.
The verifier uses publication policy and the generated public key as an
offline anchor. Stress files are temporary.

### com.txt benchmark

Place the zone at `comzone/com.txt` (gitignored). Hard gate: peak RSS ≤ 8 GiB
with NSEC3 opt-out, algorithm 13 and 16 threads. Wall time is informational.

```bash
./scripts/bench_com.sh
# ZONE_FILE=... OUT_DIR=... ./scripts/bench_com.sh --quiet
# ./scripts/bench_com.sh --tui
```

Both gates rebuild the locked release binary. `scripts/measure_rss.py`
measures each child with `wait4`, independently of `--stats`, including
TUI runs. The `.com` script requires free space of at least four times the
input size and creates a private run directory under `tmp/bench` by default.
It retains the run's CSK, signed output, `measurement.log` and (outside TUI
mode) `sign.log`. Missing input, insufficient space or missing measurements
leave the gate **unverified**, never passed.

### Cleaning spill / bench output

Signed zones, spill runs, and bench keys land under `tmp/` (gitignored).
Successful runs empty `--tmpdir` (or remove the auto `$TMPDIR` work dir)
unless `--skip-clean`. A killed run, or `--skip-clean`, can leave spill
files behind; use `--start-clean` on the next run or:

```bash
./clean.sh
```

That removes `tmp/`, repo-root `spill/` if present, and the default OS temp
spill directories. It does not delete `comzone/`, `keys/`, or `target/`.
Do not run it while another signer or benchmark is using those directories.

## Pipeline

```
Validate keys and clock → parse → external canonical sort or checked presorted stream
     → streaming zone scan (NSEC lookahead / NSEC3 tuple emission)
     → parallel RRSIG signing
     → staged sectioned or canonical output (optional ZONEMD merge)
     → optional publication verification → sync and RSS gate → atomic rename
```

The hard problem is NSEC/NSEC3 chain construction without holding the whole
zone in RAM: out-of-core sort plus hash-prefix NSEC3 buckets that spill.

At supported limits each phase uses a shared `MemoryBudget` with 25%
headroom for allocation overhead, stacks and crypto. Reservations follow live
storage, including in-memory runs and spill workers. Input uses bounded reads,
never `mmap`. Tiny limits exercise spills with a minimum working allowance;
they are not RSS certification tests.

## Inline daemon

Experimental second binary for incremental signing. Operator surface:
[README.md](README.md) § Inline signer. Example config:
`examples/inline-multizone.toml`.

```
serve (--config | single-zone CLI)
  → load zones / catalog members into ZoneStore (memory or redb)
  → TCP(+UDP) accept → QNAME demux → UPDATE / AXFR / IXFR / NOTIFY
  → optional upstream refresh, outbound NOTIFY/DDNS
  → background resign shards
  → wide events (stdout) + optional Prometheus + optional OTLP/HTTP logs
```

| Concern | Path |
|---------|------|
| Binary / CLI | `src/bin/dwg-dnssec-signer-inline.rs` |
| TOML config | `src/inline/config.rs` |
| Multi-zone load / catalog sync | `src/inline/loader.rs`, `src/inline/catalog.rs` |
| Listen / demux / DNS opcodes | `src/inline/serve.rs` |
| Incremental NSEC / NSEC3 | `src/inline/nsec_incr.rs`, `src/inline/nsec3_incr.rs` |
| Zone store | `src/inline/store/` (`MemoryStore`, `RedbStore`) |
| Resign maintainer | `src/inline/resign.rs` |
| Observability | `src/inline/observe/` (`wide`, `metrics`, `otlp`) |
| Ingress / egress / TSIG | `src/inline/ingress.rs`, `egress.rs`, `notify.rs`, `tsig.rs` |

Observe init is first-wins (`OnceLock`). Serve unit tests may print JSON
lines when observe is uninitialized (pre-init stdout fallback). Metrics
scrape is a tiny HTTP/1.0 listener, not a full web stack. OTLP export uses
`ureq` (sync) with a bounded channel; no OpenTelemetry SDK.

Addresses: listen/metrics/upstream/peers accept IPv4, bracketed IPv6
(`[addr]:port`), or hostnames via `ToSocketAddrs`. Dual-stack listen is a
single `[::]:port` bind (OS IPv4-mapped / `bindv6only`); there is no dual
`0.0.0.0`+`::` listen list. Outbound NOTIFY binds a UDP socket per address
family so IPv6 peers work. See README § Addressing.

## Layout

| Path | Role |
|------|------|
| `src/cli/` | clap subcommands (`sign`, `verify`, `keygen`, `ds`) |
| `src/bin/dwg-dnssec-signer-inline.rs` | Incremental / inline daemon CLI |
| `src/inline/` | Inline store, serve, catalogs, resign, observe |
| `src/zonefile/` | Structural scan, fast path, general `$INCLUDE`/`$GENERATE` path |
| `src/name/` | Canonical sort-key codec and wire names |
| `src/rr/` | Owner blocks, type tables, TTL dictionary, type bitmaps |
| `src/sort/` | Sort arena, checked LZ4 spill runs, bounded multi-pass heap merge |
| `src/zone/` | Streaming scan: cuts, glue, occlusion, apex policy |
| `src/denial/` | NSEC lookahead; NSEC3 hash, tuples, chain |
| `src/crypto/` | Key files, Signer/Verifier, DS, keygen helpers |
| `src/sign/` | Batch signing pipeline and RRSIG formatting |
| `src/output/` | Staged presentation writer and ZONEMD digest |
| `src/verify/` | Memory-bounded verify |
| `src/mem/` | Budget, pools, aligned direct spill transport, RSS sampling and high-water checks |
| `src/simd/` | Byte classify, name helpers, SHA-1 kernels |
| `src/progress.rs` | Line / TUI / quiet progress (offline `sign` only) |
| `examples/` | Sample inline TOML (`inline-multizone.toml`) |
| `benches/` | Criterion: parse, sort, SHA-1 |
| `scripts/` | `bench_com.sh`, `stress_rss.py`, `measure_rss.py`, `gen_synthetic_zone.py` |
| `clean.sh` | Wipe `tmp/`, `spill/`, and leftover OS spill dirs |
| `tests/` | Integration-style suites and fixtures |

## Dependencies (selected)

| Crate | Use |
|-------|-----|
| `aws-lc-rs` | Algs 8, 13, 14, 15, 18 |
| `ed448-goldilocks` `=0.14.0-pre.15` | Alg 16 signing (pinned pre-release) |
| `domain` 0.12 | Rare RR types / fallback parse |
| `rayon` / `crossbeam-channel` | Parallel parse, sort, sign |
| `lz4_flex` | Spill-run frames |
| `redb` | Inline durable zone store |
| `serde` / `toml` / `serde_json` | Inline TOML config; wide-event JSON |
| `prometheus` | Inline metrics registry + text exposition |
| `ureq` | Inline OTLP/HTTP log export |
| `memchr`, `base64`, `hex` | Scanning and text codecs; `base64-simd` and `hex-simd` are not enabled in the pipeline |
| `clap`, `rustix`, `anyhow`, `thiserror` | CLI and OS I/O |
| `ratatui` / `crossterm` | Optional TUI progress |

Dev: `proptest`, `criterion`, `sha1` (oracle), `tempfile`, `assert_cmd`.

## Design notes

- **Sort key**: labels below the apex, closest-to-apex first, lowercased,
  `0x00`-terminated; `memcmp` equals RFC 4034 canonical order.
- **Owner blocks**: adjacent same-owner RRs share one key; index is ~158M
  entries for com instead of ~392M records.
- **NSEC**: constant memory via one-name lookahead.
- **NSEC3**: 24-byte tuples (20-byte hash + bitmap id); buckets by hash
  prefix; opt-out and ENT rules per RFC 5155; salt/iterations supported with
  non-zero iteration warnings (RFC 9276).
- **Keys**: BIND `K<zone>+<alg>+<tag>.key/.private` (v1.2; v1.3 seed for alg
  18). Publish/Activate/Inactive/Delete timing honoured at `--now`.
- **Output**: sectioned (default) or canonical. ZONEMD uses a canonical
  wire merge, then inserts the digest and signatures during presentation merge.
