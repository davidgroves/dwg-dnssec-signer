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
cargo test --test inline_serve
cargo test --test inline_xfr_notify
cargo test --test zsk_roll_offline
cargo test --test inline_zsk_roll
cargo test --test inline_parent_roll -- --test-threads=1
# Or the prep-release cargo suite (sets DWG_REQUIRE_BIND_CONTAINER=1):
# ./scripts/release_integration.sh
cargo bench --locked --bench sort_bench
```

Inline XFR/NOTIFY validation uses the ISC BIND image when a container
runtime is present (skipped cleanly otherwise):

```bash
# optional overrides
export DWG_BIND_IMAGE=internetsystemsconsortium/bind9:9.21   # ≥9.21.28 for alg 18
export DWG_REQUIRE_BIND_CONTAINER=1   # fail if docker/podman/image missing
export DWG_SKIP_BIND_CONTAINER=1      # force skip
docker pull "$DWG_BIND_IMAGE"
cargo test --test inline_xfr_notify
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
| Inline daemon (unit) | `src/inline/**` (`cargo test --lib inline::`) | Store parity, NSEC incr, resign shards, catalog parse, TOML config, serve TCP UPDATE/AXFR/IXFR, observe smoke |
| Inline serve (integration) | `tests/inline_serve.rs` | Spawns `dwg-dnssec-signer-inline serve`: SOA/AXFR/UPDATE/IXFR (memory); redb serial across restart |
| Inline XFR/NOTIFY (integration) | `tests/inline_xfr_notify.rs` (+ `tests/inline_common/`) | Intensive AXFR/IXFR in/out, NOTIFY in/out, HMAC-SHA512 TSIG, NSEC3 wire, resign maintainer, catalogs, multi-zone, dual-daemon smoke; post-change validation via in-tree verify **and** ISC BIND 9.21 container (`named-checkzone` + `dnssec-verify -z`) when Docker/Podman is available |
| ZSK roll E2E | `tests/zsk_roll_offline.rs`, `tests/inline_zsk_roll.rs` | Full ZSK pre-publication via offline CLI and inline control |
| KSK/CSK parent-roll E2E | `tests/inline_parent_roll.rs` | Hook → parent-agent UPDATE/confirm/auto-ack; double-DS + double-KSK + CSK; CDS phase asserts; JFDI; in-process parent (BIND soft-verify) |
| RFC / draft vectors | `tests/vectors.rs` (+ `crypto::ed448` KAT) | RFC 6605 ECDSA, RFC 8080/errata 4935 Ed25519+Ed448 RRSIG KATs, RFC 8032 Ed448 empty msg, NSEC3, ML-DSA-44, MTL-ML-DSA-44 |
| End-to-end sign | `tests/e2e_sign.rs` | Small zones through the full pipeline |
| Input fidelity | `tests/master_file.rs` | Expected wire records, BIND normalization, presorted order and stats |
| Signing and publication | `tests/signing_plan.rs`, `tests/publication.rs` | Lifecycle, roles, workspace safety, failed writes and preservation of existing output |
| Verification policy | `tests/verify_policy.rs`, `tests/denial_ttl.rs` | Clock, offline anchors, algorithm coverage, per-interval opt-out, generated and covering TTLs |
| Forced spill | `tests/forced_spill.rs` | Tiny `--memory-limit` → multi-run merge / tuple spill |
| Delegation matrix | `tests/delegation_matrix.rs` | Cuts, glue, ENTs, DNAME × denial modes; `verify` negative tests; ISC BIND 9.21 container `dnssec-verify` (required unless `DWG_SKIP_BIND_CONTAINER=1`); dnspython when present |
| BIND interop | `tests/interop_bind.rs` | Local `dnssec-verify` / `ldns-verify-zone` for algs 8+13; soft-skip unless `DWG_REQUIRE_BIND_TOOLS=1` (prep-release) |
| Inline demo lab | [`demo/`](demo/README.md) | docker-compose lab (BIND primary → signer → secondary + validator + tools + Grafana LGTM); learning scripts — not a substitute for `cargo test` |

Synthetic com-like zones (SIMD emit; ~2.5% secure DS by default):

```bash
cargo build --release --locked --bin dwg-dnssec-signer
./target/release/dwg-dnssec-signer genzone \
  --owners 100000 --apex example. -o zones/bench.unsigned --progress
# Thin wrapper for older recipes (prefers in-tree binary):
python3 scripts/gen_synthetic_zone.py --help
```

## Performance and compliance tests

GitHub Actions **CI** (`.github/workflows/ci.yml`) runs `cargo check` /
`cargo test --locked` with `DWG_SKIP_BIND_CONTAINER=1` on every push/PR. That
is the default gate. The tiers below are **prep-release / manual** and are not
CI.

Interop tools (`named-compilezone`, `dnssec-verify`, `ldns-verify-zone`,
`dnspython`) soft-skip in the unit/integration suite unless a require flag is
set.

| Tier | When | Scale | Entry point |
|------|------|-------|-------------|
| CI | Every PR / push to `main` | Unit + integration (BIND skipped) | `.github/workflows/ci.yml` |
| Normal (inline) | Anytime you change incremental paths | ~100k owners | `demo/scripts/bench-0*.sh` |
| Release (cargo integration) | Prep-release / before offline gates | Daemon E2Es (incl. ZSK + KSK/CSK parent-roll) | `scripts/release_integration.sh` |
| Release (offline) | Prep-release only | Integration + 6M stress + real `.com` | `scripts/release_gates.sh` |
| Release (IXFR E2E) | Prep-release only | Large synthetic (default **25M** owners; push 50M–100M) | `scripts/ixfr_e2e_stress.py` |
| PDF report | After gates / benches | Assembles evidence | `scripts/release_performance_report.sh` |

### Prep-release checklist

Run in order before tagging a release. IXFR stress is **not** wired into
`release_gates.sh`; treat it as a required follow-on for any inline/IXFR change.

1. `./scripts/release_gates.sh` (integration → `stress_rss.py` → `.com` @ 8G)
2. `python3 scripts/ixfr_e2e_stress.py --help` then a full rapid/grow run on a
   machine with enough disk/RAM (see script defaults; raise owners for
   confidence)
3. Optional: `demo/scripts/bench-0*.sh` (~100k) and
   `./scripts/release_performance_report.sh`

### Normal: inline ~100k (demo stack)

Proves signing speed, update handling, and correctness under rapid changes on
**DDNS** and **AXFR/IXFR** paths. Needs Docker Compose (see
[`demo/README.md`](demo/README.md)). Not a CI gate.

```bash
# 1. Keys, TSIG, control token
./demo/scripts/00-bootstrap.sh

# 2. Replace stub bench.example with ~100k com-like owners (opt-in)
./demo/scripts/bench-00-genzone.sh
# optional: BENCH_OWNERS=100000 BENCH_SECURE_FRAC=0.025

# 3. Bring the lab up (or restart after regenerating the zone)
cd demo && docker compose up --build -d
docker compose restart primary signer
cd ..

# 4. Run the three proof scripts (JSON under demo/tmp/bench/<run>/)
./demo/scripts/bench-01-signing-speed.sh    # force AXFR + DDNS latency
./demo/scripts/bench-02-update-handling.sh  # DDNS batches + primary XFR bursts
./demo/scripts/bench-03-rapid-correctness.sh  # overlap + dnssec-verify

# Optional soft latency warnings (informational; verify failures still fail):
# BENCH_SOFT_UPDATE_P99_MS=500 BENCH_SOFT_XFR_MS=60000 ./demo/scripts/bench-01-signing-speed.sh
```

Grafana (http://127.0.0.1:13000) shows UPDATE / resign latency histograms.
Control API for forced refresh: http://127.0.0.1:19101 (Bearer token in
`demo/secrets/control.token`).

### Release: IXFR pipeline stress (large synthetic)

End-to-end path under load:

1. Primary `nsupdate` + NOTIFY → **start clock**
2. Signer IXFR → sign → NOTIFY secondary
3. Secondary IXFR completes → **stop clock**

Two stress dimensions (both matter):

| Phase | What it does |
|-------|----------------|
| `rapid` | 1-RR updates with high in-flight overlap (pipeline depth) |
| `grow` | Exponentially growing RR batches (1 → 2 → … → `grow-max`) |
| `mixed` | Rapid small fire **while** large batches are injected |

Break signals (recorded in `report.json`, not a soft failure): E2E timeout,
secondary serial lag, `nsupdate`/dig errors, signer `xfr_*` error metrics,
drain timeout. Journal depth on the stress zone is **512** so overlap can
build; overflow that forces secondary AXFR still shows up as lag/timeouts.

```bash
./demo/scripts/00-bootstrap.sh
# Aggressive default 25M owners; raise on big release boxes:
# IXFR_STRESS_OWNERS=50000000 ./demo/scripts/ixfr-stress-00-genzone.sh
./demo/scripts/ixfr-stress-00-genzone.sh

cd demo
docker compose up --build -d
# After first large load, wait until secondary serves ixfrstress.example SOA
cd ..

./demo/scripts/ixfr-stress-run.sh
# or: python3 -B scripts/ixfr_e2e_stress.py --phases rapid,grow,mixed

# Results: tmp/ixfr-e2e-stress/<stamp>/{report.json,samples.csv}
```

Useful knobs: `--rapid-inflight`, `--grow-max`, `--e2e-timeout`, `--lag-break`.
Expect multi-GiB zone files and a long initial AXFR bootstrap before timing
starts.

### Release: cargo integration (prep-release)

Fail-fast daemon/rollover suite before the expensive offline gates. Builds
offline + inline + parent-agent bins, then runs RFC crypto vectors, BIND/ldns
interop for headline algs 8+13 (`DWG_REQUIRE_BIND_TOOLS=1`), inline serve/XFR,
ZSK rolls, and KSK/CSK parent-roll E2Es. Sets `DWG_REQUIRE_BIND_CONTAINER=1`
unless `DWG_SKIP_BIND_CONTAINER=1`.

```bash
./scripts/release_integration.sh
# faster local iteration:
RELEASE_INTEGRATION_DEBUG=1 ./scripts/release_integration.sh
# included automatically as the first stage of:
./scripts/release_gates.sh
# offline-only re-run:
SKIP_INTEGRATION=1 ./scripts/release_gates.sh
```

### Release: offline stress + `.com` (prep-release only)

Needs a `.com` snapshot at `zones/com.unsigned` (preferred) or
`comzone/com.txt` (both gitignored). Hard gate on `.com`: peak RSS **≤ 8 GiB**,
NSEC3 opt-out, alg 13, 16 threads. Wall time is informational.
`release_gates.sh` runs cargo integration first, then these offline gates.

```bash
# One shot (integration + stress_rss.py + bench_com.sh)
./scripts/release_gates.sh
# or separately:
./scripts/release_integration.sh
python3 -B scripts/stress_rss.py
./scripts/bench_com.sh
# ZONE_FILE=... OUT_DIR=... ./scripts/bench_com.sh --quiet
# ./scripts/bench_com.sh --tui
```

`stress_rss.py` needs ~12 GiB free under `OUT_DIR` (default `tmp/stress`):
6M owners per case (full NSEC3; then one large cut with NSEC and NSEC3),
sign+verify at 4 GiB and 1 GiB, count checks, byte-for-byte parity.
`bench_com.sh` needs free space ≥ 4× the input size; writes
`tmp/bench/com.*/` with CSK, signed zone, `measurement.log`, and (non-TUI)
`sign.log`. Both rebuild the locked release binary. Missing input,
insufficient space, or missing RSS measurements leave the gate
**unverified**, never passed.

Quick scalar/default parity (not the full stress gate):

```bash
python3 -B scripts/stress_rss.py --quick
```

### Release performance & compliance PDF

Assembles a branded HTML scorecard and PDF with:

- large PASS/FAIL table (green ticks / red crosses)
- requirement vs achieved numbers for each gate
- SVG graphs (`.com` RSS headroom, stress RSS vs limit, wall times, inline latency)

Output is under `tmp/release-reports/` and **must never be committed**
(gitignored). PDF is printed via headless Chrome from the HTML.

```bash
# From latest evidence (and optional inline JSON)
./scripts/release_performance_report.sh
./scripts/release_performance_report.sh --include-inline

# Cargo integration only (no .com), then PDF
./scripts/release_performance_report.sh --run-integration

# Full gates (integration + stress + .com), then PDF
./scripts/release_performance_report.sh --run-gates

# Full prep-release package: gates + inline evidence + PDF
./scripts/release_performance_report.sh --run-gates --include-inline
```

Requires Google Chrome / Chromium for PDF. HTML is always written
(`release-performance-compliance.html`) and can be opened directly.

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
  → background resign shards + optional periodic publish timer
  → wide events (stdout) + optional Prometheus + optional OTLP/HTTP logs
  → optional control REST API (axum on a dedicated tokio runtime thread)
```

Publish modes (`signing.publish_mode`): **stream** (default) journals and
NOTIFYs on every mutation; **periodic** keeps a secondary-visible snapshot
and coalesces SOA/IXFR/NOTIFY on `publish_interval`. UPDATE / resign /
ingress all go through `ZoneRuntime::after_mutation`. With
`[daemon].memory_limit`, zones must use redb; AXFR streams via store
cursors; periodic publish uses durable published tables (`pdata`/…) instead
of an in-RAM clone.

| Concern | Path |
|---------|------|
| Binary / CLI | `src/bin/dwg-dnssec-signer-inline.rs` |
| TOML config | `src/inline/config.rs` |
| Multi-zone load / catalog sync | `src/inline/loader.rs`, `src/inline/catalog/` (incl. draft-axu XFR props) |
| Listen / demux / DNS opcodes | `src/inline/serve.rs` |
| Periodic publish | `src/inline/publish.rs`, `ZoneRuntime` in `serve.rs` |
| Incremental NSEC / NSEC3 | `src/inline/nsec_incr.rs`, `src/inline/nsec3_incr.rs` |
| Zone store | `src/inline/store/` (`MemoryStore`, `RedbStore`) |
| Resign maintainer | `src/inline/resign.rs` |
| Observability | `src/inline/observe/` (`wide`, `metrics`, `otlp`) |
| Control REST API | `src/inline/control/` (axum/tokio island; DNS/metrics stay sync) |
| Control OpenAPI / docs UI | `src/inline/control/openapi.rs` (`utoipa`, `/docs`, `/redoc`, `/openapi.json`) |
| Ingress / egress / TSIG | `src/inline/ingress.rs`, `egress.rs`, `notify.rs`, `tsig.rs` |

Observe init is first-wins (`OnceLock`). Serve unit tests may print JSON
lines when observe is uninitialized (pre-init stdout fallback). Metrics
scrape is a tiny HTTP/1.0 listener, not a full web stack. The control plane
is the sole tokio/axum island (`[daemon].control_listen` + Bearer token;
`dwg-dnssec-signer-inline ctl`). OTLP export uses `ureq` (sync) with a
bounded channel; no OpenTelemetry SDK.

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
| `demo/` | Interactive compose lab + scripts ([`demo/README.md`](demo/README.md)) |
| `benches/` | Criterion: parse, sort, SHA-1 |
| `scripts/` | `bench_com.sh`, `release_integration.sh`, `release_gates.sh`, `release_performance_report.sh`, `ixfr_e2e_stress.py`, `stress_rss.py`, `measure_rss.py`, `gen_synthetic_zone.py` (wraps `genzone`) |
| `clean.sh` | Wipe `tmp/`, `spill/`, and leftover OS spill dirs |
| `tests/` | Integration-style suites and fixtures |

## Dependencies (selected)

| Crate | Use |
|-------|-----|
| `aws-lc-rs` | Algs 8, 13, 14, 15, 18 (and 19's underlying ML-DSA-44) |
| `cshake` | Alg 19 MTL leaf/internal hashing |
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
- **Key rollover**: BIND timings remain the signing authority
  ([`SigningPlan`](src/sign/rrsig.rs)). Orchestration lives in
  [`src/crypto/rollover/`](src/crypto/rollover/) (RFC 6781 methods, RFC 7583
  intervals incl. `ids` after parent ack, phase machine, `.dwg-rollover.json`
  sidecar). Parental DS steps require explicit `rollover.ack parent_ds_seen` /
  `parent_ds_remove_seen` (hooks deliver `rollover.parent_ds_needed` but never
  auto-complete — the parent agent confirms via parent query, cross-checks
  `GET …/rollover/ds`, then acks). Optional HMAC `X-DWG-Signature` via
  endpoint `secret_file` / agent `--hook-secret-file` (required off-loopback).
  Revoked DNSKEY flags 384/385 round-trip through keyfile load. `[hooks]` TOML
  is wired through control start/advance/ack. CDS/CDNSKEY are phase-aware (drop
  old at `cds_remove_old`; optional `CDS 0 0 0 0` via `cds_delete_all`). JFDI
  (`--jfdi` / `X-DWG-JFDI`) forces one phase past gates with a loud audit
  trail; `--force-reason` is gone. Domain helpers:
  [`src/inline/rollover_api.rs`](src/inline/rollover_api.rs),
  [`src/inline/keys.rs`](src/inline/keys.rs),
  [`src/inline/parent_ds.rs`](src/inline/parent_ds.rs),
  [`src/inline/parent_agent/`](src/inline/parent_agent/).
  CLI: `settime`, `rollover status|start|advance|ack|abort|ds|show`.
  Cargo E2E: `cargo test --test inline_parent_roll` (in-process parent;
  BIND container only for optional verify).
- **Output**: sectioned (default) or canonical. ZONEMD uses a canonical
  wire merge, then inserts the digest and signatures during presentation merge.
