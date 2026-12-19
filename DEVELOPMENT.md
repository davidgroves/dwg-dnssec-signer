# Development

Operator docs: [README.md](README.md) (install / quick starts / doc map) and
the [docs book](docs/src/SUMMARY.md) (full runbooks). Conventions for AI
agents are in [AGENTS.md](AGENTS.md). Commit vs tagged-release checks are in
[RELEASE.md](RELEASE.md).

Clap inventories for the book (short `--help` text + optional longer
fragments) are regenerated with `./scripts/docs_generate_reference.sh`; CI
runs `--check` on docs/CLI changes. See
[docs/src/reference/generated/README.md](docs/src/reference/generated/README.md).

## Build

The locked dependencies require Rust 1.100 or newer, including `keccak`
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
cargo test --test inline_ddns
cargo test --test zsk_roll_offline
cargo test --test inline_zsk_roll
cargo test --test inline_parent_roll -- --test-threads=1
# Or the prep-release cargo suite (sets DWG_REQUIRE_BIND_CONTAINER=1):
# ./scripts/release_integration.sh
cargo bench --locked --bench sort_bench
```

### Pre-commit hooks

Optional local gates (same as CI fmt/clippy) via
[pre-commit](https://pre-commit.com/). One-time per clone:

```bash
# pipx install pre-commit   # or your distro package
pre-commit install
```

On commits that touch `*.rs` / `Cargo.toml` / `Cargo.lock`, hooks run
`cargo fmt --all -- --check` then
`cargo clippy --all-targets --locked -- -D warnings`.
Bypass with `git commit --no-verify` or
`SKIP=cargo-fmt,cargo-clippy git commit ...`.
Run manually with `pre-commit run --all-files`.

Inline XFR/NOTIFY validation uses the ISC BIND image when a container
runtime is present (skipped cleanly otherwise):

```bash
# optional overrides
export DWG_BIND_IMAGE=internetsystemsconsortium/bind9:9.21   # ≥9.21.28 for alg 18
export DWG_REQUIRE_BIND_CONTAINER=1   # fail if docker/podman/image missing
export DWG_SKIP_BIND_CONTAINER=1      # force skip
docker pull "$DWG_BIND_IMAGE"
cargo test --test inline_xfr_notify
cargo test --test inline_ddns
```

Release profile uses thin LTO, `codegen-units = 1`, and `opt-level = 3`.
The inline daemon binary is auto-discovered from
`src/bin/dwg-dnssec-signer-inline.rs`.

### Native ARM validation

Run on each device, on the same filesystem and with the same worker count
for both builds. `force-scalar` disables only the signer's explicit NEON
parser kernels, not compiler vectorization or AWS-LC's own CPU dispatch.

**Project-owned evidence path (preferred):** GitHub Actions
[`.github/workflows/arm-evidence.yml`](.github/workflows/arm-evidence.yml)
(`workflow_dispatch` on `ubuntu-24.04-arm`, same runner family as
`release.yml` linux-aarch64). It runs
[`scripts/arm_evidence.sh`](scripts/arm_evidence.sh) — force-scalar lib
tests + `stress_rss.py --quick` — and uploads `tmp/arm-evidence/` as an
artifact. Optional Criterion benches via the `run_benches` input /
`RUN_BENCHES=1`. Do **not** put this on every PR (Track A stays on
`ubuntu-latest`). QEMU aarch64 is **not** ARM evidence (no native
dispatch / RSS). A Raspberry Pi is optional only for Pi-specific claims
(especially Pi 5 **16 KiB** page size / jemalloc); it is not the
submission path.

```bash
# Local / self-hosted equivalent of the CI checklist:
./scripts/arm_evidence.sh
# RUN_BENCHES=1 ./scripts/arm_evidence.sh   # Criterion parse/sha1

# Full manual checklist (same ideas; benches always on):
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
all-targets check passed with Rust 1.100.1 and the release suite passed on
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
Both SHA-256 hashes matched the x86_64 run. Prefer the `arm-evidence`
workflow (or a real aarch64 host) over QEMU for native NEON / jemalloc
claims. Native Apple Silicon binaries are built in `release.yml`
(`macos-15`); that is Darwin packaging evidence, not Linux NEON. Pi 4/5
page-size canaries remain optional extras.
Cross-checks do not test Darwin linking, APFS, native CPU dispatch, kernel
RSS accounting or performance. Run the commands above on each device.

## Tests

| Suite | Path | Role |
|-------|------|------|
| Unit / module | `src/**` | Sort keys, SIMD, crypto, denial helpers |
| Inline daemon (unit) | `src/inline/**` (`cargo test --lib inline::`) | Store parity, NSEC incr, resign shards, catalog parse, TOML config, serve TCP UPDATE/AXFR/IXFR, observe smoke |
| Inline serve (integration) | `tests/inline_serve.rs` | Spawns `dwg-dnssec-signer-inline serve`: SOA/AXFR/UPDATE/IXFR (memory); redb serial across restart |
| Inline XFR/NOTIFY (integration) | `tests/inline_xfr_notify.rs` (+ `tests/inline_common/`) | Intensive AXFR/IXFR in/out, NOTIFY in/out, HMAC-SHA512 TSIG, NSEC3 wire, resign maintainer, catalogs, multi-zone, dual-daemon smoke; post-change validation via **in-tree** verify **and** independent ISC BIND 9.21 container (`named-checkzone` + `dnssec-verify -z`) when Docker/Podman is available |
| Inline DDNS (integration) | `tests/inline_ddns.rs` | RFC 2136 UPDATE in (prereqs, deletes, ACL, TSIG) and DDNS out to a mock peer; Track B via `release_integration.sh`. Operationally **UNRECOMMENDED** versus AXFR/IXFR |
| ZSK roll E2E | `tests/zsk_roll_offline.rs`, `tests/inline_zsk_roll.rs` | Full ZSK pre-publication via offline CLI and inline control (in-tree) |
| Roll candidate E2E | `tests/inline_candidate.rs` (+ `inline::candidate` unit tests) | Propose → `review_listen` AXFR / GET / discard; UPDATE invalidates; re-propose → commit; wired into `release_integration.sh` |
| KSK/CSK parent-roll E2E | `tests/inline_parent_roll.rs` | Hook → parent-agent UPDATE/confirm/auto-ack; double-DS + double-KSK + CSK; CDS phase asserts; JFDI; in-process parent; soft independent BIND `dnssec-verify` of child |
| RFC / draft vectors | `tests/vectors.rs` (+ `crypto::ed448` KAT) | RFC 6605 ECDSA, RFC 8080/errata 4935 Ed25519+Ed448 RRSIG KATs, RFC 8032 Ed448 empty msg, NSEC3, ML-DSA-44, MTL-ML-DSA-44 |
| Alg 19 MTL interop | `tests/mtl_interop.rs` | Independent Verisign `pqc_ldns` verify of draft-07 MTL-ML-DSA-44 zones; soft-skip without image unless `DWG_REQUIRE_PQC_LDNS=1` (see RELEASE.md § Optional evidence). Image pins: [`scripts/interop/verisign/`](scripts/interop/verisign/) |
| End-to-end sign | `tests/e2e_sign.rs` | Small zones through the full pipeline (in-tree) |
| Input fidelity | `tests/master_file.rs` | Expected wire records, BIND normalization, presorted order and stats |
| Signing and publication | `tests/signing_plan.rs`, `tests/publication.rs` | Lifecycle, roles, workspace safety, failed writes and preservation of existing output |
| Verification policy | `tests/verify_policy.rs`, `tests/denial_ttl.rs` | Clock, offline anchors, algorithm coverage, per-interval opt-out, generated and covering TTLs (in-tree; optional host `dnssec-verify` in denial TTL) |
| Forced spill | `tests/forced_spill.rs` | Tiny `--memory-limit` → multi-run merge / tuple spill |
| Delegation matrix | `tests/delegation_matrix.rs` | Cuts, glue, ENTs, DNAME × denial modes; in-tree `verify` negative tests; **independent** ISC BIND 9.21 container `dnssec-verify` (required unless `DWG_SKIP_BIND_CONTAINER=1`); optional dnspython ZONEMD |
| BIND / ldns interop | `tests/interop_bind.rs` | **Independent** host `dnssec-verify` **and** `ldns-verify-zone` for algs 8+13; soft-skip unless `DWG_REQUIRE_BIND_TOOLS=1` (prep-release) |
| Inline demo lab | [`demo/`](demo/README.md) | docker-compose lab (BIND primary → signer → distribution + validator + tools + Grafana LGTM); `bench-03` / alg18 scripts use tools-container `dnssec-verify` — not a substitute for `cargo test` |
| Control UI browser E2E | [`ui/`](ui/README.md), [`demo/scripts/ui-e2e.sh`](demo/scripts/ui-e2e.sh) | Playwright (Chromium) against lab `ui-proxy` (`:19180`). Lab-only middle tier; not Track A / CI. Optional Track B via `RUN_UI_E2E=1` or `do-release.sh --ui-e2e`. Smoke by default; `UI_E2E_MUTATE=1` for rolls / freeze / settings. |
| Container system tests | [`integration-tests/`](integration-tests/TESTING.md) | Cascade-style `./act-wrapper` suite: in-image BIND/Knot/NSD + hard `dnssec-verify`/`ldns-verify-zone` on **small zones**; IXFR apply-and-compare; mid-roll verify. Required Track B stage via `scripts/run_system_tests.sh`. Not PR CI. |

Synthetic com-like zones (SIMD emit; ~2.5% secure DS by default):

```bash
cargo build --release --locked --bin dwg-dnssec-signer
./target/release/dwg-dnssec-signer genzone \
  --owners 100000 --apex example. -o zones/bench.unsigned --progress
# Thin wrapper for older recipes (prefers in-tree binary):
python3 scripts/gen_synthetic_zone.py --help
```

## Pull requests on `main`

As of **v0.6.0**, land work via PR (no direct pushes to `main`). Branch
protection requires the Track A `cargo test` check (the `ci.yml` aggregator
that waits on the parallel fmt / clippy / check / test jobs). Review routing for
`src/`, `scripts/`, and `.github/workflows/` is in
[`.github/CODEOWNERS`](.github/CODEOWNERS). Operator-facing note:
[docs contributing](docs/src/appendix/contributing.md).

## Performance and compliance tests

Two tracks — **commits / PRs** (cheap CI) vs **tagged release** (manual, capable
host, big zones) — are documented in [RELEASE.md](RELEASE.md). Big-zone RSS,
real `.com`, and IXFR stress stay off CI by design.

**Independent** third-party checks (ISC `dnssec-verify` / `named-checkzone`,
NLnet Labs `ldns-verify-zone`, optional dnspython ZONEMD) soft-skip in the
unit/integration suite unless a require flag is set. In-tree `verify` alone is
not that. Where each tool is required for tagged release: [RELEASE.md](RELEASE.md)
§ Independent verification.

| Tier | When | Scale | Entry point |
|------|------|-------|-------------|
| CI (commits / PRs) | Every PR / push to `main` | Unit + integration (BIND skipped) | `.github/workflows/ci.yml` — see [RELEASE.md](RELEASE.md) Track A |
| Normal (inline) | Anytime you change incremental paths | ~100k owners | `demo/scripts/bench-0*.sh` |
| Tagged release (cargo + system tests + offline) | Before tagging `v*.*.*` | Integration + **container system tests** (small zones) + 6M stress + real `.com` | `scripts/release_gates.sh` — [RELEASE.md](RELEASE.md) Track B |
| Tagged release (IXFR E2E) | Before tagging when inline/IXFR changed | Large synthetic (default **25M** owners) | `scripts/ixfr_e2e_stress.py` |
| Performance report + baseline | **Required before tag**; commit baseline | Assembles evidence + history | § Cutting a release below |

Container system tests (independent DNSSEC + XFR correctness on small zones):

```bash
./act-wrapper +release                    # all jobs
./act-wrapper --job ixfr-content          # one job
./scripts/run_system_tests.sh             # Track B entry (release bins)
# See integration-tests/TESTING.md — tools are in-image, not host packages.
```

Prep-release checklist, prerequisites, and “what each gate is for”:
[RELEASE.md](RELEASE.md) Track B. Agent-facing release order:
[AGENTS.md](AGENTS.md) § HOW TO CUT A RELEASE.

### Cutting a release

**The performance baseline is mandatory.** Generate the report *before* tagging,
install `release-baselines/vX.Y.Z.json`, and **commit that file as part of the
release** (same commit as the Cargo version bump, or immediately before the
tag). Do not tag a release that lacks the new baseline in git. Do not invent
metrics. Never commit `tmp/release-reports/` (gitignored evidence only).

Preferred attended entry (step board + confirms + resume; see
[RELEASE.md](RELEASE.md) § do-release):

```bash
./scripts/do-release.sh --version vX.Y.Z
./scripts/do-release.sh --resume          # after fixing a failure; cut still blocked
./scripts/do-release.sh --clean --version vX.Y.Z   # full clean PASS unlocks cut
```

Manual equivalent:

```bash
# 1) Track B report (gates + perf matrix + scorecard). Must PASS. Keep the stamp dir.
#    Wall-clock ~1.5–2.5 h on a capable host (see RELEASE.md).
./scripts/release_performance_report.sh --run-gates --run-perf-matrix --include-inline --baseline previous
# → tmp/release-reports/<stamp>/{summary.md,manifest.json,perf-baseline.json,
#    offline_matrix.json,daemon_matrix.json,…}

# 2) Install baseline into the tree BEFORE tag / publish
./scripts/install_release_baseline.sh vX.Y.Z tmp/release-reports/<stamp>/perf-baseline.json
# → release-baselines/vX.Y.Z.json

# 3) Version bump + commit baseline WITH the release
#    (edit Cargo.toml version to X.Y.Z first)
git add Cargo.toml Cargo.lock release-baselines/vX.Y.Z.json
git commit -m "Release vX.Y.Z"

# 4) Pre-tag guard, then tag (release.yml publishes crates / tarballs / GHCR /
#    .deb/.rpm; pages-repo.yml refreshes apt/dnf indexes; homebrew-tap.yml
#    bumps the macOS formula)
REPORT_DIR=tmp/release-reports/<stamp> ./scripts/release_check.sh vX.Y.Z
# git tag / push tag as usual

# 5) After the GitHub Release exists: upload the zip asset (baseline already in git)
./scripts/attach_release_report.sh vX.Y.Z tmp/release-reports/<stamp>
```

#### OS packages + Pages repo

Tag builds produce `.deb` (Debian trixie/sid) and `.rpm` (Alma/RHEL 9/10) for
amd64/arm64 via [`scripts/build_packages.sh`](scripts/build_packages.sh) inside
distro containers ([`release.yml`](.github/workflows/release.yml) `packages`
job). Assets attach to the GitHub Release.

[`pages-repo.yml`](.github/workflows/pages-repo.yml) rebuilds **signed** apt/dnf
indexes and merges them into the mdBook tree for one GitHub Pages artifact
(docs home + `/gpg.key` + `/deb` + `/rpm`). apt mirrors `.deb` files under
`deb/pool/` (relative `Filename`; apt does not support absolute https URLs
there). dnf keeps package blobs on Releases via absolute hrefs.
`release.yml` calls it via `workflow_call` after `gh release create`
(`GITHUB_TOKEN` does not fire `release: published` for sibling workflows).
`docs.yml` rebuilds the same combined site on main so docs deploys do not wipe
the package indexes. One-time setup (or rotation):

```bash
./scripts/setup_pkg_repo_gpg.sh          # create key + gh secret + enable Pages
./scripts/setup_pkg_repo_gpg.sh --force  # rotate key / overwrite secret
gh workflow run pages-repo.yml           # optional: publish indexes now
```

That script sets `PKG_REPO_GPG_PRIVATE_KEY`, writes
`pkg/common/pkg-repo-public.asc`, and switches Pages to **GitHub Actions**.
After the first successful combined Pages deploy:
`https://<owner>.github.io/dwg-dnssec-signer/` (docs) and
`…/gpg.key` / `…/packages.html` (apt/dnf).

Local asset dry-run (no package build):

```bash
cargo run --locked --example generate_pkg_assets -- target/pkg-assets
```

#### Homebrew tap

[`homebrew-tap.yml`](.github/workflows/homebrew-tap.yml) rewrites
`Formula/dwg-dnssec-signer.rb` in
[`davidgroves/homebrew-tap`](https://github.com/davidgroves/homebrew-tap) on
each Release (`macos-aarch64` tarball URL + sha256), then runs `brew audit` /
`brew test` on `macos-15`. `release.yml` calls it via `workflow_call` after
`gh release create` (`GITHUB_TOKEN` does not fire `release: published` for
sibling workflows). One-time setup:

```bash
./scripts/setup_homebrew_tap.sh              # create tap, seed formula, set secret
./scripts/setup_homebrew_tap.sh --force-secret  # rotate HOMEBREW_TAP_TOKEN
gh workflow run homebrew-tap.yml             # optional: re-bump / audit now
```

Requires secret `HOMEBREW_TAP_TOKEN` (PAT with `contents: write` on the tap).
Local formula dry-run (no push):

```bash
./scripts/update_homebrew_formula.sh vX.Y.Z
# → tmp/homebrew-formula/Formula/dwg-dnssec-signer.rb
```


`--baseline previous` compares against the highest-semver file already under
[`release-baselines/`](release-baselines/). Schema **2** baselines also store
the offline alg×denial matrix and daemon paced-rate rows; regression fails only
on `.com`, stress, and headline matrix cells (alg 13). The first release that
adds a baseline seeds history; every later release must add its own. Attaching
the zip in step 5 is for the GitHub Release asset — it does **not** replace
committing the baseline in step 3.

**Perf matrix knobs (smoke):** `MATRIX_OWNERS=10000`,
`DAEMON_MATRIX_ALGS="13 15"`, `DAEMON_MATRIX_OWNERS=5000`,
`DAEMON_MATRIX_PROFILES=release`. Daemon release profile: **X=10 deltas/s**,
**Y=32 RR/delta**, 60 s (burst `50×1×30s`, bulk `2×256×60s` are report-only).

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
# Optional per-alg paced rate (live-lib; also via --run-perf-matrix):
# DAEMON_MATRIX_ALGS="13 15" DAEMON_MATRIX_OWNERS=5000 ./demo/scripts/bench-04-alg-notify-rate.sh

# Optional soft latency warnings (informational; verify failures still fail):
# BENCH_SOFT_UPDATE_P99_MS=500 BENCH_SOFT_XFR_MS=60000 ./demo/scripts/bench-01-signing-speed.sh
```

Grafana (http://127.0.0.1:13000) shows UPDATE / resign latency histograms.
Control API for forced refresh: http://127.0.0.1:19101 (Bearer token in
`demo/secrets/control.token`).

### Tagged release: knobs (details in RELEASE.md)

Full checklist, prerequisites, and suite catalogue:
[RELEASE.md](RELEASE.md) Track B. **Release order (baseline before tag):**
§ Cutting a release above and [AGENTS.md](AGENTS.md). Quick re-entry points:

```bash
./scripts/release_gates.sh
SKIP_INTEGRATION=1 ./scripts/release_gates.sh
RELEASE_INTEGRATION_DEBUG=1 ./scripts/release_integration.sh
python3 -B scripts/stress_rss.py
python3 -B scripts/stress_rss.py --quick   # not the 6M gate; see Native ARM above
./scripts/bench_com.sh
./scripts/release_performance_report.sh --run-gates --run-perf-matrix --include-inline --baseline previous
./scripts/install_release_baseline.sh vX.Y.Z tmp/release-reports/<stamp>/perf-baseline.json
# commit release-baselines/vX.Y.Z.json WITH the version bump, then tag
# AFTER GitHub Release exists:
./scripts/attach_release_report.sh vX.Y.Z tmp/release-reports/<stamp>
```

IXFR pipeline stress (large synthetic; volume reset after genzone): see
[RELEASE.md](RELEASE.md). Knobs: `--rapid-inflight`, `--grow-max`,
`--e2e-timeout`, `--lag-break`. Results under
`tmp/ixfr-e2e-stress/<stamp>/`. A BREAK exits **1** by default (release
hygiene); pass only when `"broke": false`. Optional gates stage:
`RUN_IXFR=1 ./scripts/release_gates.sh` (lab must already be up).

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

Demo primary zonefiles under `demo/zones/primary/` are **gitignored** runtime
copies (BIND/DDNS/changer mutate them). Committed starters are
`demo/zones/seeds/`. Restore with `./demo/scripts/reset-primary-zones.sh`
(or `./demo/scripts/00-bootstrap.sh`, which also rewrites `com.` DS).

## Pipeline

```
Validate keys and clock → parse → external canonical sort or checked presorted stream
     → streaming zone scan (NSEC lookahead / NSEC3 tuple emission)
     → parallel RRSIG signing
     → staged sectioned or canonical output (ZONEMD: wire spill → digest → wire→presentation)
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
Operator docs: [docs book](docs/src/SUMMARY.md) (inline tutorials / deploy /
operate) and [README.md](README.md). Example config:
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
and coalesces SOA/IXFR/NOTIFY on `publish_interval`. Short periodic
intervals (especially `1s`) are **highly recommended** for production /
distributor-fed zones and for `signing.serial_policy = "unixtime"`.
Serial policies (`keep` / `increment` / `unixtime` / `yyyymmdd`) live in
`src/serial.rs` and are shared with offline `--serial`. UPDATE / resign /
ingress all go through `ZoneRuntime::after_mutation`. With
`[daemon].memory_limit`, zones must use redb; AXFR streams via store
cursors; periodic publish uses durable published tables (`pdata`/…) instead
of an in-RAM clone. The daemon samples **current** RSS (`inline_rss_bytes`);
over-limit logs `memory.limit_exceeded` (`action=serving`) and keeps serving.
Offline `sign` / `verify` still certify **peak** RSS (`VmHWM`).

Shutdown: `SIGTERM`/`SIGINT` or `POST /v1/shutdown` / `ctl shutdown` clears
`ServeState.running`, stops accept, drains TCP (`shutdown_drain`), flushes
dirty periodic publishes, saves the IXFR journal, then sets
`shutdown_complete`. Unclean stop + recovery semantics are documented in
[README.md](README.md) § Clean shutdown vs crash recovery. Loader remaps
durable periodic zones dirty when working SOA ≠ published SOA
(`zone.publish_recover`).

| Concern | Path |
|---------|------|
| Binary / CLI | `src/bin/dwg-dnssec-signer-inline.rs` |
| TOML config | `src/inline/config.rs` |
| Live state (`state.redb`) / backup | `src/inline/live_state_store.rs`, `src/inline/backup.rs` |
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

Listen/metrics addresses accept IPv4, bracketed IPv6 (`[addr]:port`), or
hostnames via `ToSocketAddrs`. Outbound DNS peers (upstream, NOTIFY, DDNS,
parent DS / DSYNC / evidence, parent-agent `--parent` / `--child-server`)
accept IP literals or DNS names; names warn and are not recommended. Lookup
uses the Hickory stub resolver against `/etc/resolv.conf` (TTL-aware cache;
optional `[daemon].hostname_target_dnssec=require`). See
[Hostname DNS targets](docs/src/guides/hostname-targets.md). Dual-stack
listen is a single `[::]:port` bind (OS IPv4-mapped / `bindv6only`); there
is no dual `0.0.0.0`+`::` listen list. Outbound NOTIFY binds a UDP socket
per address family so IPv6 peers work.

## Layout

| Path | Role |
|------|------|
| `src/cli/` | Offline clap (`sign`, `verify`, …); `complete` (`completion`); shared `inline` / `parent_agent` clap surfaces |
| `src/bin/dwg-dnssec-signer-inline.rs` | Incremental / inline daemon binary (clap in `src/cli/inline.rs`) |
| `src/bin/dwg-dnssec-parent-agent.rs` | Parent DS agent binary (clap in `src/cli/parent_agent.rs`) |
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
| `scripts/` | `do-release.sh` (attended A+B + cut), `do_release_state.py`, `do_release_tui.py`, `bench_com.sh`, `bench_offline_matrix.sh`, `bench_daemon_matrix.sh`, `bench_daemon_rate.py`, `release_integration.sh`, `release_gates.sh`, `run_system_tests.sh`, `release_performance_report.sh`, `attach_release_report.sh`, `install_release_baseline.sh`, `update_homebrew_formula.sh`, `setup_homebrew_tap.sh`, `ixfr_e2e_stress.py`, `stress_rss.py`, `measure_rss.py`, `gen_synthetic_zone.py` (wraps `genzone`) |
| `integration-tests/` | Cascade-style act system suite (`TESTING.md`, `system-tests.yml`, systest image) |
| `act-wrapper` | Build systest image + run `integration-tests/system-tests.yml` via act |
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
  18). Optional PKCS#8: same `.key`, `.private` with `Engine: pkcs8` +
  `Path:` to a PEM sidecar (`keygen --key-format pkcs8`). Publish/Activate/
  Inactive/Delete timing honoured at `--now`.
- **Key rollover**: BIND timings remain the signing authority
  ([`SigningPlan`](src/sign/rrsig.rs)). Orchestration lives in
  [`src/crypto/rollover/`](src/crypto/rollover/) (RFC 6781 methods, RFC 7583
  intervals incl. `ids` after parent ack, phase machine, `.dwg-rollover.json`
  sidecar). Parental DS steps require explicit `rollover.ack parent_ds_seen` /
  `parent_ds_remove_seen` (hooks deliver `rollover.parent_ds_needed` but never
  auto-complete — the parent agent confirms via parent query, cross-checks
  `GET …/rollover/ds`, then acks). With `[zones.parent_ds]
  require_parent_evidence = true`, the signer also re-queries every configured
  `servers` address (or discovered parent NS via `bootstrap`) and requires a
  matching DS RRset before accepting the ack; optional `require_aa` and
  `validation = "not_bogus"` + `resolvers`. Optional HMAC `X-DWG-Signature` via
  endpoint `secret_file` / agent `--hook-secret-file` (required off-loopback).
  Revoked DNSKEY flags 384/385 round-trip through keyfile load. `[hooks]` TOML
  is wired through control start/advance/ack. CDS/CDNSKEY are phase-aware (drop
  old at `cds_remove_old`; optional `CDS 0 0 0 0` via `cds_delete_all`). JFDI
  (`--jfdi` / `X-DWG-JFDI`) forces one phase past gates with a loud audit
  trail; `--force-reason` is gone.   Domain helpers:
  [`src/inline/rollover_api.rs`](src/inline/rollover_api.rs),
  [`src/inline/keys.rs`](src/inline/keys.rs),
  [`src/inline/candidate.rs`](src/inline/candidate.rs) (propose → review AXFR →
  commit; point-in-time snapshot invalidated on working mutation),
  [`src/inline/review_serve.rs`](src/inline/review_serve.rs) (`review_listen`),
  [`src/inline/parent_ds.rs`](src/inline/parent_ds.rs),
  [`src/inline/dnskey_evidence.rs`](src/inline/dnskey_evidence.rs)
  (`[zones.dnskey_evidence]`, default-on live DNSKEY gate for publish phases;
  anycast caveat in README),
  [`src/inline/parent_agent/`](src/inline/parent_agent/).
  CLI: `settime`, `rollover status|start|advance|ack|abort|ds|show`.
  Inline ctl: `rollover-propose|candidate|commit|discard`.
  Cargo E2E: `cargo test --test inline_parent_roll` (in-process parent;
  BIND container only for optional verify).
- **Output**: sectioned (default) or canonical. ZONEMD emits wire-only during
  sign (workers skip presentation lines), digests the wire spill, then one
  wire→presentation pass inserts the digest and signatures at the apex (no
  intermediate presentation scratch). See “Offline ZONEMD speed notes” below
  before changing this path again.

### Offline ZONEMD speed notes

Headline `.com` gate: alg 13 CSK, NSEC3 opt-out, 16 threads, `--memory-limit 8G`,
`--zonemd sha384`. Peak RSS stayed ~2 GiB in all runs below.

**What helped**

- **Parallel MERKLE3 cold build** ([`src/output/merkle3.rs`](src/output/merkle3.rs)):
  rayon RRset leaf hashing + budgeted parallel L1 fold. Brought MERKLE3 ZONEMD
  from ~310s serial to ~180s — essentially tied with SIMPLE (~179s). Further
  rayon on leaves/fold alone is unlikely to move total wall much.

**What did not help (wall time)**

- **Wire-only emit + late presentation render** (current code path): dropped
  dual write of presentation scratch during sign and skipped line rendering in
  workers. `scan+sign` improved (~114s → ~99s) and NSEC3 sign a bit (~24s →
  ~20s), but `merge+write` grew (~150s → ~220s) because the final pass now
  decodes wire and formats every presentation line serially. **Total wall
  regressed** (~580s SIMPLE / ~593s MERKLE3 → ~634s both). Digests still need a
  full wire re-read before apex ZONEMD can be written (~180s unchanged).

**Left on the table (not tried / unfinished)**

- Keep presentation rendering in sign workers (or parallelize it in merge) but
  still omit the presentation scratch file — cheap final copy instead of late
  serial `write_presentation_rr`.
- Hash MERKLE3 leaves during emit (zonemd phase = fold + sign only).
- Feed SIMPLE during a single final wire pass is blocked by needing the digest
  before apex ZONEMD lines; placeholder/`pwrite` patch would be a product change.
- Overlap body-spill hashing with NSEC3 sign; sort fan-in / emit buffer polish.

Rebench the same way after further changes: release binary, `zones/com.unsigned`,
`--zonemd sha384 --zonemd-scheme simple|merkle3`, 16 threads, 8G, skip verify;
compare phase `wall_secs` for `scan+sign`, `zonemd`, and `merge+write`.
