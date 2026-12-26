# Release checks

This document separates **commit / PR checks** from **tagged-release smoke**.
Day-to-day build, Native ARM validation, and the full test-suite table live in
[DEVELOPMENT.md](DEVELOPMENT.md). Operator docs:
[docs book](docs/src/SUMMARY.md).

## Two tracks

| Track | When | Where | Scale | Entry |
|-------|------|-------|-------|-------|
| **Commits / PRs** | Every push to `main` and every PR | GitHub Actions [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Unit + integration; BIND soft-skipped | Automatic |
| **Tagged release** | Before tagging `v*.*.*` | Capable local (or dedicated) host | Cargo suite + **container system tests** + 6M stress + real `.com` + IXFR follow-on | Manual scripts below |

A middle tier that is **neither** CI nor a full tagged-release run: Normal
~100k demo benches (`demo/scripts/bench-0*.sh`) when you change incremental
paths. See [demo/README.md](demo/README.md) and DEVELOPMENT.md.

### Why big-zone work stays off CI

The headline product constraint is signing very large zones under an explicit
peak-RSS limit. The gates that prove that need:

- Tens to hundreds of GiB free disk (`.com` input alone is often ~20+ GiB;
  plan on ≥ 4× that under `tmp/bench`, plus ~12 GiB for synthetic stress)
- Enough RAM/CPU that an 8 GiB RSS gate and 16-thread sign are meaningful
- Wall time far beyond a typical Actions job budget

GitHub `ubuntu-latest` is a poor fit for that. **By design**, CI stays cheap
and does not pull multi-GiB zones, enforce `--memory-limit` at scale, or run
IXFR pipeline stress. Tagging assumes a human already ran the tagged-release
track on a machine that can hold the workload.

The tag workflow ([`.github/workflows/release.yml`](.github/workflows/release.yml))
builds and publishes crates, binaries, and GHCR. It does **not** re-run smoke.

### Independent verification (tools we did not write)

Much of the suite uses the **in-tree** `verify` / `verify_with_policy` path.
That catches regressions in *our* crypto and denial logic, but it is not an
independent check. Prep-release also requires third-party tools that accept or
reject the same signed zones:

| Tool | Source | What it checks |
|------|--------|----------------|
| `dnssec-verify` | ISC BIND | RRSIGs + denial chain; `-z` allows CSK |
| `named-checkzone` | ISC BIND | Zone load / presentation integrity before verify |
| `ldns-verify-zone` | NLnet Labs ldns | Independent second opinion on signatures + denial |
| `pqc_ldns` `ldns-verify-zone` | Verisign PQC fork (Docker) | Alg **19** (MTL-ML-DSA-44) interop; not stock ldns |
| dnspython ZONEMD | optional Python | Independent ZONEMD digest check (`delegation_matrix` when installed) |

How those show up in the two tracks:

| Where | Independent tools | Notes |
|-------|-------------------|--------|
| Track A CI | **None required** | `DWG_SKIP_BIND_CONTAINER=1`; local BIND/ldns soft-skip |
| Track B **container system tests** | **In-image** BIND **9.21** (Debian experimental) + `ldns-verify-zone` (+ Knot/NSD from sid) | [`./act-wrapper`](act-wrapper) / [`scripts/run_system_tests.sh`](scripts/run_system_tests.sh); `debian:sid-slim` systest image; **small zones only** (≤ ~5k owners); never `.com` |
| Track B `interop_bind` | Host `dnssec-verify` **and** `ldns-verify-zone` | Headline algs **8** and **13**; hard-required via `DWG_REQUIRE_BIND_TOOLS=1` |
| Track B `inline_xfr_notify` (and AXFR validate helper) | Container `named-checkzone` + `dnssec-verify -z` | After in-tree verify; hard-required via `DWG_REQUIRE_BIND_CONTAINER=1` |
| Track B `inline_ddns` | Mock UPDATE peer (in-process) | DDNS out wire + unreachable-peer resilience; inbound UPDATE depth in `inline_serve` / lib tests |
| Track B **container** `ddns-forward` | In-image Knot + `nsupdate` | RFC 2136 UPDATE in, signed DDNS out to Knot sink (BIND 9.21 refuses explicit NSEC updates in secure zones). DDNS is **UNRECOMMENDED** operationally; this job is still required Track B evidence |
| Track B `inline_parent_roll` | Container `dnssec-verify` of child | Hard-required via `DWG_REQUIRE_BIND_CONTAINER=1` |
| Track B `delegation_matrix` | Container `dnssec-verify` (+ dnspython when present) | Included in `release_integration.sh` |
| Demo ~100k `bench-03` | `dnssec-verify` in lab `tools` container | Not part of `release_gates.sh` |
| `stress_rss.py` | **In-tree only** (`verify --publication`) | Plus `cmp` / record counts — not BIND/ldns |
| `bench_com.sh` (`.com`) | Full-zone **in-tree** `verify --publication` @ 8 GiB **plus** independent **dnspython** RRSIG samples | **Never** full-zone BIND/ldns (they do not scale to `.com`) |
| Optional `mtl_interop` | Verisign `pqc_ldns` image | Alg 19 only; see [Optional evidence](#optional-evidence-mtl--arm) — not every Track B run |

When reading a green Track B run, treat the **container system tests** plus
**interop_bind** / **inline_xfr_notify** as the independent acceptance evidence
for signed output on small zones. In-tree verify alone is not that. Scale gates
(`.com` / 6M stress) stay in-tree (+ samples) by design.

**DDNS in and DDNS out are UNRECOMMENDED** for operators (prefer AXFR/IXFR).
Track B still requires working DDNS: cargo `--test inline_ddns` plus the
container job **ddns-forward**. That evidence is not a recommendation to
deploy DDNS topologies.

---

## Track A — Commits / PRs

### What CI runs

On every push to `main` and every pull request, [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
runs these commands as **parallel jobs**, then a required aggregator check
named `cargo test`:

```text
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo check --all-targets --locked
cargo check --all-targets --locked --features hsm
cargo test --lib --features force-scalar --locked
cargo test --locked
cargo build --locked --bin dwg-dnssec-signer-inline
cargo audit
```

Environment: `DWG_SKIP_BIND_CONTAINER=1`. Soft-skipped steps that need Docker
or a BIND image do not fail the job. Playwright UI E2E is lab-only (not this
workflow).

### What this track is for

Catch compile breaks and regressions that fit in a normal unit/integration
suite: sort keys, crypto helpers, denial logic, inline store/serve, and the
bulk of `tests/*` that do not require a BIND container or local interop
tools.

### What this track does not prove

- Peak RSS under `--memory-limit` on multi-million-owner zones
- Real `.com` (or equivalent) at the 8 GiB gate
- **Independent** acceptance by ISC BIND (`named-checkzone` /
  `dnssec-verify`) or NLnet Labs `ldns-verify-zone` — those soft-skip under
  `DWG_SKIP_BIND_CONTAINER=1` / missing host tools
- IXFR latency / backlog under large synthetic zones
- Parent-roll / XFR paths with a **required** BIND container

### Local equivalent while iterating

Same commands as DEVELOPMENT.md’s Build section. When changing XFR/NOTIFY
paths, optionally pull the BIND image and run with
`DWG_REQUIRE_BIND_CONTAINER=1` — that is still Track A–style checking, not
the tagged-release track.

---

## Track B — Tagged-release smoke

Run this on a capable host before tagging. Confirm Track A is green on the
same commit first.

### Preferred entry: `do-release`

The attended program drives **Track A check + full Track B evidence + cut**
(baseline install, version bump/commit, tag/push, attach) with a live step
board and coarse ETAs:

```bash
./scripts/do-release.sh --version vX.Y.Z
./scripts/do-release.sh --version vX.Y.Z --auto-approve   # skip confirms when green
./scripts/do-release.sh --resume [DIR]                    # repair failed stages
./scripts/do-release.sh --clean --version vX.Y.Z          # new stamp; unlocks cut
./scripts/do-release.sh --version vX.Y.Z --ixfr --mtl     # optional stages
./scripts/do-release.sh --version vX.Y.Z --dry-run        # board only
```

- Confirms before long or irreversible steps; `--auto-approve` YOLO’s only when
  the step’s gate is already green (still stops on red / incomplete).
- **Resume ≠ cut-ready.** A resumed or partial run may re-run failed evidence
  stages, but install baseline / bump / tag / attach stay **blocked** until a
  **clean full PASS** (`--clean`) on a new stamp.
- State: `tmp/release-reports/<stamp>/do-release-state.json` (gitignored with
  the stamp). Helpers: `scripts/do_release_state.py`, `scripts/do_release_tui.py`.
- Underlying scripts below remain valid for advanced / partial use.

### Prerequisites

| Need | Notes |
|------|--------|
| Rust 1.100+, C toolchain | Locked deps; `build-essential` / Xcode CLT (or `SYSTEM_TESTS_BUILD_INSIDE=1`) |
| Python 3.9+, `cmp` | Stress and measurement scripts |
| Docker or Podman | Cargo BIND container + **systest image** (`dwg/dnssec-signer-systest`) |
| [nektos/act](https://nektosact.com) | Runs [`integration-tests/system-tests.yml`](integration-tests/system-tests.yml) locally |
| BIND image | Default `internetsystemsconsortium/bind9:9.21` (`DWG_BIND_IMAGE`); ≥ 9.21.28 for alg 18 |
| Host `dnssec-verify`, `ldns-verify-zone` | Still used by cargo `interop_bind` (`DWG_REQUIRE_BIND_TOOLS=1`); system tests use **in-image** tools instead |
| `.com` snapshot | `zones/com.unsigned` (preferred) or `comzone/com.txt` (both gitignored) |
| Disk for stress | ~12 GiB free under `tmp/stress` (default `OUT_DIR`) |
| Disk for `.com` | Free space ≥ 4× input size under `tmp/bench` |
| Demo lab (IXFR) | Docker Compose, `demo/secrets/xfer.b64` after bootstrap |
| Chrome / Chromium | Only if generating the optional PDF report |

Optional pull before the cargo suite:

```bash
export DWG_BIND_IMAGE=internetsystemsconsortium/bind9:9.21
docker pull "$DWG_BIND_IMAGE"
```

### Ordered checklist

1. **Track A green** on the commit you intend to tag (CI on `main` / the PR).

2. **Release gates** (integration → **system tests** → synthetic RSS stress → `.com`):

   ```bash
   ./scripts/release_gates.sh
   ```

   Stages inside:

   - [`scripts/release_integration.sh`](scripts/release_integration.sh)
   - [`scripts/run_system_tests.sh`](scripts/run_system_tests.sh) (`./act-wrapper +release`) —
     small-zone independent DNSSEC + XFR correctness inside the systest image
     (BIND/Knot/NSD + `dnssec-verify` / `ldns-verify-zone`). **Not** for `.com`.
   - `python3 -B scripts/stress_rss.py` (6M-owner cases; in-tree verify only)
   - [`scripts/bench_com.sh`](scripts/bench_com.sh) — NSEC3 opt-out, alg 13,
     16 threads, peak RSS ≤ 8 GiB (in-tree + RRSIG samples; never full-zone BIND/ldns)

   Escapes (not the release default):

   ```bash
   SKIP_INTEGRATION=1 ./scripts/release_gates.sh          # offline-only re-run
   SKIP_SYSTEM_TESTS=1 ./scripts/release_gates.sh         # leaves verdict INCOMPLETE
   RUN_MTL=1 ./scripts/release_gates.sh                   # alg-19 pqc_ldns (optional)
   RELEASE_INTEGRATION_DEBUG=1 ./scripts/release_integration.sh  # debug cargo
   DWG_SKIP_BIND_CONTAINER=1 ./scripts/release_integration.sh    # soft-skip BIND
   ./act-wrapper --job offline-sign-verify                # single system-test job
   ```

   Pass: script exits 0. Missing input, insufficient space, or missing RSS
   measurements leave a gate **unverified** (non-zero), never passed.
   Optional `REPORT_DIR=…` writes `gates.json` / logs for the PDF assembler.

3. **IXFR E2E** — required follow-on when inline / IXFR paths changed.
   Optional fourth stage of `release_gates.sh` via `RUN_IXFR=1` (stack must
   already be up; genzone is not invoked by the gates script):

   ```bash
   ./demo/scripts/00-bootstrap.sh
   # Default 25M owners; raise on big release boxes:
   # IXFR_STRESS_OWNERS=50000000 ./demo/scripts/ixfr-stress-00-genzone.sh
   ./demo/scripts/ixfr-stress-00-genzone.sh

   cd demo
   # After regenerating the zone, reset volumes so AXFR bootstrap is clean:
   docker compose stop primary signer distribution
   docker compose rm -f -v distribution
   docker volume rm dwg-inline-lab_distribution-data dwg-inline-lab_signer-data 2>/dev/null || true
   docker compose up --build -d
   # Wait until dig @secondary ixfrstress SOA works
   cd ..

   ./demo/scripts/ixfr-stress-run.sh
   # or: python3 -B scripts/ixfr_e2e_stress.py --phases rapid,grow,mixed
   # or fold into gates after the lab is ready:
   # RUN_IXFR=1 ./scripts/release_gates.sh
   # RUN_IXFR=1 IXFR_STRESS_ARGS='--phases rapid' ./scripts/release_gates.sh
   ```

   Results: `tmp/ixfr-e2e-stress/<stamp>/{report.json,samples.csv}` (or under
   `REPORT_DIR/ixfr-e2e/` when run via gates).
   **Pass criteria:** harness exit **0** and `"broke": false` in `report.json`.
   A BREAK (timeout / lag / XFR errors / drain) exits **1** by default.
   Limit-finding only: `--allow-break` or `IXFR_ALLOW_BREAK=1` (still records
   `"broke": true`; do not use for tagged-release smoke).

4. **Performance report + baseline (required before tag)**

   The Track B scorecard is **not optional** for a tagged release. Run it
   *before* bumping/tagging so the baseline can land in the release commit:

   ```bash
   ./scripts/release_performance_report.sh --run-gates --run-perf-matrix --include-inline --baseline previous
   ```

   Output under `tmp/release-reports/<stamp>/` — **never commit** that directory.
   Verdict must be **PASS**. The report writes `perf-baseline.json` (schema 2),
   `offline_matrix.json`, `daemon_matrix.json`, and a **Performance history**
   table plus matrix / stage-duration sections in `summary.md`.

   **Wall-clock budget** (capable host, warm images, `.com` present):

   | Block | Estimate |
   |-------|----------|
   | Existing Track B gates | ~25–45 min |
   | Offline 1 M owners × 7 algs × 3 denial modes | ~40–60 min |
   | Daemon paced rate (7 algs × release profile) | ~15–25 min |
   | **Total to green report + baseline** | **~1.5–2.5 h** |

   Matrix defaults: offline `--owners 1000000 --secure-frac 0.10`, algs
   8/13/14/15/16/18/19 × nsec / nsec3 / nsec3optout; daemon NSEC3 opt-out,
   **X=10 deltas/s**, **Y=32 RR/delta**, 60 s (`DAEMON_MATRIX_PROFILES` may add
   burst/bulk). Smoke: `MATRIX_OWNERS=10000`. Daemon needs the demo lab up
   (soft-skips if down).

   Install the baseline into the tree, then commit it **with** the version bump
   (same commit, or immediately before the tag). A release without
   `release-baselines/vX.Y.Z.json` in git is incomplete:

   ```bash
   ./scripts/install_release_baseline.sh vX.Y.Z tmp/release-reports/<stamp>/perf-baseline.json
   # bump Cargo.toml → X.Y.Z, then:
   git add Cargo.toml Cargo.lock release-baselines/vX.Y.Z.json
   git commit -m "Release vX.Y.Z"
   ```

   Do not invent metrics. Optional ~100k demo benches:
   `demo/scripts/bench-0*.sh` (see DEVELOPMENT.md); paced per-alg rate:
   `demo/scripts/bench-04-alg-notify-rate.sh`.

5. **Pre-tag guard + publish + attach zip**

   ```bash
   REPORT_DIR=tmp/release-reports/<stamp> ./scripts/release_check.sh vX.Y.Z
   ```

   Checks: Cargo.toml ↔ tag, clean tree, `manifest.json` verdict **PASS** for
   the same SHA (integration + stress + `.com`), `cargo package --locked`, and
   (when `gh` is available) a successful CI run for the SHA. Prefer a clean
   tree that already includes `release-baselines/vX.Y.Z.json`.

   - Tag the commit; `release.yml` publishes crates, release tarballs, and GHCR
   - Side effects after `gh release create` (via `workflow_call`; `GITHUB_TOKEN`
     does not fire `release: published` for siblings): `pages-repo.yml` (apt/dnf
     indexes) and `homebrew-tap.yml` (macOS formula bump + `brew audit`/`test`)
   - **After** the GitHub Release exists, attach the report zip (durable asset;
     Actions artifacts expire). The baseline must already be in git from step 4:

     ```bash
     ./scripts/attach_release_report.sh vX.Y.Z tmp/release-reports/<stamp>
     ```

     Uploads `dwg-dnssec-signer-vX.Y.Z-release-report.zip`. Attach does not
     replace committing the baseline.

### Approaching v1.0 (still experimental)

Offline (`dwg-dnssec-signer`), inline (`dwg-dnssec-signer-inline`), and the
parent agent remain **experimental** through the next few tags. Use Track B +
attach on each pre-1.0 release to accumulate baselines and confidence; do
**not** treat a green attach as a v1.0.0 cut by itself. Cut `v1.0.0` only when
product readiness is explicit.

### What the tagged-release tests are for

#### Cargo integration (`release_integration.sh`)

Fail-fast correctness before expensive offline work. Builds
`dwg-dnssec-signer`, `dwg-dnssec-signer-inline`, and
`dwg-dnssec-parent-agent` (`--release --locked` unless
`RELEASE_INTEGRATION_DEBUG=1`), sets `DWG_REQUIRE_BIND_CONTAINER=1` (unless
skipped) and `DWG_REQUIRE_BIND_TOOLS=1`, fails on soft-skip markers in the
log, then runs these suites:

| Suite | Protects against | Independent tools? |
|-------|------------------|---------------------|
| `--lib --features force-scalar` | SIMD scalar-fallback regressions | No |
| `--lib inline::` | Incremental store / NSEC / resign / catalog / config / serve unit regressions | No (in-tree) |
| `--lib crypto::rollover` | RFC 6781/7583 rollover state-machine bugs | No |
| `--lib crypto::ed448` | Drift in the pinned Ed448 provider / KATs | No (our KATs) |
| `--test vectors` | Broken RFC / draft crypto vectors (ECDSA, Ed25519/Ed448, NSEC3, ML-DSA, MTL) | No (vector tables) |
| `--test interop_bind` | Signed zones rejected by **host** ISC `dnssec-verify` and NLnet Labs `ldns-verify-zone` for algs **8** and **13** | **Yes — both required** |
| `--test master_file` / `signing_plan` / `verify_policy` / `publication` | Parse, key plan, verify policy, atomic publish | No |
| `--test forced_spill` | Tiny `--memory-limit` spill / merge bugs | No |
| `--test denial_ttl` | Generated / covering TTLs | Soft host BIND when present |
| `--test e2e_sign` | Full offline pipeline (incl. review gates, apex TXT, alg 18/19) | No (in-tree) |
| `--test algorithm_roll_offline` | Offline algorithm CSK roll | No |
| `--test delegation_matrix` | Cuts, glue, ENTs, DNAME across denial modes | **Yes — BIND container** (+ optional dnspython ZONEMD) |
| `--test offline_ksk` | Air-gapped KSK ceremony (KSR/SKR) | No |
| `--test offline_axfr` | Offline `sign --axfr-from` | No |
| `--test multi_alg_rules` / `multi_signer_*` | Multi-algorithm coverage and Model 2 peer DNSKEY | No |
| `--test parent_agent_smoke` | Subprocess smoke of `dwg-dnssec-parent-agent` (`/health`, pusher flag reject) | No |
| `--test inline_serve` | SOA / AXFR / UPDATE / IXFR and redb serial persistence across restart | No |
| `--test inline_ddns` | DDNS in helpers + DDNS out to a mock UPDATE peer (success, TSIG, unreachable peer) | No (in-process mock) |
| `--test inline_xfr_notify` | Transfer / NOTIFY / TSIG / NSEC3 wire / catalogs / multi-zone; after in-tree verify, ISC container `named-checkzone` + `dnssec-verify -z` | **Yes — BIND container required** |
| `--test inline_concurrency` / `inline_single_outgoing_xfr` | Concurrent AXFR/UPDATE snapshots; single outbound XFR gate | No |
| `--test inline_control` | Control REST API regressions | No |
| `--test zsk_roll_offline` | Offline ZSK pre-publication roll failures | No (in-tree) |
| `--test inline_zsk_roll` | Inline ZSK roll via control API | No (in-tree) |
| `--test inline_parent_roll` | KSK/CSK parent DS handoff (hooks + parent-agent auto-ack); run with `--test-threads=1` | **Yes — BIND container required** |

**Not part of this script:** `mtl_interop` (alg 19). Wire it via
**`RUN_MTL=1`** on `release_gates.sh`, the `mtl-evidence` workflow, or a
manual Track B `DWG_REQUIRE_PQC_LDNS=1` run — see
[Optional evidence](#optional-evidence-mtl--arm). Soft-skip lines under
require flags fail the suite.

#### Offline gates (`release_gates.sh` after integration)

| Gate | What it is for | Independent tools? |
|------|----------------|---------------------|
| `stress_rss.py` | Synthetic **6M-owner** zones (full NSEC3; one large cut with NSEC and with NSEC3). Sign + **in-tree** `verify --publication` at **4 GiB** and **1 GiB**, peak RSS measured, outputs compared with `cmp`, record counts checked so dropped glue or wrong opt-out show up. Failures under a tiny limit usually mean merge / tuple-spill bugs — not “raise the limit”. | No BIND/ldns — in-tree verify + `cmp` |
| `bench_com.sh` | Real **`.com`** (or `ZONE_FILE`) under the headline config: NSEC3 **with opt-out**, alg **13**, **16** threads, peak RSS **≤ 8 GiB**. After sign: (1) full-zone **in-tree** `verify --publication` under the same 8 GiB cap; (2) **independent** sampled RRSIG checks via `scripts/verify_com_independent_sample.py` (dnspython — streams the file, never loads it into BIND/ldns). Set `SKIP_VERIFY=1` to keep the old sign-only gate. | Full-zone BIND/`ldns-verify-zone` is **not** used: those tools cannot load multi‑GiB `.com` even on ~96 GiB hosts. Independence comes from dnspython’s crypto path on a reproducible sample (`SAMPLE_COUNT`, default 64). |
| `ixfr_e2e_stress.py` (optional) | Primary→signer→secondary pipeline under overlap. Enabled with **`RUN_IXFR=1`** after the demo `ixfrstress.` lab is up (`IXFR_STRESS_ARGS` / `--zone` / `--tsig-name` for knobs; defaults match lab). Does **not** run genzone or compose. BREAK or zero samples → non-zero exit. | Demo compose dig/nsupdate + signer Prometheus metrics |
| `mtl_interop` (optional) | Alg **19** zones verified by Verisign `pqc_ldns`. Enabled with **`RUN_MTL=1`** (`DWG_REQUIRE_PQC_LDNS=1`; image `DWG_PQC_LDNS_IMAGE`, default `ghcr.io/davidgroves/dwg-dnssec-signer/pqc_ldns:latest`). Missing/broken image fails the stage when `RUN_MTL=1`. | **Yes — `pqc_ldns` container** |

`stress_rss.py --quick` (~4k owners, forced-spill parity) is useful on ARM /
scalar checks (DEVELOPMENT.md). It does **not** replace the 6M stress gate.

#### IXFR E2E (`ixfr_e2e_stress.py`)

Measures latency from primary NOTIFY → signer IXFR → sign → distribution IXFR
under overlapping updates (`rapid` / `grow` / `mixed`). Catches pipeline
backlog, transfer errors, and drain timeouts that unit tests never see.
Default zone size is aggressive (25M owners). **BREAK fails the process**
(exit 1) so release scripts cannot ignore a broken pipeline; waiver is
explicit (`--allow-break` / `IXFR_ALLOW_BREAK=1`). Optional
`RUN_IXFR=1 ./scripts/release_gates.sh` after the demo lab is ready
(`IXFR_STRESS_ARGS` for knobs). `python3 -B scripts/ixfr_e2e_stress.py --self-test`
checks exit-status rules without a stack.

#### Performance report (`release_performance_report.sh`)

Assembles PASS/FAIL evidence (gates JSON, stress/bench logs, optional inline
bench JSON, optional `offline_matrix.json` / `daemon_matrix.json`) into HTML/PDF
+ `summary.md` under `tmp/release-reports/`. Pass `--run-perf-matrix` (or
`RUN_PERF_MATRIX=1` with gates) for the alg×denial + paced daemon suite.
Required for a tagged release: install `perf-baseline.json` (schema 2) into
[`release-baselines/vX.Y.Z.json`](release-baselines/) and **commit it before
the tag** (`install_release_baseline.sh`). After the GitHub Release exists,
[`scripts/attach_release_report.sh`](scripts/attach_release_report.sh) uploads
the zip asset only.

#### Control UI browser E2E (`demo/scripts/ui-e2e.sh`) — optional, lab-only

Middle tier between cargo tests and a human click-through: Playwright (Chromium)
drives `ui/dist` through the lab `ui-proxy` (`:19180`, basic auth `demo`/`demo`).
Needs the demo lab up; **not** a Track A / CI gate. Optional Track B: `RUN_UI_E2E=1` in
[`scripts/release_gates.sh`](scripts/release_gates.sh) or
`./scripts/do-release.sh --ui-e2e` (enables mutating specs by default). Casual
`npm run test:e2e` / `ui-e2e.sh` is smoke-only unless `UI_E2E_MUTATE=1`. Skips
(exit 0) when the lab is down unless `UI_E2E_REQUIRE=1`. Reports land under
`tmp/release-reports/ui-e2e/`. See [ui/README.md](ui/README.md).

### Optional evidence (MTL / ARM)

Two **separate** proofs. Neither is required for every PR; both are optional
for a tagged cut unless you claim them in release notes. Keep them off Track A.

| Evidence | Proves | How |
|----------|--------|-----|
| **MTL** | Independent verify of alg-19 zones | Docker + Verisign `pqc_ldns` (x86_64 is fine) |
| **ARM** | Native aarch64 SIMD / NEON / jemalloc | Real arm64 (`ubuntu-24.04-arm`), not QEMU |

#### MTL (`pqc_ldns`)

Pin / override the image with `DWG_PQC_LDNS_IMAGE` (project default for
hard-require runs: **`ghcr.io/davidgroves/dwg-dnssec-signer/pqc_ldns:latest`**). Build notes and
pinned draft-07 sources and image build live under [`scripts/interop/verisign/`](scripts/interop/verisign/).
`tests/mtl_interop.rs` soft-skips when the image is absent unless
`DWG_REQUIRE_PQC_LDNS=1`.

```bash
# Track B / capable host (also via RUN_MTL=1 ./scripts/release_gates.sh):
DWG_REQUIRE_PQC_LDNS=1 \
  DWG_PQC_LDNS_IMAGE=ghcr.io/davidgroves/dwg-dnssec-signer/pqc_ldns:latest \
  cargo test --release --locked --test mtl_interop -- --nocapture
```

Or Actions: [`.github/workflows/mtl-evidence.yml`](.github/workflows/mtl-evidence.yml)
(`workflow_dispatch`; soft-skips on pull failure unless `require_image`).
If GHCR packaging is not ready, one successful Track B run with the require
flag is enough evidence for a feedback brief / release-report note.

#### ARM (native aarch64)

[`.github/workflows/arm-evidence.yml`](.github/workflows/arm-evidence.yml) on
`ubuntu-24.04-arm` runs [`scripts/arm_evidence.sh`](scripts/arm_evidence.sh)
and uploads the summary artifact. Full checklist and Pi 5 page-size notes:
[DEVELOPMENT.md](DEVELOPMENT.md) § Native ARM validation. Do **not** treat
QEMU as ARM evidence. A Pi is an optional bonus for 16 KiB page-size claims
only.

---

## Related docs

- [DEVELOPMENT.md](DEVELOPMENT.md) — build, Native ARM, full suite table, ~100k benches
- [demo/README.md](demo/README.md) — compose lab and learning scripts
- [AGENTS.md](AGENTS.md) — project constraints for agents
