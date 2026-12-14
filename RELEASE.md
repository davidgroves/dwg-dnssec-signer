# Release checks

This document separates **commit / PR checks** from **tagged-release smoke**.
Day-to-day build, Native ARM validation, and the full test-suite table live in
[DEVELOPMENT.md](DEVELOPMENT.md). Operator behaviour is in [README.md](README.md).

## Two tracks

| Track | When | Where | Scale | Entry |
|-------|------|-------|-------|-------|
| **Commits / PRs** | Every push to `main` and every PR | GitHub Actions [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | Unit + integration; BIND soft-skipped | Automatic |
| **Tagged release** | Before tagging `v*.*.*` | Capable local (or dedicated) host | BIND-required cargo suite + 6M stress + real `.com` + IXFR follow-on | Manual scripts below |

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

---

## Track A — Commits / PRs

### What CI runs

On every push to `main` and every pull request:

```text
cargo check --all-targets --locked
cargo test --locked
cargo build --locked --bin dwg-dnssec-signer-inline
```

Environment: `DWG_SKIP_BIND_CONTAINER=1`. Soft-skipped steps that need Docker
or a BIND image do not fail the job.

### What this track is for

Catch compile breaks and regressions that fit in a normal unit/integration
suite: sort keys, crypto helpers, denial logic, inline store/serve, and the
bulk of `tests/*` that do not require a BIND container or local interop
tools.

### What this track does not prove

- Peak RSS under `--memory-limit` on multi-million-owner zones
- Real `.com` (or equivalent) at the 8 GiB gate
- BIND `named-checkzone` / `dnssec-verify` of transfer/output paths when the
  container is absent
- Headline alg 8+13 interop when local `dnssec-verify` / `ldns-verify-zone`
  are absent (those soft-skip unless `DWG_REQUIRE_BIND_TOOLS=1`)
- IXFR latency / backlog under large synthetic zones
- Parent-roll / XFR soft-verify with a **required** BIND container

### Local equivalent while iterating

Same commands as DEVELOPMENT.md’s Build section. When changing XFR/NOTIFY
paths, optionally pull the BIND image and run with
`DWG_REQUIRE_BIND_CONTAINER=1` — that is still Track A–style checking, not
the tagged-release track.

---

## Track B — Tagged-release smoke

Run this on a capable host before tagging. Confirm Track A is green on the
same commit first.

### Prerequisites

| Need | Notes |
|------|--------|
| Rust 1.89+, C toolchain | Locked deps; `build-essential` / Xcode CLT |
| Python 3.9+, `cmp` | Stress and measurement scripts |
| Docker or Podman | BIND image for integration soft-verify |
| BIND image | Default `internetsystemsconsortium/bind9:9.21` (`DWG_BIND_IMAGE`); ≥ 9.21.28 for alg 18 |
| Local `dnssec-verify`, `ldns-verify-zone` | Required for prep-release interop (`DWG_REQUIRE_BIND_TOOLS=1`) |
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

2. **Release gates** (integration → synthetic RSS stress → `.com`):

   ```bash
   ./scripts/release_gates.sh
   ```

   Stages inside:

   - [`scripts/release_integration.sh`](scripts/release_integration.sh)
   - `python3 -B scripts/stress_rss.py` (6M-owner cases)
   - [`scripts/bench_com.sh`](scripts/bench_com.sh) — NSEC3 opt-out, alg 13,
     16 threads, peak RSS ≤ 8 GiB

   Escapes (not the release default):

   ```bash
   SKIP_INTEGRATION=1 ./scripts/release_gates.sh          # offline-only re-run
   RELEASE_INTEGRATION_DEBUG=1 ./scripts/release_integration.sh  # debug cargo
   DWG_SKIP_BIND_CONTAINER=1 ./scripts/release_integration.sh    # soft-skip BIND
   ```

   Pass: script exits 0. Missing input, insufficient space, or missing RSS
   measurements leave a gate **unverified** (non-zero), never passed.
   Optional `REPORT_DIR=…` writes `gates.json` / logs for the PDF assembler.

3. **IXFR E2E** — required follow-on when inline / IXFR paths changed (not
   wired into `release_gates.sh`):

   ```bash
   ./demo/scripts/00-bootstrap.sh
   # Default 25M owners; raise on big release boxes:
   # IXFR_STRESS_OWNERS=50000000 ./demo/scripts/ixfr-stress-00-genzone.sh
   ./demo/scripts/ixfr-stress-00-genzone.sh

   cd demo
   # After regenerating the zone, reset volumes so AXFR bootstrap is clean:
   docker compose stop primary signer secondary
   docker compose rm -f -v secondary
   docker volume rm dwg-inline-lab_secondary-data dwg-inline-lab_signer-data 2>/dev/null || true
   docker compose up --build -d
   # Wait until dig @secondary ixfrstress.example SOA works
   cd ..

   ./demo/scripts/ixfr-stress-run.sh
   # or: python3 -B scripts/ixfr_e2e_stress.py --phases rapid,grow,mixed
   ```

   Results: `tmp/ixfr-e2e-stress/<stamp>/{report.json,samples.csv}`.
   **Pass criteria:** read `report.json` for `"broke"`. The harness can exit
   0 even on BREAK if it collected samples — treat a break as a failed smoke
   unless you intentionally waive it.

4. **Optional evidence**

   - ~100k demo benches: `demo/scripts/bench-0*.sh` (see DEVELOPMENT.md)
   - Scorecard PDF / HTML:

     ```bash
     ./scripts/release_performance_report.sh --run-gates --include-inline
     ```

     Output under `tmp/release-reports/` — **never commit** (gitignored).

5. **Tag and publish**

   - `Cargo.toml` / crate version matches the intended `v*.*.*` tag
   - Tag the commit; `release.yml` publishes crates, release tarballs, and GHCR

### What the tagged-release tests are for

#### Cargo integration (`release_integration.sh`)

Fail-fast correctness before expensive offline work. Builds
`dwg-dnssec-signer`, `dwg-dnssec-signer-inline`, and
`dwg-dnssec-parent-agent` (`--release --locked` unless
`RELEASE_INTEGRATION_DEBUG=1`), sets `DWG_REQUIRE_BIND_CONTAINER=1` (unless
skipped) and `DWG_REQUIRE_BIND_TOOLS=1`, then runs only these suites:

| Suite | Protects against |
|-------|------------------|
| `--lib inline::` | Incremental store / NSEC / resign / catalog / config / serve unit regressions |
| `--lib crypto::rollover` | RFC 6781/7583 rollover state-machine bugs |
| `--lib crypto::ed448` | Drift in the pinned Ed448 provider / KATs |
| `--test vectors` | Broken RFC / draft crypto vectors (ECDSA, Ed25519/Ed448, NSEC3, ML-DSA, MTL) |
| `--test interop_bind` | Signed output rejected by local `dnssec-verify` / `ldns-verify-zone` for algs 8+13 |
| `--test inline_serve` | SOA / AXFR / UPDATE / IXFR and redb serial persistence across restart |
| `--test inline_xfr_notify` | Transfer / NOTIFY / TSIG / NSEC3 wire / catalogs / multi-zone; BIND container verify when required |
| `--test inline_control` | Control REST API regressions |
| `--test zsk_roll_offline` | Offline ZSK pre-publication roll failures |
| `--test inline_zsk_roll` | Inline ZSK roll via control API |
| `--test inline_parent_roll` | KSK/CSK parent DS handoff (hooks + parent-agent auto-ack); run with `--test-threads=1` |

**Not part of this script** (still covered by Track A `cargo test` or
day-to-day DEVELOPMENT.md suites): e.g. `delegation_matrix`, `forced_spill`,
`e2e_sign`, `publication`, full `--lib` outside the filters above. Do not
assume prep-release re-runs the entire CI matrix under BIND-required flags.

#### Offline gates (`release_gates.sh` after integration)

| Gate | What it is for |
|------|----------------|
| `stress_rss.py` | Synthetic **6M-owner** zones (full NSEC3; one large cut with NSEC and with NSEC3). Sign+verify at **4 GiB** and **1 GiB** limits, peak RSS measured, outputs compared with `cmp`, record counts checked so dropped glue or wrong opt-out show up. Failures under a tiny limit usually mean merge / tuple-spill bugs — not “raise the limit”. |
| `bench_com.sh` | Real **`.com`** (or `ZONE_FILE`) under the headline config: NSEC3 **with opt-out**, alg **13**, **16** threads, peak RSS **≤ 8 GiB**. Wall time is informational. Pass requires a measured RSS under the limit and a non-empty signed file; this gate does not currently run a full external verify of the multi‑GiB output. |

`stress_rss.py --quick` (~4k owners, forced-spill parity) is useful on ARM /
scalar checks (DEVELOPMENT.md). It does **not** replace the 6M stress gate.

#### IXFR E2E (`ixfr_e2e_stress.py`)

Measures latency from primary NOTIFY → signer IXFR → sign → secondary IXFR
under overlapping updates (`rapid` / `grow` / `mixed`). Catches pipeline
backlog, transfer errors, and drain timeouts that unit tests never see.
Human-reviewed `report.json`; default zone size is aggressive (25M owners).

#### Performance PDF (`release_performance_report.sh`)

Assembles PASS/FAIL evidence (gates JSON, stress/bench logs, optional inline
bench JSON) into HTML/PDF under `tmp/release-reports/`. Evidence packaging
only — not a substitute for running the gates.

---

## Related docs

- [DEVELOPMENT.md](DEVELOPMENT.md) — build, Native ARM, full suite table, ~100k benches
- [demo/README.md](demo/README.md) — compose lab and learning scripts
- [AGENTS.md](AGENTS.md) — project constraints for agents
