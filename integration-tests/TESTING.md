# Container system / integration tests

Cascade-style suite: [`system-tests.yml`](system-tests.yml) runs via
[nektos/act](https://nektosact.com) inside the **systest image**
(`debian:sid-slim`). Peers and verify tools are in-image:

- **BIND 9.21.x** from Debian **experimental** (build asserts ≥ 9.21.28 for alg 18)
- **Knot / NSD / ldns** and base tooling from **sid**
- Alg 16 is accepted by in-image BIND and stock `ldns-verify-zone`. Alg 18
  is accepted by BIND; stock ldns 1.9.x does not implement ML-DSA-44, so
  verify uses Verisign `pqc_ldns` when that image is on the host, otherwise
  BIND is the independent check.

The host only needs Docker/Podman, `act`, and (unless `+build-inside`) a Rust
toolchain to build signer binaries.

Independent DNSSEC verification is **small-zone only** (default max 5000
owners). Never point these tools at `.com` / multi-million-owner zones — Track B
scale gates keep in-tree verify (+ samples).

## TL;DR

```bash
# From repo root: build release bins, build systest image, run all jobs
./act-wrapper +release

# Single job
./act-wrapper --job test-version
./act-wrapper +release --job offline-sign-verify

# Track B helper (release profile by default)
./scripts/run_system_tests.sh
```

## Layout

| Path | Role |
|------|------|
| [`../act-wrapper`](../act-wrapper) | Build image + invoke act |
| [`dwg-test-image/Dockerfile`](dwg-test-image/Dockerfile) | Peers + verify tools |
| [`system-tests.yml`](system-tests.yml) | Stub jobs (`workflow_dispatch`) |
| [`scripts/`](scripts/) | Shared helpers (verify, AXFR/IXFR, peers, inline) |
| [`fixtures/zones/`](fixtures/zones/) | Small unsigned scenario zones |
| [`tests/<name>/action.yml`](tests/) | Per-scenario composite actions |
| [`.github/actions/`](.github/actions/) | `set-build-profile`, `print-logfiles` |

## Adding a test

```bash
./integration-tests/scripts/add-test.sh my-scenario "Short description"
# edit integration-tests/tests/my-scenario/action.yml
```

## Flags

| Flag | Meaning |
|------|---------|
| `+release` | Release-profile binaries |
| `+nobuild` | Reuse existing `dwg/dnssec-signer-systest` image |
| `+build-inside` | Compile bins in the image (no host cargo) |

## Jobs (correctness)

- **offline-sign-verify** — NSEC / NSEC3 / opt-out × algs 8/13/14/15/16/18; BIND, plus ldns (pqc_ldns for alg 18 when available)
- **inline-axfr-verify** — daemon AXFR → BIND+ldns
- **denial-mutations** — ENT/occlusion/hash-boundary fixtures
- **mid-roll-verify** — ZSK double-signature phases re-verified
- **ixfr-content** — apply IXFR to AXFR@S1; must equal AXFR@S2
- **axfr-fallback** — unknown serial → AXFR; still verifies
- **bind-primary-inbound** — real `named` upstream (not MockPrimary)
- **knot-secondary-outbound** — Knot + NSD secondaries
- **ddns-forward** — `nsupdate` into inline, signed DDNS out to Knot sink (**UNRECOMMENDED** topology; Track B still requires it; BIND refuses signed NSEC updates)
- **restart-persist** — SIGKILL + redb; AXFR identical + verifies

Soft-skip of verify tools is a **hard failure** in this suite.
