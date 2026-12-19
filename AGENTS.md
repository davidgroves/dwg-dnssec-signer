# Agent notes

Read [README.md](README.md) and the [docs book](docs/src/SUMMARY.md) for
operator behaviour, and [DEVELOPMENT.md](DEVELOPMENT.md) for build, test, and
layout. This file is project constraints for agents working in this repo.
Prefer it over rediscovering design from chat history.

## Defaults

- **`main` is locked.** Do all work on separate feature branches; land changes
  only by raising and approving a PR (do not push commits directly to `main`).
- Only commit when the user asks. Do not change git config, force-push, or skip hooks.
- Keep diffs focused; no drive-by refactors or unsolicited markdown.
- Do not invent features that were deliberately left out of v1.
- Do not edit plan file unless the user asks.

## HOW TO CUT A RELEASE (agents — read this)

**Do not tag or publish until the Track B performance baseline is on disk,
committed, and part of the same release commit as the version bump.** Skipping
the baseline breaks `--baseline previous` history and leaves the next release
without a regression check. Full checklist: [RELEASE.md](RELEASE.md) Track B;
knobs: [DEVELOPMENT.md](DEVELOPMENT.md) § Cutting a release.

Preferred operator entry (Track A check + Track B + cut with confirms):

```bash
./scripts/do-release.sh --version vX.Y.Z
# resume after a fixed failure (cut stays blocked until a later --clean PASS):
./scripts/do-release.sh --resume
```

Manual order of operations (capable host; Track A CI green on the same SHA
first) — what `do-release` drives:

1. **Run gates + build the report** (this *is* the baseline evidence — required,
   not optional for a tagged release):

   ```bash
   ./scripts/release_performance_report.sh --run-gates --run-perf-matrix --include-inline --baseline previous
   ```

   Keep the stamp dir (`tmp/release-reports/<stamp>/`). Verdict must be **PASS**.
   Expect **~1.5–2.5 h** wall on a capable host (gates ~25–45 min + offline
   1 M×21 matrix ~40–60 min + daemon paced rate ~15–25 min). Do **not** invent
   or hand-edit metrics. Never commit `tmp/release-reports/`.

2. **Install the baseline into the tree before any tag:**

   ```bash
   ./scripts/install_release_baseline.sh vX.Y.Z tmp/release-reports/<stamp>/perf-baseline.json
   ```

   That writes `release-baselines/vX.Y.Z.json`. Confirm it exists.

3. **Bump version** (`Cargo.toml` / lock as needed) and **commit the baseline
   with the release** — same commit as the version bump (or an immediately
   preceding commit on the release branch that lands before the tag). Example:

   ```bash
   git add Cargo.toml Cargo.lock release-baselines/vX.Y.Z.json
   git commit -m "Release vX.Y.Z"
   ```

   A release without `release-baselines/vX.Y.Z.json` in git is incomplete.

4. **Pre-tag guard**, then tag / let `release.yml` publish:

   ```bash
   REPORT_DIR=tmp/release-reports/<stamp> ./scripts/release_check.sh vX.Y.Z
   # then tag vX.Y.Z (human or release workflow)
   ```

5. **After the GitHub Release exists**, attach the zip (durable asset; does not
   replace step 2–3):

   ```bash
   ./scripts/attach_release_report.sh vX.Y.Z tmp/release-reports/<stamp>
   ```

Offline, inline, and parent-agent stay **experimental** through pre-1.0 tags;
do not cut `v1.0.0` unless the user explicitly asks. Operator maturity
language (all Experimental / rapid change; offline most stable but
under-assured; inline + parent rapidly evolving; draft-tracking as a moving
target) lives in [`docs/src/appendix/maturity.md`](docs/src/appendix/maturity.md)
— do not invent Supported claims in other docs.

## What this project is

Standalone Rust DNSSEC zone signer (`dwg-dnssec-signer`) for very large zones.
The hard problem is NSEC/NSEC3 under an explicit peak-RSS limit via out-of-core
sort and spilling NSEC3 tuple buckets — not the crypto itself.

Settled product decisions (do not reopen without the user asking):

- Peak **RSS** is the memory metric; page cache is excluded; `--direct-io` is opt-in
- `comzone/com.txt` must sign with `--memory-limit 8G` (hard RSS gate)
- Headline bench: NSEC3 **with opt-out**, alg 13; NSEC / full NSEC3 are supported but not timing targets
- Always strip RRSIG/NSEC/NSEC3/NSEC3PARAM and re-sign from scratch
- CLI is its own design (not `dnssec-signzone` flag-compatible)
- Keys: BIND `K*.key` / `K*.private` by default; optional PKCS#8 PEM sidecar via `Engine: pkcs8` + `Path:` (`keygen --key-format pkcs8`); optional HSM via `Engine: pkcs11|kmip` in `.private` (Cargo features `hsm` / `hsm-pkcs11` / `hsm-kmip`). Optional encrypted multi-zone `keys.redb` via `[zones.keys] backend = "database"` (`src/crypto/store/`); sealed dual-cred `KeyBundle` (`keys backup|restore`, Mode A1/B1). Keytags must stay unique per zone (refuse clashes).
- Crypto: `aws-lc-rs` for 8/13/14/15/18; pinned `ed448-goldilocks` for 16
- Alg 18 is ML-DSA-44 (`draft-westerbaan-dnssec-mldsa`); alg 19 is MTL-ML-DSA-44 (`draft-kaizer-dnsop-ml-dsa-mtl-dnssec`); isolate draft churn in the algorithm registry / `src/crypto/mtl.rs`
- Platform focus: x86_64 Linux + runtime SIMD dispatch; scalar fallback elsewhere
- Single package: `src/lib.rs` + `src/main.rs` (offline) and
  `src/bin/dwg-dnssec-signer-inline.rs` (experimental incremental daemon);
  `comzone/` and `tmp/` stay gitignored

## Where to change what

| Concern | Location |
|---------|----------|
| CLI flags / subcommands | `src/cli/` |
| Parse / `$GENERATE` / rare types | `src/zonefile/` |
| Canonical sort key | `src/name/key.rs` — update property tests if order rules change |
| External sort / spill runs | `src/sort/` |
| Cuts, glue, occlusion, SOA/DNSKEY apex | `src/zone/scan.rs` |
| Signer-owned apex TXT (`{serial}`) | `src/apex_txt.rs`, `src/inline/apex_txt.rs`; store `unsigned_soa_serial`; offline `--apex-txt`; `[[zones.apex_txt]]` |
| SOA serial policy (`keep`/`increment`/`unixtime`/`yyyymmdd`) | `src/serial.rs`; offline `--serial`; inline `signing.serial_policy`; prefer short `periodic` coalesce with `unixtime` |
| NSEC | `src/denial/nsec.rs` |
| NSEC3 hash / tuples / chain | `src/denial/nsec3/` |
| Algorithms, key files, DS | `src/crypto/` |
| Offline air-gapped KSK (KSR/SKR, `Engine: offline`) | `src/crypto/offline_ksk/`, `src/cli/ksk.rs`, offline `--skr`; inline `[zones.offline_ksk]`, control `…/skr` / `ctl skr-*`; demo `34-offline-ksk-ceremony.sh` |
| PKCS#8 PEM/DER sidecar (`Engine: pkcs8`) | `src/crypto/pkcs8.rs`, `keygen --key-format` |
| Key store (files / `keys.redb`) + sealed KeyBundle | `src/crypto/store/`, `src/cli/keys.rs`, `[zones.keys]`, ctl `keys-import|export|backup|restore`; docs `docs/src/guides/key-store.md` |
| HSM PKCS#11 / KMIP | `src/crypto/hsm/` (`cryptoki`, `kmip-protocol`); inline `[hsm]`; offline `--hsm-config`; demo SoftHSM + Cosmian profile |
| MTL-ML-DSA-44 (alg 19) / inline batch queue | `src/crypto/mtl.rs`, `src/inline/sign_queue.rs` |
| Key rollover (RFC 6781/7583) | `src/crypto/rollover/`, `src/crypto/settime.rs`, `src/inline/keys.rs`, `src/inline/rollover_api.rs` |
| Roll propose / candidate AXFR (point-in-time; invalidate on mutation) | `src/inline/candidate.rs`, `src/inline/review_serve.rs` (`[daemon].review_listen` / `review_tls` / `review_tls_names`); control `…/rollover/propose` + `…/candidate` |
| Parent DS hooks / observer / agent | `src/inline/parent_ds.rs`, `src/inline/parent_agent/`, `src/bin/dwg-dnssec-parent-agent.rs`, `[hooks]` / `[zones.parent_ds]` in `src/inline/config.rs` |
| RFC 9859 DSYNC / generalized NOTIFY | `src/inline/dsync.rs`, `[zones.dsync]`; parent-agent `--dsync-listen` nudges `--cds-poll` / `--csync-poll`; type 66 in `src/rr/types.rs` |
| Multi-signer Model 2 peer ZSK/SEP + CSYNC (experimental) | `src/crypto/peer_dnskey.rs`, `src/inline/csync.rs`, `[zones.multi_signer]`, control `…/peer-dnskeys` / `…/csync`, `ctl peer-dnskey-*` / `csync-*`, offline `--extra-dnskey`; parent-agent `--cds-owned-tags` (refreshed from `owned_sep_key_tags`) / `--csync-poll`; demo `dual-signer0/1` + `dual-driver` (peer sync + coordinated alg rolls) + `scripts/30-multi-signer-csync.sh` / `31-dual-fastroll-watch.sh` / `32-dual-resilience.sh`; docs `docs/src/guides/multi-signer.md` |
| Multi-signer NS merge + join/leave (experimental) | `src/inline/peer_ns.rs`, `src/inline/multi_signer_recipe.rs`, `[zones.multi_signer] ns_merge` / `local_ns` / `peer_ns` (legacy `peer_nameservers` alone does **not** enable merge), control `…/multi-signer` / `…/ns` / `…/join` / `…/leave` / `…/recipe`, `ctl ms-*`; operator acks `keys`/`ds`/`parent_ns` (no auto wait-timers); demo `scripts/34-multi-signer-join-leave.sh` |
| Review gates (blocking approve/reject) | `src/review/`; offline `--review-unsigned` / `--review-signed`; inline `[review]` / `[zones.review]` (periodic publish only) |
| KSK/CSK parent-roll E2E | `tests/inline_parent_roll.rs`, `tests/inline_common/parent.rs` |
| Sign batches / RRSIG text | `src/sign/` |
| Output order / ZONEMD patch | `src/output/` |
| Memory pools / RSS | `src/mem/` |
| SIMD kernels | `src/simd/` |
| Progress UI | `src/progress.rs` |
| Incremental / inline daemon | `src/inline/`, `src/bin/dwg-dnssec-signer-inline.rs` |
| Helm chart (inline; mount TOML) | `charts/dwg-dnssec-signer-inline/`; docs `docs/src/deploy/helm.md` |
| Inline TOML config / multi-zone load | `src/inline/config.rs`, `src/inline/loader.rs` |
| Catalog zones (RFC 9432) / templates | `src/inline/catalog/`, `[[templates]]` / `[[catalogs]]` |
| Catalog XFR properties (draft-axu) | `src/inline/catalog/props.rs`, `src/inline/acl.rs`; per-catalog `[catalogs.xfr_properties]` |
| XoT / TLS / ACME HTTP-01 | `src/inline/tls.rs`, `src/inline/acme.rs`, `[daemon.tls]` / `[daemon.tls.acme]` in `config.rs`; catalog TLSA → port 853 |
| mTLS transfer ACL | `daemon.tls.client_ca_file` / `client_auth`; zone `transfer_auth` + `transfer_tls_names`; catalog `tls:` TXT; `AclEntry.tls_names` / `AuthIds` in `acl.rs`; outbound `upstream_tls_cert`/`key` |
| Review listener mTLS | `daemon.review_tls` + `review_tls_names`; reuses `[daemon.tls]` material in `review_serve.rs` |
| Inline RRSIG refresh (sharded sweep) | `src/inline/resign.rs` |
| Inline periodic publish | `src/inline/publish.rs`, `ZoneRuntime` in `src/inline/serve.rs` |
| Inline memory cap / streaming AXFR | `[daemon].memory_limit`, `src/inline/store/` (redb range: pred / descendants / owner RRSIGs), `axfr_snap.rs`, `AxfrBatcher` in `dnsmsg.rs` |
| Inline observability (wide JSON / Prometheus / OTLP) | `src/inline/observe/` |
| Inline control REST API (axum/tokio island) + `ctl` | `src/inline/control/`, `dwg-dnssec-signer-inline ctl` |
| Control break-glass token (auto-mint / keygen / ctl discovery) | `src/inline/control_token.rs`, `control-keygen`, `[daemon].control_token_*`; default `control/break-glass.token` |
| Control OpenAPI (utoipa Swagger UI / ReDoc) | `src/inline/control/openapi.rs` (`/docs`, `/redoc`, `/openapi.json`) |
| Control Web UI (Alpine embed) + proxy auth / API keys | `ui/dist/` (`rust-embed`), `src/inline/control/{auth,store,apikeys,ui}.rs`; `[daemon.proxy_auth]` / `[daemon.authz]` / `control.redb`; demo `ui-proxy` on `:19180` |
| Rollover strategies (manual/auto gates, schedule, overrides) | `src/crypto/rollover/strategy.rs`, `[zones.rollover]`, `{key_dir}/.dwg-strategy.json`, control `…/rollover/strategy` |
| Rollover SSE progress streams | `src/inline/control/rollover_stream.rs`, `GET …/rollover/stream`, `GET /v1/rollover/stream`, UI Live + `ctl rollover-watch` |
| Review hold (human approve/reject) | `src/review/` `mode=hold`; `GET/POST /v1/reviews` |
| Clean shutdown (SIGTERM / `POST /v1/shutdown` / `ctl shutdown`) | `serve_tcp` drain + publish flush in `src/inline/serve.rs`; recovery docs in README § Clean shutdown vs crash recovery |
| Inline zone store (memory/redb) | `src/inline/store/` |
| Live state (`state.redb`) / backup dump | `src/inline/live_state_store.rs`, `src/inline/backup.rs`; control `GET/POST /v1/backup|restore`, `ctl backup|restore` |
| com.txt bench | `scripts/bench_com.sh` (default `zones/com.unsigned`) |
| Synthetic com-like zones | `dwg-dnssec-signer genzone` (`src/simd/genzone.rs`) |
| Inline 100k demo benches | `demo/scripts/bench-0*.sh` |
| Prep-release cargo integration | `scripts/release_integration.sh` (inline + ZSK + KSK/CSK parent-roll) |
| Prep-release offline gates | `scripts/release_gates.sh` (integration + **system tests** + stress + `.com`; optional `RUN_IXFR=1`) |
| Container system tests (small-zone E2E) | `./act-wrapper` / `scripts/run_system_tests.sh`; layout `integration-tests/` — peers + BIND/ldns **in-image only**; never full-zone `.com` verify |
| Release program (A+B + cut) | `scripts/do-release.sh --version vX.Y.Z` (preferred); underlying `release_performance_report.sh` / `install_release_baseline.sh` / `release_check.sh` / `attach_release_report.sh` — see § HOW TO CUT A RELEASE / RELEASE.md § do-release |
| Homebrew tap (macOS aarch64) | `davidgroves/homebrew-tap`; bump via `scripts/update_homebrew_formula.sh` / `.github/workflows/homebrew-tap.yml` on Release; setup `scripts/setup_homebrew_tap.sh` |
| Offline alg×denial matrix | `scripts/bench_offline_matrix.sh` (1M owners / 10% secure default) |
| Daemon paced rate matrix | `demo/scripts/bench-04-alg-notify-rate.sh` / `scripts/bench_daemon_matrix.sh` (X=10/s Y=32) |
| IXFR E2E pipeline stress | `scripts/ixfr_e2e_stress.py` + `demo/scripts/ixfr-stress-*.sh` (BREAK → exit 1) |

## Hard constraints

- Honour `--memory-limit`: large allocations must come from the budgeted pools; do not `mmap` the input zone.
- Producers must use bounded channels so work queues cannot grow without bound.
- NSEC must stay O(1) memory (lookahead). NSEC3 must stay tuple+bucket based; do not load all owner names to build the chain.
- Opt-out and empty-non-terminal rules must match RFC 5155 (including omitting ENTs that lead only to opted-out delegations).
- RSA below 2048 bits stays unsupported (`aws-lc-rs`); do not paper over that with another RSA stack unless asked.
- Keep `ed448-goldilocks` pinned; RFC 8032 + RFC 8080/errata 4935 KATs in
  `tests/vectors.rs` / `crypto::ed448` must stay green before bumping.
- Lowercase presentation for owners and RFC 4034 §6.2 name-bearing RDATA; do not chase original-case preservation in v1.

## Testing gotchas

- GitHub Actions CI (`ci.yml`) runs fmt, clippy, `cargo check`, and
  `cargo test --locked` as parallel jobs with `DWG_SKIP_BIND_CONTAINER=1`;
  branch protection requires the aggregator check named `cargo test`.
  Prep-release still uses
  `scripts/release_gates.sh` then `scripts/ixfr_e2e_stress.py` (see
  [RELEASE.md](RELEASE.md) Track B; Track A is CI).
- Interop tests need local BIND `dnssec-verify` / `ldns-verify-zone` (tools we
  did not write); soft-skip when absent unless require flags are set. See
  [RELEASE.md](RELEASE.md) § Independent verification for what Track B hard-requires
  vs in-tree `verify` only.
- ISC BIND via container (`internetsystemsconsortium/bind9:9.21`, override
  `DWG_BIND_IMAGE`): `named-checkzone` + `dnssec-verify -z`. Used by inline
  XFR/NOTIFY (soft-skip if missing) and required by `delegation_matrix` unless
  `DWG_SKIP_BIND_CONTAINER=1`. Fail hard elsewhere with
  `DWG_REQUIRE_BIND_CONTAINER=1`.
- Interactive demo lab lives under `demo/` (compose: primary → signer →
  distribution + validator + tools). See `demo/README.md`; not a CI gate.
- Alg 18 interop needs BIND ≥ 9.21.28 (the `:9.21` image currently ships that);
  the `alg18_mldsa_zone_validates_with_bind921` test skips if the container is
  missing or older. Do not require the container for the default `cargo test` path.
- Forced-spill tests intentionally use a tiny memory limit; failures there usually mean merge or tuple-spill regressions, not “just raise the limit”.
- `scripts/bench_com.sh` expects `zones/com.unsigned` (or `comzone/com.txt`); both are gitignored and may be missing on a fresh clone.
- Inline proof at ~100k owners is the demo bench path (`demo/scripts/bench-0*.sh`); full `.com` is offline-only via `release_gates.sh`.
- Criterion benches live under `benches/` with `harness = false`; use `cargo bench --bench <name>`.
- Inline: `cargo test --lib inline::`, `cargo test --test inline_serve`, and
  `cargo test --test inline_xfr_notify`.
  Rollover E2Es: `zsk_roll_offline`, `inline_zsk_roll`, `inline_parent_roll`.
  Prep-release suite: `./scripts/release_integration.sh` (also the first stage
  of `release_gates.sh`). Integration tests spawn the binary with
  `--metrics-listen ""` and `--log-level error`. Lib serve tests may emit
  JSON wide-event lines (pre-init stdout fallback). Do not require a live
  OTLP collector.

## Out of scope unless requested

- Vendoring `cascade-hsm-bridge` or Cosmian (use as external packages/images)
- SoftHSM token/slot provisioning as a product API (CreateKeyPair mint via `keygen` / `POST …/keys` / roll successor is supported)
- BIND raw or compressed I/O
- stdin/stdout zone streaming
- BIND `.state` files
- OpenSSL-backed alg 16 replacement
- rate limiting
- `dnssec-signzone` flag compatibility
- OpenTelemetry SDK / vendor observability SDKs (inline uses hand-rolled
  wide events + `prometheus` + `ureq` OTLP/HTTP logs)

## Inline daemon (experimental)

`dwg-dnssec-signer-inline` (and `dwg-dnssec-parent-agent`) ship in release
tarballs, GHCR, and `cargo install`. Offline and inline are both labeled
experimental. Default GHCR entrypoint remains the offline signer.
AXFR out and upstream XFR fetch must not hold `ServeState` across socket
I/O (`AxfrSnapshot` / `fetch_from_upstreams` + `apply_fetched_xfr`).
Operator docs: [docs book](docs/src/SUMMARY.md) (inline path) and
[README.md](README.md). Layout and test notes: [DEVELOPMENT.md](DEVELOPMENT.md)
§ Inline daemon.

ZONEMD is computed only at periodic publish (`signing.zonemd`; stream+zonemd
refuses to start). Zone indexes use [`ZoneStore`](src/inline/store/):
`MemoryStore` by default, or `RedbStore` with `--data-dir` / config `data_dir`
(durable data / denial / RRSIGs / IXFR journal). `serve` is multi-zone:
[`ServeState::zones`](src/inline/serve.rs) is a `BTreeMap` of
`Arc<Mutex<ZoneRuntime>>` demuxed by QNAME (brief ServeState lock for map
ops; long work holds only the per-zone mutex).
RFC 9432 catalogs (`[[catalogs]]`) expand members via named `[[templates]]`
(TSIG, transfer servers, denial/signing); group TXT selects alternate
templates; multiple catalogs may use different defaults
([`src/inline/catalog.rs`](src/inline/catalog.rs)). TOML via `--config`
([`src/inline/config.rs`](src/inline/config.rs), example
`examples/inline-multizone.toml`); single-zone CLI flags still work.
TCP AXFR/IXFR, UPDATE (prereqs + CLASS ANY deletes), NOTIFY (TCP+UDP),
optional upstream IXFR/AXFR, outbound NOTIFY (UDP/TCP/TLS via
`egress.notify_transport` / `notify_wait_ack` / `notify_tls`) / DDNS, TSIG. Background
signature refresh walks the RRSIG index with an expiry window and per-tick
examine/resign budgets (`signing.refresh` / `budget` / `resign_limit`).
Observability lives in [`src/inline/observe/`](src/inline/observe/): stdout
wide JSON events (default), optional Prometheus scrape
(`[daemon].metrics_listen`), optional OTLP/HTTP log export
(`[daemon.otlp].endpoint`). Offline `sign` remains the bulk/RSS path.
