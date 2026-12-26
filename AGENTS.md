# Agent notes

Operator behaviour: [docs book](docs/src/SUMMARY.md) (README is a landing
page only). Build, test, and layout: [DEVELOPMENT.md](DEVELOPMENT.md). This
file is project constraints for agents working in this repo. Prefer it over
rediscovering design from chat history.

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
the baseline breaks `--baseline previous` history. Full checklist and numbered
steps: [RELEASE.md](RELEASE.md) Track B / do-release. Packaging knobs:
[DEVELOPMENT.md](DEVELOPMENT.md) § Cutting a release.

```bash
./scripts/do-release.sh --version vX.Y.Z
./scripts/do-release.sh --resume   # after a fixed failure; cut needs a later --clean PASS
```

Do not invent metrics; never commit `tmp/release-reports/`. Do not cut
`v1.0.0` unless the user explicitly asks. Maturity language:
[`docs/src/appendix/maturity.md`](docs/src/appendix/maturity.md) — do not
invent Supported claims.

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
- Keys: BIND `K*.key` / `K*.private` by default; optional PKCS#8 PEM sidecar via `Engine: pkcs8` + `Path:` (`keygen --key-format pkcs8`); optional HSM via `Engine: pkcs11|kmip` in `.private` (Cargo features `hsm` / `hsm-pkcs11` / `hsm-kmip`); optional TPM via `Engine: tpm` (Cargo feature `tpm`, **Linux only; unsupported on macOS**). Optional encrypted multi-zone `keys.redb` via `[zones.keys] backend = "database"` (`src/crypto/store/`); sealed dual-cred `KeyBundle` (`keys backup|restore`, Mode A1/B1). Keytags must stay unique per zone (refuse clashes).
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
| TPM 2.0 (alg 8 / 13) | `src/crypto/hsm/tpm.rs` (`tss-esapi`, feature `tpm`); `[[hsm.tpm]]`; Linux only, unsupported on macOS; demo zone `tpm.` via swtpm |
| MTL-ML-DSA-44 (alg 19) / inline batch queue | `src/crypto/mtl.rs`, `src/inline/sign_queue.rs` |
| Key rollover (RFC 6781/7583) | `src/crypto/rollover/`, `src/crypto/settime.rs`, `src/inline/keys.rs`, `src/inline/rollover_api.rs` |
| Roll propose / candidate AXFR (point-in-time; invalidate on mutation) | `src/inline/candidate.rs`, `src/inline/review_serve.rs` (`[daemon].review_listen` / `review_tls` / `review_tls_names`); control `…/rollover/propose` + `…/candidate` |
| Parent DS hooks / observer / agent | `src/inline/parent_ds.rs`, `src/inline/parent_agent/`, `src/bin/dwg-dnssec-parent-agent.rs`, `[hooks]` / `[zones.parent_ds]` in `src/inline/config.rs` |
| RFC 9859 DSYNC / generalized NOTIFY | `src/inline/dsync.rs`, `[zones.dsync]`; parental-mode parent-agent `--dsync-listen` polls the named child now (`--cds-poll` / `--csync-poll` are parental-only); type 66 in `src/rr/types.rs` |
| Multi-signer Model 2 peer ZSK/SEP + CSYNC (experimental) | `src/crypto/peer_dnskey.rs`, `src/inline/csync.rs`, `[zones.multi_signer]`, control `…/peer-dnskeys` / `…/csync`, `ctl peer-dnskey-*` / `csync-*`, offline `--extra-dnskey`; parent-agent `--cds-owned-tags` (refreshed from `owned_sep_key_tags`) / `--csync-poll`; demo `dual-signer0/1` + `dual-driver` (peer sync + coordinated alg rolls) + `scripts/30-multi-signer-csync.sh` / `31-dual-fastroll-watch.sh` / `32-dual-resilience.sh`; docs `docs/src/guides/multi-signer.md` |
| Multi-signer NS merge + join/leave (experimental) | `src/inline/peer_ns.rs`, `src/inline/multi_signer_recipe.rs`, `src/inline/multi_signer_auto.rs`, `[zones.multi_signer] ns_merge` / `local_ns` / `peer_ns` / `step_timeout` (legacy `peer_nameservers` alone does **not** enable merge), control `…/multi-signer` / `…/ns` / `…/join` / `…/leave` / `…/recipe`, `ctl ms-*`; auto observation + wait timers, manual acks `keys`/`ds`/`parent_ns` as override; demo `scripts/34-multi-signer-join-leave.sh` |
| Review gates (blocking approve/reject) | `src/review/`; offline `--review-unsigned` / `--review-signed`; inline `[review]` / `[zones.review]` (periodic publish only) |
| KSK/CSK parent-roll E2E | `tests/inline_parent_roll.rs`, `tests/inline_common/parent.rs` |
| Sign batches / RRSIG text | `src/sign/` |
| Output order / ZONEMD patch | `src/output/` |
| Memory pools / RSS | `src/mem/` |
| SIMD kernels | `src/simd/` |
| Progress UI | `src/progress.rs` |
| Incremental / inline daemon | `src/inline/`, `src/bin/dwg-dnssec-signer-inline.rs` |
| Helm chart (inline; mount TOML) | `charts/dwg-dnssec-signer-inline/`; docs `docs/src/deploy/helm.md` |
| Helm chart (parent-agent) | `charts/dwg-dnssec-parent-agent/`; docs `docs/src/deploy/helm-parent-agent.md` |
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
| Clean shutdown (SIGTERM / `POST /v1/shutdown` / `ctl shutdown`) | `serve_tcp` drain + publish flush in `src/inline/serve.rs`; recovery docs in [docs/src/operate/day2.md](docs/src/operate/day2.md) |
| Inline zone store (memory/redb) | `src/inline/store/` |
| Live state (`state.redb`) / backup dump | `src/inline/live_state_store.rs`, `src/inline/backup.rs`; control `GET/POST /v1/backup|restore`, `ctl backup|restore` |
| com.txt bench | `scripts/bench_com.sh` (default `zones/com.unsigned`) |
| Synthetic com-like zones | `dwg-dnssec-signer genzone` (`src/simd/genzone.rs`) |
| Inline 100k demo benches | `demo/scripts/bench-0*.sh` |
| Prep-release cargo integration | `scripts/release_integration.sh` (inline + ZSK + KSK/CSK parent-roll) |
| Prep-release offline gates | `scripts/release_gates.sh` (integration + **system tests** + stress + `.com`; optional `RUN_IXFR=1`) |
| Container system tests (small-zone E2E) | `./act-wrapper` / `scripts/run_system_tests.sh`; layout `integration-tests/` — peers + BIND/ldns **in-image only**; never full-zone `.com` verify |
| Release program (A+B + cut) | `scripts/do-release.sh --version vX.Y.Z` (preferred); full steps in [RELEASE.md](RELEASE.md) § do-release |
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

- GitHub Actions CI (`ci.yml`) runs fmt, clippy, `cargo check`,
 `cargo test --locked`, and `cargo audit` as parallel jobs with
 `DWG_SKIP_BIND_CONTAINER=1`;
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

AXFR out and upstream XFR fetch must not hold `ServeState` across socket
I/O (`AxfrSnapshot` / `fetch_from_upstreams` + `apply_fetched_xfr`).
Operator docs: [docs book](docs/src/SUMMARY.md). Engineering layout and
test notes: [DEVELOPMENT.md](DEVELOPMENT.md) § Inline daemon. Offline
`sign` remains the bulk/RSS path.
