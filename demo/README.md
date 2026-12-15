# Inline signer demo lab

Interactive docker-compose lab for development and demos:

**BIND primary** (unsigned) → **`dwg-dnssec-signer-inline`** → **BIND secondary** (signed slave), plus a **validating resolver** and a **tools** container (`dig` / `nsupdate` / `delv` / `dnssec-verify` from ISC BIND 9.21).

```text
  tools / changer ──nsupdate/dig──► primary ──NOTIFY/XFR──► signer ──NOTIFY/XFR──► secondary
                                              │                │
                                              │                ├── metrics + OTLP ──► lgtm (Grafana)
                                              │
  tools ──delv────────────────────────────────┴──► validator (trust-anchor)
```

## Prerequisites

- Docker with Compose v2 (`docker compose`)
- Rust toolchain (bootstrap builds `dwg-dnssec-signer` if no binary is on `PATH`)

Lab TSIG / control-token / hook HMAC live under `demo/secrets/` (**committed,
lab-only — never reuse outside this compose stack**). Bootstrap still generates
per-zone DNSSEC keys and refreshes the BIND key includes from `xfer.b64`.

## Quick start

```bash
# from repository root
./demo/scripts/00-bootstrap.sh   # DNSSEC keys (+ BIND key includes)
cd demo
docker compose up --build -d

# wait until healthy, then:
./scripts/01-soa-and-axfr.sh
./scripts/02-update-via-nsupdate.sh
./scripts/03-primary-notify-ixfr.sh
./scripts/04-secondary-catchup.sh
./scripts/05-catalog-add-member.sh
./scripts/06-delv-trust-anchor.sh
./scripts/07-alg18-optional.sh   # offline ML-DSA + dnssec-verify in tools
```

Web UI (optional):

```bash
cd demo && docker compose --profile ui-auth up -d
# http://127.0.0.1:19180/  (demo / demo) — mint API keys for ctl; :19101 stays break-glass Bearer
```

Tear down:

```bash
cd demo && docker compose down -v
```

## Services and ports

| Service     | Role                                      | Host port (default) |
|-------------|-------------------------------------------|---------------------|
| `primary`   | Unsigned auth + catalog + parent `com.`     | 15354 → 53        |
| `signer`    | Inline incremental signer                 | 15353 → 53, 19100 metrics, 19101 control |
| `ui-proxy`  | Caddy basic-auth → control Web UI (`--profile ui-auth`) | 19180 → 80 |
| `parent-agent` | Hook → DS UPDATE on primary → auto-ack | 19200 → 9200     |
| `secondary` | Signed slave of `example.com`             | 15355 → 53          |
| `validator` | Validating resolver (DS trust-anchor)     | 15356 → 53          |
| `lgtm`      | Grafana LGTM (Prom/Loki/OTLP; anon Admin) | 13000 UI, 14318 OTLP/HTTP |
| `changer`   | Continuous zone + catalog mutations       | —                   |
| `tools`     | BIND 9.21 CLI (`dig`, `nsupdate`, `delv`) | —                   |
| `kms`       | Cosmian/Eviden KMS (compose `--profile hsm`) | 19998 → 9998     |

Override ports via `demo/.env` (see `.env.example`). Lab scripts always talk **inside** the compose network (`@signer`, `@primary`, …) so host BIND tools are not required.

## Example scripts

| Script | What you learn |
|--------|----------------|
| `00-bootstrap.sh` | TSIG (HMAC-SHA512), Ed25519 CSKs, validator `static-ds` |
| `01-soa-and-axfr.sh` | SOA at each hop; signed AXFR; `#Unsigned_Serial` apex TXT |
| `02-update-via-nsupdate.sh` | TSIG UPDATE on the signer; confirm via AXFR |
| `03-primary-notify-ixfr.sh` | Primary change → NOTIFY → IXFR → publish → TXT serial update |
| `10-apex-txt-reload.sh` | Soft-reload apex TXT template; unsigned serial preserved; `ctl publish` |
| `04-secondary-catchup.sh` | Secondary QUERY/AXFR matches signer after NOTIFY |
| `05-catalog-add-member.sh` | Catalog PTR add → member zone appears on signer |
| `06-delv-trust-anchor.sh` | `delv @validator` with a real DS trust-anchor |
| `07-alg18-optional.sh` | Offline ML-DSA-44 zone verified by BIND 9.21 |
| `08-parent-ksk-roll.sh` | CSK roll with parent zone `com.` + `parent-agent` auto-ack |
| `09-zonemd-periodic.sh` | Periodic publish + apex ZONEMD (`ctl publish`, metrics) |
| `11-hsm-softhsm.sh` | SoftHSM PKCS#11 CSK for `example.com` (needs `--features hsm`); then `ctl rollover-start … --method csk` for HSM CreateKeyPair rolls |
| `bench-00-genzone.sh` | Generate ~100k-owner `bench.example` (opt-in) |
| `bench-01`…`03` | Signing speed / updates / rapid correctness |

Note: the inline daemon answers ordinary QUERYs only for **SOA** (plus **AXFR/IXFR**).
Use AXFR (or dig the secondary / `delv` the validator) to inspect A/RRSIG owners.

Interactive shell:

```bash
cd demo
docker compose exec tools bash
# dig -y hmac-sha512:xfer.example.com.:$(cat /secrets/xfer.b64) @signer example.com SOA
```

## Trust-anchor vs AXFR self-check

- Scripts **01–05** prove transfers/UPDATE/signing via dig/AXFR.
- Script **06** uses a **DS trust-anchor** generated at bootstrap from the example.com CSK, loaded by `validator`, so `delv` exercises a real authentication path (not only “zone is internally consistent”).

## Configuration map

| Path | Purpose |
|------|---------|
| `config/signer/inline.toml` | Multi-zone + catalog TOML (compose DNS names) |
| `config/primary/named.conf` | Unsigned primaries + `allow-update` TSIG |
| `config/secondary/named.conf` | Slave of signed `example.com` from signer |
| `config/validator/named.conf` | Recursor + `static-stub` + trust-anchors include |
| `config/lgtm/` | Prometheus scrape + Grafana dashboard provisioning |
| `zones/seeds/*.zone` | Committed starter unsigned zonefiles |
| `zones/primary/` | Runtime copies (gitignored; restored by bootstrap / `reset-primary-zones.sh`) |
| `secrets/xfer.b64` | Generated TSIG secret (gitignored) |

## Troubleshooting

**Signer never becomes healthy**  
Run bootstrap first so `/secrets/xfer.b64` exists. Check `docker compose logs signer`. First build compiles Rust and can take several minutes.

**dig @signer returns REFUSED**  
Listen TSIG is required when keys are configured. Use `-y hmac-sha512:xfer.example.com.:$(cat secrets/xfer.b64)` (scripts do this via `lib.sh`).

**Secondary stuck on old serial**  
Re-run `04-secondary-catchup.sh`, or `docker compose restart secondary`. Confirm signer `egress.notify` reaches `secondary:53`.

**delv does not validate**  
Ensure `06` runs after secondary has current data (`04`). Re-run `00-bootstrap.sh` only if you rotated the example.com CSK (then recreate the trust-anchor and restart validator).

**Catalog member missing**  
Confirm primary catalog UPDATE succeeded (`dig @primary m2.zones.catalog.example PTR`). Signer refresh is 15s; script 05 waits and nudges.

## Bench / proof (~100k owners)

Opt-in harness for signing speed, update handling, and correctness under rapid
churn on **both** DDNS and AXFR/IXFR paths. Casual `docker compose up` keeps a
tiny `bench.example` stub; generate the working set before running benches:

```bash
./scripts/00-bootstrap.sh          # includes bench.example CSK + control token
./scripts/bench-00-genzone.sh      # ~100k owners (BENCH_OWNERS / BENCH_SECURE_FRAC)
cd demo && docker compose restart primary signer
./scripts/bench-01-signing-speed.sh
./scripts/bench-02-update-handling.sh
./scripts/bench-03-rapid-correctness.sh
```

Reports land under `demo/tmp/bench/<run>/report.json`. Verify failures fail the
script; latency is informational (optional soft caps:
`BENCH_SOFT_UPDATE_P99_MS`, `BENCH_SOFT_XFR_MS`). Grafana panels include DNS /
resign latency histograms. Signer uses `memory_limit = 2G` + redb so the bench
exercises the capped streaming-AXFR path. Control API:
`http://127.0.0.1:19101` (Bearer token in `secrets/control.token`).

Prep-release **offline** `.com` scale is separate (capable host, not CI): see
[`../RELEASE.md`](../RELEASE.md) Track B. Entry:
`../scripts/release_gates.sh` against `zones/com.unsigned` (not loaded into the
inline daemon). Fold gate + inline results into a PDF with
`../scripts/release_performance_report.sh --run-gates --include-inline`
(writes under `tmp/release-reports/`; **never commit**).

### IXFR E2E pipeline stress (large synthetic)

Measures primary NOTIFY → signer IXFR/sign → secondary IXFR latency under
**rapid overlapping** small updates and **growing** batches (plus a mixed
phase). Default zone size is intentionally large (25M owners; raise with
`IXFR_STRESS_OWNERS`). A BREAK exits **1** by default (release hygiene);
`--allow-break` / `IXFR_ALLOW_BREAK=1` is only for intentional limit probes.

```bash
./scripts/00-bootstrap.sh
./scripts/ixfr-stress-00-genzone.sh
docker compose up --build -d   # wait for secondary SOA on ixfrstress.example
./scripts/ixfr-stress-run.sh
# Optional: after the lab is ready, fold into prep-release
# RUN_IXFR=1 ../scripts/release_gates.sh
```

See [RELEASE.md](../RELEASE.md) Track B (IXFR E2E checklist and volume reset).

## Continuous changer

The `changer` service (`scripts/changer-loop.sh`) runs after primary + signer are
healthy and repeatedly:

1. **Signed-zone churn** — `nsupdate` on primary for `example.com`,
   `member.example`, and `newmember.example`: add unique owners (and a deep
   ENT under `example.com`), delete the previous cycle’s names, wait for the
   signer AXFR to show the new names + NSEC3/RRSIG (denial rebuild).
2. **Catalog lifecycle** — alternate `churn1.example` / `churn2.example`:
   add catalog PTR → wait for signer SOA → mutate zone → confirm signed AXFR →
   delete PTR → wait until signer stops serving the zone.

Interval: `CHANGER_INTERVAL_SECS` (default 30). Logs: `docker compose logs -f changer`.
Pre-req: bootstrap keys for `churn1.example` / `churn2.example` (included in
`00-bootstrap.sh`). Primary named.conf already defines those zones.

## Observability (Grafana LGTM)

The lab runs [`grafana/otel-lgtm`](https://github.com/grafana/docker-otel-lgtm): Grafana +
Prometheus + Loki + OTLP collector in one container.

| Signal | Path |
|--------|------|
| Metrics | LGTM Prometheus scrapes `signer:9100` (`config/lgtm/prometheus.yaml`) |
| Logs | Signer OTLP/HTTP → `http://lgtm:4318/v1/logs` (`[daemon.otlp]` in `inline.toml`) |

Open **http://127.0.0.1:13000** (override with `GRAFANA_PORT`). Auth is **disabled**
(anonymous Admin, login form off) for the demo. Dashboards:
**Inline signer** (all zones) and **Inline signer (per zone)** (Zone dropdown).
Raw scrape on the host: `http://127.0.0.1:19100/metrics` (series prefixed `inline_`).

Explore logs in Grafana → Explore → Loki, e.g.
`{service_name="dwg-dnssec-signer-inline"}` or
`{service_name="dwg-dnssec-signer-inline", zone="example.com."}`.
OTLP already promotes wide-event fields to labels — do **not** add `| json`
(the log body is the event name only, so `| json` yields `JSONParserErr`).
