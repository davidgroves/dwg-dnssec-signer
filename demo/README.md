# Inline signer demo lab

Interactive docker-compose lab for development and demos:

**BIND primary** (unsigned) → **`dwg-dnssec-signer-inline`** → **BIND distribution** (signed slave) plus **Knot** slaves over **XoT** and **DoQ**, and a **validating resolver** / **tools** container (`dig` / `nsupdate` / `delv` / `dnssec-verify` from ISC BIND 9.21). Validator and `dnskey_evidence` stay on the BIND distribution. Edge is outside this lab.

```text
  tools / changer ──nsupdate/dig──► primary ──NOTIFY/XFR──► signer ──NOTIFY/XFR──► distribution (BIND)
                                      │                        │
                                      │                        ├── XoT :853/tcp ──► distribution-knot-xot
                                      │                        ├── DoQ :853/udp ──► distribution-knot-doq
                                      │                        └── NOTIFY UDP :53 ──► both Knots
                                      │                        │
                                      │   parent-agent ──UPDATE DS──► fake-root (zone . / fastroll. / algcycle.)
                                      │                        │
                                      │                   parent_ds evidence ◄── fake-root
                                      │                        ├── metrics + OTLP ──► lgtm (Grafana)
  tools ──delv────────────────────────┴────────────────────────┴──► validator (trust-anchor)
  algcycle-driver ──ctl algorithm rolls──► signer (child.algcycle.)
```

## Prerequisites

- Docker with Compose v2 (`docker compose`)
- Rust toolchain (bootstrap builds `dwg-dnssec-signer` if no binary is on `PATH`)
- SoftHSM2 on the host (`softhsm2-util` + `libsofthsm2.so`) for `pkcs11`
- Docker image pull for Cosmian KMS (`kmip`; bootstrap runs `12-hsm-kmip.sh`)

Lab TSIG / control-token / hook HMAC live under `demo/secrets/` (**committed,
lab-only — never reuse outside this compose stack**). Bootstrap generates
file CSKs plus SoftHSM PKCS#11 (`pkcs11`) and Cosmian KMIP
(`kmip`) keys, refreshes BIND (`xfer.key`) and Knot (`xfer.knot.conf`)
key includes from `xfer.b64`, and writes self-signed XoT/DoQ PEMs under
`demo/tls/` (`server.crt` / `server.key` / `ca.crt`).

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
./scripts/04-distribution-catchup.sh
./scripts/15-knot-xot-catchup.sh         # Knot distribution over XoT
./scripts/16-knot-doq-catchup.sh         # Knot distribution over DoQ
./scripts/05-catalog-add-member.sh
./scripts/06-delv-trust-anchor.sh
./scripts/07-alg18-optional.sh   # offline ML-DSA + dnssec-verify in tools
```

Web UI is part of the default stack: http://127.0.0.1:19180/ (demo / demo).
Mint API keys there for `ctl`; direct `:19101` stays break-glass Bearer.

Tear down:

```bash
cd demo && docker compose down -v
```

## Services and ports

| Service     | Role                                      | Host port (default) |
|-------------|-------------------------------------------|---------------------|
| `primary`   | Unsigned TLD / child content              | 15354 → 53        |
| `fake-root` | Fake root + parent (writable `.` / `fastroll.` / `algcycle.`) | —            |
| `signer`    | Inline incremental signer                 | 15353 → 53, 15358 → 853/tcp (XoT) + 853/udp (DoQ), 19100 metrics, 19101 control |
| `ui-proxy`  | Caddy basic-auth → control Web UI | 19180 → 80 |
| `parent-agent` | Hook → DS UPDATE in fake-root `.` for `demo.` | 19200 → 9200 |
| `parent-agent-fastroll` | Hook → DS UPDATE in `fastroll.` for `child.fastroll.` | — |
| `parent-agent-algcycle` | Hook → DS UPDATE in `algcycle.` for `child.algcycle.` | — |
| `parent-agent-manual-ksk` | Hook → DS UPDATE in `.` for `manual-ksk-roll.` | — |
| `parent-agent-manual-csk` | Hook → DS UPDATE in `.` for `manual-csk-roll.` | — |
| `distribution` | Signed slave of `demo` (BIND)      | 15355 → 53          |
| `distribution-knot-xot` | Knot slave via XoT (`tls: on`) | 15357 → 53     |
| `distribution-knot-doq` | Knot slave via DoQ (`quic: on`) | 15359 → 53    |
| `validator` | Validating resolver (DS trust-anchor)     | 15356 → 53          |
| `lgtm`      | Grafana LGTM (Prom/Loki/OTLP; anon Admin) | 13000 UI, 14318 OTLP/HTTP |
| `changer`   | Continuous zone + catalog mutations       | —                   |
| `algcycle-driver` | Lab fiction: cycle DNSSEC algs on `child.algcycle.` via ctl | — |
| `tools`     | BIND 9.21 CLI (`dig`, `nsupdate`, `delv`) | —                   |
| `kms`       | Cosmian/Eviden KMS (KMIP for `kmip`) | 19998 → 9998, 15696 → 5696 |

Override ports via `demo/.env` (see `.env.example`). Lab scripts always talk **inside** the compose network (`@signer`, `@primary`, …) so host BIND tools are not required.

## Example scripts

| Script | What you learn |
|--------|----------------|
| `00-bootstrap.sh` | TSIG (HMAC-SHA512), Ed25519 CSKs, validator `static-ds` |
| `01-soa-and-axfr.sh` | SOA at each hop; signed AXFR; `#Unsigned_Serial` apex TXT |
| `02-update-via-nsupdate.sh` | TSIG UPDATE on the signer; confirm via AXFR |
| `03-primary-notify-ixfr.sh` | Primary change → NOTIFY → IXFR → publish → TXT serial update |
| `10-apex-txt-reload.sh` | Soft-reload apex TXT template; unsigned serial preserved; `ctl publish` |
| `04-distribution-catchup.sh` | BIND distribution QUERY/AXFR matches signer after NOTIFY |
| `15-knot-xot-catchup.sh` | Knot XoT distribution QUERY/AXFR matches signer |
| `16-knot-doq-catchup.sh` | Knot DoQ distribution QUERY/AXFR matches signer |
| `05-catalog-add-member.sh` | Catalog PTR add → member zone appears on signer |
| `06-delv-trust-anchor.sh` | `delv @validator` with a real DS trust-anchor |
| `07-alg18-optional.sh` | Offline ML-DSA-44 zone verified by BIND 9.21 |
| `08-parent-ksk-roll.sh` | CSK roll for TLD `demo.`; parent-agent UPDATEs DS in fake-root `.`; evidence vs fake-root |
| `09-zonemd-periodic.sh` | Periodic publish + apex ZONEMD (`ctl publish`, metrics) |
| `13-fastroll-watch.sh` | Continuous ZSK~10s / KSK~30s on `child.fastroll` → DS in `fastroll` |
| `14-alg-cycle-watch.sh` | Lab fiction: continuous algorithm rolls on `child.algcycle` (15→13→14→8→16) → DS in `algcycle` |
| *(UI)* | Manual rolls: `manual-zsk-roll` / `manual-ksk-roll` / `manual-csk-roll` (~30s gates; Approve/Next) |

**Algorithm cycle (lab fiction):** compose service `algcycle-driver` repeatedly
starts `method=algorithm` rolls on `child.algcycle.` (default cycle
15→13→14→8→16). Not a real-world cadence — useful for watching dual-sign +
parent DS churn. Pause with `docker compose stop algcycle-driver`. Re-bootstrap
after pulling so keys/DS for `algcycle.` exist.
| `11-hsm-pkcs11.sh` | SoftHSM **PKCS#11** CSK for `pkcs11` (bootstrap); `ctl rollover-start pkcs11. --method csk` |
| `12-hsm-kmip.sh` | Cosmian **KMIP** CSK for `kmip` (certs + `kms` + keygen); `ctl rollover-start kmip. --method csk` |
| `bench-00-genzone.sh` | Generate ~100k-owner `bench` (opt-in) |
| `bench-01`…`03` | Signing speed / updates / rapid correctness |

Note: the inline daemon answers ordinary QUERYs only for **SOA** (plus **AXFR/IXFR**).
Use AXFR (or dig the distribution / `delv` the validator) to inspect A/RRSIG owners.

Interactive shell:

```bash
cd demo
docker compose exec tools bash
# dig -y hmac-sha512:xfer.lab.:$(cat /secrets/xfer.b64) @signer demo SOA
```

## Trust-anchor vs AXFR self-check

- Scripts **01–05** prove transfers/UPDATE/signing via dig/AXFR.
- Script **06** uses a **DS trust-anchor** generated at bootstrap from the demo CSK, loaded by `validator`, so `delv` exercises a real authentication path (not only “zone is internally consistent”).

## Configuration map

| Path | Purpose |
|------|---------|
| `config/signer/inline.toml` | Multi-zone + catalog TOML (compose DNS names); includes SoftHSM `[hsm]` |
| `config/primary/named.conf` | Unsigned primaries + `allow-update` TSIG |
| `config/fake-root/named.conf` | Fake root + `fastroll.` / `algcycle.` (writable parent DS) |
| `zones/fake-root/root.zone` | Root zone: TLD NS/glue/DS (rewritten by bootstrap) |
| `config/distribution/named.conf` | Slave of signed `demo` + `pkcs11` + `kmip` |
| `config/validator/named.conf` | Recursor + `static-stub` + trust-anchors include |
| `config/lgtm/` | Prometheus scrape + Grafana dashboard provisioning |
| `config/hsm/` | SoftHSM / Cosmian lab notes |
| `zones/seeds/*.zone` | Starters (`pkcs11` = PKCS#11, `kmip` = KMIP) |
| `zones/primary/` | Runtime copies (gitignored; restored by bootstrap / `reset-primary-zones.sh`) |
| `hsm/` | SoftHSM token + KMIP mTLS certs (gitignored; from HSM scripts) |
| `secrets/xfer.b64` | Generated TSIG secret (gitignored) |

## Troubleshooting

**Signer never becomes healthy**  
Run bootstrap first so `/secrets/xfer.b64` exists. Check `docker compose logs signer`. First build compiles Rust and can take several minutes.

**dig @signer returns REFUSED**  
Listen TSIG is required when keys are configured. Use `-y hmac-sha512:xfer.lab.:$(cat secrets/xfer.b64)` (scripts do this via `lib.sh`).

**Distribution stuck on old serial**  
Re-run `04-distribution-catchup.sh`, or `docker compose restart distribution`. Confirm signer `egress.notify` reaches `distribution:53`. After renaming from the old `secondary` service, drop stale volumes (`docker compose down -v` or remove `…_secondary-data`) so serials bootstrap cleanly.

**delv does not validate**  
Ensure `06` runs after distribution has current data (`04`). Re-run `00-bootstrap.sh` only if you rotated the demo CSK (then recreate the trust-anchor and restart validator).

**Catalog member missing**  
Confirm primary catalog UPDATE succeeded (`dig @primary m2.zones.catalog PTR`). Signer refresh is 15s; script 05 waits and nudges.

## Bench / proof (~100k owners)

Opt-in harness for signing speed, update handling, and correctness under rapid
churn on **both** DDNS and AXFR/IXFR paths. Casual `docker compose up` keeps a
tiny `bench` stub; generate the working set before running benches:

```bash
./scripts/00-bootstrap.sh          # includes bench CSK + control token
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

Measures primary NOTIFY → signer IXFR/sign → distribution IXFR latency under
**rapid overlapping** small updates and **growing** batches (plus a mixed
phase). Default zone size is intentionally large (25M owners; raise with
`IXFR_STRESS_OWNERS`). A BREAK exits **1** by default (release hygiene);
`--allow-break` / `IXFR_ALLOW_BREAK=1` is only for intentional limit probes.

```bash
./scripts/00-bootstrap.sh
./scripts/ixfr-stress-00-genzone.sh
docker compose up --build -d   # wait for distribution SOA on ixfrstress
./scripts/ixfr-stress-run.sh
# Optional: after the lab is ready, fold into prep-release
# RUN_IXFR=1 ../scripts/release_gates.sh
```

See [RELEASE.md](../RELEASE.md) Track B (IXFR E2E checklist and volume reset).

## Continuous changer

The `changer` service (`scripts/changer-loop.sh`) runs after primary + signer are
healthy and repeatedly:

1. **Signed-zone churn** — `nsupdate` on primary for `demo`,
   `member`, and `newmember`: add unique owners (and a deep
   ENT under `demo`), delete the previous cycle’s names, wait for the
   signer AXFR to show the new names + NSEC3/RRSIG (denial rebuild).
2. **Catalog lifecycle** — alternate `churn1` / `churn2`:
   add catalog PTR → wait for signer SOA → mutate zone → confirm signed AXFR →
   delete PTR → wait until signer stops serving the zone.

Interval: `CHANGER_INTERVAL_SECS` (default 30). Logs: `docker compose logs -f changer`.
Pre-req: bootstrap keys for `churn1` / `churn2` (included in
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
`{service_name="dwg-dnssec-signer-inline", zone="demo."}`.
OTLP already promotes wide-event fields to labels — do **not** add `| json`
(the log body is the event name only, so `| json` yields `JSONParserErr`).
