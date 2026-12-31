# Inline signer demo lab

Interactive docker-compose lab for development and demos.
**Primary → Signer → Distribution** (+ Knot XoT/DoQ, validator, parent-agent,
Grafana). Architecture diagram, data path, and transport table:
[`DEMO_LAB.md`](../DEMO_LAB.md). Edge is outside this lab.

Alg 19 (`mtl.`, `sigtag.mtl.`) is a separate path: the signer AXFRs full RRSIGs to **mtl-mode-nsd**, and **mtl-mode-unbound** validates with SigTag. Start those services with `docker compose --profile mtl up -d`. BIND cannot serve or validate algorithm 19.

**DDNS in / DDNS out are UNRECOMMENDED.** Prefer AXFR/IXFR plus NOTIFY: a
secondary that falls behind recovers with a full AXFR; a missed DDNS push
has no catch-up path. The lab still exercises both legs on isolated
`ddnslab.` (`38-ddns-out.sh`).

SIG(0) as a transfer/UPDATE credential is on isolated `sig0lab.`
(`51-sig0-transfer.sh`). Default lab hops stay TSIG-only.

## Prerequisites

- Docker with Compose v2 (`docker compose`)
- Host RAM: **8 GiB** recommended. The idle default stack uses about **3.8 GiB**
  working memory (Grafana LGTM ~1.3 GiB, six BIND processes ~1.4 GiB, main
  signer ~0.3 GiB, Samba AD ~0.3 GiB; parent-agents and drivers are a few MiB
  each). Optional `--profile mtl` and the OIDC front (`40-oidc-up.sh`) add well
  under 100 MiB. The default stack also loads ~100k `zonemd-merkle3.`
  (MERKLE3 ZONEMD + 1 Hz UPDATE). Loading the opt-in ~100k `bench.` zone
  as well grows the signer toward its lab `memory_limit = "2G"`. Compose
  sets no container memory limits.
- Rust toolchain (bootstrap builds `dwg-dnssec-signer` if no binary is on `PATH`)
- SoftHSM2 on the host (`softhsm2-util` + `libsofthsm2.so`) for `pkcs11`
- Docker image pull for Cosmian KMS (`kmip`; bootstrap runs `12-hsm-kmip.sh`)
- Linux only: Docker `swtpm` for zone `tpm.` (`13-tpm.sh`) and TPM-sealed `keystore-tpm.` (`44-keystore-pkcs8.sh`), plus host `libtss2-dev` / `libtss2-tcti-swtpm0` so bootstrap can `keygen --engine tpm` and seal `kek_tpm`. TPM signing is **unsupported on macOS**.
- Lab images we build run as user `dwg`. Compose sets `user: "${DWG_LAB_UID:-1000}:${DWG_LAB_GID:-1000}"` so bind-mounted `0600` keys stay readable by the host operator. Override `DWG_LAB_UID` / `DWG_LAB_GID` when your uid/gid is not 1000. Impair and xfr sidecars start as root only long enough to grant ambient `NET_ADMIN`, then drop to that uid. After an older root-running lab, reset named volumes (`docker compose down -v`) and recreate `demo/hsm/tpm` if swtpm cannot write its state.

### macOS / Apple Silicon

- `brew install softhsm` and `export SOFTHSM_MODULE=/opt/homebrew/lib/softhsm/libsofthsm2.so` before `00-bootstrap.sh`.
- Set `DWG_SIGNER_BIN=target/debug/dwg-dnssec-signer` (or a release build) if an older `dwg-dnssec-signer` is on `PATH`, e.g. from the Homebrew tap.
- `internetsystemsconsortium/bind9:9.21` is amd64-only and `tools` embeds the signer binaries, so run with `docker-compose.amd64.yml` (needs Rosetta in Docker Desktop). Only services we build and BIND are emulated.
- Behind a TLS-inspecting proxy (e.g. Zscaler), put its root CA as `*.crt` in `demo/extra-ca/`; image builds then trust it. Not needed otherwise.
- Use all three compose files: `export COMPOSE_FILE=docker-compose.yml:docker-compose.amd64.yml:docker-compose.macos.yml` (`docker-compose.macos.yml` holds the two OS-level drops below). `00-bootstrap.sh` writes the gitignored `config/signer/inline.macos.toml` that it needs.
- **TPM is not supported on macOS and is dropped** (no Secure Enclave substitute). The signer config for macOS omits the `[[hsm.tpm]]` backend and the `tpm.` / `keystore-tpm.` zones, `swtpm` is not started (opt-in `tpm` profile), and bootstrap publishes no DS for those zones. The primary / distribution configs still declare them; they stay empty and unsigned.
- **AXFR impairment hops are not started on Docker Desktop:** the `slow-` / `lossy-` / `highlatency-` / `jittery-xfr` loops and their `distribution-*-impair` sidecars shape AXFR with `tc` through an `ifb0` device, and Docker Desktop's VM kernel has no `ifb` module (netem, htb, tbf and u32 are present). They are in the `impair` profile. The impaired BIND slaves (`distribution-slow` etc.) still run and the `slow.` / `lossy.` / `highlatency.` / `jittery.` zones still resolve and validate, just unshaped. On a Linux Docker host with `ifb`, `docker compose --profile impair up -d` starts them.

Lab TSIG / control-token / hook HMAC live under `demo/secrets/` (**committed,
lab-only — never reuse outside this compose stack**). Bootstrap generates
file CSKs plus SoftHSM PKCS#11 (`pkcs11`), Cosmian KMIP
(`kmip`), swtpm TPM (`tpm`, Linux only), encrypted `keys.redb`
(`keystore.`), PKCS#8 sidecar (`pkcs8.`), and TPM-sealed KEK
(`keystore-tpm.`, Linux only) keys, refreshes BIND (`xfer.key`) and Knot (`xfer.knot.conf`)
key includes from `xfer.b64`, and keeps the shared lab CA under
`demo/tls/` (`ca.crt` / `ca.key`, signer `server.crt` / `server.key` /
`fullchain.pem`, primary `primary.crt` / `primary.key`, XFR client
`xfr-client.*`, XoT/DoQ client certs `xot-client.*` / `doq-client.*`).
The same CA signs KMIP PEMs under `demo/hsm/kmip/`.
Re-running bootstrap keeps existing files; remint with
`demo/scripts/rotate-lab-tls.sh`.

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
./scripts/48-xot-mtls-acl.sh             # XoT mTLS transfer ACL on xotmtls.
./scripts/05-catalog-add-member.sh
./scripts/50-catalog-xfr-properties.sh  # catalog primaries/notify/allow-transfer + TLSA XoT
./scripts/06-delv-trust-anchor.sh
./scripts/07-alg18-optional.sh   # offline ML-DSA + dnssec-verify in tools
```

GSS-TSIG / Samba AD starts with the default stack (`samba-ad` at `10.66.0.81`,
DNS published on host port 15380). The exercise needs a host
`--features gssapi` inline binary; the compose signer image is built without
GSS:

```bash
cargo build --locked --features gssapi --bin dwg-dnssec-signer-inline
cd demo
./scripts/42-gss-tsig-ad.sh
```

Alg 19 lab (optional; needs the Verisign images):

```bash
./scripts/interop/verisign/build_images.sh
cd demo
docker compose --profile mtl up -d
./scripts/37-mtl-sigtag.sh
```

Web UI is part of the default stack (basic auth **demo** / **demo**):

- Main signer: http://127.0.0.1:19180/
- Model 2 peer A (`dual-signer0`): http://127.0.0.1:19180/dual0/
- Model 2 peer B (`dual-signer1`): http://127.0.0.1:19180/dual1/

DNSViz is also on the default stack. Open http://127.0.0.1:19170/, pick a lab zone from the dropdown, or choose Custom and type a name such as `www.demo`. The dropdown is read from `zones/seeds/*.zone` and `config/primary/named.conf`, so a newly added lab zone appears on the next page load. Each analysis walks the fake-root with the bootstrap root KSK and draws a live page with notices, a DNSKEY legend, and the interactive authentication graph. Nothing is stored.

Direct control ports (`:19101` / `:19104` / `:19105`) remain break-glass Bearer (`secrets/control.token`).

**Tenant control scope (Experimental):** Alpha owns catalog `alpha.catalog.`
(member `shop.alpha.`) plus static `legacy.alpha.`. Beta owns catalog
`beta.catalog.` (member `shop.beta.`). Platform IdP groups stay unscoped.
After bootstrap, restoring primary seeds, and a signer rebuilt from this tree:

```bash
./scripts/00-bootstrap.sh
./scripts/reset-primary-zones.sh
# recreate primary + signer (named.conf gained the tenant zones)
./scripts/38-multi-tenant-authz.sh
# OIDC UI: ./scripts/40-oidc-up.sh   # re-seed Entra after directory.json
#   alphaops@dns-zone-manager.test / pass-alphaops
#   alphaview@dns-zone-manager.test / pass-alphaview
#   betaops@dns-zone-manager.test / pass-betaops
```

**Optional OIDC** (Entra emulator + oauth2-proxy, same pattern as
dns-zone-manager-go):

```bash
./scripts/40-oidc-up.sh    # from demo/
# http://127.0.0.1:19180/ → Sign in with Entra ID
# e.g. writer@dns-zone-manager.test / pass-writer
./scripts/40-oidc-down.sh  # back to basic auth
```

Fixture and users: [`config/entra/README.md`](config/entra/README.md).
Expects default `SIGNER_UI_PORT=19180`. Playwright `ui-e2e` stays on basic auth.

**Model 2 automation:** compose `dual-driver` keeps peer ZSK/SEP imports in sync and
starts coordinated algorithm rolls; dual-signer0 also runs continuous ZSK/KSK
(`lab_fast`). See [docs/src/guides/multi-signer.md](../docs/src/guides/multi-signer.md).
Resilience “break a signer” demo: `./scripts/32-dual-resilience.sh`
([docs/RESILIENCE_BREAK_PLAN.md](docs/RESILIENCE_BREAK_PLAN.md)).
Disjoint UNIVERSAL algorithms: `./scripts/32-dual-disjoint-alg-sketch.sh`
imports an alg-8 peer ZSK on the live dual signers (`multi-alg-rules`).
Mint API keys there for `ctl`; direct `:19101` stays break-glass Bearer.

Tear down:

```bash
cd demo && docker compose down -v
```

## Services and ports

| Service     | Role                                      | Host port (default) |
|-------------|-------------------------------------------|---------------------|
| `primary`   | Unsigned TLD / child content; lab XoT `:853` | 15354 → 53        |
| `fake-root` | BIND-signed root `.` only (alg 8 KSK+ZSK; writable DS) | —            |
| `signer`    | Inline incremental signer                 | 15353 → 53, 15358 → 853/tcp (XoT) + 853/udp (DoQ), 19100 metrics, 19101 control |
| `ddns-sink` | Knot primary that accepts signed DDNS out for `ddnslab.` (**UNRECOMMENDED**; Knot because BIND 9.21 refuses explicit NSEC updates) | — |
| `dual-signer0` | Model 2 peer A (`dual.`) — continuous ZSK/KSK | 15361 → 53, 19102 metrics, 19104 control |
| `dual-signer1` | Model 2 peer B (`dual.`) — auto-advance + peer imports | 15362 → 53, 19103 metrics, 19105 control |
| `dual-driver` | Peer sync + coordinated algorithm rolls on `dual.` | — |
| `distribution-dual0` | Slave of dual-signer0 | 15363 → 53 |
| `distribution-dual1` | Slave of dual-signer1 | 15364 → 53 |
| `parent-agent-dual0` / `dual1` | dual0: parental mode, DNS child source; dual1: parental mode, legacy AXFR source. Both `--dsync-listen :5359`. Dual signers `auto_ack`. dual0 also `--report-webhook` / `--report-smtp` | — |
| `report-sink` | RFC 10026 webhook + SMTP sink for `parent-agent-dual0` | 19190 → 8080 |
| `ui-proxy`  | Caddy → control UIs (`/` + `/dual0/` + `/dual1/`); basic auth by default, OIDC via `40-oidc-up.sh` | 19180 → 80 |
| `auth-gateway` / `entra` / `oauth2-proxy` | Optional IdP front (`--profile auth`) | 18444 → Entra |
| `parent-agent` | Hook → DS UPDATE in fake-root `.` for `demo.` | 19200 → 9200 |
| `parent-agent-fastroll` | Hook → DS UPDATE in `fastroll.` for `child.fastroll.` | — |
| `parent-agent-veryfastroll` | Hook → DS UPDATE in `veryfastroll.` for `child.veryfastroll.` | — |
| `parent-agent-algcycle` | Hook → DS UPDATE in `algcycle.` for `child.algcycle.` | — |
| `parent-agent-manual-ksk` | Hook → DS UPDATE in `.` for `manual-ksk-roll.` | — |
| `parent-agent-manual-csk` | Hook → DS UPDATE in `.` for `manual-csk-roll.` | — |
| `distribution` | Signed slave of `demo` (BIND), unshaped | 15355 → 53          |
| `distribution-slow` / `slow-xfr` | Slave of `slow.` with default `slow30` loop | 15367 → 53 |
| `distribution-lossy` / `lossy-xfr` | Slave of `lossy.` with 50% packet loss | 15368 → 53 |
| `distribution-highlatency` / `highlatency-xfr` | Slave of `highlatency.` with 1000ms delay | 15369 → 53 |
| `distribution-jittery` / `jittery-xfr` | Slave of `jittery.` with 50–500ms jitter | 15370 → 53 |
| `distribution-knot-xot` | Knot slave via XoT (`tls: on`) | 15357 → 53     |
| `distribution-knot-doq` | Knot slave via DoQ (`quic: on`) | 15359 → 53    |
| `validator` | Validating resolver (lab root trust-anchor) | 15356 → 53          |
| `dnsviz` | Live DNSViz notices, legend, and graph from the fake-root | 19170 → 8080 |
| `mtl-nsd` | Alg 19 authoritative for `mtl.` / `sigtag.mtl.` (`--profile mtl`) | 15365 → 53 |
| `mtl-unbound` | Validating recursor with SigTag (`--profile mtl`) | 15366 → 53 |
| `lgtm`      | Grafana LGTM (Prom/Loki/OTLP; anon Admin) | 13000 UI, 14318 OTLP/HTTP |
| `changer`   | Continuous zone + catalog mutations       | —                   |
| `algcycle-driver` | Lab fiction: cycle DNSSEC algs on `child.algcycle.` via ctl | — |
| `tools`     | Operator shell: BIND 9.21 CLI, `drill`, `rndc`, project CLIs, `lab_help` | —                   |
| `kms`       | Cosmian/Eviden KMS (KMIP for `kmip`) | 19998 → 9998, 15696 → 5696 |
| `swtpm`     | Lab TPM emulator for `tpm.` (Linux only) | 2321 / 2322 |
| `samba-ad`  | Samba AD DC for GSS-TSIG (`GSS-TSIG-SAMBA.LAB`) | 15380 → 53 |

Override ports via `demo/.env` (see `.env.example`). Lab scripts always talk **inside** the compose network (`@signer`, `@primary`, …) so host BIND tools are not required.

## Example scripts

| Script | What you learn |
|--------|----------------|
| `00-bootstrap.sh` | TSIG (HMAC-SHA512), Ed25519 CSKs including `slow.`, TLD KSK+ZSK for roll parents, alg 19 CSKs, lab root TA, shared lab CA |
| `rotate-lab-tls.sh` | Remint the shared lab CA and recreate KMS, signer, Knot XoT/DoQ |
| `01-soa-and-axfr.sh` | SOA at each hop; signed AXFR; `#Unsigned_Serial` apex TXT |
| `02-update-via-nsupdate.sh` | TSIG UPDATE on the signer (**UNRECOMMENDED** ingest); confirm via AXFR |
| `38-ddns-out.sh` | DDNS in on `ddnslab.` then signed DDNS out to `ddns-sink` (**UNRECOMMENDED**; prefer AXFR/IXFR) |
| `03-primary-notify-ixfr.sh` | Primary change → NOTIFY → IXFR → publish → TXT serial update |
| `10-apex-txt-reload.sh` | Soft-reload apex TXT template; unsigned serial preserved; `ctl publish` |
| `04-distribution-catchup.sh` | BIND distribution QUERY/AXFR matches signer after NOTIFY |
| `15-knot-xot-catchup.sh` | Knot XoT distribution QUERY/AXFR matches signer |
| `16-knot-doq-catchup.sh` | Knot DoQ distribution QUERY/AXFR matches signer |
| `48-xot-mtls-acl.sh` | XoT mTLS: Knot pull of `xotmtls.` with lab client identity; refuse without it |
| `slow-xfr-on.sh` / `slow-xfr-off.sh` | Stop the compose `slow-xfr` loop, then apply or clear a BIND AXFR profile (`slow30`, `latency`, `loss`, `wan`, `lossy`, `highlatency`, `jittery`) |
| `05-catalog-add-member.sh` | Catalog PTR add → member zone appears on signer |
| `50-catalog-xfr-properties.sh` | Catalog `xfr.catalog.` draft-axu `primaries`/`notify`/`allow-transfer`, TLSA→XoT `:853`, `tls:` mTLS identity |
| `06-delv-trust-anchor.sh` | `delv @validator` from the lab root trust-anchor |
| `41-dnsviz.sh` | DNSViz UI analyzes `www.demo` from the lab root (optional; not in default smoke) |
| `07-alg18-optional.sh` | Offline ML-DSA-44 zone verified by BIND 9.21 |
| `42-gss-tsig-ad.sh` | GSS-TSIG SOA refresh and UPDATE against the default `samba-ad` DC; needs a host `--features gssapi` inline binary |
| `51-sig0-transfer.sh` | SIG(0) AXFR + UPDATE on `sig0lab.` from tools; TSIG-only and mixed TSIG+SIG(0) refused |
| `08-parent-ksk-roll.sh` | CSK roll for TLD `demo.`; parent-agent UPDATEs DS in fake-root `.`; evidence vs fake-root |
| `30-multi-signer-csync.sh` | Model 2 `dual-signer0/1`: peer DNSKEY/CDS union, CSYNC publish, parental NS sync |
| `33-dsync-notify.sh` | RFC 9859: dig `dual._dsync` on fake-root; CSYNC publish → NOTIFY nudges both dual parent-agents |
| `49-parent-report.sh` | RFC 10026 / RFC 9567: add a `dual.` DS that is not in CDS; `report-sink` shows the parental webhook |
| `31-dual-fastroll-watch.sh` | Host watch for dual0 rolls + peer sync (optional; `dual-driver` does this in compose) |
| `32-dual-resilience.sh` | Stop peer0 + distribution; assert survivor `:15364` still serves signed `www.dual`; heal — [docs/RESILIENCE_BREAK_PLAN.md](docs/RESILIENCE_BREAK_PLAN.md) |
| `32-dual-disjoint-alg-sketch.sh` | Import a disjoint UNIVERSAL peer ZSK (alg 8 vs live alg 13) on `dual-signer0/1` under existing `multi-alg-rules`; DNSKEY union, local RRSIGs unchanged, then remove the demo key |
| `34-offline-ksk-ceremony.sh` | Host-local air-gapped KSK dry-run (KSR→SKR→`sign --skr`→verify); no dual lab |
| `47-offline-ksk-provision.sh` | Mint air-gap KSK + online ZSK/`Engine: offline` stub; KSR→SKR→import for standing `offline-ksk.` (also run by bootstrap) |
| `47-offline-ksk-inline.sh` | Compose `offline-ksk.`: `Engine: offline` SEP, SKR DNSKEY/CDS RRSIGs, AXFR verify + `delv` |
| `35-dsboot-bootstrap.sh` | RFC 9615: `signal.lab.` publishes `_dsboot` copies; parent-agent-boot installs DS for insecure `boot.lab.` |
| `09-zonemd-periodic.sh` | Periodic publish + apex ZONEMD (`ctl publish`, metrics) |
| `43-zonemd-merkle3-axfr.sh` | AXFR signed `zonemd-merkle3.` from distribution; in-tree `verify` + BIND `dnssec-verify` in tools |
| `44-cds-sha384.sh` | `child.veryfastroll.` KSK-roll CDS uses digest type 4; `dual.` stays SHA-256 |
| `zonemd-merkle3-00-genzone.sh` | Rewrite the ~100k unsigned `zonemd-merkle3` primary (also run by bootstrap / reset) |
| `13-fastroll-watch.sh` | Continuous rolls on `child.fastroll` (~30s/step, ZSK~4m / KSK~12m) → DS in `fastroll` |
| `13b-veryfastroll-watch.sh` | Ultra-fast rolls on `child.veryfastroll` (ZSK~12s / KSK~40s) → DS in `veryfastroll` |
| `14-alg-cycle-watch.sh` | Lab fiction: continuous algorithm rolls on `child.algcycle` (15→13→14→8→16) → DS in `algcycle` |
| `18-alg-matrix.sh` | Offline: keygen + sign + verify algs 8 (≥2048-bit RSA) / 13 / 14 / 15 / 16 × NSEC3 opt-out + NSEC; in-tree `verify` + BIND `dnssec-verify` in tools |
| `21-roll-matrix.sh` | Roll methods via `ctl`: `zsk_double_signature` full, `ksk_double_ksk` full + abort, `zsk_pre_publication` / `csk` abort (`manual-*` zones; safe-abort via control API) |
| `19-alg18-live.sh` | Phase 5: live ML-DSA-44 (alg 18) zone in a throwaway daemon: UPDATE burst, AXFR, in-tree verify + BIND ≥ 9.21.28 `dnssec-verify`/`delv`; soft-skip when BIND is too old |
| `20-alg19-mtl-live.sh` | Phase 5: MTL-ML-DSA-44 (alg 19) keygen + live batched signing (UPDATE burst) + in-tree verify; `pqc_ldns` verify when the image exists |
| `37-mtl-sigtag.sh` | Standing `mtl.` / `sigtag.mtl.`: signer full RRSIGs → NSD → Unbound AD; SigTag condensed answers still validate (`--profile mtl`) |
| `22-hsm-roll.sh` | Phase 5: full `ctl rollover-start` CSK roll on `pkcs11.` / `kmip.` / `tpm.` with the script acking DS, then DNSKEY/`dnssec-verify`/`delv` on distribution; SoftHSM key count back to baseline (`destroy_on_remove`). ~2–3 min per zone; soft-skip if not provisioned. `tpm.` is Linux only |
| `24-review-gate.sh` | Phase 5: `[zones.review] mode=hold` (reject / approve via control API) and roll candidate `rollover-propose` → AXFR on `review_listen` → discard / invalidate / commit |
| `25-catalog-groups-nsec.sh` | Phase 5: catalog `group … TXT "nsec-group"` → NSEC template on `newmember.`; full NSEC3 vs opt-out and a deep ENT chain (`NSEC_SKIP_CATALOG=1` / `NSEC_SKIP_NSEC3=1`) |
| `35-catalog-unsign.sh` | Catalog `group … TXT "unsign-group"` → `unsigned-secondary` (`ingress.dnssec=unsign`); no DNSKEY/RRSIG on AXFR; removal restores signed default |
| `36-bindsigned-strip.sh` | BIND `dnssec-policy` on `bindsigned.` → signer `ingress.dnssec=unsign` → distribution remains unsigned |
| `44-import-zonemd.sh` | Primary SIMPLE ZONEMD on `importzonemd.` → signer verifies digest, strip-and-resign; reject bad digest; `ignore_bad_import_zonemd` |
| `importzonemd-sign-primary.sh` | Re-sign runtime `importzonemd.` primary with SIMPLE ZONEMD (also run by bootstrap / reset) |
| `38-multi-tenant-authz.sh` | Alpha/Beta catalogs: scoped API keys and IdP groups; foreign apex 404; view cannot keyroll |
| `27-restart-and-backup.sh` | Phase 5: `ctl backup` / restore + `docker compose restart signer` on `demo.`; serial stays monotonic, distribution (and Knot) converge |
| `44-keystore-pkcs8.sh` | Provision `keystore.` (`keys.redb`), `pkcs8.` (PKCS#8 sidecar), and Linux `keystore-tpm.` (`kek_tpm` vs swtpm) |
| `45-keystore-keybundle.sh` | Encrypted `keys.redb`, PKCS#8 sidecar, `ctl keys-backup` / `keys-restore` (Mode A1), TPM-sealed `kek_tpm` unseal after signer restart |
| `46-deleg-cut-axfr.sh` | Signer-only `deleg.`: signed DELEG cut + ADT DNSKEY; AXFR + in-tree `verify`. Lab BIND/Unbound do not resolve DELEG as a delegation |
| `26-observability-assert.sh` | Prometheus `inline_*` / `parent_agent_*` series (via Grafana proxy) + Loki OTLP events; exits 1 if empty |
| `smoke.sh` | Non-interactive fail-fast runner: 01 02 03 04 05 06 08 09 10 15 16 (`SMOKE_SKIP`, `SMOKE_EXTRAS="18 21 26"`) |
| *(UI)* | Manual rolls: `manual-zsk-roll` / `manual-ksk-roll` / `manual-csk-roll` (~30s gates; Approve/Next) |

**Algorithm cycle (lab fiction):** compose service `algcycle-driver` repeatedly
starts `method=algorithm` rolls on `child.algcycle.` (default cycle
15→13→14→8→16). Not a real-world cadence — useful for watching dual-sign +
parent DS churn. Pause with `docker compose stop algcycle-driver`. Re-bootstrap
after pulling so keys/DS for `algcycle.` exist.
| `11-hsm-pkcs11.sh` | SoftHSM **PKCS#11** CSK for `pkcs11` (bootstrap); `ctl rollover-start pkcs11. --method csk` |
| `12-hsm-kmip.sh` | Cosmian **KMIP** CSK for `kmip` (certs + `kms` + keygen); `ctl rollover-start kmip. --method csk` |
| `13-tpm.sh` | swtpm **TPM** CSK for `tpm` (Linux only; unsupported on macOS); `ctl rollover-start tpm. --method csk` |
| `44-keystore-pkcs8.sh` | `keystore.` database backend, `pkcs8.` sidecar, `keystore-tpm.` sealed KEK (bootstrap) |
| `bench-00-genzone.sh` | Generate ~100k-owner `bench` (opt-in) |
| `bench-01`…`03` | Signing speed / updates / rapid correctness |
| `bench-04-alg-notify-rate.sh` | Per-alg paced UPDATE rate (X deltas/s × Y RR; live-lib; Track B `--run-perf-matrix`) |

**Smoke / matrix:** after bootstrap and `docker compose up`, run
`./scripts/smoke.sh` from `demo/` (or `./demo/scripts/smoke.sh` from the repo
root). `18` needs only the `tools` container; `21` and `26` need the signer
control API (`:19101`) / lgtm. `21` uses `curl` on the published control port
for `rollover/safe-abort` (`ctl` only exposes plain `rollover-abort`).

**Phase 5 scenarios (`19`, `20`, `24`, `25` live-zone variants):** these start a
throwaway `dwg-lab-live-*` signer container from the lab image on the lab network
(helpers in `scripts/live-lib.sh`; artifacts under `demo/tmp/live/`, signed AXFRs in
`demo/zones/*.signed`, both gitignored) so the main lab config and zones stay
untouched. They soft-skip (exit 0, `SKIP: …`) when docker, the lab, the control API,
HSM provisioning or BIND ≥ 9.21.28 is missing; `22` and `27` drive the running signer
via `ctl`. Known product issues are printed as `KNOWN ISSUE` warnings rather than
failures (strict switches: `NSEC_STRICT_CATALOG=1`, `NSEC_STRICT_VERIFY=1`,
`REVIEW_STRICT_CANDIDATE=1`). Keys under `[daemon]` in `config/signer/inline.toml`
(`control_listen`, `control_token_file`, `memory_limit`) must stay above any
`[daemon.quic]` header or they are ignored. After pulling, rebuild the signer image
(`docker compose build signer && docker compose up -d`).

Note: the inline daemon answers ordinary QUERYs only for **SOA** (plus **AXFR/IXFR**).
Use AXFR (or dig the distribution / `delv` the validator) to inspect A/RRSIG owners.

Interactive shell (TSIG, ctl token, and helpers are already loaded):

```bash
cd demo
docker compose exec tools bash
lab_help              # map, updates, distribution digs, key rolls, validator
lab_help update
lab-dig distribution www.demo A +dnssec
```

## Trust-anchor vs AXFR self-check

- Scripts **01–05** prove transfers/UPDATE/signing via dig/AXFR.
- Script **06** uses the **lab root trust-anchor** generated at bootstrap from the fake-root KSK, loaded by `validator`, so `delv` walks `.` → TLD → demo.

## Configuration map

| Path | Purpose |
|------|---------|
| `config/signer/inline.toml` | Multi-zone + catalog TOML (compose DNS names); includes SoftHSM / KMIP / TPM `[hsm]`, isolated `ddnslab.` DDNS-out, `keystore.` / `pkcs8.` / `keystore-tpm.`, `offline-ksk.` (`[zones.offline_ksk]`), and SIG(0) `sig0lab.` |
| `config/primary/named.conf` | Unsigned primaries + `allow-update` TSIG; `bindsigned` dnssec-policy; `importzonemd` pre-signed SIMPLE ZONEMD |
| `config/ddns-sink/knot.conf` | Knot primary for `ddnslab.` (accepts signer DDNS out; **UNRECOMMENDED** topology) |
| `config/fake-root/named.conf` | BIND-signed root `.` only (alg 8; writable TLD DS) |
| `zones/fake-root/root.zone` | Root zone: TLD NS/glue/DS (rewritten by bootstrap) |
| `config/distribution/named.conf` | Slave of signed `demo` + `pkcs11` + `kmip` + `tpm` |
| `config/distribution-{slow,lossy,highlatency,jittery}/named.conf` | One-zone BIND slaves for the impaired AXFR demos |
| `Dockerfile.impair` | `iproute2` + BIND tools for the per-hop impair sidecars and xfr loops |
| `config/validator/named.conf` | Recursor + `static-stub` + trust-anchors include |
| `config/dnsviz/root.dnskey` | Lab root KSK for DNSViz (`-t`); rewritten by bootstrap |
| DNSViz zone dropdown | Built live from `zones/seeds/*.zone` + `config/primary/named.conf` |
| `config/lgtm/` | Prometheus scrape + Grafana dashboard provisioning |
| `config/hsm/` | SoftHSM / Cosmian / swtpm lab notes |
| `zones/seeds/*.zone` | Starters (`pkcs11` = PKCS#11, `kmip` = KMIP, `tpm` = TPM, `keystore` = `keys.redb`, `pkcs8` = PKCS#8 sidecar, `keystore-tpm` = TPM-sealed KEK, `offline-ksk` = air-gapped KSK, `mtl` / `sigtag.mtl` = alg 19, `slow` = rate-limited BIND AXFR, `deleg` = DELEG cut, signer bootstrap) |
| `config/mtl-nsd/` / `config/mtl-unbound/` | NSD secondary + Unbound SigTag recursor (`--profile mtl`) |
| `zones/primary/` | Runtime copies (gitignored; restored by bootstrap / `reset-primary-zones.sh`) |
| `hsm/` | SoftHSM token and swtpm state (gitignored); KMIP mTLS PEMs under `hsm/kmip/` are committed lab fixtures |
| `tls/` | Shared lab CA + signer/primary leaves + XFR mTLS client + XoT/DoQ client certs (committed lab fixtures) |
| `secrets/xfer.b64` | Lab TSIG secret (committed, lab-only) |

## Slow / impaired BIND AXFR

Each impairment is its own signed TLD, slaved by its own BIND distribution
server. `tc` shapes a TCP hop, not a DNS zone, so `demo.` stays on the
unshaped `distribution` slave at `10.66.0.30`. Bootstrap mints a CSK per
demo zone, writes fake-root NS/glue/DS, and primary `named.conf` serves the
unsigned copy. The signer zones are NSEC3 opt-out and notify only their hop.
Knot XoT/DoQ stay on the fast path.

| Zone | Slave | Default impairment | Loop |
|------|-------|--------------------|------|
| `slow.` | `distribution-slow` `10.66.0.37` | `slow30` rate limit ~30s | `slow-xfr` |
| `lossy.` | `distribution-lossy` `10.66.0.38` | 50% payload loss | `lossy-xfr` |
| `highlatency.` | `distribution-highlatency` `10.66.0.39` | 1000ms delay, paced at 128kbit so charts appear | `highlatency-xfr` |
| `jittery.` | `distribution-jittery` `10.66.0.43` | 50–500ms jitter, paced at 128kbit so charts appear | `jittery-xfr` |

Those slaves, impair sidecars, and loops start with the default
`docker compose up`. Each impair/loop pair shares that slave's network
namespace and needs `NET_ADMIN`. Recreate a hop's sidecar and loop whenever
its BIND container is recreated. Pause one loop with
`docker compose stop slow-xfr` (or `lossy-xfr`, `highlatency-xfr`,
`jittery-xfr`). `slow-xfr-off.sh` stops every loop and clears every hop.

AXFR payload arrives as TCP from signer `10.66.0.20:53` into that hop.
The sidecar redirects that ingress onto `ifb0` and shapes `ifb0`. Delay and
loss profiles also impair ACKs back to the signer `:53`, so Transfers
RTT/loss charts move.

```bash
# from demo/
./scripts/slow-xfr-on.sh slow30     # ~30s AXFR of slow.
./scripts/slow-xfr-on.sh latency    # delay on the slow. hop
./scripts/slow-xfr-on.sh loss       # delay + packet loss on the slow. hop
./scripts/slow-xfr-on.sh wan        # rate limit + delay + loss on the slow. hop
./scripts/slow-xfr-off.sh           # stop all loops and clear every hop
```

| Profile | What it applies | Defaults |
|---------|-----------------|----------|
| `slow30` | tbf rate limit on `ifb0` | `SLOW_XFR_RATE=64kbit`, burst `4kb` |
| `latency` | delay both directions | `SLOW_XFR_DELAY_MS=80` |
| `loss` | delay + packet loss | delay `40ms`, `SLOW_XFR_LOSS=1%` |
| `wan` | rate limit + delay + loss | `64kbit`, delay `80ms`, loss `1%` |
| `lossy` | packet loss on AXFR payload toward BIND | `SLOW_XFR_LOSSY=50%` |
| `highlatency` | delay both directions | `SLOW_XFR_HIGH_DELAY_MS=1000` |
| `jittery` | random delay both directions | `SLOW_XFR_JITTER_MIN_MS=50`, `SLOW_XFR_JITTER_MAX_MS=500` |

`slow-xfr-on.sh` targets the `slow.` hop by default. Watch the live outbound
rows on the signer Transfers page (`http://127.0.0.1:19180/` → **Transfers**).
Sparklines appear once the session lasts 10s. Logs:
`docker compose logs -f slow-xfr lossy-xfr highlatency-xfr jittery-xfr`.

Validator queries, NOTIFY, Knot hops, and `demo.` catch-up stay unshaped.

Docker Desktop (macOS) cannot create `ifb0`; these hops are not started there, see the macOS section above.
If `ifb0` cannot be created, load host modules `ifb`, `act_mirred`,
`sch_ingress`, `sch_tbf`, `sch_htb`, and `sch_netem`.

## Troubleshooting

**Signer never becomes healthy**  
Run bootstrap first so `/secrets/xfer.b64` exists. Check `docker compose logs signer`. First build compiles Rust and can take several minutes.

**dig @signer returns REFUSED**  
Listen TSIG is required when keys are configured. Use `-y hmac-sha512:xfer.lab.:$(cat secrets/xfer.b64)` (scripts do this via `lib.sh`).

**Distribution stuck on old serial**  
Re-run `04-distribution-catchup.sh`, or `docker compose restart distribution`. Confirm signer `egress.notify` reaches `distribution:53`. After renaming from the old `secondary` service, drop stale volumes (`docker compose down -v` or remove `…_secondary-data`) so serials bootstrap cleanly. If a slow-AXFR profile is still on, `./scripts/slow-xfr-off.sh` first; the same filter also paces BIND catch-up of `demo.`.

**Parent DS rolls stuck (`still has old DS` / missing new tag)**  
`reset-primary-zones.sh` used to restore SOA serial 1 while the signer kept a higher unsigned serial, so DS UPDATEs on `fastroll.` / `veryfastroll.` / `algcycle.` never transferred. Reset now stamps unix-time serials; restart primary afterwards. If a live lab is already stuck, bump those parent SOA serials above the signer's unsigned serial and `ctl refresh` the parent zones.

**Impaired AXFR loop fails or a demo zone never retransfers**  
Confirm the hop's BIND slave, impair sidecar, and xfr loop are running. After recreating a dedicated distribution container, recreate its impair sidecar and loop too. `docker compose logs slow-xfr` (or `lossy-xfr`, `highlatency-xfr`, `jittery-xfr`) shows each retransfer. `docker compose exec distribution-slow-impair tc qdisc show` should list `ifb0` while that hop is shaped. Host kernels need the `ifb` / `sch_ingress` / `act_mirred` modules. BIND rndc on these hops uses the lab-only `rndc-key`; the loop writes a matching `/tmp/rndc.conf` inside that netns.

**delv does not validate**  
Ensure `06` runs after distribution has current data (`04`). Re-run `00-bootstrap.sh` only if you rotated the demo CSK (then recreate the trust-anchor and restart validator).

**DNSViz UI missing or analysis fails**  
Run `00-bootstrap.sh` so `config/dnsviz/root.dnskey` exists, then `docker compose up -d dnsviz`. Open http://127.0.0.1:19170/ (override `DNSVIZ_PORT`).

**Catalog member missing**  
Confirm primary catalog UPDATE succeeded (`dig @primary m2.zones.catalog PTR`). Signer refresh is 15s; script 05 waits and nudges.

**Catalog XFR properties / xfrmember missing**  
Confirm `xfr.catalog.` AXFR shows `primaries` / TLSA / `notify` / `allow-transfer`. Primary must listen XoT on `:853` (`demo/tls/primary.crt`). Script 50 restores TSIG `allow-transfer` on exit.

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

## MERKLE3 ZONEMD (`zonemd-merkle3.`)

Bootstrap generates ~100,000 unsigned owners. The signer publishes
experimental MERKLE3 ZONEMD (`zonemd_scheme = "merkle3"`, scheme 240) in
**stream** mode. Compose `zonemd-merkle3-driver` UPDATEs `tick.zonemd-merkle3.`
on the primary once a second (`ZONEMD_MERKLE3_INTERVAL_SECS`, default 1).

AXFR a signed copy from distribution and validate it in the tools container:

```bash
docker compose exec tools bash
lab-dig distribution zonemd-merkle3 ZONEMD +dnssec
dig @distribution zonemd-merkle3. AXFR +noall +answer +onesoa \
  > /tmp/zonemd-merkle3.signed
dwg-dnssec-signer verify --zone zonemd-merkle3. \
  --input /tmp/zonemd-merkle3.signed --publication
```

In-tree `verify` checks the MERKLE3 digest. BIND `dnssec-verify` checks
DNSSEC and ignores unknown scheme 240. Host helper:
`./scripts/43-zonemd-merkle3-axfr.sh`. Full recipe:
[Lab MERKLE3 ZONEMD](../docs/src/examples/inline-merkle3-lab.md).
Pause churn with `docker compose stop zonemd-merkle3-driver`.

## Inbound XFR ZONEMD (`importzonemd.`)

Every other lab primary the signer re-signs is unsigned, so RFC 8976 inbound
verify never fires. `bindsigned.` is BIND-signed and stripped to unsigned, and
BIND 9.21 does not publish ZONEMD. Bootstrap signs `importzonemd.` with a
SIMPLE SHA-384 digest. The signer verifies that digest before strip-and-resign.

```bash
./scripts/44-import-zonemd.sh
```

The script accepts a good digest, publishes a deliberately broken digest and
expects reject, then sets `[daemon].ignore_bad_import_zonemd` and expects the
same transfer to load. It restores the signed primary and the default reject
policy afterwards.

## CDS SHA-384 (`child.veryfastroll.`)

Inline CDS appears during KSK/CSK parent-DS rolls. Rolling
`child.veryfastroll.` sets `signing.cds_digest_types = "sha384"`, so that
CDS uses DS digest type **4**. Model 2 `dual.` keeps the default SHA-256
CDS (digest type 2). ZSK rolls do not publish CDS; a KSK on
`child.veryfastroll.` starts about every 40s.

```bash
docker compose exec tools bash
lab-dig distribution-dual0 dual CDS
lab-dig distribution child.veryfastroll CDS +dnssec
```

Host helper: `./scripts/44-cds-sha384.sh`. Full recipe:
[Lab CDS SHA-384](../docs/src/examples/inline-cds-sha384-lab.md).

## Observability (Grafana LGTM)

The lab runs [`grafana/otel-lgtm`](https://github.com/grafana/docker-otel-lgtm): Grafana +
Prometheus + Loki + OTLP collector in one container.

| Signal | Path |
|--------|------|
| Metrics | LGTM Prometheus scrapes `signer:9100`, `dual-signer0/1:9100`, and every `parent-agent*:9200/metrics` (`config/lgtm/prometheus.yaml`) |
| Logs | Signer OTLP/HTTP → `http://lgtm:4318/v1/logs` (`[daemon.otlp]` in `inline.toml`) |

Open **http://127.0.0.1:13000** (override with `GRAFANA_PORT`). Auth is **disabled**
(anonymous Admin, login form off) for the demo. Dashboards:
**Inline signer** (all zones), **Inline signer (per zone)** (Zone dropdown), and
**Parent agents** (Agent dropdown: per-child CDS/CSYNC state, inconsistent
child nameservers, parent UPDATEs / prerequisite failures / confirm timeouts,
DSYNC NOTIFYs, pusher hook tasks).
Raw scrape on the host: `http://127.0.0.1:19100/metrics` (series prefixed `inline_`).

Explore logs in Grafana → Explore → Loki, e.g.
`{service_name="dwg-dnssec-signer-inline"}` or
`{service_name="dwg-dnssec-signer-inline", zone="demo."}`.
OTLP already promotes wide-event fields to labels — do **not** add `| json`
(the log body is the event name only, so `| json` yields `JSONParserErr`).
