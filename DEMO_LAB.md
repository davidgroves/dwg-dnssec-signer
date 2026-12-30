# Demo lab architecture

Interactive docker-compose lab under [`demo/`](demo/). Topology models
**Primary → Signer → Distribution** (Edge is outside this lab). Operator
walkthrough and scripts: [`demo/README.md`](demo/README.md).

Host RAM: **8 GiB** recommended. Idle default stack is about **3.8 GiB**
working memory; Grafana LGTM, BIND, and Samba AD account for most of it.
Details in [`demo/README.md`](demo/README.md#prerequisites).

## Diagram

```mermaid
flowchart TB
  subgraph Host["Host (published ports)"]
    UI["ui-proxy :19180<br/>/ · /dual0/ · /dual1/"]
    GRAF["lgtm Grafana :13000"]
    VIZ["dnsviz :19170"]
  end

  subgraph Drivers["Lab drivers"]
    CH["changer<br/>nsupdate / catalog churn"]
    ALG["algcycle-driver<br/>ctl algorithm rolls<br/>15→13→14→8→16"]
    TOOLS["tools<br/>dig / nsupdate / drill / rndc / ctl<br/>lab_help"]
  end

  subgraph Upstream["Unsigned / parent"]
    PRIM["primary (BIND)<br/>unsigned TLD content<br/>:15354"]
    ROOT["fake-root (BIND)<br/>. / fastroll. / veryfastroll. / algcycle.<br/>writable parent DS"]
  end

  subgraph SignerBox["Inline signer"]
    SIG["signer<br/>dwg-dnssec-signer-inline<br/>:53 TCP/UDP · :853 XoT+DoQ<br/>metrics :19100 · control :19101"]
    HSM["SoftHSM PKCS#11<br/>(host volume)"]
    KMS["kms Cosmian<br/>KMIP mTLS :15696"]
  end

  subgraph ParentAgents["parent-agent ×5 + dual×2<br/>HTTP hooks → DS UPDATE"]
    PA["demo. / fastroll / veryfastroll / algcycle<br/>manual-ksk / manual-csk"]
    PAD["dual0/dual1<br/>CDS/CSYNC poll + DSYNC :5359"]
  end

  subgraph DistributionTier["Three signed slaves + validator"]
    SEC["① distribution (BIND)<br/>NOTIFY UDP :53<br/>AXFR/IXFR TCP :53<br/>TSIG · :15355"]
    IMP["slow / lossy / highlatency / jittery<br/>dedicated BIND slaves<br/>per-hop tc loops"]
    KXOT["② distribution-knot-xot (Knot)<br/>NOTIFY UDP :53<br/>XFR via XoT TCP :853<br/>TSIG + TLS · :15357"]
    KDOQ["③ distribution-knot-doq (Knot)<br/>NOTIFY UDP :53<br/>XFR via DoQ UDP :853<br/>TSIG + QUIC · :15359"]
    VAL["validator (BIND)<br/>validating resolver<br/>static-DS trust-anchor<br/>:15356"]
  end

  subgraph LGTM["lgtm = Grafana LGTM stack"]
    PROM["Prometheus<br/>scrape signer:9100"]
    LOKI["Loki<br/>OTLP/HTTP logs"]
    OTLP["OTLP collector :14318"]
  end

  CH -->|nsupdate TSIG| PRIM
  TOOLS -->|dig / nsupdate| PRIM
  TOOLS -->|delv| VAL
  ALG -->|ctl rollover-start| SIG

  PRIM -->|NOTIFY + AXFR/IXFR<br/>TSIG TCP/UDP| SIG

  SIG -->|NOTIFY UDP| SEC
  SIG -->|AXFR/IXFR TCP :53<br/>TSIG| SEC
  IMP -.->|optional rate / delay / loss<br/>on BIND AXFR| SEC

  SIG -->|NOTIFY UDP| KXOT
  SIG -->|XoT AXFR/IXFR<br/>TCP :853 ALPN dot| KXOT

  SIG -->|NOTIFY UDP| KDOQ
  SIG -->|DoQ / XoQ AXFR/IXFR<br/>UDP :853 ALPN doq| KDOQ

  SEC -->|QUERY / recursion path| VAL
  ROOT -->|delegation walk| VIZ
  SEC -->|signed TLD answers| VIZ

  SIG -->|parent_ds hooks HTTP| PA
  PA -->|UPDATE DS TSIG| ROOT
  SIG -->|dnskey_evidence probes| SEC
  SIG -->|DS evidence dig| ROOT

  PAD -->|UPDATE DS/NS TSIG| ROOT
  ROOT -.->|DSYNC under _dsync| PAD
  SIG -.->|NOTIFY CDS/CSYNC :5359| PAD

  SIG --- HSM
  SIG -->|KMIP mTLS| KMS

  SIG -->|/metrics| PROM
  SIG -->|OTLP/HTTP logs| OTLP
  OTLP --> LOKI
  PROM --> GRAF
  LOKI --> GRAF
  UI -->|proxy_auth headers| SIG
```

## Data path (short)

1. **primary** holds unsigned zones; **changer** / **tools** mutate via TSIG
   `nsupdate`.
2. **signer** pulls via **NOTIFY + AXFR/IXFR** (TSIG), signs, publishes.
3. Three signed slaves catch up with different XFR transports (shared lab TSIG
   `xfer.lab.` / HMAC-SHA512; NOTIFY stays plaintext UDP to each `:53`):

   | # | Service | XFR transport |
   |---|---------|---------------|
   | ① | `distribution` (BIND) | plaintext TCP `:53` |
   | ② | `distribution-knot-xot` | **XoT** (DoT) TCP `:853`, ALPN `dot` |
   | ③ | `distribution-knot-doq` | **DoQ** / XoQ UDP `:853`, ALPN `doq` |

4. **validator** recurses against the BIND distribution with a bootstrap
   **static-DS** trust-anchor (`delv` in **tools**). Validator and
   `dnskey_evidence` stay on BIND.
5. Rollover DS for lab parents is written into **fake-root** by **parent-agent**
   instances (HTTP hooks from the signer).
6. **algcycle-driver** is the algorithm-roll sidecar: it hammers
   `ctl rollover-start … --method algorithm` on `child.algcycle.` (lab fiction
   cadence, not production).

## Components

| Service | Role |
|---------|------|
| `primary` | Unsigned BIND master (content + catalog); lab XoT `:853` for catalog TLSA pulls |
| `fake-root` | Fake root / parent zones for DS UPDATEs |
| `signer` | Incremental DNSSEC signer; plaintext `:53` + XoT/DoQ `:853` |
| `dual-signer0` / `dual-signer1` | RFC 8901 Model 2 peers for TLD `dual.` (peer ZSK/SEP + CSYNC); dual0 `lab_fast` ZSK/KSK |
| `dual-driver` | Owner peer-sync + coordinated algorithm rolls on both dual peers |
| `distribution-dual0` / `distribution-dual1` | Per-peer BIND slaves of `dual.` |
| `parent-agent-dual0` / `dual1` | dual0: parental mode, DNS child source; dual1: parental mode, legacy AXFR source. Both `--dsync-listen :5359`. Dual signers `auto_ack` (no pusher hooks). dual0 reports to `report-sink` |
| `report-sink` | RFC 10026 webhook (`:8080`) and SMTP (`:2525`) sink for parental-agent reports |
| `distribution` | BIND signed slave (plaintext XFR); `dnskey_evidence` target |
| `distribution-slow` / `-lossy` / `-highlatency` / `-jittery` | One-zone BIND slaves for impaired AXFR demos |
| `slow-xfr` / `lossy-xfr` / `highlatency-xfr` / `jittery-xfr` | Default-on loops: shape that hop and retransfer with a 5s gap |
| `distribution-knot-xot` | Knot signed slave; master remote `tls: on` → signer `:853` |
| `distribution-knot-doq` | Knot signed slave; master remote `quic: on` → signer `:853` |
| `validator` | Validating resolver (trust-anchor → BIND distribution) |
| `dnsviz` | Live DNSViz notices, legend, and graph; walks fake-root with the bootstrap lab KSK |
| `parent-agent*` | Hook receivers → TSIG UPDATE of parent DS |
| `algcycle-driver` | Sidecar: continuous algorithm rolls via control API |
| `changer` | Continuous zone + catalog mutation load |
| `lgtm` | Grafana + Prometheus + Loki + OTLP (anon Admin) |
| `ui-proxy` | Caddy front: `/` (main), `/dual0/`, `/dual1/` (basic auth; optional OIDC via `40-oidc-up.sh`) |
| `auth-gateway` / `entra` / `oauth2-proxy` | Optional Entra emulator + oauth2-proxy (`docker-compose.auth.yml`) |
| `tools` | Operator shell (`lab_help`, dig, nsupdate, drill, rndc, ctl) |
| `kms` | Cosmian KMIP for `kmip` zone keys (mTLS) |
| `swtpm` | Lab TPM emulator for `tpm` zone keys (Linux only; unsupported on macOS) |
| `samba-ad` | Samba AD DC (`GSS-TSIG-SAMBA.LAB`) for GSS-TSIG; DNS `:15380` |
| SoftHSM | Host-side PKCS#11 token for `pkcs11` zone |
| `demo/tls/` | Shared lab CA + signer leaf/fullchain for Knot `ca-file` / cert-hostname; KMIP leaves under `demo/hsm/kmip/` use the same CA |

## Transports

| Hop | Protocol | Auth |
|-----|----------|------|
| primary → signer | NOTIFY (UDP), AXFR/IXFR (TCP `:53`) | TSIG `xfer.lab.` |
| signer → `distribution` | NOTIFY (UDP), AXFR/IXFR (TCP `:53`) | TSIG |
| signer → impaired BIND hops | `tc` rate / delay / loss on signer TCP `:53` into that hop | lab only; default loops; `slow-xfr-off.sh` |
| signer → `distribution-knot-xot` | NOTIFY (UDP `:53`); XFR **XoT** (TCP `:853`) | TSIG + TLS (`cert-hostname: signer`); client cert SAN `distribution-knot-xot` |
| signer → `distribution-knot-doq` | NOTIFY (UDP `:53`); XFR **DoQ** (UDP `:853`) | TSIG + QUIC (same CA); client cert SAN `distribution-knot-doq` |
| signer → Knot XoT for `xotmtls.` | XoT AXFR/IXFR | `transfer_auth=both` (TSIG and mTLS identity) |
| signer → parent-agent | HTTP hook | HMAC secret (`hook.secret`) |
| parent-agent → fake-root | DNS UPDATE | TSIG |
| signer → lgtm | Prometheus scrape + OTLP/HTTP logs | lab network |
| signer ↔ kms | KMIP over TLS | mTLS client certs |
| host → ui-proxy → control | HTTP | basic-auth or oauth2-proxy → `X-Auth-Request-*` |
| host GSS client → `samba-ad` | TKEY + GSS-TSIG (`gss-tsig.`) | Kerberos (`GSS-TSIG-SAMBA.LAB`); lab script `42-gss-tsig-ad.sh` |
| tools → signer `sig0lab.` | AXFR / UPDATE | SIG(0) `xfer-sig0.lab.`; lab script `48-sig0-transfer.sh` |
| dual-signer0 ↔ dual-signer1 | — | **none** (Model 2: owner helper imports public keys; see `31-dual-fastroll-watch.sh`) |

### Model 2 (`dual.`)

No signer↔signer mesh — `dual-driver` acts as zone owner. Operator scripts,
UI URLs, and resilience demo: [`demo/README.md`](demo/README.md). Policy:
[Multi-signer (Model 2)](docs/src/guides/multi-signer.md).

Signer inbound encrypted listen (shared cert material under `[daemon.tls]` /
`[daemon.quic]`):

```text
signer :53/tcp+udp  → BIND distribution (plaintext)
signer :853/tcp XoT → distribution-knot-xot   (10.66.0.31)
signer :853/udp DoQ → distribution-knot-doq   (10.66.0.32)
signer NOTIFY UDP   → all three slaves :53
```

Impaired AXFR demos each have their own zone and BIND slave:
`slow.`, `lossy.`, `highlatency.`, and `jittery.`. Default `docker compose up`
starts those hops and a loop that shapes signer TCP `:53` into that slave
and repeats `rndc retransfer` with a 5 second gap. `demo.` stays on the
unshaped `distribution` slave. Knot hops stay unshaped. Watch the live
outbound rows on the signer Transfers UI. Operator commands:
[`demo/README.md`](demo/README.md#slow--impaired-bind-axfr).

## Run the lab

Ports, bootstrap, scripts, Grafana/DNSViz URLs, benches, and teardown:
[`demo/README.md`](demo/README.md). Book stub:
[Demo lab walkthrough](docs/src/tutorials/demo-lab.md).
