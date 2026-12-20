# Tutorial: demo lab walkthrough

The interactive docker-compose lab is the richest end-to-end proof of the
**experimental** inline daemon (primary → signer → distribution + validator,
parent-agent, Grafana, UI proxy, optional HSM).

It is **not** a production architecture and is **not** a CI gate.

## Where to read

| Doc | Purpose |
|-----|---------|
| [`DEMO_LAB.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/DEMO_LAB.md) | Architecture diagram, transports, observability overview |
| [`demo/README.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/demo/README.md) | Prerequisites, ports, scripts, config map, troubleshooting |

## Quick start (from a clone)

```bash
./demo/scripts/00-bootstrap.sh
cd demo && docker compose up --build -d
```

Plan for **8 GiB** of host RAM. The idle compose stack uses about **3.5 GiB**
(see [demo/README.md](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/demo/README.md)
prerequisites). Grafana LGTM and the BIND fleet are most of that; the extra
parent-agent and driver containers are small.

Typical local URLs (ports overridable via `demo/.env`):

- UI proxy: `http://127.0.0.1:19180/` (lab user `demo` / `demo`)
- Model 2 peers: `http://127.0.0.1:19180/dual0/` and `/dual1/`
- Grafana: `http://127.0.0.1:13000/`
- DNSViz: `http://127.0.0.1:19170/`
- Signer DNS / metrics / control: see `demo/README.md`

**Watch a KSK roll:** Key roll → `child.veryfastroll.` (Live on). Prerecorded
clip and operator notes:
[Watching a roll in the Web UI](../guides/rollover.md#watching-a-roll-in-the-web-ui).

### Model 2 dual signers (`dual.`)

Two independent signers (`dual-signer0` / `dual-signer1`) share unsigned
content from `primary` and publish a union DNSKEY/CDS set. Continuous demos:

- **ZSK/KSK** — `lab_fast` on dual-signer0
- **Algorithm** — compose `dual-driver` starts the same next algorithm on both
  peers when idle, and continuously syncs public peer keys (owner-mediated)
- **CSYNC** — `./demo/scripts/30-multi-signer-csync.sh`

Operator guide: [Multi-signer (Model 2)](../guides/multi-signer.md).
Loopback recipe (no compose): [Multi-signer example](../examples/multi-signer.md).

### Slow / impaired BIND AXFR (`slow.`)

`slow.` is slaved only by BIND `distribution`. The default stack includes
`distribution-impair`, a `tc` sidecar that stays idle until:

```bash
./demo/scripts/slow-xfr-on.sh slow30
./demo/scripts/slow-xfr-off.sh
```

`slow30` rate-limits the BIND AXFR to about 30 seconds so the Transfers UI
(`http://127.0.0.1:19180/` → **Transfers**) can show a live outbound
session and sparklines. `latency`, `loss`, and `wan` add delay and packet
loss on the same hop. Leave the profile on only while you watch; the same
filter also paces BIND catch-up of `demo.`. Details:
[`demo/README.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/demo/README.md#slow--impaired-bind-axfr).

### DDNS lab path (`ddnslab.`)

The lab includes an isolated **UNRECOMMENDED** DDNS path: TSIG UPDATE into
the signer for `ddnslab.`, then signed UPDATE out to Knot `ddns-sink`
(BIND 9.21 refuses explicit NSEC updates in secure zones).
Script `demo/scripts/38-ddns-out.sh`. Prefer the `demo.` AXFR/IXFR + NOTIFY
distribution path for real topologies.

## How this relates to the book

Use the lab to **see** behaviours; use this book for **how to operate** them
outside compose (install, reverse proxy contract, backup contents, config
layers). Lab scripts such as `08-parent-ksk-roll.sh`, `24-review-gate.sh`, and
`27-restart-and-backup.sh` are optional “see also” for the matching guides.
