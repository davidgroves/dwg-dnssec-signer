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
docker compose exec tools bash   # then: lab_help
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
- **RFC 10026 reports** — `./demo/scripts/49-parent-report.sh`

Operator guide: [Multi-signer (Model 2)](../guides/multi-signer.md).
Loopback recipe (no compose): [Multi-signer example](../examples/multi-signer.md).

### Slow / impaired BIND AXFR (`slow.`)

Impaired AXFR demos are separate zones, each slaved by its own BIND
distribution server: `slow.` (`slow30`), `lossy.` (50% loss),
`highlatency.` (1000ms), and `jittery.` (50–500ms). The default stack
starts those hops and a loop that retransfers with a 5 second gap:

```bash
docker compose logs -f slow-xfr lossy-xfr highlatency-xfr jittery-xfr
./demo/scripts/slow-xfr-off.sh
```

`demo.` stays on the unshaped `distribution` slave. Watch the Transfers UI
(`http://127.0.0.1:19180/` → **Transfers**). Details:
[`demo/README.md`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/demo/README.md#slow--impaired-bind-axfr).

### Key store, PKCS#8, and KeyBundle

The default stack serves `keystore.` from encrypted `keys.redb`, `pkcs8.`
from a PKCS#8 PEM sidecar, and (Linux) `keystore-tpm.` with a TPM-sealed
KEK against lab swtpm. `ctl keys-backup` / `keys-restore` is
`./demo/scripts/45-keystore-keybundle.sh`. Live-state dumps stay on
script 27. Recipe: [Lab key store](../examples/inline-keystore-lab.md).

### Inbound XFR ZONEMD (`importzonemd.`)

Lab primaries the signer re-signs are otherwise unsigned, so RFC 8976 inbound
verify never runs. `importzonemd.` is pre-signed with SIMPLE ZONEMD. The
signer checks that digest before strip-and-resign.
`./demo/scripts/44-import-zonemd.sh` shows accept, reject of a broken digest,
and `ignore_bad_import_zonemd`.

### Air-gapped KSK (`offline-ksk.`)

The default stack serves `offline-ksk.` with an `Engine: offline` SEP stub.
DNSKEY and CDS RRSIGs come from an imported SKR (`[zones.offline_ksk]`).
The real KSK private key stays in `demo/airgap/` (not mounted into the
signer). Check with `./demo/scripts/47-offline-ksk-inline.sh`. Host-only
ceremony dry-run: `./demo/scripts/34-offline-ksk-ceremony.sh`.

### XoT mTLS transfer ACL (`xotmtls.`)

The signer TLS listener requests optional client certificates from the
shared lab CA. Zone `xotmtls.` sets `transfer_auth = "both"` and allows
the Knot XoT client identity `distribution-knot-xot`. Knot presents
`demo/tls/xot-client.crt` on the XoT hop. `demo/scripts/48-xot-mtls-acl.sh`
checks that the Knot pull succeeds and that XoT AXFR without the client
cert is refused. `demo.` stays TSIG + server TLS so scripts 15 and 16
keep working.

### MERKLE3 ZONEMD (`zonemd-merkle3.`)

The default stack loads ~100k owners on `zonemd-merkle3.`, publishes
experimental MERKLE3 ZONEMD in stream mode, and applies one unsigned
UPDATE per second. AXFR a copy from distribution and verify it in the
tools container: [Lab MERKLE3 ZONEMD](../examples/inline-merkle3-lab.md).

### CDS SHA-384 (`child.veryfastroll.`)

Rolling `child.veryfastroll.` publishes CDS digest type 4 during KSK
rolls via `signing.cds_digest_types = "sha384"`. `dual.` keeps the
default SHA-256 CDS. Dig both RRsets from distribution:
[Lab CDS SHA-384](../examples/inline-cds-sha384-lab.md).

### DDNS lab path (`ddnslab.`)

The lab includes an isolated **UNRECOMMENDED** DDNS path: TSIG UPDATE into
the signer for `ddnslab.`, then signed UPDATE out to Knot `ddns-sink`
(BIND 9.21 refuses explicit NSEC updates in secure zones).
Script `demo/scripts/38-ddns-out.sh`. Prefer the `demo.` AXFR/IXFR + NOTIFY
distribution path for real topologies.

### SIG(0) (`sig0lab.`)

Isolated `sig0lab.` exercises `[[sig0.keys]]`, `allow_update_sig0`, and
`transfer_sig0_keys`. BIND `dig` / `nsupdate` stay TSIG-only; the tools
container signs SIG(0) with `scripts/lab_sig0.py`. Script
`demo/scripts/48-sig0-transfer.sh` AXFRs and UPDATEs with SIG(0), then
checks refusal of TSIG-only transfer/UPDATE and of a message that carries
both TSIG and SIG(0). Other lab zones remain TSIG.

### GSS-TSIG (`samba-ad`)

The default stack starts a Samba AD DC (`GSS-TSIG-SAMBA.LAB`) for RFC 3645. Exercise it
with a host `--features gssapi` inline binary:

```bash
cargo build --locked --features gssapi --bin dwg-dnssec-signer-inline
./demo/scripts/42-gss-tsig-ad.sh
```

## How this relates to the book

Use the lab to **see** behaviours; use this book for **how to operate** them
outside compose (install, reverse proxy contract, backup contents, config
layers). Lab scripts such as `08-parent-ksk-roll.sh`, `24-review-gate.sh`, and
`27-restart-and-backup.sh` are optional “see also” for the matching guides.
