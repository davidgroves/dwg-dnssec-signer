# Tutorial: run the inline daemon

> Experimental — [Maturity](../appendix/maturity.md) · [Security](../appendix/security.md).

Goal: serve one zone from a TOML file with durable redb storage and a
loopback control API — **without** the full demo compose stack.

## Prerequisites

- `dwg-dnssec-signer-inline` on `PATH`
- A signed-capable key set for the zone (`keygen` as in the offline tutorial)
- An unsigned zone file (or an upstream that can AXFR)

## Minimal config

Create `inline.toml` (paths relative to this file):

```toml
version = 1

[daemon]
listen = "127.0.0.1:5353"
metrics_listen = "127.0.0.1:9100"
control_listen = "127.0.0.1:9101"
# Token auto-mints to data/control/break-glass.token on first start (loopback).
# Or provision explicitly: dwg-dnssec-signer-inline control-keygen -a
log_level = "info"
log_format = "json"

[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"

[[zones]]
apex = "example.com."
role = "static"
key_dir = "keys/example.com"
input = "zones/example.com.zone"

[zones.denial]
mode = "nsec3optout"
[zones.signing]
publish_mode = "stream"

[zones.acl]
allow_transfer = ["127.0.0.0/8", "::1/128"]
```

```bash
mkdir -p data keys/example.com zones
# place keys and zone file in the paths above

dwg-dnssec-signer-inline serve --config inline.toml
# stderr notes the auto-minted token path on first start
```

In another shell (`ctl` discovers `data/control/break-glass.token` when run
from the config directory):

```bash
dwg-dnssec-signer-inline ctl status
dwg-dnssec-signer-inline ctl zones
dig @127.0.0.1 -p 5353 example.com. SOA +norecurse
```

Open the Web UI at `http://127.0.0.1:9101/` — the login panel shows the
token file path. Swagger: `http://127.0.0.1:9101/docs`.

## Upstream instead of a static file

```toml
[zones.ingress]
upstream = "192.0.2.53:53"
refresh_secs = 60
```

Empty redb stores bootstrap from zonefile and/or upstream AXFR.

Unsigned zonefile bootstrap, AXFR/IXFR ingest, and inbound UPDATE refuse
illegal CNAME/DNAME shape, data below a DNAME, and mixed RRset TTLs.
HTTPS, SVCB, and NAPTR presentation is accepted on zonefile bootstrap.

Prefer AXFR/IXFR ingest and NOTIFY + XFR to secondaries. Inbound UPDATE and
outbound `[zones.egress].ddns` are **UNRECOMMENDED**: XFR has a full-zone
recovery path that DDNS does not.

## Next steps

- Recipes: [Examples](../examples/index.md) — especially
  [inline secondary](../examples/inline-secondary.md),
  [periodic + ZONEMD](../examples/inline-periodic-zonemd.md),
  [multi-signer](../examples/multi-signer.md),
  [catalogs](../examples/inline-catalog.md),
  [control proxy](../examples/control-proxy.md)
- Front the UI with a proxy: [Control plane and reverse proxy](../deploy/reverse-proxy.md)
- GitOps + reload: [GitOps TOML](../configure/toml-gitops.md)
- Config reference: [Inline TOML](../reference/inline-toml.md) /
  [ctl](../reference/ctl.md) /
  [Inline daemon CLI](../reference/inline-daemon-cli.md)
- Full multi-zone example: `examples/inline-multizone.toml`
- Interactive lab: [Demo lab walkthrough](demo-lab.md)
