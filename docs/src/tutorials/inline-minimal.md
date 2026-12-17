# Tutorial: run the inline daemon

> **Experimental.** Not expected for production use. See
> [Security](../appendix/security.md).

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
control_token_file = "secrets/control.token"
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
```

```bash
mkdir -p secrets data keys/example.com zones
umask 077
openssl rand -hex 32 > secrets/control.token
# place keys and zone file in the paths above

export DWG_CONTROL_TOKEN="$(cat secrets/control.token)"
dwg-dnssec-signer-inline serve --config inline.toml
```

In another shell:

```bash
dwg-dnssec-signer-inline ctl status
dwg-dnssec-signer-inline ctl zones
dig @127.0.0.1 -p 5353 example.com. SOA +norecurse
```

Open the Web UI at `http://127.0.0.1:9101/` (Bearer / break-glass via UI
config). Swagger: `http://127.0.0.1:9101/docs`.

## Upstream instead of a static file

```toml
[zones.ingress]
upstream = "192.0.2.53:53"
refresh_secs = 60
```

Empty redb stores bootstrap from zonefile and/or upstream AXFR.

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
