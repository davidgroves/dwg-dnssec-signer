# Example: catalog zone + template

Members appear when the catalog carries
`<unique>.zones.<catalog-apex>` PTR RRs. The named template supplies denial,
signing, TSIG, and transfer peers.

## Sketch

```toml
version = 1

[daemon]
listen = "127.0.0.1:5353"
control_listen = "127.0.0.1:9101"
control_token_file = "secrets/control.token"

[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"

[[tsig.keys]]
name = "xfer.example."
algorithm = "hmac-sha256"
secret_file = "secrets/xfer.b64"

[[templates]]
name = "signed-secondary"

[templates.denial]
mode = "nsec3optout"

[templates.signing]
publish_mode = "stream"
journal = 64
inception = "now-1h"
expiration = "now+14d"
refresh = "7d"

[templates.listen]
tsig = ["xfer.example."]

[templates.ingress]
upstream = "192.0.2.53:53"
upstream_tsig = "xfer.example."
refresh_secs = 60
# dnssec = "strip_resign"  # default

[templates.egress]
notify = ["192.0.2.54:53"]
notify_tsig = "xfer.example."

[templates.acl]
allow_transfer = ["192.0.2.0/24"]

[[catalogs]]
name = "catalog.example."
template = "signed-secondary"
# Optional: [catalogs.groups] maps group TXT → another template
# (denial / unsign). Unsign recipe: [Strip and serve unsigned](inline-unsign.md).

# Optional draft-axu overlays (primaries/notify/ACLs only — not dnssec policy):
# [catalogs.xfr_properties]
# enabled = true
# allow_override = true
[catalogs.acl]
allow_transfer = ["192.0.2.0/24"]
```

## Member keys

Signed templates need a `key_dir` under `keys_root` (lab bootstrap often
pre-creates `keys/<label>/` CSKs before adding the PTR).

## Catalog content (on the primary that serves the catalog)

```text
catalog.example.            SOA … (
catalog.example.            NS ns.example.
version.catalog.example.    TXT "2"
abc123.zones.catalog.example. PTR example.com.
```

After the catalog XFR lands, `ctl zones` lists `example.com.`. Lab:
`demo/scripts/05-catalog-add-member.sh`. Catalog XFR properties:
`demo/scripts/49-catalog-xfr-properties.sh`. Guide: [Catalogs](../guides/catalogs.md).
Full sample: `examples/inline-multizone.toml`.
