# Example: inline secondary (upstream XFR)

Pull an unsigned or already-signed zone from a primary over AXFR/IXFR, strip
upstream DNSSEC, re-sign locally (or serve unsigned), and NOTIFY a distribution
secondary. This XFR path is preferred. Inbound UPDATE and outbound DDNS are
**UNRECOMMENDED** (no catch-up if a push is missed).

Ingress DNSSEC policy (`[zones.ingress] dnssec`):

- `strip_resign` (default) — drop RRSIG/NSEC/NSEC3/DNSKEY from upstream XFR and
  sign with local keys (this page). When the transfer carries ZONEMD, the
  daemon verifies that digest first; see lab zone `importzonemd.`
  (`demo/scripts/44-import-zonemd.sh`).
- `unsign` — same strip, but serve unsigned — see
  [Strip and serve unsigned](inline-unsign.md). For a staged parent-safe exit
  from DNSSEC use `ctl rollover-start --method go_insecure`
  ([rollover guide](../guides/rollover.md#go-insecure-methodgo_insecure)).

## Directories

```bash
mkdir -p secrets data keys/example. zones
umask 077
openssl rand -hex 32 > secrets/control.token
# base64 TSIG secret (lab):
openssl rand -base64 32 | tr -d '\n' > secrets/xfer.b64
```

Generate a CSK (or KSK+ZSK) into `keys/example.`.

## `inline.toml`

```toml
version = 1

[daemon]
listen = "127.0.0.1:5353"
metrics_listen = "127.0.0.1:9100"
control_listen = "127.0.0.1:9101"
control_token_file = "secrets/control.token"
log_level = "info"
log_format = "json"
memory_limit = "512M"

[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"

[[tsig.keys]]
name = "xfer.example."
algorithm = "hmac-sha256"
secret_file = "secrets/xfer.b64"

[[zones]]
apex = "example."
key_dir = "keys/example."

[zones.denial]
mode = "nsec3optout"

[zones.signing]
publish_mode = "stream"
journal = 64
inception = "now-1h"
expiration = "now+14d"
refresh = "7d"

[zones.listen]
tsig = ["xfer.example."]
tsig_required = true

[zones.acl]
allow_transfer = ["127.0.0.0/8", "::1/128"]
allow_notify = ["192.0.2.53/32"]

[zones.ingress]
upstream = "192.0.2.53:53"   # preferred; a DNS name is accepted with a warning
upstream_tsig = "xfer.example."
refresh_secs = 60
# dnssec = "strip_resign"   # default: strip upstream DNSSEC, sign locally
# dnssec = "unsign"         # strip and serve unsigned

[zones.egress]
notify = ["192.0.2.54:53"]
notify_tsig = "xfer.example."
```

## Run

```bash
export DWG_CONTROL_TOKEN="$(cat secrets/control.token)"
dwg-dnssec-signer-inline serve --config inline.toml
```

```bash
dwg-dnssec-signer-inline ctl status
dwg-dnssec-signer-inline ctl refresh example. --force --axfr
dig @127.0.0.1 -p 5353 example. SOA +norecurse
```

Empty redb under `data/` bootstraps from upstream AXFR (and optional
`input = "zones/….zone"` if you set it). Soft-reload after TOML edits:
`ctl reload` — see [Soft reload](../configure/soft-reload.md).

Full multi-zone sample: `examples/inline-multizone.toml`.
