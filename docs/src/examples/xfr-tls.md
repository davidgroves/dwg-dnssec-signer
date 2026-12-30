# Example: XFR-over-TLS (XoT)

Minimal sketch. Full `[daemon.tls]` / `transfer_auth` / mTLS notes:
[XFR-over-TLS and mTLS](../deploy/xfr-tls.md). Let's Encrypt:
[ACME for XoT certs](acme-tls.md).

```toml
[daemon]
listen = "0.0.0.0:53"

[daemon.tls]
listen = "0.0.0.0:853"
cert_file = "tls/fullchain.pem"
key_file = "tls/privkey.pem"

[[zones]]
apex = "example."
key_dir = "keys/example."

[zones.listen]
tsig = ["xfer.example."]
transfer_auth = "both"
transfer_tls_names = ["ns2.example.net."]

[zones.acl]
allow_transfer = ["192.0.2.0/24"]

# Upstream pull over TLS — see deploy page for all upstream_tls_* keys:
# [zones.ingress]
# upstream = "192.0.2.53:853"
# upstream_tls = true
# upstream_tsig = "xfer.example."
```

Lab material: `demo/scripts/00-bootstrap.sh` keeps a shared CA and signer
fullchain under `demo/tls/`, plus Knot client certs `xot-client.*` /
`doq-client.*`. Remint with `demo/scripts/rotate-lab-tls.sh`.
Catch-up: `demo/scripts/15-knot-xot-catchup.sh`, `16-knot-doq-catchup.sh`.
mTLS ACL: zone `xotmtls.` (`transfer_auth=both`) and
`demo/scripts/48-xot-mtls-acl.sh`.
