# Example: XFR-over-TLS (XoT)

Terminate XoT on the signer and optionally pull upstream over TLS. Detail:
[XFR-over-TLS and mTLS](../deploy/xfr-tls.md).

## Server

```toml
[daemon]
listen = "0.0.0.0:53"

[daemon.tls]
listen = "0.0.0.0:853"
cert_file = "tls/fullchain.pem"
key_file = "tls/privkey.pem"
# client_ca_file = "tls/clients-ca.pem"
# client_auth = "optional"    # or "required"

# Let's Encrypt: see [ACME for XoT certs](acme-tls.md)
# [daemon.tls.acme]
# enabled = true
# domain = "xfr.example.net"
# email = "ops@example.net"

# Optional DoQ (reuses certs):
# [daemon.quic]
# listen = "0.0.0.0:853"

[[zones]]
apex = "example."
key_dir = "keys/example."

[zones.listen]
tsig = ["xfer.example."]
transfer_auth = "both"                    # open|tsig|mtls|either|both
transfer_tls_names = ["ns2.example.net."]

[zones.acl]
allow_transfer = ["192.0.2.0/24"]
```

Self-signed lab material: `demo/scripts/00-bootstrap.sh` writes `demo/tls/`.

## Upstream pull over TLS

```toml
[zones.ingress]
upstream = "192.0.2.53:853"
upstream_tls = true
# upstream_tls_server_name = "primary.example.net"
# upstream_tls_ca_file = "tls/ca.crt"
# upstream_tls_cert = "tls/client.crt"
# upstream_tls_key = "tls/client.key"
upstream_tsig = "xfer.example."
refresh_secs = 60
```

Lab catch-up scripts: `demo/scripts/15-knot-xot-catchup.sh`,
`16-knot-doq-catchup.sh`.
