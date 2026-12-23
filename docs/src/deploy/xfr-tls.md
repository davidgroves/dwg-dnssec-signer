# XFR-over-TLS and mTLS

Optional TLS for zone transfers (RFC 9103 XoT) and DNS-over-QUIC / XoQ
(RFC 9250). Certificate material is under `[daemon.tls]`; plaintext DNS listen
stays available unless you firewall it. Copy-paste sketch:
[XFR-over-TLS example](../examples/xfr-tls.md).

## Server listen

```toml
[daemon.tls]
listen = "0.0.0.0:853"
cert_file = "/etc/ssl/xfr/fullchain.pem"
key_file = "/etc/ssl/xfr/privkey.pem"
# Or: pem_file = "/etc/ssl/xfr/combined.pem"

# Optional mTLS at handshake:
# client_ca_file = "/etc/ssl/xfr/clients-ca.pem"
# client_auth = "optional"   # or "required"; omit / "none" = no client auth

# Optional Let's Encrypt HTTP-01 (needs cert_file+key_file, not pem_file):
# [daemon.tls.acme]
# enabled = true
# domain = "xfr.example.net"
# email = "ops@example.net"
# listen = "0.0.0.0:80"

# [daemon.quic]
# listen = "0.0.0.0:853"   # reuses [daemon.tls] certs
```

ACME is HTTP-01 only: public A/AAAA and bind on `:80` (or a redirect path to
that listener). Prefer operator-managed certs when ACME is awkward.
Full recipe (staging → production, renew loop, proxy): [ACME for XoT
certs](../examples/acme-tls.md).

## Per-zone transfer auth

```toml
[zones.listen]
transfer_auth = "both"                 # open|tsig|mtls|either|both
transfer_tls_names = ["ns2.example.net."]
tsig = ["xfer.key."]

[zones.acl]
allow_transfer = ["192.0.2.0/24"]
```

mTLS identity = client certificate DNS SAN (else CN). Catalog
`allow-transfer` plain TXT values are TSIG key names; `tls:`-prefixed TXT
values are mTLS client identities.

## Upstream pull over TLS

```toml
[zones.ingress]
upstream = "primary.example.net:853"
upstream_tls = true
# upstream_tls_server_name = "primary.example.net"  # required if upstream is an IP
# upstream_tls_ca = "certs/primary-ca.pem"
# upstream_tls_cert = "certs/client.pem"
# upstream_tls_key = "certs/client-key.pem"
```

Outbound NOTIFY can use TLS on the TCP leg via `egress.notify_tls*` when
`notify_transport` is `tcp` or `udp_then_tcp`.

TCP and TLS honour RFC 7828 edns-tcp-keepalive (`[daemon] tcp_keepalive_secs`,
default 60). XFR messages on TLS and QUIC are padded to
`[daemon] xfr_pad_block` (default 468). Plain TCP stays unpadded.

## Review listener

`[daemon].review_tls = true` wraps the roll-candidate AXFR listener with the
same `[daemon.tls]` material; optional `review_tls_names` restricts client
identities.
