# Example: ACME (Let's Encrypt) for XoT

Issue and renew the inbound XFR-over-TLS certificate with ACME **HTTP-01**.
DNS listen stays on plaintext unless you firewall it; ACME only fills
`[daemon.tls]` material used on the TLS (and optional QUIC) listeners.

Key table: [`[daemon.tls.acme]`](../reference/inline-toml/daemon.md). Deploy
context: [XFR-over-TLS](../deploy/xfr-tls.md).

## Prerequisites

- Public **A/AAAA** for the certificate name (e.g. `xfr.example.net`) pointing
  at this host.
- Port **80** reachable from the internet on `[daemon.tls.acme].listen`
  (default `0.0.0.0:80`), or a reverse proxy that forwards
  `/.well-known/acme-challenge/*` to that listener.
- Separate `cert_file` + `key_file` under `[daemon.tls]` — **not** `pem_file`
  (ACME refuses combined PEM).
- Paths for the cert/key may be empty on first start; ACME writes them and
  reloads TLS after issue.

HTTP-01 is the only challenge type. Prefer operator-managed certs when you
cannot expose `:80` or need DNS-01.

## Staging first

Use Let's Encrypt **staging** until the flow works (avoids production rate
limits):

```toml
[daemon.tls]
listen = "0.0.0.0:853"
cert_file = "tls/fullchain.pem"
key_file = "tls/privkey.pem"

[daemon.tls.acme]
enabled = true
domain = "xfr.example.net"
email = "ops@example.net"
directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
listen = "0.0.0.0:80"
# storage_dir = "data/tls/acme"   # default: {data_root}/tls/acme or ./tls/acme
```

Then switch `directory` to production (or omit it — production is the default):

```toml
directory = "https://acme-v02.api.letsencrypt.org/directory"
```

After changing directory, remove the staging account under `storage_dir`
(and optionally the cert/key) so a new account and cert are created.

## Minimal serve config

```toml
version = 1

[daemon]
listen = "0.0.0.0:53"
control_listen = "127.0.0.1:9101"
control_token_file = "secrets/control.token"

[daemon.tls]
listen = "0.0.0.0:853"
cert_file = "tls/fullchain.pem"
key_file = "tls/privkey.pem"

[daemon.tls.acme]
enabled = true
domain = "xfr.example.net"
email = "ops@example.net"
listen = "0.0.0.0:80"

# Optional: same material for DoQ / XoQ
# [daemon.quic]
# listen = "0.0.0.0:853"

[paths]
data_root = "data"
keys_root = "keys"
zones_root = "zones"

[[zones]]
apex = "example."
key_dir = "keys/example."
input = "zones/example.zone"

[zones.denial]
mode = "nsec3optout"

[zones.signing]
publish_mode = "stream"

[zones.listen]
tsig = ["xfer.example."]
transfer_auth = "tsig"

[zones.acl]
allow_transfer = ["192.0.2.0/24"]
```

```bash
mkdir -p tls data secrets keys/example. zones
# place keys + zone; create control token as usual
dwg-dnssec-signer-inline serve --config inline.toml
```

## What happens at runtime

1. Daemon binds ACME HTTP-01 on `listen` and serves
   `/.well-known/acme-challenge/{token}`.
2. If `cert_file` / `key_file` are missing or expire within ~30 days, it
   creates/loads an ACME account under `storage_dir` (`account.json`),
   completes HTTP-01, and writes the PEM chain + key.
3. TLS state reloads so `:853` (and QUIC, if configured) picks up the new
   material without a full restart.
4. The loop sleeps ~24h and checks again.

Wide events: `daemon.acme_listen`, `daemon.acme_renewed`,
`daemon.acme_error`, `daemon.acme_reload_error`.

## Proxy in front of `:80`

If something else owns port 80, forward only the challenge path to the ACME
listener (example: ACME on `127.0.0.1:8080`):

```toml
[daemon.tls.acme]
listen = "127.0.0.1:8080"
# …
```

```nginx
location /.well-known/acme-challenge/ {
    proxy_pass http://127.0.0.1:8080;
}
```

## Checklist

| Check | |
|-------|--|
| `dig +short xfr.example.net` | Hits this host |
| `curl -sS http://xfr.example.net/.well-known/acme-challenge/probe` | Reaches the ACME process (404 is fine before an order) |
| `cert_file` / `key_file` appear under `tls/` | After first successful order |
| `openssl s_client -connect xfr.example.net:853 -servername xfr.example.net </dev/null` | Shows the issued leaf |

## Not covered by ACME here

- Control-plane / Web UI TLS — terminate at a reverse proxy
  ([Control proxy example](control-proxy.md)).
- Upstream XoT client certs — operator PEMs under `[zones.ingress]`.
- DNS-01 or other challenge types.
