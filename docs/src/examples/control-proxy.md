# Example: control UI behind a reverse proxy

Bind control to loopback, terminate TLS and auth at the proxy, and enable
`[daemon.proxy_auth]`. Daemon TOML, auth order, and authz groups:
[Control plane and reverse proxy](../deploy/reverse-proxy.md).
oauth2-proxy / Authelia (and demo `40-oidc-up.sh`):
[IdP in front of the control plane](idp-proxy.md).

## Caddy (lab-shaped)

Assumes the daemon config from the deploy page (`control_listen` on
loopback, `proxy_auth` + `authz` enabled):

```caddy
:443 {
    basicauth {
        demo $2a$14$…hashed…
    }
    reverse_proxy 127.0.0.1:9101 {
        header_up X-Auth-Request-Email {http.auth.user.id}
        header_up X-Auth-Request-Preferred-Username {http.auth.user.id}
        header_up X-Auth-Request-Groups "dwg-signer-ops"
    }
}
```

Demo compose fronts dual UIs at `:19180/dual0/` and `/dual1/` — see
`demo/config/ui-auth/Caddyfile`.

## Break-glass and API keys

- Shared Bearer (`control_token` / `DWG_CONTROL_TOKEN`) still works for `ctl`
  and direct API access — keep it secret.
- Mint per-user API keys from the UI (or `POST /v1/api-keys`) while
  proxy-authenticated; they cannot mint further keys.
- Optional tenant groups (`[[authz.groups]]`) scope those keys to catalogs
  and zones: [Multi-tenant control authz](../guides/multi-tenant-authz.md).
