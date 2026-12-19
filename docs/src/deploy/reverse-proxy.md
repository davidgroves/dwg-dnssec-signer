# Control plane and reverse proxy

The inline control API and embedded Web UI listen on **plain HTTP**
(`control_listen`). There is no TLS termination inside the daemon for that
socket. Recipes: [Control UI behind a proxy](../examples/control-proxy.md)
(lab basic auth) and [IdP in front of the control plane](../examples/idp-proxy.md)
(oauth2-proxy / Authelia; demo `./scripts/40-oidc-up.sh`). OIDC stays in that
proxy.
Treat exposure as:

1. Bind `control_listen` to loopback only, **or**
2. Put a reverse proxy in front that terminates TLS, authenticates users, and
   **overwrites** identity headers — then enable `[daemon.proxy_auth]`.

Never enable proxy auth if clients can reach `control_listen` while forging
`X-Auth-Request-*` headers.

## Auth order (first match wins)

1. Trusted reverse-proxy headers when `[daemon.proxy_auth].enabled`
2. Per-user API key (`X-API-Key` or `Authorization: Bearer dwg_…`)
3. Shared break-glass Bearer (`control_token` / file / `DWG_CONTROL_TOKEN`)

Open without auth: `GET /health`, `GET /ui/config`, and OpenAPI
(`/docs`, `/redoc`, `/openapi.json`).

## Daemon config

```toml
[daemon]
control_listen = "127.0.0.1:9101"
control_token_file = "secrets/control.token"

[daemon.proxy_auth]
enabled = true
# defaults:
# user_header = "X-Auth-Request-Email"
# name_header = "X-Auth-Request-Preferred-Username"
# groups_header = "X-Auth-Request-Groups"

[daemon.authz]
read_groups = ["dwg-signer-read"]
operator_groups = ["dwg-signer-ops"]
admin_groups = ["dwg-signer-admin"]
```

Group matching is case-insensitive; the groups header splits on `,`, space, or
`;`. Admin includes operator; operator includes read. With every
`[daemon.authz]` list empty, a proxy user gets read and operator. With any
list set, a non-matching user still gets read — reject extras at the IdP.

Optional `[[authz.groups]]` scopes customers to catalogs and zone lists.
Once any tenant group exists, unmatched proxy users get no implicit read.
Details: [Multi-tenant control authz](../guides/multi-tenant-authz.md).

API keys are stored hashed in `{paths.data_root}/state.redb` (or
`[daemon.control_store].data_dir`). Mint them from the UI or
`POST /v1/api-keys` while proxy- or break-glass-authenticated. Minted keys
cannot mint further keys.

Direct access to control still accepts the break-glass token even when a proxy
fronts the UI — keep that token secret.

## Caddy recipe (lab-derived)

The demo lab uses basic auth and injects oauth2-proxy-style headers
([`demo/config/ui-auth/Caddyfile`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/demo/config/ui-auth/Caddyfile)):

```caddy
:80 {
	basicauth {
		demo $2a$14$…   # bcrypt hash
	}

	reverse_proxy 127.0.0.1:9101 {
		header_up X-Auth-Request-Email {http.auth.user.id}@lab.local
		header_up X-Auth-Request-User {http.auth.user.id}
		header_up X-Auth-Request-Preferred-Username {http.auth.user.id}
		# optionally: header_up X-Auth-Request-Groups "dwg-signer-ops"
	}
}
```

For an IdP, follow [oauth2-proxy or Authelia](../examples/idp-proxy.md). The
contract the daemon cares about is: **overwrite** the configured identity
headers on every request; do not forward client-supplied values.

## What TLS does *not* cover here

- **XFR-over-TLS / DoQ** use `[daemon.tls]` — separate from control. See
  [XFR-over-TLS and mTLS](xfr-tls.md).
- **Metrics** (`metrics_listen`) are also plain HTTP; scrape from a trusted
  network or proxy them similarly if exposed.

## Checklist

- [ ] `control_listen` not reachable from untrusted networks without the proxy
- [ ] Proxy overwrites identity headers; clients cannot set them
- [ ] Break-glass token only in a secret store / env / file mode `0600`
- [ ] `[daemon.proxy_auth].enabled` only when the above is true
- [ ] Health probes use `GET /health` (no auth)
