# Example: IdP in front of the control plane

OIDC stays in **oauth2-proxy** (or Authelia). The daemon only reads identity
headers that the proxy overwrites. Defaults match oauth2-proxy’s
`X-Auth-Request-*` response headers (`--set-xauthrequest`).

**Lab:** the demo stack can run Entra emulator + oauth2-proxy on demand:

```bash
cd demo && ./scripts/40-oidc-up.sh
# http://127.0.0.1:19180/  → Sign in with Entra ID
# users: demo/config/entra/README.md
# tenant UI: alphaops@… / pass-alphaops (Alpha zones only)
```

That path uses Caddy `forward_auth` → oauth2-proxy `/oauth2/auth` (same contract
as below). Default compose stays basic auth (`demo` / `demo`).

Auth order and exposure rules:
[Control plane and reverse proxy](../deploy/reverse-proxy.md).
Key table: [`[daemon.proxy_auth]`](../reference/inline-toml/daemon.md).

Bind `control_listen` to loopback. Enable `[daemon.proxy_auth]` only when
clients cannot reach that socket and set the headers themselves.

## Daemon

```toml
[daemon]
control_listen = "127.0.0.1:9101"
control_token_file = "secrets/control.token"

[daemon.proxy_auth]
enabled = true
user_header = "X-Auth-Request-Email"
name_header = "X-Auth-Request-Preferred-Username"
groups_header = "X-Auth-Request-Groups"

[daemon.authz]
read_groups = ["dwg-signer-read"]
operator_groups = ["dwg-signer-ops"]
admin_groups = ["dwg-signer-admin"]
```

Create matching groups in the IdP. The groups header splits on comma, space,
and semicolon (case-insensitive). Prefer names without those characters.
Admin includes operator; operator includes read.

With every `[daemon.authz]` list empty, a proxy-authenticated user gets **read
and operator**. With any list set, a user who matches none of them still gets
**read** — reject unexpected users at the IdP (`--allowed-group`, Authelia
access rules).

When `[[authz.groups]]` (or API-created tenant groups) exist, that unmatched
fallback does **not** apply: the user gets no zone access unless they also
match platform `[daemon.authz]` or a tenant grant. Catalog and zone bindings:
[Multi-tenant control authz](../guides/multi-tenant-authz.md).

When the configured user header is missing, the daemon also accepts
`X-Auth-Request-Preferred-Username`, then `X-Auth-Request-User`. Always strip
`X-Auth-Request-*` on the way in.

`ctl` talks to the loopback listener (no proxy headers):

```bash
dwg-dnssec-signer-inline ctl \
  --url http://127.0.0.1:9101 \
  --token-file secrets/control.token \
  status
```

## oauth2-proxy + Caddy (ForwardAuth)

Pattern from the [oauth2-proxy Caddy integration](https://oauth2-proxy.github.io/oauth2-proxy/configuration/integrations/caddy/)
and the demo `auth` profile: Caddy terminates TLS (or plain lab HTTP),
`/oauth2/*` is the login flow, `/oauth2/auth` supplies `X-Auth-Request-*`.
oauth2-proxy listens on loopback and does not proxy the daemon
(`static://202`).

```toml
http_address = "127.0.0.1:4180"
reverse_proxy = true
trusted_proxy_ips = ["127.0.0.1/32", "::1/128"]
upstreams = ["static://202"]

provider = "oidc"
oidc_issuer_url = "https://idp.example.net/realms/ops"
client_id = "dwg-signer"
client_secret_file = "secrets/oidc-client.secret"
redirect_url = "https://signer.example.net/oauth2/callback"
code_challenge_method = "S256"
cookie_secret_file = "secrets/oauth2-cookie.secret"
email_domains = ["*"]
whitelist_domains = ["signer.example.net"]
oidc_groups_claim = "groups"
allowed_groups = ["dwg-signer-read", "dwg-signer-ops", "dwg-signer-admin"]
set_xauthrequest = true
pass_access_token = false
pass_authorization_header = false
```

```caddy
signer.example.net {
	handle /oauth2/* {
		reverse_proxy 127.0.0.1:4180 {
			header_up X-Real-IP {remote_host}
			header_up X-Forwarded-Uri {uri}
		}
	}

	handle {
		route {
			request_header -X-Auth-Request-*
			forward_auth 127.0.0.1:4180 {
				uri /oauth2/auth
				header_up X-Real-IP {remote_host}
				copy_headers X-Auth-Request-User X-Auth-Request-Email X-Auth-Request-Preferred-Username X-Auth-Request-Groups
				@error status 401
				handle_response @error {
					redir * /oauth2/sign_in?rd={scheme}://{http.request.hostport}{uri}
				}
			}
			reverse_proxy 127.0.0.1:9101
		}
	}
}
```

Lab Caddyfile: [`demo/config/ui-auth/Caddyfile.oidc`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/demo/config/ui-auth/Caddyfile.oidc).

### oauth2-proxy as the reverse proxy

When oauth2-proxy itself proxies (`--upstream=http://127.0.0.1:9101/`), the
upstream request gets `X-Forwarded-*` from `--pass-user-headers`. Point the
daemon at those names:

```toml
[daemon.proxy_auth]
enabled = true
user_header = "X-Forwarded-Email"
name_header = "X-Forwarded-Preferred-Username"
groups_header = "X-Forwarded-Groups"
```

## Authelia

Authelia 4.38+ forward-auth answers `GET /api/authz/forward-auth` with
`Remote-User`, `Remote-Groups`, `Remote-Name`, and `Remote-Email`. Remap:

```toml
[daemon.proxy_auth]
enabled = true
user_header = "Remote-User"
name_header = "Remote-Name"
groups_header = "Remote-Groups"
```

```caddy
auth.example.net {
	reverse_proxy 127.0.0.1:9091
}

signer.example.net {
	route {
		request_header -X-Auth-Request-*
		request_header -Remote-User
		request_header -Remote-Groups
		request_header -Remote-Name
		request_header -Remote-Email
		forward_auth 127.0.0.1:9091 {
			uri /api/authz/forward-auth
			copy_headers Remote-User Remote-Groups Remote-Email Remote-Name
		}
		reverse_proxy 127.0.0.1:9101
	}
}
```

## Check

After a browser login, `GET /ui/config` reports the proxy user:

```bash
curl -sS --cookie "_oauth2_proxy=…" https://signer.example.net/ui/config
```

Expect `"auth_type": "proxy"` and `privileges` matching the IdP group.
