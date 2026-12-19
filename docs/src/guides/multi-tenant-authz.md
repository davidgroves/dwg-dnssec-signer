# Multi-tenant control authz

**Experimental.** This scopes the inline control API, `ctl`, and Web UI so a
customer can watch and operate only the zones they control. DNS transfer ACLs
and the Prometheus scrape stay on the DNS / management plane and are not
tenant-filtered.

When no tenant groups are configured, the daemon keeps today’s daemon-wide
`read` / `operator` / `admin` bits.

## Who sees what

Platform staff stay unscoped through `[daemon.authz]`:

| Platform bit | Scope |
|--------------|--------|
| `read` | Every zone, review, dump, and metrics snapshot |
| `operator` | Daemon-wide operate, key roll, and key mint |
| `admin` | Reload, shutdown, backup, group CRUD, live-config PUT |

Tenant access is a grant on a named group. Higher privileges imply `view`:

| Tenant privilege | What it allows |
|------------------|----------------|
| `view` | Zone list/detail, rollover/DS status, candidate, strategy GET, reviews, SSE, zonefile dump |
| `operate` | Refresh, notify, publish, block/freeze, resign pause/resume, review approve/reject |
| `keyroll` | Rollover start/advance/propose/commit, strategy PUT, SKR import, key reload |
| `keys` | Mint zone keys. Import/backup/restore of sealed bundles stay platform admin |
| `tenant_admin` | Mint, list, and revoke API keys bound to that group |

A zone is in scope when it is listed on the group, or its catalog apex is
listed. Catalog membership is resolved live, so a new PTR in catalog A is
immediately visible to groups bound to catalog A.

RFC 9432 catalog `group` TXT still selects signing templates. It is unrelated
to these tenant IdP groups.

Out-of-scope zone access returns **404** (same as a missing zone). A visible
zone with insufficient privilege returns **403**.

## Hybrid identity

IdP login maps `[daemon.proxy_auth]` groups headers onto:

1. Platform `[daemon.authz]` bits, and
2. Tenant `[[authz.groups]]` / API-created groups (`idp_groups` and `grants`).

Once any tenant group exists, a proxy user who matches neither platform nor
tenant groups gets **no** zone access. Reject unexpected users at the IdP as
well.

API keys persist `groups: [{ name, privileges }]`. Empty `groups` keep
daemon-wide bits for compatibility. Tenant `tenant_admin` (or platform admin)
mints scoped keys. Minted keys cannot mint further keys.

## TOML

```toml
[daemon.proxy_auth]
enabled = true

[daemon.authz]
admin_groups = ["dns-globaladmin"]
operator_groups = ["dns-write"]
read_groups = ["dns-read"]

[[authz.groups]]
name = "alpha"
idp_groups = ["alpha-staff"]
catalogs = ["alpha.catalog."]
zones = ["legacy.alpha."]

[[authz.groups.grants]]
idp_group = "alpha-view"
privileges = ["view"]

[[authz.groups.grants]]
idp_group = "alpha-ops"
privileges = ["view", "operate", "keyroll"]
```

`[[authz.groups]]` is GitOps. Soft reload applies group, catalog, zone, and
grant changes live. TOML groups win on name clash with groups created through
the API. API-only groups persist in `state.redb` and in backup dumps.

## API and ctl

- `GET /v1/authz/me` — caller’s platform bits plus tenant grants
- `GET/POST /v1/authz/groups`, `GET/PUT/DELETE /v1/authz/groups/{name}` — platform admin

```bash
# Tenant key (X-API-Key). A dwg_… secret is also valid as --token.
dwg-dnssec-signer-inline ctl --api-key "$DWG_CONTROL_API_KEY" zones
dwg-dnssec-signer-inline ctl --token-file secrets/control.token authz-me
dwg-dnssec-signer-inline ctl --token-file secrets/control.token groups
dwg-dnssec-signer-inline ctl --token-file secrets/control.token \
  api-keys mint alpha-ops --group alpha:view,operate,keyroll
```

Parent-agent, dual-signer peer import, and break-glass control ports stay
platform credentials.

## What this does not isolate

- DNS AXFR / IXFR / NOTIFY ACLs
- Prometheus `metrics_listen` (keep it on a management network)
- Tenant self-service add/remove of catalog members
- Per-RR or per-template ACLs

Lab demo: `demo/scripts/38-multi-tenant-authz.sh` (Alpha/Beta catalogs).
See [IdP recipe](../examples/idp-proxy.md) and
[reverse proxy](../deploy/reverse-proxy.md).
