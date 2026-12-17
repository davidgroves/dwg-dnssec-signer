# Lab Entra emulator fixture

OIDC IdP for the optional compose **`auth`** profile
(`demo/docker-compose.auth.yml` + `./scripts/40-oidc-up.sh`).

Adapted from the [dns-zone-manager-go](https://github.com/davidgroves/dns-zone-manager-go)
devcontainer fixture for [entra-emulator](https://github.com/calvinchengx/entra-emulator).
All values here are **intentional public lab secrets** — never reuse outside
this compose stack.

| File | Purpose |
|------|---------|
| `directory.json` | Admin API import (users, groups, app registrations + secret hashes) |
| `dev.env` | Client IDs / oauth2-proxy cookie secret |

Redirect URIs target `http://127.0.0.1:19180` (default `SIGNER_UI_PORT`).

## Users

| Role | UPN | Password | IdP group | Daemon privs |
|------|-----|----------|-----------|--------------|
| read | `reader@dns-zone-manager.test` | `pass-reader` | `dns-read` | read |
| operator | `writer@dns-zone-manager.test` | `pass-writer` | `dns-write` | read + operator |
| operator | `zonemgr@dns-zone-manager.test` | `pass-zonemgr` | `dns-zonemanager` | read + operator |
| admin | `admin@dns-zone-manager.test` | `pass-admin` | `dns-globaladmin` | admin |
| read | `auditor@dns-zone-manager.test` | `pass-auditor` | `dns-auditor` | read |

Each role has a second user (`reader2`, `writer2`, …) with password `pass-<name>`.

Group object IDs are listed in `[daemon.authz]` on the signer / dual-signer
TOML (oauth2-proxy forwards the `groups` claim as UUIDs).

## Apps

| Display name | Role |
|--------------|------|
| `dwg-dnssec-signer-web` | Confidential client for oauth2-proxy |
| `dwg-dnssec-signer-api` / `cli` / `daemon` | Fixture leftovers (unused by this lab) |
