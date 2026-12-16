# ctl and REST

Enable with `[daemon].control_listen` plus a Bearer token. Auth order:
[reverse proxy](../deploy/reverse-proxy.md).

**OpenAPI is authoritative for REST request/response shapes.** On a running
daemon:

| URL | Purpose |
|-----|---------|
| `/docs` | Swagger UI |
| `/redoc` | ReDoc |
| `/openapi.json` | OpenAPI 3 document |

Optional frozen snapshot from a release build: see
[Generated help](generated/README.md) (`openapi.json` when exported).

## `ctl` client

```bash
dwg-dnssec-signer-inline ctl \
  [--url http://127.0.0.1:9101] \
  [--token | --token-file | $DWG_CONTROL_TOKEN] \
  [--quiet] \
  <command>
```

### Commands (summary)

| Command | Role |
|---------|------|
| `status` / `zones` / `zone <apex>` | Inspect |
| `refresh` / `notify` / `publish` | Ingest / egress / flush periodic |
| `block` / `unblock` / `freeze` / `unfreeze` | Publish gates |
| `log-level` / `events` / `event` | Observe / manual events |
| `reload` / `shutdown [--wait]` | Config / clean stop |
| `keys-reload` / `keys-mint` | Keys |
| `rollover-status` / `rollover-start` / `rollover-advance` | Rollover |
| `rollover-propose` / `rollover-candidate` / `rollover-commit` / `rollover-discard` | Candidate review |
| `rollover-ack` / `rollover-abort` / `rollover-ds` / `rollover-reconcile` | Parent / cleanup |
| `rollover-strategy` / `rollover-strategy-set` / `rollover-strategy-clear` | Overrides |
| `rollover-watch` | SSE progress |
| `reviews` / `review-approve` / `review-reject` | Hold mode |
| `backup` / `restore` | [Backup and restore](../operate/backup-restore.md) |
| `config-effective` / `live-config` | Effective / live views |

Run `dwg-dnssec-signer-inline ctl --help` and `… ctl <cmd> --help` for flags.
Generated top-level help: [generated/](generated/README.md).

## Web UI

Embedded Alpine app at `/` on the control address (`ui/dist`; override with
`--ui-dir` / `DWG_UI_DIR`). Zones, key roll (SSE), reviews, API key minting.
