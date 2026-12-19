# Parent DS and parent-agent

KSK/CSK (and algorithm) rolls that need a parent DS change emit hooks:

- `rollover.parent_ds_needed`
- `rollover.parent_ds_remove_needed`

Configure under `[hooks]` / `[[hooks.endpoints]]` (HTTP + optional HMAC
`X-DWG-Signature`). Status JSON includes a `waiting_on_parent` block with the
exact ack command.

**HTTP 200 from a hook is not an ack.** Acknowledge with:

```bash
dwg-dnssec-signer-inline ctl rollover-ack \
  --zone example.com. --kind parent_ds_seen
# later: --kind parent_ds_remove_seen
```

## `dwg-dnssec-parent-agent`

Companion binary that can UPDATE the parent, confirm via DS query, then ack
the inline daemon. Hook + agent recipe:
[Parent DS agent example](../examples/parent-agent.md). The demo lab runs one
or more agents (`demo/scripts/08-parent-ksk-roll.sh`). Ship it from the same
release tarball / GHCR image (`--entrypoint dwg-dnssec-parent-agent`).

## Evidence gating

`[zones.parent_ds]` can require content evidence from listed (or discovered)
servers and a DS TTL soak before ack is accepted. Optional validating
recursive check via `validation = "not_bogus"`. This is not a full internet
vantage check. `servers` / `bootstrap` / `resolvers` accept DNS names with a
warning; IP addresses are recommended
([Hostname DNS targets](hostname-targets.md)).

## Generalized NOTIFY (RFC 9859 / DSYNC)

Child-side nudge after apex CDS/CDNSKEY/CSYNC changes:

```toml
[zones.dsync]
notify = true
parent_zone = "example."
resolvers = ["192.0.2.53:53"]   # query DSYNC / resolve targets
# endpoints = ["203.0.113.9:5359"]  # optional static skip of discovery
# delay_ms = 2000                  # wait for a consistent public view
```

Discovery follows RFC 9859 §4.1 (`label._dsync.…` → child-specific under
`parent_zone` → `_dsync.parent`). Scheme **NOTIFY** (1) only.

Parent-agent side (with `--cds-poll` / `--csync-poll`):

```bash
dwg-dnssec-parent-agent ... --cds-poll --csync-poll \
  --dsync-listen 127.0.0.1:5359
```

A NOTIFY only advances the next poll; CDS/CSYNC verification and UPDATE
security checks are unchanged.

**Demo lab:** `dual-signer0/1` enable `[zones.dsync]` (static endpoints to both
`parent-agent-dual*` on `:5359`). Fake-root publishes `dual._dsync` /
`*._dsync` (seeded by `00-bootstrap.sh`). Exercise with
`./demo/scripts/33-dsync-notify.sh`.
