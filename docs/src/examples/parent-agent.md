# Example: parent DS agent

Wire the inline daemon’s rollover hooks to `dwg-dnssec-parent-agent` so parent
DS UPDATE + evidence + ack happen without a manual `rollover-ack` for happy
paths. Concepts: [Parent DS](../guides/parent-ds.md).

## Daemon hooks

```toml
[hooks]
retries = 2

[[hooks.endpoints]]
type = "http"
url = "http://127.0.0.1:9053/hook"
timeout_ms = 5000
secret_file = "secrets/hook.secret"
events = [
  "rollover.parent_ds_needed",
  "rollover.parent_ds_remove_needed",
  "rollover.parent_ds_rollback_needed",
  "rollover.parent_ds_remove_rollback_needed",
]

[zones.parent_ds]
servers = ["192.0.2.53:53"]
parent_zone = "example."
# tsig = "xfer.example."
timeout_ms = 5000
require_parent_evidence = true
```

Optional child-side DSYNC nudge after CDS/CSYNC changes:

```toml
[zones.dsync]
notify = true
parent_zone = "example."
resolvers = ["192.0.2.53:53"]
# endpoints = ["127.0.0.1:5359"]
```

## Agent process

```bash
dwg-dnssec-parent-agent \
  --listen 127.0.0.1:9053 \
  --parent 192.0.2.53:53 \
  --parent-zone example. \
  --child example.com. \
  --signer-url http://127.0.0.1:9101 \
  --signer-token-file secrets/control.token \
  --cds-poll \
  --csync-poll \
  --dsync-listen 127.0.0.1:5359
```

Model 2: pass owned SEP tags (or let the agent refresh from
`GET …/peer-dnskeys`):

```bash
# … --cds-owned-tags 12345,67890
```

HTTP 200 from a hook is **not** an ack. Manual break-glass:

```bash
dwg-dnssec-signer-inline ctl rollover-ack \
  --zone example.com. --kind parent_ds_seen
```

Lab: `demo/scripts/08-parent-ksk-roll.sh`, dual stack in
[Multi-signer setup](multi-signer.md).
