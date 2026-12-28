# Example: parent DS agent

`dwg-dnssec-parent-agent` has two modes; pick by who runs it. Concepts and
the full rule list: [Parent DS](../guides/parent-ds.md). Kubernetes:
[Helm parent-agent](../deploy/helm-parent-agent.md).

## Child operator: pusher mode

Wire the inline daemon’s rollover hooks to the agent so parent DS UPDATE +
evidence + ack happen without a manual `rollover-ack` for happy paths.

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

```bash
dwg-dnssec-parent-agent \
  --listen 127.0.0.1:9053 \
  --parent 192.0.2.53:53 \
  --parent-zone example. \
  --child example.com. \
  --signer-url http://127.0.0.1:9101 \
  --signer-token "$(cat secrets/control.token)" \
  --hook-secret-file secrets/hook.secret
```

HTTP 200 from a hook is **not** an ack — the agent acks only after the
UPDATE is visible on every parent nameserver.

Timeouts default to `--io-timeout-secs 30`, `--connect-cap-secs 10`,
`--recheck-secs 3600`, `--retry-max-secs 21600`, `--hook-skew-secs 300`,
`--dsync-timeout-secs 2`, and `--report-backoff-max-secs 86400`.

## Parent operator: parental mode

The agent polls each child over DNS, validates CDS/CDNSKEY/CSYNC, and
UPDATEs the parent. It never calls the signer, so the signer acks its own DS
waits from parent evidence:

```toml
[zones.parent_ds]
servers = ["192.0.2.53:53"]
parent_zone = "example."
require_parent_evidence = true
auto_ack = true
```

Optional child-side DSYNC nudge after CDS/CSYNC changes:

```toml
[zones.dsync]
notify = true
parent_zone = "example."
resolvers = ["192.0.2.53:53"]
# endpoints = ["127.0.0.1:5359"]
```

```bash
dwg-dnssec-parent-agent \
  --mode parental \
  --listen 127.0.0.1:9053 \
  --parent 192.0.2.53:53 \
  --parent-zone example. \
  --child example.com. --child other.example. \
  --tsig "update.example.:hmac-sha256:$(cat secrets/update.b64)" \
  --dsync-listen 127.0.0.1:5359
# SIG(0) instead of TSIG: --sig0-key keys/Kupdate.example.+015+12345
# GSS-TSIG instead of TSIG: --gss-keytab /etc/dns.keytab --gss-principal DNS/agent.example@REALM
# curl -s http://127.0.0.1:9053/status | jq .
```

Add `--bootstrap-resolver 192.0.2.1:53` to accept RFC 9615 authenticated
bootstrap of insecure children, and `--allow-delete` to honour CDS delete
signals (held for `--delete-hold-down-secs`).

Lab: `demo/scripts/08-parent-ksk-roll.sh` (pusher), dual stack in
[Multi-signer setup](multi-signer.md) (`parent-agent-dual0` is parental /
DNS source).
