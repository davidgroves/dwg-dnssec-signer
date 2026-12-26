# Example: review hold before publish

Park each signed periodic publish for human (or script) approval.
Requires `publish_mode = "periodic"`. Modes, env vars, and offline cousin:
[Review hold](../guides/review.md).

## Hold mode (human)

```toml
[review]
mode = "hold"
timeout_ms = 60000
on_reject = "discard"

[[zones]]
apex = "example."
key_dir = "keys/example."
input = "zones/example.zone"

[zones.signing]
publish_mode = "periodic"
publish_interval = "30s"
zonemd = "sha384"

[zones.acl]
allow_transfer = ["127.0.0.0/8", "::1/128"]
```

```bash
dwg-dnssec-signer-inline ctl reviews
dwg-dnssec-signer-inline ctl review-approve <id>
# or: review-reject <id>
```

Web UI: Reviews page on the control address.

## Script mode

```toml
[review]
mode = "script"
argv = ["examples/review/approve.sh"]
timeout_ms = 60000
on_reject = "discard"
```

Stricter sample: `examples/review/require-rrsig.sh`.
