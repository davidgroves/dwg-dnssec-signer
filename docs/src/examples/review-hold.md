# Example: review hold before publish

Park each signed periodic publish for human (or script) approval.
Requires `publish_mode = "periodic"`. Guide: [Review hold](../guides/review.md).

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

Exit 0 approves; non-zero discards. Env: `DWG_ZONE`, `DWG_SERIAL`,
`DWG_STAGE=signed`, `DWG_ZONEFILE`. Stricter sample:
`examples/review/require-rrsig.sh`.

## Offline cousin

```bash
dwg-dnssec-signer sign … \
  --review-unsigned examples/review/approve.sh \
  --review-signed examples/review/approve.sh \
  --review-timeout 60
```
