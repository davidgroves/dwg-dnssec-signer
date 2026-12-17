# Review hold

Signed-publish gates require `signing.publish_mode = "periodic"` (same family
as SIMPLE ZONEMD). Incompatible with streaming publish.

Hold / script recipes: [Review hold example](../examples/review-hold.md).

## Modes

```toml
[review]
mode = "hold"          # or "script" or "off"
# mode = "script"
# argv = ["examples/review/approve.sh"]
timeout_ms = 60000
on_reject = "discard"
```

Per-zone / template `[zones.review]` overrides the top-level table.

### `script`

Runs a blocking external program after SOA/ZONEMD prep and before published
cutover. Exit 0 approves; non-zero discards the publish and restores the
working store (previous published view stays live). Env: `DWG_ZONE`,
`DWG_SERIAL`, `DWG_STAGE=signed`, `DWG_ZONEFILE`. Examples under
`examples/review/`.

### `hold`

Parks the signed candidate for human approve/reject via:

- Web UI Reviews
- `ctl reviews` / `ctl review-approve <id>` / `ctl review-reject <id>`
- `GET /v1/reviews`, `POST …/approve|reject`

## Offline cousin

Offline `sign` has `--review-unsigned` / `--review-signed` external programs
(not the same hold API).
