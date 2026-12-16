# Generated help

Files in this directory are produced by
[`scripts/docs_generate_reference.sh`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/scripts/docs_generate_reference.sh)
from a local build. Commit refreshed output when CLI help or OpenAPI changes
materially.

| File | Source |
|------|--------|
| `offline-help.txt` | `dwg-dnssec-signer --help` |
| `inline-help.txt` | `dwg-dnssec-signer-inline --help` |
| `inline-ctl-help.txt` | `dwg-dnssec-signer-inline ctl --help` |
| `openapi.json` | Optional: fetched from a running daemon’s `/openapi.json` |

```bash
cargo build --locked --bins
./scripts/docs_generate_reference.sh

# optional OpenAPI snapshot:
CONTROL_URL=http://127.0.0.1:9101 ./scripts/docs_generate_reference.sh --openapi
```

Hand-maintained narrative references stay in sibling pages under
`docs/src/reference/`.
