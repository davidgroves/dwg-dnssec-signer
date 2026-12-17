# Generated help

Files in this directory are produced by
[`scripts/docs_generate_reference.sh`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/scripts/docs_generate_reference.sh).
Commit refreshed output when the CLI surface changes.

## Clap option inventories (SSoT)

| Path | Source |
|------|--------|
| [`cli/`](cli/README.md) | Walked from clap `CommandFactory` (short `///` / `help` text) |
| `cli/manifest.json` | Flag ids per command (machine-readable) |

ARM pages **include** these inventories for Options. Longer prose that should
not bloat `--help` lives in optional
[fragments](../fragments/README.md).

```bash
./scripts/docs_generate_reference.sh          # write inventories (+ help dumps if bins exist)
./scripts/docs_generate_reference.sh --check  # CI: stale / missing includes
```

## Raw `--help` dumps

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

Parent-agent flags are inventoried as [`cli/parent-agent.md`](cli/parent-agent.md).
