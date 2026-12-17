# Option detail fragments

Optional longer prose for clap flags. The inventory generator merges a
fragment into the generated Options table when both exist:

```text
docs/src/reference/fragments/<cmd-id>/<flag>.md
```

Examples:

| Path | Appears under |
|------|----------------|
| `offline-sign/memory-limit.md` | `sign` → `--memory-limit` |
| `offline-sign/denial.md` | `sign` → `--denial` |
| `inline-serve/memory-limit.md` | `serve` → `--memory-limit` |

`<cmd-id>` matches the generated inventory id (`offline-sign`, `inline-ctl-refresh`, …).
`<flag>` is the clap long name without `--` (or the positional id).

Clap `--help` never reads these files — keep CLI help short; put operator
detail, interactions, and caveats here (or in the ARM Description / Examples).

Orphan fragments (unknown flag on that command) fail
`cargo run --locked --example docs_gen_cli -- check`.
