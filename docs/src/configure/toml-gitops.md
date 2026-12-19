# GitOps TOML

Prefer `dwg-dnssec-signer-inline serve --config path.toml` for anything beyond
a single lab zone. The file is the **declared** configuration; soft reload
re-reads it without dropping the process.

## Layout

`version = 1` is required. Top-level tables:

- `[daemon]` — listeners, logging, metrics, control, TLS, OTLP, review listen
- `[paths]` — `data_root`, `keys_root`, `zones_root` (relative paths resolve
  against the TOML file’s directory)
- `[[tsig.keys]]`
- `[[templates]]` / `[[catalogs]]` / `[[zones]]`
- `[hooks]` / `[review]` / `[hsm]`

Annotated spine: [`examples/inline-multizone.toml`](https://github.com/davidgroves/dwg-dnssec-signer/blob/main/examples/inline-multizone.toml).
Full lab config: `demo/config/signer/inline.toml`.

## Workflow

1. Edit TOML in git; review as usual.
2. Optionally tidy the file with `ctl config-fmt inline.toml --inplace`
   (offline; keeps comments, indents nested tables).
3. Deploy the file to the host/container mount.
4. `ctl reload` or SIGHUP (or wait for your CD hook to call reload).
5. Inspect `skipped[]` in the reload response for restart-required settings.
6. `ctl config-effective` / `GET /v1/config/effective` (redacted TOML with
   CLI/boot overrides crystallised) or `ctl config` / `GET /v1/config`
   (loaded redacted TOML) to confirm.

With `--config`, single-zone CLI flags (`--zone`, `--input`, `--upstream`, …)
are ignored. CLI overrides that **do** win and re-apply on every soft reload:

`--listen`, `--no-udp`, `--metrics-listen`, `--control-listen`,
`--control-token` / `--control-token-file` / `DWG_CONTROL_TOKEN`,
`--otlp-endpoint`, `--log-level`, `--log-format`, `--memory-limit`,
`--ui-dir` / `DWG_UI_DIR`.

## Inheritance

Per-zone, per-template, and per-catalog settings override top-level `[hooks]`
and `[review]`. Template names are shared across catalogs. Catalog XFR
properties (when enabled) overlay templates: member → group → apex → template.

## Secrets

Keep TSIG secrets, control tokens, and hook HMAC secrets in files referenced
by path (`secret_file`, `control_token_file`), not committed next to public
TOML in production. The demo lab commits lab-only secrets under `demo/secrets/`
deliberately — do not copy that practice.
