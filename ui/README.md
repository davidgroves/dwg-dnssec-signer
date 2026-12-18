# Control Web UI

Embedded Alpine.js ops UI served from the inline control listener (`/`).

Built assets live in `ui/dist/` and are compiled into the binary via `rust-embed`.
For live iteration, run the daemon with `--ui-dir ui/dist` (or `DWG_UI_DIR`).

Auth and API contracts:
[Control plane and reverse proxy](../docs/src/deploy/reverse-proxy.md),
[`ctl` reference](../docs/src/reference/ctl.md).

## Browser E2E (Playwright, lab only)

Chromium tests drive `ui/dist` end to end against the **running demo lab**
through `ui-proxy` (`http://127.0.0.1:19180/`, basic auth `demo` / `demo`). They
are a lab-only middle tier: not part of `cargo test`, not a Track A / CI gate
(the `playwright-note` CI job only records that policy). Optional Track B via
`RUN_UI_E2E=1` in [`scripts/release_gates.sh`](../scripts/release_gates.sh) or
`./scripts/do-release.sh --ui-e2e` (not a default gate). See
[RELEASE.md](../RELEASE.md) and [DEMO_LAB.md](../DEMO_LAB.md).

Prerequisites: node + npm, and the lab up (`./demo/scripts/00-bootstrap.sh`, then
`cd demo && docker compose up -d`). The lab bind-mounts `ui/dist`, so UI edits are live.

```bash
./demo/scripts/ui-e2e.sh            # precheck lab, npm ci, install chromium, run smoke
UI_E2E_MUTATE=1 ./demo/scripts/ui-e2e.sh   # also drive mutating ops (rolls, freeze, …)
UI_E2E_REQUIRE=1 ./demo/scripts/ui-e2e.sh  # fail (not skip) if the lab is down

cd ui
npm ci && npx playwright install chromium
npm run test:e2e          # check lab, then chromium (non-mutating by default)
UI_E2E_MUTATE=1 npm run test:e2e
npm run test:e2e:headed   # watch the browser
npm run test:e2e:ui       # Playwright UI mode
npm run test:e2e:firefox  # after: npx playwright install firefox
npm run test:e2e:report   # open the last HTML report
npm run test:e2e:check    # lab precheck only (UI_E2E_SKIP_IF_DOWN=1 => skip with exit 0)
```

`ui-e2e.sh` writes the HTML report, traces, and `run.log` to
`tmp/release-reports/ui-e2e/` (gitignored); direct `npm run` writes to
`ui/playwright-report/` and `ui/test-results/` (gitignored).

Specs live in `ui/e2e/` (`auth`, `zones`, `zones-ops`, `routing`, `rollover`,
`ksk-drive`, `live`, `reviews`, `settings`, `apikeys`, `multi-signer`).
Config: serial, one worker; default project Chromium (`--project=firefox` opt-in).
Selectors use `data-testid` hooks in `ui/dist/index.html`; keep them when editing
the markup.

Mutating tests (`UI_E2E_MUTATE=1`) cover freeze/unfreeze, strategy override,
settings soft reload, API key mint/revoke, one ZSK Approve/Advance step (then
safe-abort teardown), one KSK step + abort, and review reject when a held
candidate exists. Smoke (`UI_E2E_MUTATE` unset/0) leaves lab state alone.
Reviews Approve is intentionally not driven. To exercise reject, park a hold
(`[zones.review] mode=hold` + publish, or set `UI_E2E_REVIEW_ZONE` to such a
zone that is already dirty).

| Env | Default |
|-----|---------|
| `UI_BASE_URL` | `http://127.0.0.1:19180` |
| `UI_USER` / `UI_PASS` | `demo` / `demo` |
| `UI_CONTROL_URL` | `http://127.0.0.1:19101` (break-glass login test; skipped if unreachable) |
| `UI_CONTROL_TOKEN` / `UI_CONTROL_TOKEN_FILE` | `demo/secrets/control.token` |
| `UI_DUAL0_URL` | `http://127.0.0.1:19180/dual0` (multi-signer smoke; skipped if down) |
| `UI_E2E_OPS_ZONE` | `manual-csk-roll.` (freeze round-trip) |
| `UI_E2E_REVIEW_ZONE` | unset (optional hold-mode apex for reject seed) |
| `UI_E2E_MUTATE` | unset/`0` (set `1` to enable mutating specs) |
| `UI_E2E_REQUIRE` | `0` (`ui-e2e.sh` skips when the lab is down) |
