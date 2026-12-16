# Control Web UI

Embedded Alpine.js ops UI served from the inline control listener (`/`).

Built assets live in `ui/dist/` and are compiled into the binary via `rust-embed`.
For live iteration, run the daemon with `--ui-dir ui/dist` (or `DWG_UI_DIR`).

Auth and API contracts are documented in the main [README](../README.md) § Control API.

## Browser E2E (Playwright, lab only)

Chromium tests drive `ui/dist` end to end against the **running demo lab**
through `ui-proxy` (`http://127.0.0.1:19180/`, basic auth `demo` / `demo`). They
are a lab-only middle tier: not part of `cargo test`, not a Track A / CI gate
(the `playwright-note` CI job only records that policy), and not in
`release_gates.sh`. See [RELEASE.md](../RELEASE.md) and [DEMO_LAB.md](../DEMO_LAB.md).

Prerequisites: node + npm, and the lab up (`./demo/scripts/00-bootstrap.sh`, then
`cd demo && docker compose up -d`). The lab bind-mounts `ui/dist`, so UI edits are live.

```bash
./demo/scripts/ui-e2e.sh            # precheck lab, npm ci, install chromium, run, HTML report
UI_E2E_REQUIRE=1 ./demo/scripts/ui-e2e.sh   # fail (not skip) if the lab is down

cd ui
npm ci && npx playwright install chromium
npm run test:e2e          # check lab, then playwright test
npm run test:e2e:headed   # watch the browser
npm run test:e2e:ui       # Playwright UI mode
npm run test:e2e:report   # open the last HTML report
npm run test:e2e:check    # lab precheck only (UI_E2E_SKIP_IF_DOWN=1 => skip with exit 0)
```

`ui-e2e.sh` writes the HTML report, traces, and `run.log` to
`tmp/release-reports/ui-e2e/` (gitignored); direct `npm run` writes to
`ui/playwright-report/` and `ui/test-results/` (gitignored).

Specs live in `ui/e2e/` (`auth`, `zones`, `routing`, `rollover`, `live`, `reviews`).
Config: serial, one worker, Chromium only. Selectors use `data-testid` hooks in
`ui/dist/index.html`; keep them when editing the markup.

`rollover.spec.ts` mutates lab state: on `manual-zsk-roll.` it starts a
`zsk_pre_publication` roll when idle, or otherwise advances the in-flight roll one
step (waiting for the 10 s lab propagation gate). Set `UI_E2E_MUTATE=0` to skip
that test. Reviews Approve/Reject are intentionally not driven.

| Env | Default |
|-----|---------|
| `UI_BASE_URL` | `http://127.0.0.1:19180` |
| `UI_USER` / `UI_PASS` | `demo` / `demo` |
| `UI_CONTROL_URL` | `http://127.0.0.1:19101` (break-glass login test; skipped if unreachable) |
| `UI_CONTROL_TOKEN` / `UI_CONTROL_TOKEN_FILE` | `demo/secrets/control.token` |
| `UI_E2E_MUTATE` | `1` |
| `UI_E2E_REQUIRE` | `0` (`ui-e2e.sh` skips when the lab is down) |
