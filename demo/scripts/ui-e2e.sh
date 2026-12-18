#!/usr/bin/env bash
# Playwright browser E2E for the control Web UI (ui/dist) against the running demo lab.
# Lab-only middle tier: not a CI / Track A gate (see RELEASE.md / DEMO_LAB.md).
# Optional Track B: RUN_UI_E2E=1 ./scripts/release_gates.sh or do-release.sh --ui-e2e.
#
#   ./demo/scripts/ui-e2e.sh                 # check lab, install deps, chromium smoke
#   UI_E2E_MUTATE=1 ./demo/scripts/ui-e2e.sh # enable mutating specs (rolls, freeze, …)
#   UI_E2E_REQUIRE=1 ./demo/scripts/ui-e2e.sh # lab down => exit 1 (default: SKIP, exit 0)
#   ./demo/scripts/ui-e2e.sh -g routing       # extra args go to `playwright test`
#
# Env: UI_BASE_URL (default http://127.0.0.1:19180), UI_USER/UI_PASS (demo/demo),
#      UI_CONTROL_URL / UI_CONTROL_TOKEN[_FILE] (break-glass login test),
#      UI_E2E_MUTATE=1 to drive mutating ops (default: smoke only),
#      UI_E2E_REPORT_DIR (default <repo>/tmp/release-reports/ui-e2e),
#      SKIP_PLAYWRIGHT_INSTALL=1 (skip `playwright install chromium`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
UI_DIR="$REPO_ROOT/ui"
REPORT_DIR="${UI_E2E_REPORT_DIR:-$REPO_ROOT/tmp/release-reports/ui-e2e}"

command -v node >/dev/null 2>&1 || { echo "ui-e2e: node not found" >&2; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "ui-e2e: npm not found" >&2; exit 1; }

cd "$UI_DIR"

# 1. Lab precheck (soft-skip unless UI_E2E_REQUIRE=1).
if [[ "${UI_E2E_REQUIRE:-0}" == "1" ]]; then
  node e2e/check-lab.mjs
else
  # check-lab exits 0 on SKIP; distinguish "ready" from "skipped" via its output.
  out="$(UI_E2E_SKIP_IF_DOWN=1 node e2e/check-lab.mjs)"
  echo "$out"
  if [[ "$out" == SKIP:* ]]; then
    echo "ui-e2e: skipped (lab UI not ready). Set UI_E2E_REQUIRE=1 to fail instead." >&2
    exit 0
  fi
fi

# 2. Dependencies.
if [[ -f package-lock.json ]]; then
  npm ci --no-audit --no-fund
else
  npm install --no-audit --no-fund
fi
if [[ "${SKIP_PLAYWRIGHT_INSTALL:-0}" != "1" ]]; then
  npx playwright install chromium
fi

# 3. Run; HTML report + traces under tmp/release-reports/ui-e2e (gitignored).
mkdir -p "$REPORT_DIR"
export PLAYWRIGHT_REPORT_DIR="$REPORT_DIR/html"
export PLAYWRIGHT_OUTPUT_DIR="$REPORT_DIR/test-results"
set +e
# Default to chromium project so firefox need not be installed.
npx playwright test --project=chromium "$@" 2>&1 | tee "$REPORT_DIR/run.log"
rc=${PIPESTATUS[0]}
set -e

if [[ $rc -eq 0 ]]; then
  echo "ui-e2e: PASS (report: $PLAYWRIGHT_REPORT_DIR; view: cd ui && PLAYWRIGHT_REPORT_DIR=$PLAYWRIGHT_REPORT_DIR npm run test:e2e:report)"
else
  echo "ui-e2e: FAIL rc=$rc (report: $PLAYWRIGHT_REPORT_DIR; log: $REPORT_DIR/run.log)" >&2
fi
exit "$rc"
