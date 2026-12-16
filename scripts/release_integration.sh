#!/usr/bin/env bash
# Prep-release cargo integration suite (not CI). Fail-fast correctness gates
# that should pass before the expensive offline `.com` / IXFR stress paths.
#
# Covers: inline serve/XFR, ZSK rolls (offline + inline), KSK/CSK parent-DS
# rolls (hooks + parent-agent auto-ack), control/rollover unit surface.
#
# BIND container: required by default for soft-verify steps
# (`DWG_REQUIRE_BIND_CONTAINER=1`). Escape with `DWG_SKIP_BIND_CONTAINER=1`.
# Local `dnssec-verify` / `ldns-verify-zone` are required for headline algs
# 8+13 via `DWG_REQUIRE_BIND_TOOLS=1` (set automatically here).
#
# Optional: REPORT_DIR=… writes integration.json for the performance report.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

REPORT_DIR="${REPORT_DIR:-}"
CARGO_PROFILE_ARGS=(--release --locked)
# Allow callers to force debug for faster local iteration:
#   RELEASE_INTEGRATION_DEBUG=1 ./scripts/release_integration.sh
if [[ "${RELEASE_INTEGRATION_DEBUG:-}" == "1" ]]; then
  CARGO_PROFILE_ARGS=(--locked)
fi

if [[ -z "${DWG_SKIP_BIND_CONTAINER:-}" ]]; then
  export DWG_REQUIRE_BIND_CONTAINER="${DWG_REQUIRE_BIND_CONTAINER:-1}"
fi
# Headline crypto interop (alg 8 + 13) must not soft-skip in prep-release.
export DWG_REQUIRE_BIND_TOOLS="${DWG_REQUIRE_BIND_TOOLS:-1}"

STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
PASSED=false
LOG=""

write_report() {
  [[ -n "$REPORT_DIR" ]] || return 0
  mkdir -p "$REPORT_DIR"
  LOG="${LOG:-$REPORT_DIR/integration.log}"
  python3 - "$REPORT_DIR/integration.json" "$PASSED" "$STARTED_AT" "$LOG" <<'PY'
import json, sys
path, passed, started, log = sys.argv[1:5]
json.dump(
    {
        "passed": passed.lower() == "true",
        "started_at": started,
        "log": log or None,
        "suites": [
            "inline:: (lib)",
            "crypto::rollover (lib)",
            "crypto::ed448 (lib)",
            "vectors (RFC 6605/8080)",
            "interop_bind (alg 8+13)",
            "inline_serve",
            "inline_xfr_notify",
            "inline_control",
            "zsk_roll_offline",
            "inline_zsk_roll",
            "inline_parent_roll",
        ],
    },
    open(path, "w"),
    indent=2,
)
print(path)
PY
}

trap 'write_report' EXIT

run() {
  echo
  echo "==> $*"
  "$@"
}

echo "Prep-release cargo integration"
echo "  profile: ${CARGO_PROFILE_ARGS[*]}"
echo "  DWG_REQUIRE_BIND_CONTAINER=${DWG_REQUIRE_BIND_CONTAINER:-unset}"
echo "  DWG_SKIP_BIND_CONTAINER=${DWG_SKIP_BIND_CONTAINER:-unset}"

if [[ -n "$REPORT_DIR" ]]; then
  mkdir -p "$REPORT_DIR"
  LOG="$REPORT_DIR/integration.log"
  exec > >(tee -a "$LOG") 2>&1
fi

# Ensure bins the harnesses spawn are present under the chosen profile.
run cargo build "${CARGO_PROFILE_ARGS[@]}" \
  --bin dwg-dnssec-signer \
  --bin dwg-dnssec-signer-inline \
  --bin dwg-dnssec-parent-agent

run cargo test "${CARGO_PROFILE_ARGS[@]}" --lib inline::
run cargo test "${CARGO_PROFILE_ARGS[@]}" --lib crypto::rollover
run cargo test "${CARGO_PROFILE_ARGS[@]}" --lib crypto::ed448
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test vectors
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test interop_bind
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_serve
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_xfr_notify
# free_port() is TOCTOU under parallel DaemonBuilder binds.
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_control -- --test-threads=1
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test zsk_roll_offline
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_zsk_roll
# Parent-roll E2E is serial-ish (~30–40s); keep threads modest to avoid
# port/file races across DaemonBuilder instances.
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_parent_roll -- --test-threads=1

PASSED=true
echo
echo "PASS: release integration (crypto vectors + BIND 8/13 + inline + rolls)"
