#!/usr/bin/env bash
# Prep-release cargo integration suite (not CI). Fail-fast correctness gates
# that should pass before the expensive offline `.com` / IXFR stress paths.
#
# Covers: offline correctness suites, inline serve/XFR, ZSK rolls (offline +
# inline), KSK/CSK parent-DS rolls (hooks + parent-agent auto-ack), control
# surface, crypto vectors / rollover / ed448.
#
# BIND container: required by default for soft-verify steps
# (`DWG_REQUIRE_BIND_CONTAINER=1`). Escape with `DWG_SKIP_BIND_CONTAINER=1`.
# Local `dnssec-verify` / `ldns-verify-zone` are required for headline algs
# 8+13 via `DWG_REQUIRE_BIND_TOOLS=1` (set automatically here).
#
# Soft-skip lines in the log fail the suite under require flags.
#
# Optional: REPORT_DIR=… writes integration.json for the performance report.
#
# Intentionally out of this script (see RELEASE.md § Optional evidence):
#   mtl_interop — alg 19; RUN_MTL=1 on release_gates.sh, or workflow_dispatch
#   mtl-evidence.yml / Track B with DWG_REQUIRE_PQC_LDNS=1 + DWG_PQC_LDNS_IMAGE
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
# Commands actually run (drives integration.json suites list)
declare -a RAN_SUITES=()

write_report() {
  [[ -n "$REPORT_DIR" ]] || return 0
  mkdir -p "$REPORT_DIR"
  LOG="${LOG:-$REPORT_DIR/integration.log}"
  # Prefer manifest parser when available; always write integration.json
  python3 - "$REPORT_DIR/integration.json" "$PASSED" "$STARTED_AT" "$LOG" "${RAN_SUITES[@]}" <<'PY'
import json, sys
path, passed, started, log = sys.argv[1:5]
suites = list(sys.argv[5:])
json.dump(
    {
        "passed": passed.lower() == "true",
        "started_at": started,
        "log": log or None,
        "suites": suites,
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
  RAN_SUITES+=("$*")
  "$@"
}

echo "Prep-release cargo integration"
echo "  profile: ${CARGO_PROFILE_ARGS[*]}"
echo "  DWG_REQUIRE_BIND_CONTAINER=${DWG_REQUIRE_BIND_CONTAINER:-unset}"
echo "  DWG_SKIP_BIND_CONTAINER=${DWG_SKIP_BIND_CONTAINER:-unset}"

if [[ -n "$REPORT_DIR" ]]; then
  mkdir -p "$REPORT_DIR"
  # Truncate so parsers see a single run
  : > "$REPORT_DIR/integration.log"
  LOG="$REPORT_DIR/integration.log"
  exec > >(tee -a "$LOG") 2>&1
fi

# Ensure bins the harnesses spawn are present under the chosen profile.
run cargo build "${CARGO_PROFILE_ARGS[@]}" \
  --bin dwg-dnssec-signer \
  --bin dwg-dnssec-signer-inline \
  --bin dwg-dnssec-parent-agent

# Scalar fallback (platform story)
run cargo test "${CARGO_PROFILE_ARGS[@]}" --lib --features force-scalar

# Lib filters
run cargo test "${CARGO_PROFILE_ARGS[@]}" --lib inline::
run cargo test "${CARGO_PROFILE_ARGS[@]}" --lib crypto::rollover
run cargo test "${CARGO_PROFILE_ARGS[@]}" --lib crypto::ed448

# Offline correctness (were CI-only; hard-require BIND where applicable)
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test vectors
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test interop_bind
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test master_file
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test signing_plan
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test verify_policy
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test publication
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test forced_spill
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test denial_ttl
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test e2e_sign
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test algorithm_roll_offline
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test delegation_matrix
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test offline_ksk
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test offline_axfr
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test multi_alg_rules
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test multi_signer_peer_dnskey
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test multi_signer_disjoint_alg
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test parent_agent_smoke

# Inline
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_serve
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_ddns
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_xfr_notify
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_concurrency
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_single_outgoing_xfr
# free_port() is TOCTOU under parallel DaemonBuilder binds.
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_control -- --test-threads=1
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_observe
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_review -- --test-threads=1
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test zsk_roll_offline
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_zsk_roll
# Roll candidate propose/discard/stale/commit (periodic publish).
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_candidate -- --test-threads=1
# Parent-roll E2E is serial-ish (~30–40s); BIND verify hard via REQUIRE flags.
run cargo test "${CARGO_PROFILE_ARGS[@]}" --test inline_parent_roll -- --test-threads=1

# Soft-skip detection under require flags
if [[ -n "${LOG:-}" && -f "$LOG" ]]; then
  if grep -Eiq 'skipping BIND|skipping.*dnssec-verify|skipping.*ldns-verify|soft-?skip' "$LOG"; then
    echo
    echo "FAIL: soft-skip markers found under BIND-required prep-release" >&2
    grep -Ein 'skipping BIND|skipping.*dnssec-verify|skipping.*ldns-verify|soft-?skip' "$LOG" >&2 || true
    exit 1
  fi
fi

PASSED=true
echo
echo "PASS: release integration (offline + crypto + BIND + inline + rolls)"
