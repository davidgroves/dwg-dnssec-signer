#!/usr/bin/env bash
# Prep-release gates (not CI).
#
# 1. Cargo integration (inline serve/XFR, ZSK rolls, KSK/CSK parent-roll)
# 2. Synthetic RSS stress
# 3. `.com` peak-RSS gate against zones/com.unsigned (or ZONE_FILE / comzone/com.txt)
# 4. Optional IXFR E2E (RUN_IXFR=1) — requires demo compose already up with
#    ixfrstress.example loaded (see RELEASE.md / demo/scripts/ixfr-stress-*)
#
# Skip the cargo suite with SKIP_INTEGRATION=1 (offline-only re-runs).
# Optional: REPORT_DIR=… writes gates.json for release_performance_report.py
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPORT_DIR="${REPORT_DIR:-}"
PROGRESS_FLAG="${1:---progress-lines}"

STRESS_LOG=""
COM_RUN=""
IXFR_REPORT=""
INTEGRATION_PASSED=false
STRESS_PASSED=false
COM_PASSED=false
IXFR_PASSED=false
IXFR_RAN=false
COM_ZONE=""
OVERALL=false

write_gates_json() {
  [[ -n "$REPORT_DIR" ]] || return 0
  mkdir -p "$REPORT_DIR"
  python3 - "$REPORT_DIR/gates.json" \
    "$INTEGRATION_PASSED" "$STRESS_PASSED" "$COM_PASSED" "$IXFR_PASSED" "$IXFR_RAN" \
    "$OVERALL" "${STRESS_LOG:-}" "${COM_RUN:-}" "${COM_ZONE:-}" "${IXFR_REPORT:-}" <<'PY'
import json, sys
(
    path,
    ip,
    sp,
    cp,
    ixp,
    ixr,
    overall,
    slog,
    com_run,
    com_zone,
    ixfr_report,
) = sys.argv[1:12]
json.dump(
    {
        "integration_passed": ip.lower() == "true",
        "stress_passed": sp.lower() == "true",
        "com_passed": cp.lower() == "true",
        "ixfr_passed": ixp.lower() == "true",
        "ixfr_ran": ixr.lower() == "true",
        "passed": overall.lower() == "true",
        "stress_log": slog or None,
        "com_run": com_run or None,
        "com_zone": com_zone or None,
        "ixfr_report": ixfr_report or None,
    },
    open(path, "w"),
    indent=2,
)
print(path)
PY
}

trap 'write_gates_json' EXIT

if [[ "${SKIP_INTEGRATION:-}" == "1" ]]; then
  echo "==> skipping cargo integration (SKIP_INTEGRATION=1)"
  INTEGRATION_PASSED=true
else
  echo "==> release_integration.sh (cargo inline + ZSK + parent-roll)"
  REPORT_DIR="${REPORT_DIR}" "$ROOT/scripts/release_integration.sh"
  INTEGRATION_PASSED=true
fi

echo "==> stress_rss.py (6M-owner synthetic cases)"
if [[ -n "$REPORT_DIR" ]]; then
  mkdir -p "$REPORT_DIR"
  STRESS_LOG="$REPORT_DIR/stress_rss.log"
  if python3 -B "$ROOT/scripts/stress_rss.py" 2>&1 | tee "$STRESS_LOG"; then
    STRESS_PASSED=true
  else
    STRESS_PASSED=false
    echo "FAIL: stress_rss.py" >&2
    exit 1
  fi
else
  python3 -B "$ROOT/scripts/stress_rss.py"
  STRESS_PASSED=true
fi

# Resolve zone path the same way bench_com.sh does (for the report).
if [[ -z "${ZONE_FILE:-}" ]]; then
  if [[ -f "$ROOT/zones/com.unsigned" ]]; then
    COM_ZONE="$ROOT/zones/com.unsigned"
  else
    COM_ZONE="$ROOT/comzone/com.txt"
  fi
else
  COM_ZONE="$ZONE_FILE"
fi

echo "==> bench_com.sh (.com NSEC3 opt-out, 8 GiB RSS)"
# Capture the run= line from bench_com output.
COM_OUT="$REPORT_DIR/bench_com.log"
if [[ -n "$REPORT_DIR" ]]; then
  set +e
  "$ROOT/scripts/bench_com.sh" "$PROGRESS_FLAG" 2>&1 | tee "$COM_OUT"
  com_rc=${PIPESTATUS[0]}
  set -e
  COM_RUN="$(awk -F= '/^run=/{print $2; exit}' "$COM_OUT" | awk '{print $1}')"
  if [[ "$com_rc" -eq 0 ]]; then
    COM_PASSED=true
  else
    COM_PASSED=false
    echo "FAIL: bench_com.sh (exit=$com_rc)" >&2
    exit "$com_rc"
  fi
else
  "$ROOT/scripts/bench_com.sh" "$PROGRESS_FLAG"
  COM_PASSED=true
fi

if [[ "${RUN_IXFR:-}" == "1" ]]; then
  IXFR_RAN=true
  echo "==> ixfr_e2e_stress.py (RUN_IXFR=1; demo stack must already be ready)"
  # Optional knobs: IXFR_STRESS_ARGS='--phases rapid --rapid-count 50'
  # shellcheck disable=SC2206
  IXFR_ARGS=(${IXFR_STRESS_ARGS:-})
  if [[ -n "$REPORT_DIR" ]]; then
    mkdir -p "$REPORT_DIR"
    IXFR_OUT="$REPORT_DIR/ixfr-e2e"
    mkdir -p "$IXFR_OUT"
    set +e
    python3 -B "$ROOT/scripts/ixfr_e2e_stress.py" --out-dir "$IXFR_OUT" "${IXFR_ARGS[@]}" \
      2>&1 | tee "$REPORT_DIR/ixfr_e2e.log"
    ixfr_rc=${PIPESTATUS[0]}
    set -e
    IXFR_REPORT="$IXFR_OUT/report.json"
  else
    set +e
    python3 -B "$ROOT/scripts/ixfr_e2e_stress.py" "${IXFR_ARGS[@]}"
    ixfr_rc=$?
    set -e
  fi
  if [[ "$ixfr_rc" -eq 0 ]]; then
    IXFR_PASSED=true
  else
    IXFR_PASSED=false
    echo "FAIL: ixfr_e2e_stress.py (exit=$ixfr_rc) — BREAK fails the harness by default" >&2
    echo "      (use IXFR_ALLOW_BREAK=1 / --allow-break only for intentional limit probes)" >&2
    exit "$ixfr_rc"
  fi
else
  echo "==> skipping IXFR E2E (set RUN_IXFR=1 after demo ixfrstress lab is up)"
  IXFR_PASSED=true
fi

OVERALL=true
echo
if [[ "$IXFR_RAN" == "true" ]]; then
  echo "PASS: release gates (integration + stress_rss + bench_com + ixfr_e2e)"
else
  echo "PASS: release gates (integration + stress_rss + bench_com)"
fi
