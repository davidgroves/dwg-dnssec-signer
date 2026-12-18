#!/usr/bin/env bash
# Prep-release gates (not CI).
#
# 1. Cargo integration (inline serve/XFR, ZSK rolls, KSK/CSK parent-roll)
# 2. Container system tests (./act-wrapper) — small-zone BIND/ldns + XFR E2E
# 3. Synthetic RSS stress
# 4. `.com` peak-RSS gate against zones/com.unsigned (or ZONE_FILE / comzone/com.txt)
# 5. Optional perf matrix (RUN_PERF_MATRIX=1): offline 1M alg×denial + daemon paced rate
# 6. Optional IXFR E2E (RUN_IXFR=1) — requires demo compose already up with
#    ixfrstress. loaded (see RELEASE.md / demo/scripts/ixfr-stress-*)
# 7. Optional MTL interop (RUN_MTL=1): alg-19 + pqc_ldns (DWG_REQUIRE_PQC_LDNS=1;
#    image DWG_PQC_LDNS_IMAGE, default ghcr.io/davidgroves/dwg-dnssec-signer/pqc_ldns:latest)
#
# Skip the cargo suite with SKIP_INTEGRATION=1 (offline-only re-runs).
# Skip system tests with SKIP_SYSTEM_TESTS=1 (verdict INCOMPLETE for tagging).
# Optional: REPORT_DIR=… writes gates.json + manifest.json for the report.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPORT_DIR="${REPORT_DIR:-}"
PROGRESS_FLAG="${1:---progress-lines}"
MANIFEST="$ROOT/scripts/release_manifest.py"

STRESS_LOG=""
COM_RUN=""
IXFR_REPORT=""
# Stage statuses: passed | failed | skipped | unverified
INTEGRATION_STATUS=unverified
SYSTEM_TESTS_STATUS=unverified
STRESS_STATUS=unverified
COM_STATUS=unverified
IXFR_STATUS=skipped
UI_E2E_STATUS=skipped
OFFLINE_MATRIX_STATUS=skipped
DAEMON_MATRIX_STATUS=skipped
MTL_STATUS=skipped
IXFR_RAN=false
COM_ZONE=""
OVERALL=false

stage_now() {
  date -u +%Y-%m-%dT%H:%M:%SZ
}

manifest() {
  [[ -n "$REPORT_DIR" ]] || return 0
  python3 -B "$MANIFEST" --report-dir "$REPORT_DIR" "$@"
}

write_gates_json() {
  [[ -n "$REPORT_DIR" ]] || return 0
  mkdir -p "$REPORT_DIR"
  python3 - "$REPORT_DIR/gates.json" \
    "$INTEGRATION_STATUS" "$SYSTEM_TESTS_STATUS" "$STRESS_STATUS" "$COM_STATUS" \
    "$IXFR_STATUS" "$UI_E2E_STATUS" "$MTL_STATUS" \
    "$IXFR_RAN" "$OVERALL" "${STRESS_LOG:-}" "${COM_RUN:-}" "${COM_ZONE:-}" "${IXFR_REPORT:-}" <<'PY'
import json, sys
(
    path,
    integ,
    systest,
    stress,
    com,
    ixfr,
    ui,
    mtl,
    ixr,
    overall,
    slog,
    com_run,
    com_zone,
    ixfr_report,
) = sys.argv[1:15]
json.dump(
    {
        "integration_status": integ,
        "system_tests_status": systest,
        "stress_status": stress,
        "com_status": com,
        "ixfr_status": ixfr,
        "ui_e2e_status": ui,
        "mtl_status": mtl,
        # Legacy booleans (true only when actually passed; skipped ≠ passed)
        "integration_passed": integ == "passed",
        "system_tests_passed": systest == "passed",
        "stress_passed": stress == "passed",
        "com_passed": com == "passed",
        "ixfr_passed": ixfr == "passed",
        "ui_e2e_passed": ui == "passed",
        "mtl_passed": mtl == "passed",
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
  # Refresh verdict on exit
  manifest || true
}

trap 'write_gates_json' EXIT

if [[ -n "$REPORT_DIR" ]]; then
  mkdir -p "$REPORT_DIR"
  manifest --init
fi

if [[ "${SKIP_INTEGRATION:-}" == "1" ]]; then
  echo "==> skipping cargo integration (SKIP_INTEGRATION=1) — stage=skipped"
  INTEGRATION_STATUS=skipped
  manifest --set-stage integration skipped
else
  echo "==> release_integration.sh (cargo inline + ZSK + parent-roll)"
  if REPORT_DIR="${REPORT_DIR}" "$ROOT/scripts/release_integration.sh"; then
    INTEGRATION_STATUS=passed
    if [[ -n "$REPORT_DIR" ]]; then
      # Parse suites; fail if soft-skips under require flags
      if ! manifest --parse-integration-log --fail-on-soft-skips; then
        INTEGRATION_STATUS=failed
        echo "FAIL: soft-skips under BIND-required prep-release" >&2
        exit 1
      fi
      manifest --set-stage integration passed
    fi
  else
    INTEGRATION_STATUS=failed
    manifest --set-stage integration failed || true
    echo "FAIL: release_integration.sh" >&2
    exit 1
  fi
fi

# Container system tests (small-zone independent DNSSEC + XFR). Required for
# tagged release; SKIP_SYSTEM_TESTS=1 leaves verdict INCOMPLETE.
if [[ "${SKIP_SYSTEM_TESTS:-}" == "1" ]]; then
  echo "==> skipping container system tests (SKIP_SYSTEM_TESTS=1) — stage=skipped"
  SYSTEM_TESTS_STATUS=skipped
  manifest --set-stage system_tests skipped
else
  echo "==> run_system_tests.sh (act-wrapper; BIND/Knot/NSD + ldns in-image)"
  if [[ -n "$REPORT_DIR" ]]; then
    mkdir -p "$REPORT_DIR"
    if REPORT_DIR="$REPORT_DIR" "$ROOT/scripts/run_system_tests.sh" \
      2>&1 | tee "$REPORT_DIR/system_tests.log"; then
      SYSTEM_TESTS_STATUS=passed
      manifest --set-stage system_tests passed
    else
      SYSTEM_TESTS_STATUS=failed
      manifest --set-stage system_tests failed || true
      echo "FAIL: run_system_tests.sh / act-wrapper" >&2
      exit 1
    fi
  else
    if "$ROOT/scripts/run_system_tests.sh"; then
      SYSTEM_TESTS_STATUS=passed
    else
      SYSTEM_TESTS_STATUS=failed
      echo "FAIL: run_system_tests.sh / act-wrapper" >&2
      exit 1
    fi
  fi
fi

echo "==> stress_rss.py (6M-owner synthetic cases)"
if [[ -n "$REPORT_DIR" ]]; then
  mkdir -p "$REPORT_DIR"
  STRESS_LOG="$REPORT_DIR/stress_rss.log"
  if python3 -B "$ROOT/scripts/stress_rss.py" 2>&1 | tee "$STRESS_LOG"; then
    STRESS_STATUS=passed
    manifest --set-stage stress_rss passed \
      --stage-detail "{\"log\": $(python3 -c "import json; print(json.dumps('$STRESS_LOG'))")}"
  else
    STRESS_STATUS=failed
    manifest --set-stage stress_rss failed || true
    echo "FAIL: stress_rss.py" >&2
    exit 1
  fi
else
  python3 -B "$ROOT/scripts/stress_rss.py"
  STRESS_STATUS=passed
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
if [[ -n "$REPORT_DIR" ]]; then
  COM_OUT="$REPORT_DIR/bench_com.log"
  set +e
  "$ROOT/scripts/bench_com.sh" "$PROGRESS_FLAG" 2>&1 | tee "$COM_OUT"
  com_rc=${PIPESTATUS[0]}
  set -e
  COM_RUN="$(awk -F= '/^run=/{print $2; exit}' "$COM_OUT" | awk '{print $1}')"
  if [[ "$com_rc" -eq 0 ]]; then
    COM_STATUS=passed
    detail=$(python3 -c "import json; print(json.dumps({'com_run': '''$COM_RUN''', 'com_zone': '''$COM_ZONE'''}))")
    manifest --set-stage bench_com passed --stage-detail "$detail"
  else
    COM_STATUS=failed
    manifest --set-stage bench_com failed || true
    echo "FAIL: bench_com.sh (exit=$com_rc)" >&2
    exit "$com_rc"
  fi
else
  "$ROOT/scripts/bench_com.sh" "$PROGRESS_FLAG"
  COM_STATUS=passed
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
    IXFR_STATUS=passed
    manifest --set-stage ixfr_e2e passed \
      --stage-detail "{\"report\": $(python3 -c "import json; print(json.dumps('${IXFR_REPORT:-}'))")}"
  else
    IXFR_STATUS=failed
    manifest --set-stage ixfr_e2e failed || true
    echo "FAIL: ixfr_e2e_stress.py (exit=$ixfr_rc) — BREAK / zero samples fails by default" >&2
    echo "      (use IXFR_ALLOW_BREAK=1 / --allow-break only for intentional limit probes)" >&2
    exit "$ixfr_rc"
  fi
else
  echo "==> skipping IXFR E2E (set RUN_IXFR=1 after demo ixfrstress lab is up) — stage=skipped"
  IXFR_STATUS=skipped
  manifest --set-stage ixfr_e2e skipped
fi

# Optional offline + daemon perf matrix (tagged-release scorecard)
if [[ "${RUN_PERF_MATRIX:-}" == "1" ]]; then
  echo "==> offline alg×denial matrix (RUN_PERF_MATRIX=1)"
  t0="$(stage_now)"
  t0_epoch="$(date +%s)"
  if [[ -n "$REPORT_DIR" ]]; then
    set +e
    REPORT_DIR="$REPORT_DIR" "$ROOT/scripts/bench_offline_matrix.sh" \
      2>&1 | tee "$REPORT_DIR/offline_matrix.log"
    om_rc=${PIPESTATUS[0]}
    set -e
  else
    set +e
    "$ROOT/scripts/bench_offline_matrix.sh"
    om_rc=$?
    set -e
  fi
  t1="$(stage_now)"
  dur=$(( $(date +%s) - t0_epoch ))
  if [[ "$om_rc" -eq 0 ]]; then
    OFFLINE_MATRIX_STATUS=passed
    manifest --set-stage offline_matrix passed \
      --stage-detail "{\"started_at\": \"$t0\", \"ended_at\": \"$t1\", \"duration_s\": $dur}"
  else
    OFFLINE_MATRIX_STATUS=failed
    manifest --set-stage offline_matrix failed \
      --stage-detail "{\"started_at\": \"$t0\", \"ended_at\": \"$t1\", \"duration_s\": $dur}" || true
    echo "FAIL: bench_offline_matrix.sh (exit=$om_rc)" >&2
    exit "$om_rc"
  fi

  echo "==> daemon paced rate matrix (RUN_PERF_MATRIX=1; lab soft-skip OK)"
  t0="$(stage_now)"
  t0_epoch="$(date +%s)"
  if [[ -n "$REPORT_DIR" ]]; then
    set +e
    REPORT_DIR="$REPORT_DIR" "$ROOT/scripts/bench_daemon_matrix.sh" \
      2>&1 | tee "$REPORT_DIR/daemon_matrix.log"
    dm_rc=${PIPESTATUS[0]}
    set -e
  else
    set +e
    "$ROOT/scripts/bench_daemon_matrix.sh"
    dm_rc=$?
    set -e
  fi
  t1="$(stage_now)"
  dur=$(( $(date +%s) - t0_epoch ))
  if [[ -n "$REPORT_DIR" && -f "$REPORT_DIR/daemon_matrix.json" ]]; then
    if [[ "$dm_rc" -eq 0 ]]; then
      DAEMON_MATRIX_STATUS=passed
      manifest --set-stage daemon_matrix passed \
        --stage-detail "{\"started_at\": \"$t0\", \"ended_at\": \"$t1\", \"duration_s\": $dur}"
    else
      DAEMON_MATRIX_STATUS=failed
      manifest --set-stage daemon_matrix failed \
        --stage-detail "{\"started_at\": \"$t0\", \"ended_at\": \"$t1\", \"duration_s\": $dur}" || true
      echo "FAIL: bench_daemon_matrix.sh (exit=$dm_rc)" >&2
      exit "$dm_rc"
    fi
  else
    DAEMON_MATRIX_STATUS=skipped
    manifest --set-stage daemon_matrix skipped \
      --stage-detail "{\"started_at\": \"$t0\", \"ended_at\": \"$t1\", \"duration_s\": $dur, \"note\": \"lab down or soft-skip\"}"
    echo "NOTE: daemon matrix skipped (no report; lab may be down)"
  fi
else
  echo "==> skipping perf matrix (set RUN_PERF_MATRIX=1 for offline+daemon matrix) — stages=skipped"
  manifest --set-stage offline_matrix skipped
  manifest --set-stage daemon_matrix skipped
fi

# Optional Playwright UI E2E (lab must be up; see demo/scripts/ui-e2e.sh)
UI_E2E_STATUS=skipped
if [[ "${RUN_UI_E2E:-}" == "1" ]]; then
  echo "==> ui-e2e.sh (RUN_UI_E2E=1; UI_E2E_MUTATE=${UI_E2E_MUTATE:-1})"
  UI_E2E_REQUIRE=1
  export UI_E2E_REQUIRE
  # Track B opt-in runs the mutating suite unless the caller overrides.
  export UI_E2E_MUTATE="${UI_E2E_MUTATE:-1}"
  if [[ -n "$REPORT_DIR" ]]; then
    export UI_E2E_REPORT_DIR="${UI_E2E_REPORT_DIR:-$REPORT_DIR/ui-e2e}"
  fi
  if "$ROOT/demo/scripts/ui-e2e.sh"; then
    UI_E2E_STATUS=passed
    manifest --set-stage ui_e2e passed
  else
    UI_E2E_STATUS=failed
    manifest --set-stage ui_e2e failed || true
    echo "FAIL: ui-e2e.sh" >&2
    exit 1
  fi
else
  echo "==> skipping UI E2E (set RUN_UI_E2E=1 after demo lab UI is up) — stage=skipped"
  manifest --set-stage ui_e2e skipped
fi

# Optional alg-19 MTL interop (Verisign pqc_ldns). Soft-skip only when RUN_MTL
# is unset; when set, require the image and pass --test mtl_interop.
if [[ "${RUN_MTL:-}" == "1" ]]; then
  echo "==> mtl_interop (RUN_MTL=1; pqc_ldns)"
  export DWG_REQUIRE_PQC_LDNS=1
  export DWG_PQC_LDNS_IMAGE="${DWG_PQC_LDNS_IMAGE:-ghcr.io/davidgroves/dwg-dnssec-signer/pqc_ldns:latest}"
  if [[ -n "$REPORT_DIR" ]]; then
    set +e
    cargo test --release --locked --test mtl_interop -- --nocapture \
      2>&1 | tee "$REPORT_DIR/mtl_interop.log"
    mtl_rc=${PIPESTATUS[0]}
    set -e
  else
    set +e
    cargo test --release --locked --test mtl_interop -- --nocapture
    mtl_rc=$?
    set -e
  fi
  if [[ "$mtl_rc" -eq 0 ]]; then
    MTL_STATUS=passed
    manifest --set-stage mtl_interop passed \
      --stage-detail "{\"image\": $(python3 -c "import json,os; print(json.dumps(os.environ.get('DWG_PQC_LDNS_IMAGE','')))")}"
  else
    MTL_STATUS=failed
    manifest --set-stage mtl_interop failed || true
    echo "FAIL: mtl_interop (exit=$mtl_rc); image=${DWG_PQC_LDNS_IMAGE}" >&2
    echo "      build/push pqc_ldns or unset RUN_MTL=1 (see RELEASE.md § MTL)" >&2
    exit "$mtl_rc"
  fi
else
  echo "==> skipping MTL interop (set RUN_MTL=1 with pqc_ldns image) — stage=skipped"
  manifest --set-stage mtl_interop skipped
fi

# Script exit 0 when stress+com pass and integration/system_tests did not fail
# (passed or intentionally skipped for offline re-runs). Manifest verdict stays
# INCOMPLETE when a required stage is skipped — tagging needs report PASS.
if [[ "$STRESS_STATUS" == "passed" && "$COM_STATUS" == "passed" \
  && ( "$INTEGRATION_STATUS" == "passed" || "$INTEGRATION_STATUS" == "skipped" ) \
  && ( "$SYSTEM_TESTS_STATUS" == "passed" || "$SYSTEM_TESTS_STATUS" == "skipped" ) \
  && "$IXFR_STATUS" != "failed" \
  && "$UI_E2E_STATUS" != "failed" \
  && "$MTL_STATUS" != "failed" \
  && "$OFFLINE_MATRIX_STATUS" != "failed" \
  && "$DAEMON_MATRIX_STATUS" != "failed" ]]; then
  OVERALL=true
else
  OVERALL=false
fi

echo
if [[ "$INTEGRATION_STATUS" == "skipped" ]]; then
  echo "NOTE: integration skipped — manifest verdict INCOMPLETE for tagging" >&2
fi
if [[ "$SYSTEM_TESTS_STATUS" == "skipped" ]]; then
  echo "NOTE: system_tests skipped — manifest verdict INCOMPLETE for tagging" >&2
fi
if [[ "$OVERALL" == "true" ]]; then
  echo "PASS: release gates (integration + system_tests + stress_rss + bench_com; optional ixfr/ui/mtl as configured)"
else
  echo "FAIL: release gates (see manifest/gates.json stage statuses)" >&2
  exit 1
fi
