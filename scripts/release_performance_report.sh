#!/usr/bin/env bash
# Generate a release performance & compliance report under tmp/release-reports/
# (gitignored — never commit). Optionally re-run offline gates first.
#
# usage:
#   ./scripts/release_performance_report.sh
#   ./scripts/release_performance_report.sh --run-gates
#   ./scripts/release_performance_report.sh --run-integration
#   ./scripts/release_performance_report.sh --include-inline
#   ./scripts/release_performance_report.sh --run-gates --run-perf-matrix --include-inline --baseline previous
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_GATES=0
RUN_INTEGRATION=0
RUN_PERF_MATRIX=0
INCLUDE_INLINE=0
MD_ONLY=0
BASELINE=""
ALLOW_STALE=0
EXTRA=()

usage() {
  echo "usage: $0 [--run-gates] [--run-integration] [--run-perf-matrix] [--include-inline] [--md-only]"
  echo "          [--baseline previous|vX.Y.Z|PATH] [--allow-stale] [--run-dir DIR]"
  echo "  Writes HTML + summary.md (+ optional PDF) to tmp/release-reports/<stamp>/."
  echo "  --run-gates         Run cargo integration + stress_rss + bench_com (needs .com zone)"
  echo "  --run-integration   Run cargo integration only (no .com)"
  echo "  --run-perf-matrix   Offline 1M alg×denial + daemon paced rate (sets RUN_PERF_MATRIX=1)"
  echo "  --include-inline    Include SHA-matching demo/tmp/bench/*/report.json"
  echo "  --baseline SPEC     Compare against release-baselines/ or a path"
  echo "  --allow-stale       Allow newest-on-disk evidence outside the run dir"
  echo "  --md-only           Skip Chrome PDF"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --run-gates) RUN_GATES=1 ;;
    --run-integration) RUN_INTEGRATION=1 ;;
    --run-perf-matrix) RUN_PERF_MATRIX=1 ;;
    --include-inline) INCLUDE_INLINE=1 ;;
    --md-only) MD_ONLY=1 ;;
    --allow-stale) ALLOW_STALE=1 ;;
    --baseline)
      shift
      [[ $# -gt 0 ]] || { echo "missing --baseline value" >&2; exit 2; }
      BASELINE="$1"
      ;;
    --run-dir)
      shift
      [[ $# -gt 0 ]] || { echo "missing --run-dir value" >&2; exit 2; }
      EXTRA+=(--run-dir "$1")
      ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
# Honour --run-dir if already queued in EXTRA; else create stamp dir.
RUN_DIR=""
for ((i = 0; i < ${#EXTRA[@]}; i++)); do
  if [[ "${EXTRA[$i]}" == "--run-dir" ]]; then
    RUN_DIR="${EXTRA[$((i + 1))]}"
    break
  fi
done
if [[ -z "$RUN_DIR" ]]; then
  RUN_DIR="$ROOT/tmp/release-reports/$STAMP"
  EXTRA+=(--run-dir "$RUN_DIR")
fi
mkdir -p "$RUN_DIR"

if [[ "$RUN_GATES" -eq 1 ]]; then
  echo "==> Running release gates (integration + offline; REPORT_DIR=$RUN_DIR)"
  if [[ "$RUN_PERF_MATRIX" -eq 1 ]]; then
    export RUN_PERF_MATRIX=1
  fi
  REPORT_DIR="$RUN_DIR" "$ROOT/scripts/release_gates.sh"
elif [[ "$RUN_INTEGRATION" -eq 1 ]]; then
  echo "==> Running cargo release integration (REPORT_DIR=$RUN_DIR)"
  REPORT_DIR="$RUN_DIR" "$ROOT/scripts/release_integration.sh"
fi

# Allow matrix-only re-runs without re-doing .com gates.
if [[ "$RUN_PERF_MATRIX" -eq 1 && "$RUN_GATES" -eq 0 ]]; then
  echo "==> Running perf matrix only (REPORT_DIR=$RUN_DIR)"
  REPORT_DIR="$RUN_DIR" "$ROOT/scripts/bench_offline_matrix.sh"
  REPORT_DIR="$RUN_DIR" "$ROOT/scripts/bench_daemon_matrix.sh" || true
fi

PY_ARGS=(python3 -B "$ROOT/scripts/release_performance_report.py" "${EXTRA[@]}")
if [[ "$INCLUDE_INLINE" -eq 1 ]]; then
  PY_ARGS+=(--include-inline)
fi
if [[ "$MD_ONLY" -eq 1 ]]; then
  PY_ARGS+=(--md-only)
fi
if [[ "$ALLOW_STALE" -eq 1 ]]; then
  PY_ARGS+=(--allow-stale)
fi
if [[ -n "$BASELINE" ]]; then
  PY_ARGS+=(--baseline "$BASELINE")
fi
PY_ARGS+=(--write-baseline)

echo "==> Assembling report in $RUN_DIR"
"${PY_ARGS[@]}"
echo
echo "Report directory: $RUN_DIR"
echo "Do not commit files under tmp/release-reports/."
echo "BEFORE tagging — install + commit the baseline with the version bump:"
echo "  ./scripts/install_release_baseline.sh vX.Y.Z $RUN_DIR/perf-baseline.json"
echo "  git add release-baselines/vX.Y.Z.json Cargo.toml Cargo.lock && git commit …"
echo "AFTER GitHub Release exists:"
echo "  ./scripts/attach_release_report.sh vX.Y.Z $RUN_DIR"
