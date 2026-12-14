#!/usr/bin/env bash
# Generate a release performance & compliance PDF under tmp/release-reports/
# (gitignored — never commit). Optionally re-run offline gates first.
#
# usage:
#   ./scripts/release_performance_report.sh
#   ./scripts/release_performance_report.sh --run-gates
#   ./scripts/release_performance_report.sh --run-integration
#   ./scripts/release_performance_report.sh --include-inline
#   ./scripts/release_performance_report.sh --run-gates --include-inline
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_GATES=0
RUN_INTEGRATION=0
INCLUDE_INLINE=0
MD_ONLY=0
EXTRA=()

usage() {
  echo "usage: $0 [--run-gates] [--run-integration] [--include-inline] [--md-only] [--run-dir DIR]"
  echo "  Writes Markdown + PDF to tmp/release-reports/<stamp>/ (gitignored)."
  echo "  --run-gates         Run cargo integration + stress_rss + bench_com (needs .com zone)"
  echo "  --run-integration   Run cargo integration only (inline/ZSK/parent-roll; no .com)"
  echo "  --include-inline    Include latest demo/tmp/bench/*/report.json"
  echo "  --md-only           Skip pandoc PDF (Markdown only)"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --run-gates) RUN_GATES=1 ;;
    --run-integration) RUN_INTEGRATION=1 ;;
    --include-inline) INCLUDE_INLINE=1 ;;
    --md-only) MD_ONLY=1 ;;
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
  REPORT_DIR="$RUN_DIR" "$ROOT/scripts/release_gates.sh"
elif [[ "$RUN_INTEGRATION" -eq 1 ]]; then
  echo "==> Running cargo release integration (REPORT_DIR=$RUN_DIR)"
  REPORT_DIR="$RUN_DIR" "$ROOT/scripts/release_integration.sh"
fi

PY_ARGS=(python3 -B "$ROOT/scripts/release_performance_report.py" "${EXTRA[@]}")
if [[ "$INCLUDE_INLINE" -eq 1 ]]; then
  PY_ARGS+=(--include-inline)
fi
if [[ "$MD_ONLY" -eq 1 ]]; then
  PY_ARGS+=(--md-only)
fi

echo "==> Assembling report in $RUN_DIR"
"${PY_ARGS[@]}"
echo
echo "Report directory: $RUN_DIR"
echo "Do not commit files under tmp/release-reports/."
