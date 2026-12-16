#!/usr/bin/env bash
# Wrapper: run demo paced daemon matrix into REPORT_DIR/daemon_matrix.json.
#
#   REPORT_DIR=tmp/release-reports/<stamp> ./scripts/bench_daemon_matrix.sh
#   DAEMON_MATRIX_ALGS="13 15" DAEMON_MATRIX_OWNERS=5000 ./scripts/bench_daemon_matrix.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export REPORT_DIR="${REPORT_DIR:-$ROOT/tmp/daemon-matrix}"
mkdir -p "$REPORT_DIR"
# Soft-skip (exit 0) when lab is down — release gates treat that as skipped unless
# DAEMON_MATRIX_REQUIRE=1.
set +e
"$ROOT/demo/scripts/bench-04-alg-notify-rate.sh"
rc=$?
set -e
if [[ ! -f "$REPORT_DIR/daemon_matrix.json" ]]; then
  if [[ "${DAEMON_MATRIX_REQUIRE:-0}" == "1" ]]; then
    echo "FAIL: daemon_matrix.json missing and DAEMON_MATRIX_REQUIRE=1" >&2
    exit 1
  fi
  echo "WARN: daemon matrix produced no report (lab down or soft-skip); stage skipped"
  exit 0
fi
exit "$rc"
