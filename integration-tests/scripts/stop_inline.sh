#!/usr/bin/env bash
# Stop a background inline daemon started by start_inline.sh.
# Usage: stop_inline.sh [pidfile]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

PIDFILE="${1:-${DWG_WORKDIR:-.}/inline.pid}"
if [[ ! -f "$PIDFILE" ]]; then
  log "no pidfile $PIDFILE — nothing to stop"
  exit 0
fi
PID="$(cat "$PIDFILE")"
if kill -0 "$PID" 2>/dev/null; then
  kill -TERM "$PID" 2>/dev/null || true
  for _ in $(seq 1 20); do
    kill -0 "$PID" 2>/dev/null || break
    sleep 0.25
  done
  if kill -0 "$PID" 2>/dev/null; then
    kill -KILL "$PID" 2>/dev/null || true
  fi
  log "stopped inline pid=$PID"
else
  log "inline pid=$PID already gone"
fi
rm -f "$PIDFILE"
