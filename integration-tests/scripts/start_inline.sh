#!/usr/bin/env bash
# Start dwg-dnssec-signer-inline serve in the background; write pid + listen addr.
# Usage: start_inline.sh --zone APEX --input ZONE --key-dir DIR [--denial nsec|nsec3]
#                         [--nsec3-opt-out] [--listen HOST:PORT] [--data-dir DIR]
#                         [--control HOST:PORT] [--control-token TOKEN]
#                         [--pidfile PATH] [--logfile PATH]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

require_cmd dwg-dnssec-signer-inline
ensure_workdir

ZONE=""
INPUT=""
KEY_DIR=""
DENIAL="nsec3"
OPT_OUT=0
LISTEN="127.0.0.1:${DWG_INLINE_PORT}"
DATA_DIR=""
CONTROL=""
CONTROL_TOKEN="systest-token"
PIDFILE="$DWG_WORKDIR/inline.pid"
LOGFILE="$DWG_LOGDIR/inline.log"
EXTRA=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zone) ZONE="$2"; shift 2 ;;
    --input) INPUT="$2"; shift 2 ;;
    --key-dir) KEY_DIR="$2"; shift 2 ;;
    --denial) DENIAL="$2"; shift 2 ;;
    --nsec3-opt-out) OPT_OUT=1; shift ;;
    --listen) LISTEN="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --control) CONTROL="$2"; shift 2 ;;
    --control-token) CONTROL_TOKEN="$2"; shift 2 ;;
    --pidfile) PIDFILE="$2"; shift 2 ;;
    --logfile) LOGFILE="$2"; shift 2 ;;
    --) shift; EXTRA+=("$@"); break ;;
    *) die "unknown arg: $1" ;;
  esac
done

[[ -n "$ZONE" && -n "$INPUT" && -n "$KEY_DIR" ]] || die "need --zone --input --key-dir"

ARGS=(
  serve
  --zone "$ZONE"
  --input "$INPUT"
  --key-dir "$KEY_DIR"
  --listen "$LISTEN"
  --denial "$DENIAL"
  --log-level info
  --log-format text
  --metrics-listen ""
)
if [[ "$OPT_OUT" -eq 1 ]]; then
  ARGS+=(--nsec3-opt-out)
fi
if [[ -n "$DATA_DIR" ]]; then
  mkdir -p "$DATA_DIR"
  ARGS+=(--data-dir "$DATA_DIR")
fi
if [[ -n "$CONTROL" ]]; then
  ARGS+=(--control-listen "$CONTROL" --control-token "$CONTROL_TOKEN")
fi
ARGS+=("${EXTRA[@]+"${EXTRA[@]}"}")

mkdir -p "$(dirname "$PIDFILE")" "$(dirname "$LOGFILE")"
: > "$LOGFILE"

dwg-dnssec-signer-inline "${ARGS[@]}" >>"$LOGFILE" 2>&1 &
echo $! > "$PIDFILE"
log "inline pid=$(cat "$PIDFILE") listen=$LISTEN log=$LOGFILE"

HOST="${LISTEN%:*}"
PORT="${LISTEN##*:}"
wait_tcp "$HOST" "$PORT" 45
wait_soa "$LISTEN" "$ZONE" 60
log "inline ready @$LISTEN for $ZONE"
