#!/usr/bin/env bash
# Apply a BIND-distribution AXFR impairment profile and retransfer slow.
#   ./demo/scripts/slow-xfr-on.sh [slow30|latency|loss|wan|lossy|highlatency|jittery] [--loop]
#   SLOW_XFR_LOOP=1 SLOW_XFR_LOOP_GAP=5 ./demo/scripts/slow-xfr-on.sh slow30
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"
# shellcheck source=slow-xfr-lib.sh
source "$(dirname "$0")/slow-xfr-lib.sh"

PROFILE="slow30"
LOOP="${SLOW_XFR_LOOP:-0}"
GAP="${SLOW_XFR_LOOP_GAP:-5}"
RETRANSFER="${SLOW_XFR_RETRANSFER:-1}"

usage() {
  echo "usage: slow-xfr-on.sh [slow30|latency|loss|wan|lossy|highlatency|jittery] [--loop]" >&2
  exit 1
}

for arg in "$@"; do
  case "$arg" in
    slow30|latency|loss|wan|lossy|highlatency|jittery) PROFILE="$arg" ;;
    --loop|loop) LOOP=1 ;;
    -h|--help) usage ;;
    *) usage ;;
  esac
done

if ! [[ "$GAP" =~ ^[0-9]+$ ]]; then
  echo "SLOW_XFR_LOOP_GAP must be a whole number of seconds" >&2
  exit 1
fi

slow_xfr_write_rndc() {
  compose exec -T "$SLOW_XFR_BIND" sh -c 'cat >/tmp/rndc.conf <<EOF
key "rndc-key" {
    algorithm hmac-sha256;
    secret "ZHdnLWxhYi1ybmRjLWtleS1ub3QtZm9yLXByb2R1Y3Rpb24=";
};
options {
    default-key "rndc-key";
    default-server 127.0.0.1;
};
EOF'
}

slow_bind_last_loaded() {
  compose exec -T "$SLOW_XFR_BIND" rndc -c /tmp/rndc.conf zonestatus "$SLOW_XFR_ZONE" \
    | awk -F': ' '/^last loaded:/ {print $2}'
}

slow_xfr_retransfer_once() {
  local cycle="${1:-1}"
  local signer_serial loaded_before loaded_after start_ns serial ok elapsed_ms end_ns
  header "Retransfer ${SLOW_XFR_ZONE}. from signer to ${SLOW_XFR_BIND} (cycle $cycle)"
  signer_serial="$(dig_at signer "${SLOW_XFR_ZONE}." SOA +short | awk '{print $3}')"
  loaded_before="$(slow_bind_last_loaded)"
  start_ns="$(date +%s%N)"
  compose exec -T "$SLOW_XFR_BIND" rndc -c /tmp/rndc.conf retransfer "$SLOW_XFR_ZONE"
  ok=0
  serial=""
  loaded_after=""
  # Signer finishes sending before BIND logs the zone as loaded. Serial stays
  # the same on a retransfer, so wait for BIND last-loaded to change.
  for _ in $(seq 1 360); do
    serial="$(dig_at_notsig "$SLOW_XFR_BIND" "$SLOW_XFR_ZONE" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
    loaded_after="$(slow_bind_last_loaded)"
    if [[ -n "${loaded_after:-}" && "$loaded_after" != "$loaded_before" && -n "${serial:-}" && "$serial" == "$signer_serial" ]]; then
      ok=1
      break
    fi
    sleep 1
  done
  end_ns="$(date +%s%N)"
  elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
  echo "    signer serial=$signer_serial distribution serial=${serial:-none}"
  echo "    wall_ms=$elapsed_ms"
  if [[ "$ok" -ne 1 ]]; then
    echo "${SLOW_XFR_ZONE}. retransfer did not complete" >&2
    compose exec -T "$SLOW_XFR_BIND" sh -c 'tail -30 /var/log/bind/default.log' >&2 || true
    exit 1
  fi
  echo
  echo "OK — profile $PROFILE applied; ${SLOW_XFR_ZONE}. AXFR wall_ms=$elapsed_ms"
}

slow_xfr_stop_compose_loop

header "Apply impairment profile $PROFILE"
slow_xfr_apply "$PROFILE"

if [[ "$RETRANSFER" != "1" ]]; then
  echo "    skip retransfer (SLOW_XFR_RETRANSFER=$RETRANSFER)"
  exit 0
fi

slow_xfr_write_rndc

if [[ "$LOOP" != "1" ]]; then
  slow_xfr_retransfer_once 1
  exit 0
fi

echo "    looping rndc retransfer of slow. with ${GAP}s gap; Ctrl-C stops the loop"
echo "    impairment stays on until ./scripts/slow-xfr-off.sh"
cycle=1
while true; do
  slow_xfr_retransfer_once "$cycle"
  echo "    waiting ${GAP}s before next retransfer"
  sleep "$GAP"
  cycle=$((cycle + 1))
done
