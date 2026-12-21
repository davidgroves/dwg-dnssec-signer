#!/usr/bin/env bash
# Default lab loop: shape one BIND AXFR hop and retransfer until stopped.
# Runs inside a compose xfr service that shares that hop's distribution netns.
set -euo pipefail

export SLOW_XFR_LOCAL=1
# shellcheck source=slow-xfr-lib.sh
source "$(dirname "$0")/slow-xfr-lib.sh"

PROFILE="${SLOW_XFR_PROFILE:-slow30}"
ZONE="${SLOW_XFR_ZONE:-slow}"
GAP="${SLOW_XFR_LOOP_GAP:-5}"
SECRET_FILE="${TSIG_SECRET_FILE:-/secrets/xfer.b64}"
TSIG_NAME="${TSIG_NAME:-xfer.lab.}"
SIGNER="${SLOW_XFR_SIGNER:-signer}"

log() { printf '[%s-xfr %s] %s\n' "$ZONE" "$(date -u +%H:%M:%S)" "$*"; }

if ! [[ "$GAP" =~ ^[0-9]+$ ]]; then
  echo "SLOW_XFR_LOOP_GAP must be a whole number of seconds" >&2
  exit 1
fi

need_secret() {
  if [[ ! -f "$SECRET_FILE" ]]; then
    log "missing $SECRET_FILE"
    exit 1
  fi
}

tsig_y() {
  printf 'hmac-sha512:%s:%s' "$TSIG_NAME" "$(tr -d '\n' <"$SECRET_FILE")"
}

write_rndc() {
  cat >/tmp/rndc.conf <<'EOF'
key "rndc-key" {
    algorithm hmac-sha256;
    secret "ZHdnLWxhYi1ybmRjLWtleS1ub3QtZm9yLXByb2R1Y3Rpb24=";
};
options {
    default-key "rndc-key";
    default-server 127.0.0.1;
};
EOF
}

bind_last_loaded() {
  rndc -c /tmp/rndc.conf zonestatus "$ZONE" | awk -F': ' '/^last loaded:/ {print $2}'
}

signer_serial() {
  dig +time=3 +tries=2 -y "$(tsig_y)" @"$SIGNER" "${ZONE}." SOA +short 2>/dev/null \
    | awk '{print $3}' | head -1 || true
}

dist_serial() {
  dig +time=3 +tries=2 @127.0.0.1 "$ZONE" SOA +short 2>/dev/null \
    | awk '{print $3}' | head -1 || true
}

wait_ready() {
  local serial
  for _ in $(seq 1 90); do
    if rndc -c /tmp/rndc.conf status >/dev/null 2>&1; then
      serial="$(signer_serial)"
      if [[ -n "${serial:-}" && "$serial" =~ ^[0-9]+$ ]]; then
        log "ready signer ${ZONE}. serial=$serial"
        return 0
      fi
    fi
    sleep 1
  done
  log "timeout waiting for signer ${ZONE}. and local rndc"
  return 1
}

retransfer_once() {
  local cycle="$1"
  local serial_before loaded_before loaded_after start serial ok elapsed
  serial_before="$(signer_serial)"
  loaded_before="$(bind_last_loaded)"
  start="$(date +%s)"
  log "retransfer ${ZONE}. cycle $cycle signer serial=${serial_before:-none}"
  rndc -c /tmp/rndc.conf retransfer "$ZONE"
  ok=0
  serial=""
  loaded_after=""
  for _ in $(seq 1 360); do
    serial="$(dist_serial)"
    loaded_after="$(bind_last_loaded)"
    if [[ -n "${loaded_after:-}" && "$loaded_after" != "$loaded_before" && -n "${serial:-}" && "$serial" == "$serial_before" ]]; then
      ok=1
      break
    fi
    sleep 1
  done
  elapsed=$(( $(date +%s) - start ))
  if [[ "$ok" -ne 1 ]]; then
    log "${ZONE}. retransfer did not complete wall_s=$elapsed serial=${serial:-none}"
    return 1
  fi
  log "OK ${ZONE}. AXFR cycle $cycle wall_s=$elapsed"
}

need_secret
write_rndc
wait_ready

log "apply profile $PROFILE"
slow_xfr_apply "$PROFILE"
log "looping rndc retransfer of ${ZONE}. with ${GAP}s gap"

cycle=1
while true; do
  if ! retransfer_once "$cycle"; then
    log "retrying after ${GAP}s"
  fi
  sleep "$GAP"
  cycle=$((cycle + 1))
done
