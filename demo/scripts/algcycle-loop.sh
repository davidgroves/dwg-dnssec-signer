#!/bin/sh
# Continuous algorithm-roll fiction for child.algcycle.
# Runs inside compose service `algcycle-driver` (signer image).
#
# When the zone is idle / done / aborted, starts the next algorithm roll via ctl.
# Mid-roll advances and parent DS acks are handled by lab_fast + parent-agent-algcycle.
set -eu

ZONE="${ALGCYCLE_ZONE:-child.algcycle.}"
ALGS_CSV="${ALGCYCLE_ALGS:-15,13,14,8,16}"
BITS="${ALGCYCLE_BITS:-2048}"
INTERVAL="${ALGCYCLE_INTERVAL_SECS:-8}"
CONTROL_URL="${ALGCYCLE_CONTROL_URL:-http://signer:9101}"
TOKEN_FILE="${ALGCYCLE_TOKEN_FILE:-/secrets/control.token}"
SECRET_FILE="${ALGCYCLE_TSIG_SECRET_FILE:-/secrets/xfer.b64}"
TSIG_NAME="${ALGCYCLE_TSIG_NAME:-xfer.lab.}"
DNSKEY_SERVER="${ALGCYCLE_DNSKEY_SERVER:-distribution}"
STATE_FILE="${ALGCYCLE_STATE_FILE:-/tmp/algcycle.index}"

log() { printf '[algcycle %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

need_files() {
  if [ ! -f "$TOKEN_FILE" ]; then
    log "missing $TOKEN_FILE — run demo/scripts/00-bootstrap.sh"
    exit 1
  fi
  if [ ! -f "$SECRET_FILE" ]; then
    log "missing $SECRET_FILE — run demo/scripts/00-bootstrap.sh"
    exit 1
  fi
}

ctl() {
  dwg-dnssec-signer-inline ctl \
    --url "$CONTROL_URL" \
    --token "$(tr -d '\n' <"$TOKEN_FILE")" \
    "$@"
}

# Active roll phase from ctl JSON (ignore timeline[].phase noise).
json_phase() {
  _flat="$(printf '%s' "$1" | tr '\n' ' ')"
  case "$_flat" in
    *'"roll":null'*|*'"roll": null'*) printf ''; return 0 ;;
  esac
  # Slice from "roll":{ … and cut off "timeline" so nested action arrays
  # cannot confuse a bracket strip; then take the first "phase".
  printf '%s' "$_flat" | awk '
    {
      p = index($0, "\"roll\":{")
      if (p == 0) p = index($0, "\"roll\": {")
      if (p == 0) { print ""; exit }
      rest = substr($0, p)
      t = index(rest, "\"timeline\"")
      if (t > 0) rest = substr(rest, 1, t - 1)
      if (match(rest, /"phase"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
        s = substr(rest, RSTART, RLENGTH)
        sub(/^"phase"[[:space:]]*:[[:space:]]*"/, "", s)
        sub(/"$/, "", s)
        print s
      }
    }
  '
}

tsig_y() {
  printf 'hmac-sha512:%s:%s' "$TSIG_NAME" "$(tr -d '\n' <"$SECRET_FILE")"
}

# Space-separated SEP/active algorithm numbers (dig DNSKEY, else ctl key status).
active_sep_algs() {
  _from_dig="$(
    dig +short +time=2 +tries=2 -y "$(tsig_y)" @"$DNSKEY_SERVER" "$ZONE" DNSKEY 2>/dev/null \
      | awk '$1 == 257 { print $3 }' \
      | sort -u \
      | tr '\n' ' '
  )"
  if [ -n "$(printf '%s' "$_from_dig" | tr -d '[:space:]')" ]; then
    printf '%s' "$_from_dig"
    return 0
  fi
  # Fallback: parse active key algorithms from ctl rollover-status JSON.
  _json="$(ctl rollover-status "$ZONE" 2>/dev/null || true)"
  printf '%s' "$_json" | tr '{},' '\n' \
    | awk '
      /"algorithm"/ { gsub(/[^0-9]/, "", $0); alg=$0 }
      /"state"/ && /active/ && alg != "" { print alg; alg="" }
    ' | sort -u | tr '\n' ' '
}

alg_is_active() {
  _want="$1"
  _act="$2"
  for _a in $_act; do
    if [ "$_a" = "$_want" ]; then
      return 0
    fi
  done
  return 1
}

# Read CSV into positional list via IFS.
algs_count() {
  _n=0
  _oldifs=$IFS
  IFS=,
  # shellcheck disable=SC2086
  set -- $ALGS_CSV
  IFS=$_oldifs
  for _ in "$@"; do
    _n=$((_n + 1))
  done
  printf '%s' "$_n"
}

alg_at() {
  _idx="$1"
  _i=0
  _oldifs=$IFS
  IFS=,
  # shellcheck disable=SC2086
  set -- $ALGS_CSV
  IFS=$_oldifs
  for _a in "$@"; do
    if [ "$_i" -eq "$_idx" ]; then
      # trim whitespace
      printf '%s' "$_a" | tr -d '[:space:]'
      return 0
    fi
    _i=$((_i + 1))
  done
  return 1
}

load_index() {
  if [ -f "$STATE_FILE" ]; then
    tr -d '[:space:]' <"$STATE_FILE"
  else
    printf '0'
  fi
}

save_index() {
  printf '%s\n' "$1" >"$STATE_FILE"
}

wait_for_signer() {
  _i=0
  while [ "$_i" -lt 90 ]; do
    if ctl status >/dev/null 2>&1; then
      return 0
    fi
    _i=$((_i + 1))
    sleep 2
  done
  log "FAIL: signer control never became ready at $CONTROL_URL"
  exit 1
}

roll_idle() {
  _ph="$1"
  case "$_ph" in
    ""|done|aborted) return 0 ;;
    *) return 1 ;;
  esac
}

need_files
log "zone=$ZONE algs=$ALGS_CSV bits=$BITS interval=${INTERVAL}s"
wait_for_signer
log "signer control ready"

N="$(algs_count)"
if [ "$N" -lt 1 ]; then
  log "FAIL: ALGCYCLE_ALGS is empty"
  exit 1
fi

IDX="$(load_index)"
# Clamp index into range.
case "$IDX" in
  ''|*[!0-9]*) IDX=0 ;;
esac
if [ "$IDX" -ge "$N" ]; then
  IDX=0
fi

while true; do
  json="$(ctl rollover-status "$ZONE" 2>/dev/null || true)"
  phase="$(json_phase "$json")"
  if ! roll_idle "$phase"; then
    log "in progress phase=${phase:-?} — waiting"
    # Nudge auto-advance in case resign % needs an explicit poke.
    ctl rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
    sleep "$INTERVAL"
    continue
  fi

  active="$(active_sep_algs)"
  tried=0
  next=""
  while [ "$tried" -lt "$N" ]; do
    cand="$(alg_at "$IDX")"
    IDX=$(( (IDX + 1) % N ))
    tried=$((tried + 1))
    if [ -z "$cand" ]; then
      continue
    fi
    if alg_is_active "$cand" "$active"; then
      log "skip alg $cand (already active among: ${active:--})"
      continue
    fi
    next="$cand"
    break
  done
  save_index "$IDX"

  if [ -z "$next" ]; then
    log "no eligible next algorithm (active=${active:--}); sleeping"
    sleep "$INTERVAL"
    continue
  fi

  log "start algorithm roll → $next (active was: ${active:--})"
  start_args="rollover-start $ZONE --method algorithm --algorithm $next --algorithm-csk"
  if [ "$next" = "8" ]; then
    start_args="$start_args --bits $BITS"
  fi
  # shellcheck disable=SC2086
  if ! ctl $start_args; then
    log "rollover-start failed for alg $next; will retry"
    sleep "$INTERVAL"
    continue
  fi
  # Give the resign sweep a moment, then nudge once.
  sleep 2
  ctl rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
  sleep "$INTERVAL"
done
