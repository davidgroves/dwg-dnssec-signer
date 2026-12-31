#!/bin/sh
# Push one unsigned UPDATE per second through primary zonemd-merkle3.
# The signer IXFRs, re-signs, and refreshes MERKLE3 ZONEMD in stream mode.
# Runs inside compose `zonemd-merkle3-driver` (BIND Alpine — POSIX sh).
set -eu

SECRET_FILE="${TSIG_SECRET_FILE:-/secrets/xfer.b64}"
TSIG_NAME="${TSIG_NAME:-xfer.lab.}"
INTERVAL="${ZONEMD_MERKLE3_INTERVAL_SECS:-1}"
PRIMARY="${ZONEMD_MERKLE3_PRIMARY:-primary}"
ZONE="zonemd-merkle3."
OWNER="tick.zonemd-merkle3."

log() { printf '[zonemd-merkle3 %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

if [ ! -f "$SECRET_FILE" ]; then
  log "missing $SECRET_FILE — run demo/scripts/00-bootstrap.sh"
  exit 1
fi

tsig_y() {
  printf 'hmac-sha512:%s:%s' "$TSIG_NAME" "$(tr -d '\n' <"$SECRET_FILE")"
}

soa_ok() {
  serial="$(dig +time=2 +tries=2 -y "$(tsig_y)" @"$PRIMARY" "$ZONE" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
  # QUERY on primary does not need TSIG; fall back without -y.
  if [ -z "$serial" ]; then
    serial="$(dig +time=2 +tries=2 @"$PRIMARY" "$ZONE" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
  fi
  [ -n "$serial" ]
}

log "waiting for $PRIMARY to serve $ZONE"
i=0
while ! soa_ok; do
  i=$((i + 1))
  if [ "$i" -ge 180 ]; then
    log "FAIL: $PRIMARY never answered SOA for $ZONE"
    exit 1
  fi
  sleep 1
done
log "primary $ZONE is up; UPDATE every ${INTERVAL}s on $OWNER"

n=0
while true; do
  n=$((n + 1))
  octet=$((n % 200 + 1))
  if ! nsupdate -v -y "$(tsig_y)" <<EOF
server ${PRIMARY} 53
zone ${ZONE}
update delete ${OWNER} A
update add ${OWNER} 300 A 192.0.2.${octet}
send
EOF
  then
    log "nsupdate failed (retrying next tick)"
  elif [ $((n % 30)) -eq 0 ]; then
    log "tick $n A 192.0.2.${octet}"
  fi
  sleep "$INTERVAL"
done
