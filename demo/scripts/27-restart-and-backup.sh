#!/usr/bin/env bash
# Backup / restore and signer restart against the running lab (`demo.` zone), checking that
# the SOA serial never goes backwards and the distribution slaves converge.
#
#   1. UPDATE a marker (+ `ctl publish`; demo. is periodic-publish) A record on the signer; distribution catches up (baseline serial)
#   2. `ctl backup` (live state: gates, strategy, roll state, keys, TOML; zone data stays in
#      per-zone redb) → demo/tmp/backup/signer.dump; sanity-check the JSON
#   3. another UPDATE, then `ctl restore` of the dump; serial stays monotonic, the signer
#      keeps answering and signing (restore refuses while a roll is active — the lab's
#      fastroll/manual-* zones are usually mid-roll, so a refused restore is retried with
#      force=true unless BACKUP_NO_FORCE=1, in which case the step is skipped)
#   4. `docker compose restart signer`; wait for the daemon, serial >= before restart
#      (redb-backed zone store + journal survive); a post-restart UPDATE bumps the serial and
#      every reachable secondary converges to it
#   5. remove the marker record again
#
# Soft-skip (exit 0) when docker / the lab / the control API is unavailable. Exit 1 on a
# failed assertion. Secondaries checked: `distribution` (or the pre-rename `secondary`) plus
# any Knot slave (`distribution-knot-xot` / `-doq`) that answers.
#
#   ./demo/scripts/27-restart-and-backup.sh
#   BACKUP_SKIP_RESTART=1 ./demo/scripts/27-restart-and-backup.sh   # backup/restore only
#   BACKUP_SKIP_BACKUP=1  ./demo/scripts/27-restart-and-backup.sh   # restart only
#   BACKUP_NO_FORCE=1     ./demo/scripts/27-restart-and-backup.sh   # skip restore when a roll is active
#   BACKUP_ZONE=demo.     ./demo/scripts/27-restart-and-backup.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

ZONE="${BACKUP_ZONE:-demo.}"
MARK="bk27-$(date +%s).${ZONE}"
BACKUP_DIR="$DEMO_ROOT/tmp/backup"
DUMP_IN_CONTAINER="/tmp/dwg-lab-backup.dump"
MARK_ADDED=0

skip() {
  echo "SKIP: $*"
  exit 0
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
need_secret
[[ -f "$DEMO_ROOT/secrets/control.token" ]] || skip "no secrets/control.token (run 00-bootstrap.sh)"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

serial_of() {
  # serial_of <host> — SOA serial or "" (host down / zone missing).
  dig_at "$1" "$ZONE" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true
}

wait_serial() {
  # wait_serial <host> <min_serial> <timeout_secs>
  local host="$1" min="$2" secs="$3" i s
  for i in $(seq 1 "$secs"); do
    s="$(serial_of "$host")"
    if [[ "$s" =~ ^[0-9]+$ ]] && (( s >= min )); then
      return 0
    fi
    sleep 1
  done
  return 1
}

# Serial arithmetic: the lab serials are small plain integers; treat as monotonic ints.
ge() { (( $1 >= $2 )); }

RESTORE_OUT=""
restore_dump() {
  # restore_dump <force 0|1> — POST the host copy of the dump; sets RESTORE_OUT (body); rc 0 = HTTP 200.
  local force="$1" port="${SIGNER_CONTROL_PORT:-19101}"
  local q=""
  [[ "$force" == "1" ]] && q="?force=true"
  RESTORE_OUT="$(python3 - "$TOKEN" "http://127.0.0.1:${port}/v1/restore${q}" "$BACKUP_DIR/signer.dump" <<'PY' 2>&1
import sys, urllib.request, urllib.error
tok, url, path = sys.argv[1:4]
req = urllib.request.Request(url, data=open(path, "rb").read(), method="POST",
    headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
try:
    print(urllib.request.urlopen(req, timeout=60).read().decode().replace("\n", " "))
except urllib.error.HTTPError as e:
    print(e.read().decode().replace("\n", " "))
    sys.exit(1)
except Exception as e:
    print("error:", e)
    sys.exit(2)
PY
)"
}

has_marker() {
  # has_marker <host> — capture first (grep -q + pipefail would SIGPIPE dig).
  local out
  out="$(dig_at "$1" "$ZONE" AXFR +noall +answer 2>/dev/null || true)"
  grep -qF "${MARK}" <<<"$out"
}

marker_update() {
  # marker_update add|delete
  local op="$1"
  if [[ "$op" == "add" ]]; then
    nsupdate_to signer >/dev/null <<EOF
zone ${ZONE}
update add ${MARK} 60 A 198.51.100.27
EOF
    MARK_ADDED=1
  else
    nsupdate_to signer >/dev/null <<EOF
zone ${ZONE}
update delete ${MARK} A
EOF
    MARK_ADDED=0
  fi
  # The lab's demo. zone uses periodic publish (15m): flush so the serial bumps and NOTIFY fires.
  ctl --quiet publish "$ZONE" >/dev/null 2>&1 || true
}

cleanup() {
  if [[ "$MARK_ADDED" == "1" ]]; then
    marker_update delete >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# --- preflight -------------------------------------------------------------------------------
compose ps --status running --services 2>/dev/null | grep -qx tools || skip "lab tools container not running (cd demo && docker compose up -d)"
compose ps --status running --services 2>/dev/null | grep -qx signer || skip "signer container not running"
ctl status >/dev/null 2>&1 || skip "control API unreachable on signer:9101 (stale lab image? docker compose build signer && docker compose up -d signer)"
S0="$(serial_of signer)"
[[ "$S0" =~ ^[0-9]+$ ]] || skip "signer does not serve ${ZONE} (lab not bootstrapped)"

SECS=()
# One BIND slave (`distribution`, or the pre-rename `secondary`), plus any Knot slave that answers.
for h in distribution secondary; do
  if [[ -n "$(serial_of "$h")" ]]; then
    SECS+=("$h")
    break
  fi
done
for h in distribution-knot-xot distribution-knot-doq; do
  [[ -n "$(serial_of "$h")" ]] && SECS+=("$h")
done
(( ${#SECS[@]} > 0 )) || echo "    (no secondary answers ${ZONE}; convergence checks reduced to the signer)"

converge() {
  # converge <min_serial> — every reachable secondary reaches the serial.
  local min="$1" h
  for h in "${SECS[@]:-}"; do
    [[ -n "$h" ]] || continue
    wait_serial "$h" "$min" 90 || fail "secondary ${h} did not reach ${ZONE} serial >= ${min} (has: $(serial_of "$h"))"
    echo "    ${h} ${ZONE} serial=$(serial_of "$h")"
  done
}

# --- 1. baseline -----------------------------------------------------------------------------
header "1. baseline: marker UPDATE on signer (serial ${S0}), secondaries: ${SECS[*]:-none}"
marker_update add
wait_serial signer "$((S0 + 1))" 30 || fail "signer serial did not advance after UPDATE"
S1="$(serial_of signer)"
echo "    signer ${ZONE} serial=${S1}"
converge "$S1"
for _ in $(seq 1 10); do has_marker signer && break; sleep 1; done
has_marker signer || fail "marker ${MARK} missing from signer AXFR"

# --- 2/3. backup + restore -------------------------------------------------------------------
if [[ "${BACKUP_SKIP_BACKUP:-0}" != "1" ]]; then
  header "2. ctl backup → ${BACKUP_DIR#"$DEMO_ROOT"/}/signer.dump"
  mkdir -p "$BACKUP_DIR"
  ctl --quiet backup --include-secrets -o "$DUMP_IN_CONTAINER" >/dev/null || fail "ctl backup failed"
  compose exec -T signer cat "$DUMP_IN_CONTAINER" >"$BACKUP_DIR/signer.dump"
  python3 - "$BACKUP_DIR/signer.dump" <<'PY' || fail "backup dump is not a valid signer dump"
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("version") == 1, "version"
assert d.get("created_at"), "created_at"
keys = sorted(k for k, v in d.items() if v not in (None, [], {}, ""))
print("    dump ok: %d bytes, sections: %s" % (len(open(sys.argv[1]).read()), ", ".join(keys)))
PY

  header "3. UPDATE again, then ctl restore (live state; zone data untouched)"
  marker_update delete
  marker_update add
  wait_serial signer "$((S1 + 1))" 30 || fail "signer serial did not advance after second UPDATE"
  S2="$(serial_of signer)"
  echo "    signer ${ZONE} serial=${S2} before restore"
  # ctl only prints the HTTP status; POST the dump to the published control port to see the body.
  if restore_dump 0; then
    :
  elif grep -qi "active rollover" <<<"$RESTORE_OUT" && [[ "${BACKUP_NO_FORCE:-0}" != "1" ]]; then
    echo "    refused: ${RESTORE_OUT:0:160}"
    echo "    retrying with force=true (the dump is seconds old; BACKUP_NO_FORCE=1 to skip instead)"
    restore_dump 1 || fail "ctl restore --force failed: ${RESTORE_OUT:0:300}"
  elif grep -qi "active rollover" <<<"$RESTORE_OUT"; then
    echo "    restore refused (active rollover; BACKUP_NO_FORCE=1): ${RESTORE_OUT:0:160}"
    echo "    SKIPPED restore assertion"
    RESTORE_OUT=""
  else
    fail "restore failed: ${RESTORE_OUT:0:300}"
  fi
  if [[ -n "$RESTORE_OUT" ]]; then
    echo "    restore report: ${RESTORE_OUT:0:300}"
    S2b="$(serial_of signer)"
    [[ "$S2b" =~ ^[0-9]+$ ]] && ge "$S2b" "$S2" || fail "signer serial went backwards across restore (${S2} → ${S2b:-none})"
    ctl status >/dev/null 2>&1 || fail "control API not healthy after restore"
    echo "    serial monotonic across restore (${S2} → ${S2b}); control API healthy"
    converge "$S2b"
  fi
  compose exec -T signer rm -f "$DUMP_IN_CONTAINER" >/dev/null 2>&1 || true
fi

# --- 4. restart ------------------------------------------------------------------------------
if [[ "${BACKUP_SKIP_RESTART:-0}" != "1" ]]; then
  header "4. docker compose restart signer"
  before="$(serial_of signer)"
  echo "    signer ${ZONE} serial before restart: ${before}"
  compose restart signer >/dev/null 2>&1 || fail "docker compose restart signer failed"
  wait_serial signer 1 150 || fail "signer did not serve ${ZONE} within 150s of restart"
  after="$(serial_of signer)"
  ge "$after" "$before" || fail "signer serial went backwards across restart (${before} → ${after})"
  echo "    signer back: serial ${after} (monotonic)"
  for _ in $(seq 1 30); do ctl status >/dev/null 2>&1 && break; sleep 1; done
  ctl status >/dev/null 2>&1 || fail "control API not healthy after restart"
  converge "$after"

  echo "==> post-restart UPDATE bumps the serial and secondaries follow"
  marker_update delete
  wait_serial signer "$((after + 1))" 30 || fail "signer did not accept/bump UPDATE after restart"
  S3="$(serial_of signer)"
  echo "    signer ${ZONE} serial=${S3}"
  converge "$S3"
  ! has_marker signer || fail "marker ${MARK} still present after delete"
fi

# --- 5. cleanup ------------------------------------------------------------------------------
if [[ "$MARK_ADDED" == "1" ]]; then
  header "5. remove marker"
  marker_update delete
  wait_serial signer "$(( $(serial_of signer) ))" 5 || true
  converge "$(serial_of signer)"
fi

echo
echo "OK — backup/restore and signer restart left ${ZONE} serial monotonic and secondaries converged."
