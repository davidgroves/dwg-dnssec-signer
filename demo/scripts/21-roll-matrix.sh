#!/usr/bin/env bash
# Rollover method matrix + mid-roll abort, driven through the control API (`ctl`).
# Self-checking: exit 1 on the first failed assertion.
#
# Scenarios (manual-* lab zones; strategy=manual, ~10s gates, compressed timing flags):
#   1. manual-zsk-roll  zsk_double_signature → done (full), DNSKEY count restored
#   2. manual-zsk-roll  zsk_pre_publication  → abort at prepublish, successor removed
#   3. manual-ksk-roll  ksk_double_ksk       → abort at double_sign, successor removed
#   4. manual-ksk-roll  ksk_double_ksk       → done via parent-agent DS (full; skip with
#                                              ROLL_MATRIX_KSK_FULL=0)
#   5. manual-csk-roll  csk                  → abort at prepublish, successor removed
#
# Abort uses the control API `…/rollover/safe-abort` (rewinds undo frames, deletes the
# successor, then aborts). `ctl` has no safe-abort/rollback subcommand yet, so this
# goes through curl on the published control port; if that call fails the script falls
# back to `ctl rollover-abort` (marks the roll aborted but leaves the successor key
# published — check is then informational and later scenarios may need a re-bootstrap).
# Force plain abort with ROLL_MATRIX_ABORT=plain.
#
# Requires: compose up + bootstrap (keys, DS for manual-ksk-roll / manual-csk-roll),
# parent-agent-manual-ksk for scenario 4. See demo/README.md.
#
#   ./demo/scripts/21-roll-matrix.sh
#   ROLL_MATRIX_KSK_FULL=0 ./demo/scripts/21-roll-matrix.sh      # aborts + ZSK full only
#   ROLL_MATRIX_TIMEOUT=600 ./demo/scripts/21-roll-matrix.sh     # per full roll, seconds
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
CONTROL_URL="http://127.0.0.1:${SIGNER_CONTROL_PORT:-19101}"
KSK_FULL="${ROLL_MATRIX_KSK_FULL:-1}"
ABORT_MODE="${ROLL_MATRIX_ABORT:-safe}"
FULL_TIMEOUT="${ROLL_MATRIX_TIMEOUT:-420}"

ZSK_ZONE="manual-zsk-roll."
KSK_ZONE="manual-ksk-roll."
CSK_ZONE="manual-csk-roll."

TIMING=(
  --timing-ttl-dnskey 5
  --timing-ttl-ds 5
  --timing-propagation-delay 5
  --timing-publish-safety 5
  --timing-signature-validity 30
  --timing-retire-safety 5
  --timing-parent-registration-delay 0
)

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

phase_of() {
  # roll.phase from rollover-status JSON ("" when no roll).
  ctl rollover-status "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    r = d.get("roll") or {}
    print(r.get("phase") or "")
except Exception:
    print("")
' 2>/dev/null || true
}

method_of() {
  ctl rollover-status "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    r = d.get("roll") or {}
    print(r.get("method") or "")
except Exception:
    print("")
' 2>/dev/null || true
}

dnskey_count() {
  # DNSKEY RRs for the apex as served by the signer (AXFR).
  dig_at signer "$1" AXFR +noall +answer 2>/dev/null \
    | awk -v z="$1" 'tolower($1)==z && $4=="DNSKEY" {n++} END {print n+0}'
}

wait_dnskey_count() {
  # wait_dnskey_count <zone> <expected> [tries=30]; flushes periodic publish each try.
  local zone="$1" want="$2" tries="${3:-30}" got i
  for i in $(seq 1 "$tries"); do
    ctl publish "$zone" >/dev/null 2>&1 || true
    got="$(dnskey_count "$zone")"
    if [[ "$got" == "$want" ]]; then
      echo "    $zone DNSKEY count=$got"
      return 0
    fi
    sleep 2
  done
  echo "    $zone DNSKEY count=${got:-?} (wanted $want)" >&2
  return 1
}

wait_phase() {
  # wait_phase <zone> <phase> [tries=15]
  local zone="$1" want="$2" tries="${3:-15}" ph i
  for i in $(seq 1 "$tries"); do
    ph="$(phase_of "$zone")"
    if [[ "$ph" == "$want" ]]; then
      echo "    $zone phase=$ph"
      return 0
    fi
    sleep 2
  done
  echo "    $zone phase=${ph:-none} (wanted $want)" >&2
  return 1
}

safe_abort() {
  # POST …/rollover/safe-abort on the control API; 0 on HTTP 2xx.
  curl -fsS -m 30 -X POST -H "Authorization: Bearer ${TOKEN}" \
    "${CONTROL_URL}/v1/zones/$1/rollover/safe-abort" >/dev/null
}

abort_roll() {
  # abort_roll <zone> → sets ABORTED_SAFE=1 when safe-abort rewound keys.
  local zone="$1"
  ABORTED_SAFE=0
  if [[ "$ABORT_MODE" == "safe" ]]; then
    if safe_abort "$zone"; then
      ABORTED_SAFE=1
      echo "    safe-abort OK"
      return 0
    fi
    echo "    warning: safe-abort failed; falling back to ctl rollover-abort" >&2
  fi
  ctl rollover-abort --zone "$zone"
}

clear_prior() {
  # Make scenarios re-runnable: abort any non-terminal roll, then drop terminal state.
  local zone="$1" ph
  ph="$(phase_of "$zone")"
  if [[ -n "$ph" && "$ph" != "done" && "$ph" != "aborted" ]]; then
    echo "    aborting prior in-progress roll on $zone (phase=$ph)"
    abort_roll "$zone" || true
    sleep 1
  fi
  ctl rollover-reconcile --zone "$zone" >/dev/null 2>&1 || true
}

drive_to_done() {
  # drive_to_done <zone> — advance until phase=done (parent-agent acks DS waits).
  local zone="$1" ph deadline last=""
  deadline=$(($(date +%s) + FULL_TIMEOUT))
  while [[ "$(date +%s)" -lt "$deadline" ]]; do
    ph="$(phase_of "$zone")"
    if [[ "$ph" != "$last" ]]; then
      echo "    phase=$ph"
      last="$ph"
    fi
    case "$ph" in
      done) return 0 ;;
      aborted) fail "$zone roll aborted unexpectedly" ;;
      "") fail "$zone has no roll state while driving to done" ;;
      *) ctl rollover-advance "$zone" --resign-percent 100 >/dev/null 2>&1 || true ;;
    esac
    sleep 4
  done
  fail "$zone did not reach phase=done within ${FULL_TIMEOUT}s (last phase=${ph:-none})"
}

scenario_full() {
  # scenario_full <label> <zone> <method>
  local label="$1" zone="$2" method="$3" base
  header "$label: $method on $zone → done"
  clear_prior "$zone"
  base="$(dnskey_count "$zone")"
  [[ "$base" -ge 1 ]] || fail "$zone has no DNSKEY at signer (bootstrap + zone loaded?)"
  echo "    baseline DNSKEY count=$base"
  ctl rollover-start "$zone" --method "$method" "${TIMING[@]}" >/dev/null
  [[ "$(method_of "$zone")" == "$method" ]] \
    || fail "$zone roll method != $method (got '$(method_of "$zone")')"
  drive_to_done "$zone"
  wait_dnskey_count "$zone" "$base" 30 \
    || fail "$zone DNSKEY count did not return to baseline $base after full $method roll"
  wait_soa signer "$zone" 1 1
  echo "    OK — $method completed (phase=done)"
}

scenario_abort() {
  # scenario_abort <label> <zone> <method> <expected_start_phase>
  local label="$1" zone="$2" method="$3" start_phase="$4" base mid ph
  header "$label: $method on $zone → abort at $start_phase"
  clear_prior "$zone"
  base="$(dnskey_count "$zone")"
  [[ "$base" -ge 1 ]] || fail "$zone has no DNSKEY at signer (bootstrap + zone loaded?)"
  echo "    baseline DNSKEY count=$base"
  ctl rollover-start "$zone" --method "$method" "${TIMING[@]}" >/dev/null
  wait_phase "$zone" "$start_phase" 15 \
    || fail "$zone did not enter phase $start_phase after rollover-start $method"

  mid=$((base + 1))
  wait_dnskey_count "$zone" "$mid" 30 \
    || fail "$zone successor DNSKEY never published mid-roll (want $mid)"

  abort_roll "$zone" || fail "abort request failed for $zone"
  ph="$(phase_of "$zone")"
  case "$ph" in
    aborted | "") echo "    roll state after abort: ${ph:-cleared}" ;;
    *) fail "$zone phase after abort is '$ph' (expected aborted/cleared)" ;;
  esac

  if [[ "$ABORTED_SAFE" == "1" ]]; then
    wait_dnskey_count "$zone" "$base" 30 \
      || fail "$zone safe-abort did not restore DNSKEY count to $base"
  else
    echo "    note: plain abort leaves the successor key published; DNSKEY not asserted" >&2
  fi
  ctl rollover-reconcile --zone "$zone" >/dev/null 2>&1 || true
  echo "    OK — $method aborted"
}

header "Preflight"
ctl status >/dev/null 2>&1 || fail "ctl cannot reach the signer control API (compose up? token?)"
for z in "$ZSK_ZONE" "$KSK_ZONE" "$CSK_ZONE"; do
  wait_soa signer "$z" 1 1
done
if [[ "$ABORT_MODE" == "safe" ]]; then
  curl -fsS -m 5 -H "Authorization: Bearer ${TOKEN}" "${CONTROL_URL}/v1/zones" >/dev/null 2>&1 \
    || echo "    warning: ${CONTROL_URL} unreachable from host — aborts will fall back to plain ctl rollover-abort" >&2
fi

scenario_full  "1/5" "$ZSK_ZONE" zsk_double_signature
scenario_abort "2/5" "$ZSK_ZONE" zsk_pre_publication prepublish
scenario_abort "3/5" "$KSK_ZONE" ksk_double_ksk double_sign

if [[ "$KSK_FULL" == "1" ]]; then
  header "4/5 pre-check: parent DS at fake-root for $KSK_ZONE"
  ds_before="$(dig_at fake-root "$KSK_ZONE" DS +short 2>/dev/null | sort | tr '\n' ';' || true)"
  echo "    DS before: ${ds_before:-<none>}"
  scenario_full "4/5" "$KSK_ZONE" ksk_double_ksk
  ds_after="$(dig_at fake-root "$KSK_ZONE" DS +short 2>/dev/null | sort | tr '\n' ';' || true)"
  echo "    DS after:  ${ds_after:-<none>}"
  [[ -n "$ds_after" ]] || fail "no DS for $KSK_ZONE at fake-root after ksk_double_ksk"
else
  echo
  echo "    (scenario 4/5 skipped: ROLL_MATRIX_KSK_FULL=0)"
fi

scenario_abort "5/5" "$CSK_ZONE" csk prepublish

echo
echo "OK — roll matrix passed (zsk_double_signature, zsk_pre_publication abort, ksk_double_ksk abort$([[ "$KSK_FULL" == "1" ]] && echo ' + full'), csk abort)."
