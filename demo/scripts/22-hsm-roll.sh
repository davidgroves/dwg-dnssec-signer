#!/usr/bin/env bash
# HSM-backed CSK rollover through the control API: SoftHSM PKCS#11 (`pkcs11.`) and/or
# Cosmian KMIP (`kmip.`) and/or swtpm TPM (`tpm.`, Linux only).
# Beyond provision-only 11-hsm-pkcs11.sh / 12-hsm-kmip.sh / 13-tpm.sh.
#
# Per zone (self-checking, exit 1 on a failed assertion):
#   1. baseline: DNSKEY count, SoftHSM key-object count (pkcs11 only)
#   2. ctl rollover-start <zone> --method csk (compressed timing; successor minted in the HSM)
#   3. mid-roll: signer AXFR publishes the successor next to the old key (DNSKEY count +1)
#   4. drive phases; this lab has no parent-agent for pkcs11./kmip., so the script plays the
#      parent and acks DS add/remove once each (`ctl rollover-ack`)
#   5. phase=done: one DNSKEY left, distribution (BIND secondary) catches up with the same
#      DNSKEY set, BIND `dnssec-verify -z` on distribution's AXFR, and `delv @distribution
#      +root=<zone>` against a static-key anchor built from the new apex DNSKEY says
#      "fully validated" (the daemon answers only SOA/AXFR/IXFR; the BIND slave answers DNSKEY)
#   6. pkcs11 only: SoftHSM key-object count back to baseline (`[hsm].destroy_on_remove`,
#      default true, destroyed the retired key)
#
# Soft-skip (exit 0, per zone) when the control API is unreachable, the zone is not loaded,
# the zone's keys are not HSM-provisioned (`Engine:` pointer missing), or kms is not running.
# Needs the lab `distribution` service (DNSKEY live evidence probes `distribution:53`; a lab
# still running the old `secondary` service name will block at prepublish — recreate with
# `docker compose up -d`).
#
# Requires: bootstrap (11/12 provisioned) + compose up. Roll takes ~2–3 min per zone.
#
#   ./demo/scripts/22-hsm-roll.sh
#   HSM_ROLL_ZONES="pkcs11." ./demo/scripts/22-hsm-roll.sh        # one backend only
#   HSM_ROLL_TIMEOUT=600 ./demo/scripts/22-hsm-roll.sh            # per-roll seconds (default 420)
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

need_secret
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
ZONES="${HSM_ROLL_ZONES:-pkcs11. kmip. tpm.}"
ROLL_TIMEOUT="${HSM_ROLL_TIMEOUT:-420}"

TIMING=(
  --timing-ttl-dnskey 3
  --timing-ttl-ds 3
  --timing-propagation-delay 3
  --timing-publish-safety 3
  --timing-signature-validity 30
  --timing-retire-safety 3
  --timing-parent-registration-delay 0
)

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

json_field() {
  # json_field <python-expr over d> — reads JSON on stdin, prints "" on error.
  python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except Exception:
    print("")
' "$1" 2>/dev/null || true
}

phase_of() {
  ctl rollover-status "$1" 2>/dev/null | json_field '(d.get("roll") or {}).get("phase") or ""'
}

dnskey_count() {
  dig_at signer "$1" AXFR +noall +answer 2>/dev/null \
    | awk -v z="$1" 'tolower($1)==z && $4=="DNSKEY" {n++} END {print n+0}'
}

dnskey_set() {
  # dnskey_set <host> <zone> → sorted apex DNSKEY RDATA, one per line
  dig_at "$1" "$2" AXFR +noall +answer 2>/dev/null \
    | awk -v z="$2" 'tolower($1)==z && $4=="DNSKEY" {$1=$2=$3=$4=""; print}' | sort
}

wait_dnskey_count() {
  # wait_dnskey_count <zone> <expected> [tries=30]
  local zone="$1" want="$2" tries="${3:-30}" got i
  for i in $(seq 1 "$tries"); do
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

# --- HSM object accounting (pkcs11 only) ------------------------------------------------
# SoftHSM file backend: one <uuid>.object per key object (private + public per pair), written
# root-owned by the signer, so count them inside the signer container (host pkcs11-tool
# cannot read them).
hsm_object_count() {
  compose exec -T signer sh -c \
    'n=0; for f in /hsm/tokens/*/*.object; do [ -e "$f" ] || continue; [ "$(basename "$f")" = token.object ] && continue; n=$((n+1)); done; echo $n' \
    2>/dev/null | tr -d '\r\n' || true
}

# --- skip checks ------------------------------------------------------------------------
engine_of() {
  # engine_of <zone> → pkcs11|kmip|"" from the zone's private-key pointers inside the signer.
  local dir="${1%.}"
  compose exec -T signer sh -c "grep -h '^Engine:' /keys/${dir}/K*.private 2>/dev/null | sort -u | head -1" \
    | awk '{print $2}' | tr -d '\r\n' || true
}

zone_loaded() {
  ctl zones 2>/dev/null | grep -q "\"apex\":\"${1}\"" || return 1
}

preflight_zone() {
  # preflight_zone <zone> → 0 to run, 1 to skip (message printed)
  local zone="$1" want="${1%.}" eng
  eng="$(engine_of "$zone")"
  if [[ "$eng" != "$want" ]]; then
    echo "SKIP $zone: keys not HSM-provisioned (Engine='${eng:-none}', want $want) — run 11-hsm-pkcs11.sh / 12-hsm-kmip.sh / 13-tpm.sh"
    return 1
  fi
  if [[ "$zone" == "kmip." ]] && ! compose ps --status running --services 2>/dev/null | grep -qx kms; then
    echo "SKIP $zone: compose service kms is not running"
    return 1
  fi
  if [[ "$zone" == "tpm." ]] && ! compose ps --status running --services 2>/dev/null | grep -qx swtpm; then
    echo "SKIP $zone: compose service swtpm is not running (Linux only)"
    return 1
  fi
  if ! zone_loaded "$zone"; then
    echo "SKIP $zone: zone not loaded by the signer (see inline.toml)"
    return 1
  fi
  return 0
}

# --- per-zone roll ----------------------------------------------------------------------
clear_prior() {
  local zone="$1" ph
  ph="$(phase_of "$zone")"
  if [[ -n "$ph" && "$ph" != "done" && "$ph" != "aborted" ]]; then
    echo "    aborting prior in-progress roll on $zone (phase=$ph)"
    curl -fsS -m 30 -X POST -H "Authorization: Bearer ${TOKEN}" \
      "http://127.0.0.1:${SIGNER_CONTROL_PORT:-19101}/v1/zones/${zone}/rollover/safe-abort" >/dev/null 2>&1 \
      || ctl rollover-abort --zone "$zone" >/dev/null 2>&1 || true
    sleep 2
  fi
  ctl rollover-reconcile --zone "$zone" >/dev/null 2>&1 || true
}

drive_to_done() {
  # drive_to_done <zone> <base_dnskey_count> — advance + ack once per DS phase until done.
  local zone="$1" base="$2" ph last="" deadline acked_add=0 acked_rm=0 mid_checked=0
  deadline=$(($(date +%s) + ROLL_TIMEOUT))
  while [[ "$(date +%s)" -lt "$deadline" ]]; do
    ph="$(phase_of "$zone")"
    if [[ "$ph" != "$last" ]]; then
      echo "    phase=$ph"
      last="$ph"
    fi
    case "$ph" in
      done) return 0 ;;
      aborted) fail "$zone roll aborted unexpectedly" ;;
      "") fail "$zone has no roll state while driving" ;;
      wait_parent_ds)
        if [[ "$mid_checked" == "0" ]]; then
          # Successor must be published beside the old key before the parent adds DS.
          wait_dnskey_count "$zone" "$((base + 1))" 20 \
            || fail "$zone successor DNSKEY not published mid-roll (want $((base + 1)))"
          mid_checked=1
        fi
        if [[ "$acked_add" == "0" ]]; then
          echo "    (acting as parent: DS add seen)"
          ctl --quiet rollover-ack --zone "$zone" --kind parent_ds_seen >/dev/null
          acked_add=1
        fi
        ctl rollover-advance "$zone" --resign-percent 100 >/dev/null 2>&1 || true
        ;;
      wait_parent_ds_remove)
        # Ack only once: re-acking restarts the propagation wait.
        if [[ "$acked_rm" == "0" ]]; then
          echo "    (acting as parent: DS remove seen)"
          ctl --quiet rollover-ack --zone "$zone" --kind parent_ds_remove_seen >/dev/null
          acked_rm=1
        fi
        ctl rollover-advance "$zone" --resign-percent 100 >/dev/null 2>&1 || true
        ;;
      *) ctl rollover-advance "$zone" --resign-percent 100 >/dev/null 2>&1 || true ;;
    esac
    sleep 3
  done
  fail "$zone did not reach phase=done within ${ROLL_TIMEOUT}s (last phase=${ph:-none})"
}

roll_zone() {
  local zone="$1" base objs_before objs_after sig_serial i trust ok delv_out
  header "$zone: CSK roll on ${zone%.} HSM keys"
  clear_prior "$zone"
  wait_soa signer "$zone" 1 1
  base="$(dnskey_count "$zone")"
  [[ "$base" -ge 1 ]] || fail "$zone has no DNSKEY at the signer"
  objs_before=""
  [[ "$zone" == "pkcs11." ]] && objs_before="$(hsm_object_count)"
  echo "    baseline DNSKEY count=$base${objs_before:+, HSM key objects=$objs_before}"

  ctl rollover-start "$zone" --method csk "${TIMING[@]}" >/dev/null \
    || fail "ctl rollover-start $zone failed"
  [[ "$(ctl rollover-status "$zone" | json_field '(d.get("roll") or {}).get("method") or ""')" == "csk" ]] \
    || fail "$zone roll method is not csk"
  if [[ -n "$objs_before" ]]; then
    local objs_mid
    objs_mid="$(hsm_object_count)"
    [[ "$objs_mid" -gt "$objs_before" ]] \
      || fail "no new HSM key objects after rollover-start (before=$objs_before now=$objs_mid)"
    echo "    successor minted in the HSM (HSM objects $objs_before → $objs_mid)"
  fi

  drive_to_done "$zone" "$base"

  header "$zone: post-roll validation"
  wait_dnskey_count "$zone" "$base" 30 || fail "$zone DNSKEY count did not return to $base"
  sig_serial="$(dig_at signer "$zone" SOA +short | awk '{print $3}' | head -1)"
  echo "    signer serial=$sig_serial; waiting for distribution to catch up"
  wait_soa distribution "$zone" "$sig_serial" 1 || fail "distribution did not reach $zone serial $sig_serial"
  ok=0
  for i in $(seq 1 20); do
    if [[ "$(dnskey_set signer "$zone")" == "$(dnskey_set distribution "$zone")" && -n "$(dnskey_set signer "$zone")" ]]; then
      ok=1
      break
    fi
    sleep 2
  done
  [[ "$ok" == "1" ]] || fail "distribution DNSKEY set differs from signer for $zone"
  echo "    distribution DNSKEY set == signer DNSKEY set"

  local axfr="live-hsm-${zone%.}.signed"
  dig_at distribution "$zone" AXFR +noall +answer >"$DEMO_ROOT/zones/$axfr"
  tools dnssec-verify -o "${zone%.}" -z -q "/zones/$axfr" \
    || fail "BIND dnssec-verify rejected distribution's AXFR of $zone"
  echo "    BIND dnssec-verify -z on distribution AXFR: ok"

  trust="$(awk -v z="$zone" 'tolower($1)==z && $4=="DNSKEY" && $5==257 {k=""; for(i=8;i<=NF;i++) k=k $i; printf "trust-anchors { %s static-key %s %s %s \"%s\"; };\n", z,$5,$6,$7,k}' "$DEMO_ROOT/zones/$axfr" | head -1)"
  [[ -n "$trust" ]] || fail "no SEP DNSKEY in $zone AXFR for a trust anchor"
  printf '%s\n' "$trust" | tools sh -c "cat >/tmp/ta-${zone%.}.conf"
  delv_out="$(tools delv @distribution -a "/tmp/ta-${zone%.}.conf" "+root=${zone}" "$zone" SOA 2>&1 || true)"
  grep -q 'fully validated' <<<"$delv_out" \
    || { printf '%s\n' "$delv_out" >&2; fail "delv did not fully validate $zone SOA after the roll"; }
  echo "    delv @distribution +root=$zone: fully validated"

  if [[ -n "$objs_before" ]]; then
    objs_after="$(hsm_object_count)"
    [[ "$objs_after" == "$objs_before" ]] \
      || fail "HSM key objects $objs_before → $objs_after: destroy_on_remove did not destroy the retired key"
    echo "    HSM key objects back to $objs_after (retired key destroyed)"
  else
    echo "    note: HSM object count not checked (kmip, or token files unreadable)"
  fi
  echo "    OK — $zone CSK roll validated"
}

header "Preflight"
ctl status >/dev/null 2>&1 || skip "signer control API unreachable (ctl status failed)"
if ! compose ps --status running --services 2>/dev/null | grep -qx distribution; then
  echo "    warning: compose service 'distribution' not running; DNSKEY evidence / post-roll checks will fail" >&2
fi

ran=()
skipped=()
for z in $ZONES; do
  [[ "$z" == *. ]] || z="${z}."
  if preflight_zone "$z"; then
    roll_zone "$z"
    ran+=("$z")
  else
    skipped+=("$z")
  fi
done

echo
if [[ ${#ran[@]} -eq 0 ]]; then
  skip "no HSM zone ran (skipped: ${skipped[*]:-none})"
fi
echo "OK — HSM roll passed for: ${ran[*]}${skipped[*]:+ (skipped: ${skipped[*]})}"
