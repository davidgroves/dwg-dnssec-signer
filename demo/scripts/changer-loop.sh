#!/bin/sh
# Continuous demo traffic: mutate signed zones (NSEC/NSEC3 churn) and exercise
# catalog add → mutate → remove. Runs inside the `changer` container (BIND
# Alpine image — POSIX sh / busybox).
set -eu

SECRET_FILE="${TSIG_SECRET_FILE:-/secrets/xfer.b64}"
TSIG_NAME="${TSIG_NAME:-xfer.example.com.}"
INTERVAL="${CHANGER_INTERVAL_SECS:-30}"
PRIMARY="${CHANGER_PRIMARY:-primary}"
SIGNER="${CHANGER_SIGNER:-signer}"
CAT_LABEL_1="${CHANGER_CAT_LABEL_1:-c1}"
CAT_LABEL_2="${CHANGER_CAT_LABEL_2:-c2}"

PREV_EXAMPLE_OWNER=""
PREV_EXAMPLE_DEEP=""
PREV_MEMBER_OWNER=""
PREV_NEWMEMBER_OWNER=""
PREV_CHURN_OWNER=""
PREV_CHURN_DEEP=""
PREV_CHURN_MEMBER=""

log() { printf '[changer %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

need_secret() {
  if [ ! -f "$SECRET_FILE" ]; then
    log "missing $SECRET_FILE — run demo/scripts/00-bootstrap.sh"
    exit 1
  fi
}

tsig_y() {
  printf 'hmac-sha512:%s:%s' "$TSIG_NAME" "$(tr -d '\n' <"$SECRET_FILE")"
}

dig_tsig() {
  dig +time=3 +tries=2 -y "$(tsig_y)" "$@"
}

# nsupdate_to SERVER — zone update body on stdin (without server/send).
nsupdate_to() {
  _nu_server="$1"
  _nu_body=$(cat)
  if ! nsupdate -v -y "$(tsig_y)" <<EOF
server ${_nu_server} 53
${_nu_body}
send
EOF
  then
    log "nsupdate payload was:"
    printf '%s\n' "$_nu_body" | sed 's/^/    | /'
    return 1
  fi
  return 0
}

soa_serial() {
  dig_tsig @"$1" "$2" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true
}

axfr_has() {
  dig_tsig @"$1" "$2" AXFR +noall +answer 2>/dev/null | grep -E "$3" >/dev/null
}

wait_axfr_has() {
  host="$1"
  zone="$2"
  pat="$3"
  secs="${4:-60}"
  i=0
  while [ "$i" -lt "$secs" ]; do
    if axfr_has "$host" "$zone" "$pat"; then
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  log "FAIL: timeout: $host $zone AXFR never matched /$pat/"
  return 1
}

wait_soa_present() {
  host="$1"
  zone="$2"
  secs="${3:-90}"
  i=0
  while [ "$i" -lt "$secs" ]; do
    s=$(soa_serial "$host" "$zone")
    case "$s" in
      ''|*[!0-9]*) ;;
      *)
        log "    $host $zone SOA serial=$s"
        return 0
        ;;
    esac
    i=$((i + 1))
    sleep 1
  done
  log "FAIL: timeout: $host never served SOA for $zone"
  return 1
}

wait_soa_absent() {
  host="$1"
  zone="$2"
  secs="${3:-90}"
  i=0
  while [ "$i" -lt "$secs" ]; do
    s=$(soa_serial "$host" "$zone")
    case "$s" in
      ''|*[!0-9]*)
        log "    $host $zone gone (no SOA)"
        return 0
        ;;
    esac
    i=$((i + 1))
    sleep 1
  done
  log "FAIL: timeout: $host still serves $zone (serial=$s)"
  return 1
}

# Apply RRset updates on primary. BIND auto-increments SOA; if the signer
# serial is still ahead (local UPDATEs), bump SOA in a follow-up UPDATE.
primary_mutate() {
  zone="$1"
  updates="$2"
  apex="${zone%.}."
  ns="ns.${apex}"
  admin="admin.${apex}"

  if ! nsupdate_to "$PRIMARY" <<EOF
zone ${apex}
${updates}
EOF
  then
    log "FAIL: nsupdate to $PRIMARY for $apex failed"
    return 1
  fi

  ps=$(soa_serial "$PRIMARY" "$apex")
  ss=$(soa_serial "$SIGNER" "$apex")
  [ -n "$ps" ] || ps=0
  [ -n "$ss" ] || ss=0
  case "$ps" in *[!0-9]*) ps=0 ;; esac
  case "$ss" in *[!0-9]*) ss=0 ;; esac

  if [ "$ss" -ge "$ps" ]; then
    target=$((ss + 1))
    if ! nsupdate_to "$PRIMARY" <<EOF
zone ${apex}
update delete ${apex} SOA
update add ${apex} 3600 SOA ${ns} ${admin} ${target} 7200 3600 1209600 3600
EOF
    then
      log "FAIL: SOA bump for $apex failed"
      return 1
    fi
    ps=$target
  fi
  log "    primary $apex → serial $ps"
}

catalog_ptr_owner() {
  printf '%s.zones.catalog.example.' "$1"
}

catalog_add() {
  _cat_label="$1"
  _cat_member="$2"
  _cat_ptr=$(catalog_ptr_owner "$_cat_label")
  primary_mutate catalog.example. "update add ${_cat_ptr} 3600 PTR ${_cat_member}"
  log "catalog ADD ${_cat_ptr} → ${_cat_member}"
}

catalog_del() {
  _cat_label="$1"
  _cat_ptr=$(catalog_ptr_owner "$_cat_label")
  primary_mutate catalog.example. "update delete ${_cat_ptr} PTR"
  log "catalog DEL ${_cat_ptr}"
}

octet() {
  # octet ID OFFSET → 1..250
  id="$1"
  off="$2"
  echo $((((id + off) % 200) + 1))
}

mutate_signed_zones() {
  id="$1"
  ex_owner="lab-${id}.example.com."
  ex_deep="leaf.${id}.ent.example.com."
  mem_owner="lab-${id}.member.example."
  new_owner="lab-${id}.newmember.example."

  log "mutate example.com / member.example / newmember.example (id=$id)"

  updates=""
  if [ -n "$PREV_EXAMPLE_OWNER" ]; then
    updates="update delete ${PREV_EXAMPLE_OWNER} A
update delete ${PREV_EXAMPLE_DEEP} A
"
  fi
  updates="${updates}update add ${ex_owner} 300 A 198.51.100.$(octet "$id" 0)
update add ${ex_deep} 300 A 198.51.100.$(octet "$id" 1)"
  primary_mutate example.com. "$updates"
  wait_axfr_has "$SIGNER" example.com. "^lab-${id}\\.example\\.com\\." 90 || return 1
  wait_axfr_has "$SIGNER" example.com. "^leaf\\.${id}\\.ent\\.example\\.com\\." 30 || return 1
  if ! axfr_has "$SIGNER" example.com. '[[:space:]]NSEC3[[:space:]]'; then
    log "FAIL: example.com AXFR missing NSEC3 after mutate"
    return 1
  fi
  if ! axfr_has "$SIGNER" example.com. '[[:space:]]RRSIG[[:space:]]+A[[:space:]]'; then
    log "FAIL: example.com AXFR missing RRSIG A after mutate"
    return 1
  fi
  log "    OK example.com signed lab-${id} (+ ENT leaf)"
  PREV_EXAMPLE_OWNER="$ex_owner"
  PREV_EXAMPLE_DEEP="$ex_deep"

  updates=""
  if [ -n "$PREV_MEMBER_OWNER" ]; then
    updates="update delete ${PREV_MEMBER_OWNER} A
"
  fi
  updates="${updates}update add ${mem_owner} 300 A 203.0.113.$(octet "$id" 2)"
  primary_mutate member.example. "$updates"
  wait_axfr_has "$SIGNER" member.example. "^lab-${id}\\.member\\.example\\." 90 || return 1
  if ! axfr_has "$SIGNER" member.example. '[[:space:]]NSEC3[[:space:]]'; then
    log "FAIL: member.example AXFR missing NSEC3 after mutate"
    return 1
  fi
  log "    OK member.example signed lab-${id}"
  PREV_MEMBER_OWNER="$mem_owner"

  nm_soa=$(soa_serial "$SIGNER" newmember.example.)
  case "$nm_soa" in
    ''|*[!0-9]*)
      log "    skip newmember.example (not on signer)"
      ;;
    *)
      updates=""
      if [ -n "$PREV_NEWMEMBER_OWNER" ]; then
        updates="update delete ${PREV_NEWMEMBER_OWNER} A
"
      fi
      updates="${updates}update add ${new_owner} 300 A 203.0.113.$(octet "$id" 50)"
      primary_mutate newmember.example. "$updates"
      wait_axfr_has "$SIGNER" newmember.example. "^lab-${id}\\.newmember\\.example\\." 90 || return 1
      log "    OK newmember.example signed lab-${id}"
      PREV_NEWMEMBER_OWNER="$new_owner"
      ;;
  esac
  return 0
}

catalog_lifecycle() {
  id="$1"
  which=$((id % 2))
  if [ "$which" -eq 1 ]; then
    label="$CAT_LABEL_1"
    member="churn1.example."
  else
    label="$CAT_LABEL_2"
    member="churn2.example."
  fi
  leaf="${member%.}"
  # Escape dots for grep -E
  leaf_re=$(printf '%s' "$leaf" | sed 's/\./\\./g')

  log "catalog lifecycle: add → mutate → delete ($member via $label)"

  if [ -n "$(soa_serial "$SIGNER" "$member")" ]; then
    log "    $member already on signer — removing catalog PTR first"
    catalog_del "$label" || true
    wait_soa_absent "$SIGNER" "$member" 90 || true
  fi

  catalog_add "$label" "$member"
  wait_soa_present "$SIGNER" "$member" 120 || return 1

  # Set RR owners after catalog_add (POSIX sh has no locals; catalog_* uses _cat_*).
  rr_owner="lab-${id}.${member}"
  rr_deep="x.${id}.slot.${member}"

  updates=""
  if [ -n "${PREV_CHURN_OWNER}" ] && [ "${PREV_CHURN_MEMBER}" = "$member" ]; then
    updates="update delete ${PREV_CHURN_OWNER} A
update delete ${PREV_CHURN_DEEP} A
"
  fi
  updates="${updates}update add ${rr_owner} 300 A 198.51.100.$(octet "$id" 10)
update add ${rr_deep} 300 A 198.51.100.$(octet "$id" 11)"
  primary_mutate "$leaf" "$updates" || return 1
  wait_axfr_has "$SIGNER" "$member" "^lab-${id}\\.${leaf_re}\\." 90 || return 1
  if ! axfr_has "$SIGNER" "$member" '[[:space:]]NSEC3[[:space:]]'; then
    log "FAIL: $member AXFR missing NSEC3 after mutate"
    return 1
  fi
  log "    OK $member signed lab-${id}"

  PREV_CHURN_OWNER="$rr_owner"
  PREV_CHURN_DEEP="$rr_deep"
  PREV_CHURN_MEMBER="$member"

  catalog_del "$label"
  wait_soa_absent "$SIGNER" "$member" 120 || return 1
  log "    OK catalog removed $member from signer"
  return 0
}

need_secret
log "starting (interval=${INTERVAL}s primary=$PRIMARY signer=$SIGNER)"
sleep 5

CYCLE=0
while true; do
  CYCLE=$((CYCLE + 1))
  log "======== cycle $CYCLE ========"
  if ! mutate_signed_zones "$CYCLE"; then
    log "zone mutate failed (will retry next cycle)"
  fi
  if ! catalog_lifecycle "$CYCLE"; then
    log "catalog lifecycle failed (will retry next cycle)"
  fi
  log "cycle $CYCLE done; sleeping ${INTERVAL}s"
  sleep "$INTERVAL"
done
