#!/bin/sh
# Always-on Model 2 dual. lab driver (compose service `dual-driver`).
#
# - Owner-mediated peer ZSK/SEP sync both ways (no signer↔signer links)
# - dual-signer0 already runs lab_fast ZSK/KSK continuously
# - When both peers are idle, start a coordinated algorithm roll to the same
#   next algorithm on BOTH peers (required so each can import the other's keys)
#
# Pause: docker compose stop dual-driver
set -eu

ZONE="${DUAL_ZONE:-dual.}"
ALGS_CSV="${DUAL_ALGS:-15,13,14}"
BITS="${DUAL_BITS:-2048}"
INTERVAL="${DUAL_INTERVAL_SECS:-8}"
TOKEN_FILE="${DUAL_TOKEN_FILE:-/secrets/control.token}"
URL0="${DUAL_CONTROL_URL_0:-http://dual-signer0:9101}"
URL1="${DUAL_CONTROL_URL_1:-http://dual-signer1:9101}"
DIST0="${DUAL_DNSKEY_SERVER_0:-distribution-dual0}"
DIST1="${DUAL_DNSKEY_SERVER_1:-distribution-dual1}"
SECRET_FILE="${DUAL_TSIG_SECRET_FILE:-/secrets/xfer.b64}"
TSIG_NAME="${DUAL_TSIG_NAME:-xfer.lab.}"
STATE_FILE="${DUAL_STATE_FILE:-/tmp/dual-alg.index}"
PROVIDER0=dual-signer0
PROVIDER1=dual-signer1

log() { printf '[dual-driver %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

need_files() {
  [ -f "$TOKEN_FILE" ] || { log "missing $TOKEN_FILE"; exit 1; }
  [ -f "$SECRET_FILE" ] || { log "missing $SECRET_FILE"; exit 1; }
}

token() { tr -d '\n' <"$TOKEN_FILE"; }

ctl0() {
  dwg-dnssec-signer-inline ctl --url "$URL0" --token "$(token)" "$@"
}
ctl1() {
  dwg-dnssec-signer-inline ctl --url "$URL1" --token "$(token)" "$@"
}

json_phase() {
  _flat="$(printf '%s' "$1" | tr '\n' ' ')"
  case "$_flat" in
    *'"roll":null'*|*'"roll": null'*) printf ''; return 0 ;;
  esac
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

roll_idle() {
  case "$1" in
    ""|done|aborted) return 0 ;;
    *) return 1 ;;
  esac
}

tsig_y() {
  printf 'hmac-sha512:%s:%s' "$TSIG_NAME" "$(tr -d '\n' <"$SECRET_FILE")"
}

# Sync published local keys from src peer into dst peer-dnskeys (dig for presentation).
sync_one_way() {
  _src_ctl="$1"
  _dst_ctl="$2"
  _dist="$3"
  _provider="$4"
  _zf="/tmp/dual-zone-$$.json"
  _pf="/tmp/dual-peers-$$.json"
  _df="/tmp/dual-dnskey-$$.txt"
  _cds="/tmp/dual-cds-$$.txt"
  _cf="/tmp/dual-sync-$$.cmds"
  $_src_ctl zone "$ZONE" >"$_zf" 2>/dev/null || true
  $_dst_ctl peer-dnskey-list "$ZONE" >"$_pf" 2>/dev/null || true
  dig +short +time=2 +tries=2 -y "$(tsig_y)" @"$_dist" "$ZONE" DNSKEY >"$_df" 2>/dev/null || true
  dig +short +time=2 +tries=2 -y "$(tsig_y)" @"$_dist" "$ZONE" CDS >"$_cds" 2>/dev/null || true
  if [ ! -s "$_zf" ] || [ ! -s "$_pf" ]; then
    rm -f "$_zf" "$_pf" "$_df" "$_cds"
    return 0
  fi

  python3 - "$_zf" "$_pf" "$_provider" "$_df" "$_cds" >"$_cf" <<'PY' 2>/dev/null || true
import base64, json, sys
zone = json.load(open(sys.argv[1], encoding="utf-8"))
peers = json.load(open(sys.argv[2], encoding="utf-8"))
provider = sys.argv[3]
dnskey_txt = open(sys.argv[4], encoding="utf-8").read()
cds_txt = open(sys.argv[5], encoding="utf-8").read()
want = set()
for k in zone.get("keys") or []:
    if k.get("origin") == "peer":
        continue
    # Retired keys stay in the DNSKEY RRset until remove_old. Dropping them
    # from the peer union early leaves the other signer unable to verify
    # signatures still produced by that ZSK.
    if k.get("state") not in ("published", "active", "future", "retired"):
        continue
    want.add(int(k["key_tag"]))
cds_tags = set()
cds_seen = False
for line in cds_txt.splitlines():
    parts = line.split()
    if parts:
        try:
            cds_tags.add(int(parts[0]))
            cds_seen = True
        except ValueError:
            pass

def keytag(flags, proto, alg, b64):
    rdata = flags.to_bytes(2, "big") + bytes([proto, alg]) + base64.b64decode(b64)
    ac = 0
    for i, b in enumerate(rdata):
        ac += (b << 8) if i % 2 == 0 else b
    ac += ac >> 16
    return ac & 0xFFFF

pres = {}
for line in dnskey_txt.splitlines():
    parts = line.split()
    if len(parts) < 4:
        continue
    try:
        flags, proto, alg = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        continue
    b64 = "".join(parts[3:])
    try:
        tag = keytag(flags, proto, alg, b64)
    except Exception:
        continue
    if tag in want:
        pres[tag] = f"{flags} {proto} {alg} {b64}"

have = {int(p["key_tag"]): p for p in (peers.get("peers") or [])}
for tag, presentation in sorted(pres.items()):
    flags = int(presentation.split()[0])
    publish = "true" if (flags & 1) == 0 or (not cds_seen) or tag in cds_tags else "false"
    if tag not in have:
        print(f"ADD\t{tag}\t{publish}\t{presentation}")
        continue
    p = have[tag]
    if p.get("provider") != provider or p.get("origin") == "toml":
        continue
    have_cds = p.get("publish_cds")
    if have_cds is None:
        have_cds = True
    want_cds = publish == "true"
    if bool(have_cds) != want_cds:
        print(f"ADD\t{tag}\t{publish}\t{presentation}")
for tag, p in sorted(have.items()):
    if p.get("provider") != provider:
        continue
    if p.get("origin") == "toml":
        continue
    if tag not in want:
        print(f"DEL\t{tag}")
PY

  _changed=0
  if [ -s "$_cf" ]; then
    while IFS="$(printf '\t')" read -r op tag publish rest; do
      [ -z "${op:-}" ] && continue
      if [ "$op" = "ADD" ]; then
        log "sync +peer tag=$tag cds=$publish ($_provider)"
        if $_dst_ctl peer-dnskey-add "$ZONE" --presentation "$rest" --provider "$_provider" --publish-cds "$publish" >/dev/null 2>&1; then
          _changed=1
        fi
      elif [ "$op" = "DEL" ]; then
        log "sync -peer tag=$tag"
        if $_dst_ctl peer-dnskey-remove "$ZONE" --key-tag "$tag" >/dev/null 2>&1; then
          _changed=1
        fi
      fi
    done <"$_cf"
  fi
  if [ "$_changed" -eq 1 ]; then
    $_dst_ctl publish "$ZONE" >/dev/null 2>&1 || true
  fi
  rm -f "$_zf" "$_pf" "$_df" "$_cds" "$_cf"
}

sync_peers() {
  sync_one_way ctl0 ctl1 "$DIST0" "$PROVIDER0"
  sync_one_way ctl1 ctl0 "$DIST1" "$PROVIDER1"
}

algs_count() {
  _n=0
  _oldifs=$IFS
  IFS=,
  # shellcheck disable=SC2086
  set -- $ALGS_CSV
  IFS=$_oldifs
  for _ in "$@"; do _n=$((_n + 1)); done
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
      printf '%s' "$_a" | tr -d '[:space:]'
      return 0
    fi
    _i=$((_i + 1))
  done
  return 1
}

load_index() {
  if [ -f "$STATE_FILE" ]; then tr -d '[:space:]' <"$STATE_FILE"; else printf '0'; fi
}
save_index() { printf '%s\n' "$1" >"$STATE_FILE"; }

active_sep_algs() {
  dig +short +time=2 +tries=2 -y "$(tsig_y)" @"$DIST0" "$ZONE" DNSKEY 2>/dev/null \
    | awk '$1 == 257 { print $3 }' | sort -u | tr '\n' ' '
}

alg_is_active() {
  _want="$1"
  _act="$2"
  for _a in $_act; do
    [ "$_a" = "$_want" ] && return 0
  done
  return 1
}

wait_ready() {
  _i=0
  while [ "$_i" -lt 90 ]; do
    if ctl0 status >/dev/null 2>&1 && ctl1 status >/dev/null 2>&1; then
      return 0
    fi
    _i=$((_i + 1))
    sleep 2
  done
  log "FAIL: dual control listeners not ready"
  exit 1
}

need_files
log "zone=$ZONE algs=$ALGS_CSV interval=${INTERVAL}s"
wait_ready
log "both dual signers ready"

# Seed from mounted peer public keys if needed.
if ! ctl0 peer-dnskey-list "$ZONE" 2>/dev/null | grep -q '"key_tag"'; then
  log "seed dual-signer0 peers from /keys/peers"
  ctl0 peer-dnskey-add "$ZONE" --key /keys/peers/peer-zsk.key --provider "$PROVIDER1" >/dev/null 2>&1 || true
  ctl0 peer-dnskey-add "$ZONE" --key /keys/peers/peer-ksk.key --provider "$PROVIDER1" >/dev/null 2>&1 || true
  ctl0 publish "$ZONE" >/dev/null 2>&1 || true
fi
if ! ctl1 peer-dnskey-list "$ZONE" 2>/dev/null | grep -q '"key_tag"'; then
  log "seed dual-signer1 peers from /keys/peers"
  ctl1 peer-dnskey-add "$ZONE" --key /keys/peers/peer-zsk.key --provider "$PROVIDER0" >/dev/null 2>&1 || true
  ctl1 peer-dnskey-add "$ZONE" --key /keys/peers/peer-ksk.key --provider "$PROVIDER0" >/dev/null 2>&1 || true
  ctl1 publish "$ZONE" >/dev/null 2>&1 || true
fi

N="$(algs_count)"
IDX="$(load_index)"
case "$IDX" in ''|*[!0-9]*) IDX=0 ;; esac
[ "$IDX" -ge "$N" ] && IDX=0

while true; do
  sync_peers

  j0="$(ctl0 rollover-status "$ZONE" 2>/dev/null || true)"
  j1="$(ctl1 rollover-status "$ZONE" 2>/dev/null || true)"
  p0="$(json_phase "$j0")"
  p1="$(json_phase "$j1")"

  # Nudge auto-advance on whichever peer is mid-roll.
  if ! roll_idle "$p0"; then
    ctl0 rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
  fi
  if ! roll_idle "$p1"; then
    ctl1 rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
  fi

  if ! roll_idle "$p0" || ! roll_idle "$p1"; then
    log "rolls in progress dual0=${p0:-idle} dual1=${p1:-idle}"
    sleep "$INTERVAL"
    continue
  fi

  # Both idle: pick next algorithm and start on BOTH (Model 2 common-alg rule).
  active="$(active_sep_algs)"
  tried=0
  next=""
  while [ "$tried" -lt "$N" ]; do
    cand="$(alg_at "$IDX")"
    IDX=$(( (IDX + 1) % N ))
    tried=$((tried + 1))
    [ -z "$cand" ] && continue
    if alg_is_active "$cand" "$active"; then
      log "skip alg $cand (already active among: ${active:--})"
      continue
    fi
    next="$cand"
    break
  done
  save_index "$IDX"

  if [ -z "$next" ]; then
    log "no alg candidate (active=${active:--}); ZSK/KSK lab_fast continues on dual0"
    sleep "$INTERVAL"
    continue
  fi

  log "coordinated algorithm roll → $next on both peers"
  start0="rollover-start $ZONE --method algorithm --algorithm $next"
  start1="rollover-start $ZONE --method algorithm --algorithm $next"
  if [ "$next" = "8" ]; then
    start0="$start0 --bits $BITS"
    start1="$start1 --bits $BITS"
  fi
  # shellcheck disable=SC2086
  ctl0 $start0 >/dev/null 2>&1 || log "dual0 rollover-start $next failed"
  # shellcheck disable=SC2086
  ctl1 $start1 >/dev/null 2>&1 || log "dual1 rollover-start $next failed"
  sleep 2
  sync_peers
  ctl0 rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
  ctl1 rollover-advance "$ZONE" --resign-percent 100 >/dev/null 2>&1 || true
  sleep "$INTERVAL"
done
