#!/usr/bin/env bash
# Model 2 dual-signer resilience: stop peer0 + its distribution; assert survivor
# still serves signed www.dual; heal and re-converge.
#
# Design: demo/docs/RESILIENCE_BREAK_PLAN.md
# Not part of smoke.sh / release gates (lab fiction).
#
#   ./demo/scripts/32-dual-resilience.sh
#   ./demo/scripts/32-dual-resilience.sh --break-only
#   ./demo/scripts/32-dual-resilience.sh --heal-only
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

MODE=full
for arg in "$@"; do
  case "$arg" in
    --break-only) MODE=break ;;
    --heal-only) MODE=heal ;;
    -h|--help)
      echo "Usage: $0 [--break-only|--heal-only]"
      exit 0
      ;;
    *)
      echo "unknown arg: $arg" >&2
      exit 2
      ;;
  esac
done

need_secret
ZONE="dual."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
SNAP="${DEMO_ROOT}/tmp/dual-resilience-$$"
mkdir -p "$SNAP" "$DEMO_ROOT/tmp"

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}
ctl1() {
  compose exec -T dual-signer1 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

fail() {
  echo "FAIL: $*" >&2
  echo "    snapshots: $SNAP" >&2
  compose logs --tail 40 dual-driver dual-signer0 dual-signer1 \
    parent-agent-dual0 parent-agent-dual1 2>/dev/null || true
  exit 1
}

roll_phase() {
  # roll_phase <ctl-fn-name>
  local json
  json="$($1 rollover-status "$ZONE" 2>/dev/null || true)"
  python3 -c 'import sys,json
try:
  d=json.load(sys.stdin)
except Exception:
  print(""); raise SystemExit
r=d.get("roll")
if r is None:
  print("")
else:
  print(r.get("phase") or "")
' <<<"$json" 2>/dev/null || true
}

# Idle for starting new rolls (strict).
roll_idle() {
  case "$1" in
    ""|done|aborted) return 0 ;;
    *) return 1 ;;
  esac
}

# Safe to break: not mid key-timing mutation (activate_new / double_sign / …).
# Parent-wait phases are OK — Model 2 crypto path is already published.
roll_break_safe() {
  case "$1" in
    ""|done|aborted|wait_parent_ds|wait_parent_ds_remove|wait_trust_anchor) return 0 ;;
    *) return 1 ;;
  esac
}

host_dig() {
  # Short timeout dig against host-published ports.
  dig +time=2 +tries=1 "$@"
}

ds_tags() {
  compose exec -T tools dig +norecurse @fake-root dual DS 2>/dev/null \
    | awk 'BEGIN{IGNORECASE=1} $4=="DS"{print $5}' \
    | tr -d '\r' | sort -n | tr '\n' ' '
}

# ── heal-only skips to Phase F ──────────────────────────────────────────
if [[ "$MODE" != "heal" ]]; then

echo "==> Phase A — Preconditions"
for svc in dual-signer0 dual-signer1 distribution-dual0 distribution-dual1 fake-root tools; do
  compose exec -T "$svc" true >/dev/null 2>&1 || {
    echo "service $svc not up — run: cd demo && docker compose up --build -d" >&2
    echo "Prefer a prior PASS of ./demo/scripts/30-multi-signer-csync.sh" >&2
    exit 1
  }
done

# Slim baseline: DNSKEY≥3 / CDS≥2 on both distributions (or re-run script 30).
for host in distribution-dual0 distribution-dual1; do
  n_dnskey="$(compose exec -T "$host" dig +short +norecurse @127.0.0.1 dual DNSKEY 2>/dev/null | grep -c . || true)"
  n_cds="$(compose exec -T "$host" dig +short +norecurse @127.0.0.1 dual CDS 2>/dev/null | grep -c . || true)"
  if [[ "$n_dnskey" -lt 3 || "$n_cds" -lt 2 ]]; then
    echo "    baseline weak on $host (DNSKEY=$n_dnskey CDS=$n_cds) — running 30-multi-signer-csync.sh"
    "$SCRIPT_DIR/30-multi-signer-csync.sh" || fail "baseline script 30 failed"
    break
  fi
done

echo "==> Snapshot pre-break state → $SNAP"
ctl0 peer-dnskey-list "$ZONE" >"$SNAP/peers0.json" 2>/dev/null || true
ctl1 peer-dnskey-list "$ZONE" >"$SNAP/peers1.json" 2>/dev/null || true
ctl0 rollover-status "$ZONE" >"$SNAP/roll0.json" 2>/dev/null || true
ctl1 rollover-status "$ZONE" >"$SNAP/roll1.json" 2>/dev/null || true
host_dig @127.0.0.1 -p 15363 dual DNSKEY +short >"$SNAP/dnskey0.txt" 2>/dev/null || true
host_dig @127.0.0.1 -p 15364 dual DNSKEY +short >"$SNAP/dnskey1.txt" 2>/dev/null || true
host_dig @127.0.0.1 -p 15363 www.dual A +dnssec >"$SNAP/www0.txt" 2>/dev/null || true
host_dig @127.0.0.1 -p 15364 www.dual A +dnssec >"$SNAP/www1.txt" 2>/dev/null || true
ds_tags >"$SNAP/ds_tags.txt"
cp "$SNAP/ds_tags.txt" "$SNAP/ds_tags_pre.txt"
echo "    DS tags: $(cat "$SNAP/ds_tags_pre.txt")"

echo "==> Phase B — Quiesce dual-driver + wait for break-safe rolls"
compose stop dual-driver >/dev/null 2>&1 || true
deadline=$((SECONDS + 180))
while (( SECONDS < deadline )); do
  p0="$(roll_phase ctl0)"
  p1="$(roll_phase ctl1)"
  echo "    rolls: dual0=${p0:-idle} dual1=${p1:-idle}"
  if roll_break_safe "$p0" && roll_break_safe "$p1"; then
    break
  fi
  sleep 3
done
p0="$(roll_phase ctl0)"
p1="$(roll_phase ctl1)"
if ! roll_break_safe "$p0" || ! roll_break_safe "$p1"; then
  fail "rolls not break-safe after 180s (dual0=${p0:-?} dual1=${p1:-?}); wait for parent ack or abort mid-roll"
fi
if ! roll_idle "$p0" || ! roll_idle "$p1"; then
  echo "    note: parent-wait in progress (dual0=${p0:-idle} dual1=${p1:-idle}) — break is still safe"
fi

# Optional: freeze dual0 scheduled rolls so a restart does not race sync.
STRATEGY_SAVED=0
if ctl0 rollover-strategy --zone "$ZONE" >/dev/null 2>&1; then
  ctl0 rollover-strategy-set --zone "$ZONE" --preset manual \
    --reason "32-dual-resilience break window" >/dev/null 2>&1 && STRATEGY_SAVED=1 || true
fi
echo "$STRATEGY_SAVED" >"$SNAP/strategy_saved"

echo "==> Phase C — Break peer0 path"
compose stop dual-signer0 distribution-dual0
sleep 3
echo
echo "  BROKEN:   dual-signer0 + distribution-dual0 (ns0.dual / 10.66.0.33 / :15363)"
echo "  SURVIVOR: dual-signer1 + distribution-dual1 (ns1.dual / 10.66.0.34 / :15364)"
echo

echo "==> Phase D — Hard asserts"
# D1: dead port must not answer SOA
if host_dig @127.0.0.1 -p 15363 dual SOA +short >/dev/null 2>&1; then
  soa_dead="$(host_dig @127.0.0.1 -p 15363 dual SOA +short 2>/dev/null || true)"
  if [[ -n "${soa_dead:-}" ]]; then
    fail "D1: :15363 still answers SOA (expected down)"
  fi
fi
echo "    D1 dead :15363 OK"

# D2: survivor www.dual signed
www="$(host_dig @127.0.0.1 -p 15364 www.dual A +dnssec 2>/dev/null || true)"
echo "$www" >"$SNAP/www_survivor.txt"
echo "$www" | grep -q '192\.0\.2\.90' || fail "D2: no 192.0.2.90 on survivor www.dual"
echo "$www" | grep -qi RRSIG || fail "D2: no RRSIG on survivor www.dual"
echo "    D2 survivor www.dual + RRSIG OK"

# D3: survivor DNSKEY ≥ 3
dnskey="$(host_dig @127.0.0.1 -p 15364 dual DNSKEY +short 2>/dev/null || true)"
echo "$dnskey" >"$SNAP/dnskey_survivor.txt"
n_dnskey="$(echo "$dnskey" | grep -c . || true)"
[[ "$n_dnskey" -ge 3 ]] || fail "D3: survivor DNSKEY count=$n_dnskey (want ≥3)"
echo "    D3 survivor DNSKEY count=$n_dnskey OK"

# D4: parent DS still has both pre-break SEP tags
ds_now="$(ds_tags)"
echo "$ds_now" >"$SNAP/ds_tags_post.txt"
while read -r tag; do
  [[ -z "$tag" ]] && continue
  echo " $ds_now " | grep -q " $tag " || fail "D4: parent DS missing pre-break SEP tag $tag (owned-tag bug?)"
done < <(tr ' ' '\n' <"$SNAP/ds_tags_pre.txt")
echo "    D4 parent DS still has pre-break tags: $ds_now"

# D5: survivor still has peer imports
peers1="$(ctl1 peer-dnskey-list "$ZONE" 2>/dev/null || true)"
echo "$peers1" >"$SNAP/peers1_post.json"
n_peers="$(python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("peers") or []))' <<<"$peers1" 2>/dev/null || echo 0)"
[[ "$n_peers" -ge 1 ]] || fail "D5: survivor peer-dnskey-list empty"
echo "    D5 survivor peers=$n_peers OK"

# Soft: validator note
if compose exec -T validator true >/dev/null 2>&1; then
  if compose exec -T validator dig +time=2 +tries=1 www.dual A +dnssec >/dev/null 2>&1; then
    echo "    soft: validator answered www.dual (OK)"
  else
    echo "    soft: validator path flaky during outage (expected; not a hard fail)"
  fi
fi

echo "==> Phase E — Explain (Model 2)"
cat <<EOF

Why the survivor still validates
--------------------------------
1. Parent DS ($(cat "$SNAP/ds_tags_post.txt")) still lists both SEPs — stopping
   peer0 does not remove its DS (owned-tag CDS poll only removes when that
   signer's CDS says so, and that signer is down).
2. Survivor DNSKEY still has ≥3 keys: local KSK, local ZSK, and the imported
   peer ZSK. RRSIGs on www.dual are made by the survivor's ZSK.
3. Resilience is "the other path still validates," not "the dead peer keeps
   answering." UI: /dual1/ live, /dual0/ down.

EOF

if [[ "$MODE" == "break" ]]; then
  echo "PASS: dual resilience break-only (heal manually or re-run with --heal-only)"
  echo "    snapshots: $SNAP"
  exit 0
fi

fi # MODE != heal

# ── Phase F — Heal ──────────────────────────────────────────────────────
echo "==> Phase F — Heal"
compose start distribution-dual0 dual-signer0 || compose up -d distribution-dual0 dual-signer0
# Wait for services to answer again.
deadline=$((SECONDS + 90))
ok=0
while (( SECONDS < deadline )); do
  if host_dig @127.0.0.1 -p 15363 dual SOA +short >/dev/null 2>&1 \
    && host_dig @127.0.0.1 -p 15364 dual SOA +short >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 2
done
[[ "$ok" -eq 1 ]] || fail "heal: distributions did not answer SOA in time"

www0="$(host_dig @127.0.0.1 -p 15363 www.dual A +short 2>/dev/null || true)"
www1="$(host_dig @127.0.0.1 -p 15364 www.dual A +short 2>/dev/null || true)"
echo "$www0" | grep -q '192\.0\.2\.90' || fail "heal: :15363 www.dual missing"
echo "$www1" | grep -q '192\.0\.2\.90' || fail "heal: :15364 www.dual missing"
echo "    both distributions answer www.dual"

compose start dual-driver || compose up -d dual-driver

# Restore strategy if we set manual during break.
if [[ -f "$SNAP/strategy_saved" ]] && [[ "$(cat "$SNAP/strategy_saved")" == "1" ]]; then
  ctl0 rollover-strategy-clear --zone "$ZONE" >/dev/null 2>&1 \
    || ctl0 rollover-strategy-set --zone "$ZONE" --preset lab_fast \
         --reason "32-dual-resilience heal restore" >/dev/null 2>&1 \
    || true
fi

echo "==> Wait for peer lists to look consistent (~90s)"
deadline=$((SECONDS + 90))
while (( SECONDS < deadline )); do
  n0="$(ctl0 peer-dnskey-list "$ZONE" 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("peers") or []))' 2>/dev/null || echo 0)"
  n1="$(ctl1 peer-dnskey-list "$ZONE" 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("peers") or []))' 2>/dev/null || echo 0)"
  echo "    peers dual0=$n0 dual1=$n1"
  if [[ "$n0" -ge 1 && "$n1" -ge 1 ]]; then
    break
  fi
  sleep 5
done

echo "==> Phase G — Report"
echo "PASS: dual resilience break/heal"
echo "    snapshots: $SNAP"
echo "    UI: http://127.0.0.1:19180/dual0/  http://127.0.0.1:19180/dual1/"
echo "    dual-driver restarted; continuous rolls resume on dual0 when idle"
