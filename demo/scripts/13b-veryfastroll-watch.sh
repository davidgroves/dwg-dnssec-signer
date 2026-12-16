#!/usr/bin/env bash
# Watch ultra-fast continuous rolls on child.veryfastroll + parent DS in veryfastroll.
# Cadence: ZSK ~12s, KSK ~40s (former child.fastroll timers). See inline.toml.
#
#   ./demo/scripts/13b-veryfastroll-watch.sh
#
# Pause from the Web UI (Key roll → strategy → preset manual + reason) or:
#   docker compose exec signer dwg-dnssec-signer-inline ctl \
#     --token "$(tr -d '\n' </secrets/control.token)" \
#     rollover-strategy-set --zone child.veryfastroll. --preset manual --reason 'demo pause'
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
cd "$DEMO"

TOKEN="$(tr -d '\n' <secrets/control.token)"
CTL=(docker compose exec -T signer dwg-dnssec-signer-inline ctl
  --url http://127.0.0.1:9101 --token "$TOKEN")
CHILD=child.veryfastroll.
PARENT=veryfastroll.
TSIG="hmac-sha512:xfer.lab.:$(tr -d '\n' <secrets/xfer.b64)"

echo "Watching $CHILD (Ctrl-C to stop)"
echo "  UI: http://127.0.0.1:19180/  → zones → $CHILD"
echo

while true; do
  ts="$(date -u +%H:%M:%S)"
  status="$("${CTL[@]}" rollover-strategy --zone "$CHILD" 2>/dev/null || true)"
  roll="$("${CTL[@]}" rollover-status --zone "$CHILD" 2>/dev/null || true)"
  phase="$(echo "$roll" | python3 -c 'import sys,json; d=json.load(sys.stdin); r=d.get("roll") or {}; print(r.get("phase","idle"), r.get("method",""), r.get("resign_percent",""))' 2>/dev/null || echo "idle")"
  strat="$(echo "$status" | python3 -c 'import sys,json; d=json.load(sys.stdin); e=d.get("effective") or {}; print(e.get("preset","?"), "override="+str(d.get("overridden",False)))' 2>/dev/null || echo "?")"
  ds="$(docker compose run --rm --no-deps tools dig +short +time=1 +tries=1 -y "$TSIG" @10.66.0.11 "$CHILD" DS 2>/dev/null | tr '\n' ' ' || true)"
  printf '%s  strategy=%-28s  roll=%-40s  parent_DS=%s\n' "$ts" "$strat" "$phase" "${ds:---}"
  sleep 2
done
