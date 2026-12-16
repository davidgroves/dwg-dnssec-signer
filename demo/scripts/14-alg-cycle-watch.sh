#!/usr/bin/env bash
# Watch continuous algorithm rolls on child.algcycle + parent DS in algcycle.
# Lab fiction: compose `algcycle-driver` cycles 15→13→14→8→16 via ctl.
#
#   ./demo/scripts/14-alg-cycle-watch.sh
#
# Pause the driver: docker compose stop algcycle-driver
# Or pause mid-roll advances from the UI (strategy → manual).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
cd "$DEMO"

TOKEN="$(tr -d '\n' <secrets/control.token)"
CTL=(docker compose exec -T signer dwg-dnssec-signer-inline ctl
  --url http://127.0.0.1:9101 --token "$TOKEN")
CHILD=child.algcycle.
PARENT=algcycle.
TSIG="hmac-sha512:xfer.lab.:$(tr -d '\n' <secrets/xfer.b64)"

echo "Watching $CHILD (Ctrl-C to stop)"
echo "  UI: http://127.0.0.1:19180/  → zones → $CHILD"
echo "  Driver: docker compose logs -f algcycle-driver"
echo

while true; do
  ts="$(date -u +%H:%M:%S)"
  roll="$("${CTL[@]}" rollover-status "$CHILD" 2>/dev/null || true)"
  phase="$(echo "$roll" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    r = d.get("roll") or {}
    print(r.get("phase") or "idle", r.get("method") or "", r.get("resign_percent") if r.get("resign_percent") is not None else "")
except Exception:
    print("idle")
' 2>/dev/null || echo "idle")"
  dnskey="$(docker compose exec -T tools dig +short +time=1 +tries=1 -y "$TSIG" @"distribution" "$CHILD" DNSKEY 2>/dev/null \
    | awk '$1==257 {print $3}' | sort -u | tr '\n' ',' | sed 's/,$//' || true)"
  # DS lives in parent zone algcycle. on fake-root (not on the child primary).
  ds="$(docker compose exec -T tools dig +short +time=1 +tries=1 -y "$TSIG" @"fake-root" "$CHILD" DS 2>/dev/null \
    | awk '{print $2}' | sort -u | tr '\n' ',' | sed 's/,$//' || true)"
  printf '%s  roll=%-42s  SEP_algs=%-12s  parent_DS_algs=%s\n' \
    "$ts" "$phase" "${dnskey:---}" "${ds:---}"
  sleep 3
done
