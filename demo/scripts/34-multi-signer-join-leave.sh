#!/usr/bin/env bash
# Decentralized multi-signer join / leave (draft §5.3 / §5.4).
#
# Imports a lab-join SEP, starts the recipe, and waits for the signer to
# observe parent DS/NS and advance on its own. No manual ms-advance acks.
# Requires a healthy Model 2 baseline (./demo/scripts/30-multi-signer-csync.sh).
#
#   ./demo/scripts/34-multi-signer-join-leave.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="dual."
PROVIDER="lab-join"
NS_NAME="ns-lab.dual."
# Reachable in-bailiwick glue (distribution-dual1) so the parental agent
# can query the new NS and later shrink the delegation on leave.
NS_A="10.66.0.34"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

status_json() {
  ctl0 ms-status "$ZONE" 2>/dev/null || echo '{}'
}

phase() {
  status_json \
    | python3 -c 'import sys,json; r=json.load(sys.stdin).get("recipe") or {}; print(r.get("phase") or "")' \
    2>/dev/null || true
}

stalled() {
  status_json \
    | python3 -c 'import sys,json; r=json.load(sys.stdin).get("recipe") or {}; print("1" if r.get("stalled") else "")' \
    2>/dev/null || true
}

apex_ns() {
  compose exec -T distribution-dual0 dig +short +norecurse @127.0.0.1 dual NS 2>/dev/null \
    | tr -d '\r' | sort -u || true
}

wait_recipe_done() {
  local label="$1"
  local i
  for i in $(seq 1 180); do
    if [[ -n "$(stalled)" ]]; then
      echo "FAIL: $label recipe stalled: $(status_json)" >&2
      exit 1
    fi
    if [[ -z "$(phase)" ]]; then
      echo "    $label recipe complete after ${i} polls"
      return 0
    fi
    sleep 2
  done
  echo "FAIL: $label recipe still active (phase=$(phase)): $(status_json)" >&2
  exit 1
}

echo "==> Wait for dual-signer0 + distribution-dual0"
for svc in dual-signer0 distribution-dual0; do
  compose exec -T "$svc" true >/dev/null 2>&1 || {
    echo "service $svc not up — run: cd demo && docker compose up --build -d" >&2
    exit 1
  }
done

# Abort any leftover recipe from a prior run.
ctl0 ms-abort "$ZONE" >/dev/null 2>&1 || true

echo "==> Mint lab-join KSK/ZSK and import the SEP"
compose exec -T dual-signer0 sh -c 'rm -rf /tmp/lab-join && mkdir -p /tmp/lab-join'
ksk_base="$(compose exec -T dual-signer0 \
  dwg-dnssec-signer keygen --zone dual. --algorithm 13 --role ksk --out-dir /tmp/lab-join \
  | tr -d '\r')"
zsk_base="$(compose exec -T dual-signer0 \
  dwg-dnssec-signer keygen --zone dual. --algorithm 13 --role zsk --out-dir /tmp/lab-join \
  | tr -d '\r')"
ctl0 peer-dnskey-add "$ZONE" --key "${ksk_base}.key" --provider "$PROVIDER"
ctl0 peer-dnskey-add "$ZONE" --key "${zsk_base}.key" --provider "$PROVIDER"
ctl0 publish "$ZONE" || true

echo "==> Start join recipe (provider=$PROVIDER ns=$NS_NAME)"
ctl0 ms-join "$ZONE" --provider "$PROVIDER" --ns "$NS_NAME" --a "$NS_A"
echo "    initial phase=$(phase)"

echo "==> Wait for automatic join (parent DS, soak, NS merge, CSYNC, parent NS)"
wait_recipe_done join
ctl0 publish "$ZONE" || true
sleep 2
ns="$(apex_ns)"
echo "    apex NS: $(echo "$ns" | tr '\n' ' ')"
echo "$ns" | grep -qi 'ns-lab\.dual' || {
  echo "FAIL: ns-lab.dual missing from apex NS after join" >&2
  exit 1
}
csync="$(compose exec -T distribution-dual0 dig +short +norecurse @127.0.0.1 dual CSYNC 2>/dev/null || true)"
echo "    CSYNC: ${csync:-<none>}"

echo "==> Start leave recipe for $PROVIDER"
ctl0 ms-leave "$ZONE" --provider "$PROVIDER"
echo "    initial phase=$(phase)"

echo "==> Wait for automatic leave (NS drop, CSYNC, parent NS, key drop, parent DS)"
wait_recipe_done leave
ctl0 publish "$ZONE" || true
sleep 2
ns="$(apex_ns)"
echo "    apex NS: $(echo "$ns" | tr '\n' ' ')"
if echo "$ns" | grep -qi 'ns-lab\.dual'; then
  echo "FAIL: ns-lab.dual still present after leave" >&2
  exit 1
fi

echo
echo "PASS: multi-signer join/leave completed without manual acks on dual-signer0."
echo "  ctl: ms-status / ms-join / ms-leave / ms-abort  (ms-advance --ack is override)"
echo "  REST: GET/POST …/multi-signer…  (see docs/src/guides/multi-signer.md)"
