#!/usr/bin/env bash
# Phased multi-signer join / leave (operator-driven; no auto wait-timers).
#
# Walks: import ack → DS ack → merge NS → CSYNC → parent NS ack; reverse leave.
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
NS_A="192.0.2.199"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

phase() {
  ctl0 ms-status "$ZONE" 2>/dev/null \
    | python3 -c 'import sys,json; r=json.load(sys.stdin).get("recipe") or {}; print(r.get("phase") or "")' \
    2>/dev/null || true
}

apex_ns() {
  compose exec -T distribution-dual0 dig +short +norecurse @127.0.0.1 dual NS 2>/dev/null \
    | tr -d '\r' | sort -u || true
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

echo "==> Start join recipe (provider=$PROVIDER ns=$NS_NAME)"
ctl0 ms-join "$ZONE" --provider "$PROVIDER" --ns "$NS_NAME" --a "$NS_A"
[[ "$(phase)" == "started" ]] || {
  echo "FAIL: expected phase=started, got $(phase)" >&2
  exit 1
}

echo "==> Advance: ack keys (demo skips live peer-DNSKEY import gate)"
ctl0 ms-advance "$ZONE" --ack keys
[[ "$(phase)" == "keys_ready" ]] || {
  echo "FAIL: expected keys_ready, got $(phase)" >&2
  exit 1
}

echo "==> Advance: ack DS evidence"
ctl0 ms-advance "$ZONE" --ack ds
[[ "$(phase)" == "ds_acked" ]] || {
  echo "FAIL: expected ds_acked, got $(phase)" >&2
  exit 1
}

echo "==> Advance: merge NS into apex union"
ctl0 ms-advance "$ZONE"
[[ "$(phase)" == "ns_merged" ]] || {
  echo "FAIL: expected ns_merged, got $(phase)" >&2
  exit 1
}
ctl0 publish "$ZONE" || true
sleep 2
ns="$(apex_ns)"
echo "    apex NS: $(echo "$ns" | tr '\n' ' ')"
echo "$ns" | grep -qi 'ns-lab\.dual' || {
  echo "FAIL: ns-lab.dual missing from apex NS after merge" >&2
  exit 1
}

echo "==> Advance: publish CSYNC"
ctl0 ms-advance "$ZONE"
[[ "$(phase)" == "csync_published" ]] || {
  echo "FAIL: expected csync_published, got $(phase)" >&2
  exit 1
}
ctl0 publish "$ZONE" || true
sleep 2
csync="$(compose exec -T distribution-dual0 dig +short +norecurse @127.0.0.1 dual CSYNC 2>/dev/null || true)"
[[ -n "$csync" ]] || {
  echo "FAIL: no CSYNC after join CSYNC phase" >&2
  exit 1
}
echo "    CSYNC: $csync"
if ! echo "$csync" | grep -qw A || ! echo "$csync" | grep -qw AAAA; then
  echo "FAIL: join CSYNC missing A/AAAA bits for in-bailiwick NS: $csync" >&2
  exit 1
fi

echo "==> Advance: ack parent NS (operator evidence; no auto wait)"
ctl0 ms-advance "$ZONE" --ack parent_ns
# Recipe clears on Done.
[[ -z "$(phase)" ]] || {
  echo "FAIL: expected recipe cleared after join done, got $(phase)" >&2
  exit 1
}
echo "    join complete"

echo "==> Start leave recipe for $PROVIDER"
ctl0 ms-leave "$ZONE" --provider "$PROVIDER"
[[ "$(phase)" == "started" ]] || {
  echo "FAIL: leave expected started, got $(phase)" >&2
  exit 1
}

echo "==> Leave: drop provider NS from union"
ctl0 ms-advance "$ZONE"
[[ "$(phase)" == "ns_merged" ]] || {
  echo "FAIL: leave expected ns_merged, got $(phase)" >&2
  exit 1
}
ctl0 publish "$ZONE" || true
sleep 2
ns="$(apex_ns)"
echo "    apex NS: $(echo "$ns" | tr '\n' ' ')"
if echo "$ns" | grep -qi 'ns-lab\.dual'; then
  echo "FAIL: ns-lab.dual still present after leave NS drop" >&2
  exit 1
fi

echo "==> Leave: CSYNC + parent NS ack + finish"
ctl0 ms-advance "$ZONE"
ctl0 publish "$ZONE" || true
ctl0 ms-advance "$ZONE" --ack parent_ns
ctl0 ms-advance "$ZONE"
[[ -z "$(phase)" ]] || {
  echo "FAIL: expected recipe cleared after leave done, got $(phase)" >&2
  exit 1
}

echo
echo "PASS: multi-signer join/leave recipe (NS merge + CSYNC) on dual-signer0."
echo "  ctl: ms-status / ms-join / ms-advance --ack keys|ds|parent_ns / ms-leave / ms-abort"
echo "  REST: GET/POST …/multi-signer…  (see docs/src/guides/multi-signer.md)"
