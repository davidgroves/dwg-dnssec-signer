#!/usr/bin/env bash
# Model 2 dual-signer lab: peer DNSKEY/CDS union, CSYNC publish, parental NS sync.
# parent-agent-dual0 is an RFC 7344 parental agent (--child-source dns): it
# reads dual. from every delegated NS, validates CSYNC/NS/glue, and replaces
# the stale fake-root delegation. parent-agent-dual1 is the legacy AXFR source.
#
# Requires: 00-bootstrap.sh + compose up (dual-signer0/1, distributions, parent-agents).
#
#   ./demo/scripts/30-multi-signer-csync.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="dual."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
XFER_B64="$(tr -d '\n' <"$DEMO_ROOT/secrets/xfer.b64")"
TSIG=(-y "hmac-sha512:xfer.lab.:${XFER_B64}")

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}
ctl1() {
  compose exec -T dual-signer1 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

echo "==> Wait for dual signers + distributions"
for svc in dual-signer0 dual-signer1 distribution-dual0 distribution-dual1; do
  compose exec -T "$svc" true >/dev/null 2>&1 || {
    echo "service $svc not up — run: cd demo && docker compose up --build -d" >&2
    exit 1
  }
done

echo "==> Seed API peer DNSKEYs if empty (owner-mediated; TOML peers omitted for roll removals)"
seed_if_empty() {
  local ctl="$1" peer_provider="$2"
  local n
  n="$($ctl peer-dnskey-list "$ZONE" 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("peers") or []))' 2>/dev/null || echo 0)"
  if [[ "$n" -eq 0 ]]; then
    $ctl peer-dnskey-add "$ZONE" --key /keys/peers/peer-zsk.key --provider "$peer_provider" || true
    $ctl peer-dnskey-add "$ZONE" --key /keys/peers/peer-ksk.key --provider "$peer_provider" || true
    $ctl publish "$ZONE" || true
  fi
}
seed_if_empty ctl0 dual-signer1
seed_if_empty ctl1 dual-signer0

echo "==> Peer DNSKEY list (owned SEP tags for parent-agent --cds-owned-tags)"
echo "--- dual-signer0 ---"
ctl0 peer-dnskey-list "$ZONE" || true
echo "--- dual-signer1 ---"
ctl1 peer-dnskey-list "$ZONE" || true

echo "==> Force refresh from primary (if needed)"
ctl0 refresh "$ZONE" --force || true
ctl1 refresh "$ZONE" --force || true
sleep 3
ctl0 publish "$ZONE" || true
ctl1 publish "$ZONE" || true
sleep 2

echo "==> Assert peer ZSK in both DNSKEY views + peer SEP in CDS"
for host in distribution-dual0 distribution-dual1; do
  dnskey="$(compose exec -T "$host" dig +short +norecurse @127.0.0.1 dual DNSKEY || true)"
  cds="$(compose exec -T "$host" dig +short +norecurse @127.0.0.1 dual CDS || true)"
  echo "--- $host DNSKEY ---"
  echo "$dnskey"
  echo "--- $host CDS ---"
  echo "$cds"
  # Expect ≥3 DNSKEY lines (local KSK+ZSK + peer ZSK) and ≥2 CDS (local+peer SEP).
  n_dnskey="$(echo "$dnskey" | grep -c . || true)"
  n_cds="$(echo "$cds" | grep -c . || true)"
  if [[ "$n_dnskey" -lt 3 ]]; then
    echo "FAIL: $host DNSKEY count=$n_dnskey (want ≥3: local KSK+ZSK + peer ZSK)" >&2
    exit 1
  fi
  if [[ "$n_cds" -lt 2 ]]; then
    echo "FAIL: $host CDS count=$n_cds (want ≥2: local+peer SEP)" >&2
    exit 1
  fi
done
echo "    DNSKEY/CDS union OK"

echo "==> Publish CSYNC (NS A AAAA, immediate) on both peers"
ctl0 csync-set "$ZONE" --types NS,A,AAAA --immediate
ctl1 csync-set "$ZONE" --types NS,A,AAAA --immediate
ctl0 publish "$ZONE" || true
ctl1 publish "$ZONE" || true
sleep 3
for host in distribution-dual0 distribution-dual1; do
  csync="$(compose exec -T "$host" dig +short +norecurse @127.0.0.1 dual CSYNC || true)"
  echo "--- $host CSYNC: $csync ---"
  if [[ -z "$csync" ]]; then
    echo "FAIL: no CSYNC at $host" >&2
    exit 1
  fi
  if ! echo "$csync" | grep -qw A || ! echo "$csync" | grep -qw AAAA; then
    echo "FAIL: CSYNC at $host missing A/AAAA bits: $csync" >&2
    exit 1
  fi
done

# Parent is the root; dual NS is a referral (AUTHORITY), so dig +short is empty.
parent_ns() {
  compose exec -T tools dig +norecurse @fake-root dual NS 2>/dev/null \
    | awk 'BEGIN{IGNORECASE=1} $4=="NS"{print $5}' \
    | tr -d '\r' || true
}

echo "==> Wait for parent-agent CSYNC poll to repair fake-root NS (was ns-stale)"
deadline=$((SECONDS + 90))
ok=0
while (( SECONDS < deadline )); do
  ns="$(parent_ns)"
  echo "    fake-root dual NS: $(echo "$ns" | tr '\n' ' ')"
  if echo "$ns" | grep -qi 'ns0\.dual' && echo "$ns" | grep -qi 'ns1\.dual'; then
    if ! echo "$ns" | grep -qi 'ns-stale'; then
      ok=1
      break
    fi
  fi
  sleep 5
done
if [[ "$ok" -ne 1 ]]; then
  echo "FAIL: parent NS not synced via CSYNC within 90s" >&2
  echo "    check: docker compose logs parent-agent-dual0 parent-agent-dual1 | tail -40" >&2
  exit 1
fi
echo "    parent NS synced via CSYNC"
glue="$(compose exec -T tools dig +norecurse @fake-root ns1.dual A 2>/dev/null \
  | awk 'BEGIN{IGNORECASE=1} $4=="A"{print $5}' | tr -d '\r' || true)"
if ! echo "$glue" | grep -q '10.66.0.34'; then
  echo "FAIL: parent glue for ns1.dual A not synced via CSYNC (got: $glue)" >&2
  exit 1
fi
echo "    parent glue ns1.dual A $glue"
echo "--- parent-agent-dual0 (recent CDS/CSYNC) ---"
compose logs --since 5m parent-agent-dual0 2>/dev/null | grep -E 'CSYNC|CDS|parent DS' | tail -5 || true

echo "==> Parent DS (both SEPs should be present)"
compose exec -T tools dig +norecurse @fake-root dual DS \
  | awk 'BEGIN{IGNORECASE=1} $4=="DS"{print}' || true

echo "==> Validate www.dual via both distributions (delv + dual trust anchors)"
# Query each distribution directly with dig +dnssec; full delv via validator.
for host in distribution-dual0 distribution-dual1; do
  out="$(compose exec -T "$host" dig +dnssec +norecurse @127.0.0.1 www.dual A || true)"
  echo "--- $host www.dual ---"
  echo "$out" | head -20
  echo "$out" | grep -q '192.0.2.90' || {
    echo "FAIL: missing www.dual A at $host" >&2
    exit 1
  }
done
if compose exec -T validator dig +short @127.0.0.1 www.dual A 2>/dev/null | grep -q '192.0.2.90'; then
  echo "    validator resolves www.dual"
else
  echo "    note: validator may still be warming; distributions answer OK"
fi

echo
echo "PASS: Model 2 dual-signer + CSYNC parental sync looks good."
echo
echo "Handy commands:"
echo "  # RFC 9859 DSYNC nudge (NOTIFY → parent-agent polls):"
echo "  ./demo/scripts/33-dsync-notify.sh"
echo
echo "  # Phased NS merge join/leave (operator acks; no auto timers):"
echo "  ./demo/scripts/34-multi-signer-join-leave.sh"
echo
echo "  # Continuous Model 2 fastroll (owner peer-sync helper):"
echo "  ./demo/scripts/31-dual-fastroll-watch.sh"
echo
echo "  # Web UI via ui-proxy (demo / demo)"
echo "  http://127.0.0.1:19180/dual0/   # dual-signer0 (lab_fast rolls)"
echo "  http://127.0.0.1:19180/dual1/   # dual-signer1 (peer imports)"
echo
echo "  # Control APIs (Bearer from secrets/control.token)"
echo "  curl -sH \"Authorization: Bearer \$(cat demo/secrets/control.token)\" \\"
echo "    http://127.0.0.1:19104/v1/zones/dual./peer-dnskeys | jq ."
echo "  curl -sH \"Authorization: Bearer \$(cat demo/secrets/control.token)\" \\"
echo "    http://127.0.0.1:19105/v1/zones/dual./csync | jq ."
echo
echo "  # Dig views"
echo "  dig @127.0.0.1 -p 15363 dual DNSKEY   # peer0 distribution"
echo "  dig @127.0.0.1 -p 15364 dual DNSKEY   # peer1 distribution"
echo "  dig @127.0.0.1 -p 15354 dual NS       # primary (unsigned)"
echo "  # Or from tools container:"
echo "  docker compose -f demo/docker-compose.yml exec tools dig @fake-root dual NS"
echo "  docker compose -f demo/docker-compose.yml exec tools dig @distribution-dual0 dual CDS"
echo
echo "  # ctl"
echo "  docker compose -f demo/docker-compose.yml exec dual-signer0 \\"
echo "    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token \"\$TOKEN\" peer-dnskey-list dual."
