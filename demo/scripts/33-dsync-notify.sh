#!/usr/bin/env bash
# RFC 9859 DSYNC lab: discover endpoints in fake-root, publish CSYNC, assert
# parent-agent-dual* logs show NOTIFY(CDS|CSYNC) nudges.
#
# Requires: 00-bootstrap.sh + compose up (dual signers, parent-agent-dual0/1).
# Re-run after rebuilding images so --dsync-listen and [zones.dsync] are live.
#
#   ./demo/scripts/33-dsync-notify.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="dual."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
XFER_B64="$(tr -d '\n' <"$DEMO_ROOT/secrets/xfer.b64")"

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

echo "==> Wait for dual signers + parent-agents"
for svc in dual-signer0 dual-signer1 parent-agent-dual0 parent-agent-dual1 fake-root; do
  compose exec -T "$svc" true >/dev/null 2>&1 || {
    echo "service $svc not up — run: cd demo && docker compose up --build -d" >&2
    exit 1
  }
done

echo "==> Ensure DSYNC RRs in fake-root (TYPE66 / DSYNC under dual._dsync + *._dsync)"
# Hex RDATA: CDS/CSYNC + scheme NOTIFY + port 5359 + dsync-dual0.root.lab.
NSUP="$(mktemp)"
cat >"$NSUP" <<EOF
server fake-root 53
key hmac-sha512:xfer.lab. ${XFER_B64}
zone .
update add dsync-dual0.root.lab. 60 A 10.66.0.35
update add dsync-dual1.root.lab. 60 A 10.66.0.36
update add dual._dsync. 60 TYPE66 \\# 27 003b0114ef0b6473796e632d6475616c3004726f6f74036c616200
update add dual._dsync. 60 TYPE66 \\# 27 003e0114ef0b6473796e632d6475616c3004726f6f74036c616200
update add *._dsync. 60 TYPE66 \\# 27 003b0114ef0b6473796e632d6475616c3004726f6f74036c616200
update add *._dsync. 60 TYPE66 \\# 27 003e0114ef0b6473796e632d6475616c3004726f6f74036c616200
send
EOF
compose cp "$NSUP" tools:/tmp/dsync.nsup >/dev/null
compose exec -T tools nsupdate -v /tmp/dsync.nsup >/dev/null
rm -f "$NSUP"

echo "==> Dig discovery (fake-root)"
dsync_out="$(compose exec -T tools dig +norecurse @fake-root dual._dsync TYPE66 2>/dev/null || true)"
echo "$dsync_out" | awk 'BEGIN{IGNORECASE=1} $4=="DSYNC" || $4=="TYPE66"{print}'
echo "$dsync_out" | grep -Eqi 'DSYNC|TYPE66' || {
  echo "FAIL: no DSYNC/TYPE66 at dual._dsync on fake-root" >&2
  exit 1
}
compose exec -T tools dig +short @fake-root dsync-dual0.root.lab A | grep -q '10.66.0.35' || {
  echo "FAIL: dsync-dual0.root.lab A missing" >&2
  exit 1
}
echo "    DSYNC discovery RRs OK"

echo "==> Publish CSYNC (triggers NOTIFY(CSYNC) via [zones.dsync])"
ctl0 csync-set "$ZONE" --types NS,A,AAAA --immediate
ctl0 publish "$ZONE" || true
# dual-signer1 also notifies both agents when it publishes CSYNC
compose exec -T dual-signer1 \
  dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" \
  csync-set "$ZONE" --types NS,A,AAAA --immediate || true
compose exec -T dual-signer1 \
  dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" \
  publish "$ZONE" || true

echo "==> Wait for parent-agent DSYNC NOTIFY log lines (≤30s)"
deadline=$((SECONDS + 30))
got0=0
got1=0
while (( SECONDS < deadline )); do
  logs0="$(compose logs --since 2m parent-agent-dual0 2>/dev/null || true)"
  logs1="$(compose logs --since 2m parent-agent-dual1 2>/dev/null || true)"
  echo "$logs0" | grep -q 'DSYNC NOTIFY' && got0=1
  echo "$logs1" | grep -q 'DSYNC NOTIFY' && got1=1
  if [[ "$got0" -eq 1 && "$got1" -eq 1 ]]; then
    break
  fi
  sleep 1
done

echo "--- parent-agent-dual0 (recent DSYNC) ---"
compose logs --since 2m parent-agent-dual0 2>/dev/null | grep 'DSYNC' | tail -5 || true
echo "--- parent-agent-dual1 (recent DSYNC) ---"
compose logs --since 2m parent-agent-dual1 2>/dev/null | grep 'DSYNC' | tail -5 || true

if [[ "$got0" -ne 1 || "$got1" -ne 1 ]]; then
  echo "FAIL: expected DSYNC NOTIFY on both parent-agent-dual0 and dual1" >&2
  echo "    rebuild/restart if missing --dsync-listen / [zones.dsync]:" >&2
  echo "      cd demo && docker compose up --build -d dual-signer0 dual-signer1 parent-agent-dual0 parent-agent-dual1" >&2
  exit 1
fi

echo
echo "PASS: RFC 9859 DSYNC discovery + NOTIFY(CSYNC) nudges both dual parent-agents."
echo
echo "Notes:"
echo "  • fake-root publishes dual._dsync / *._dsync (CDS+CSYNC → dsync-dual0:5359)"
echo "  • dual-signer0/1 [zones.dsync] static-notifies both agents (Model 2)"
echo "  • parent-agent-dual* --dsync-listen 0.0.0.0:5359 wakes that child's poll"
echo "    (a NOTIFY never replaces validation; dual0 still reads every NS)"
echo
echo "  dig @fake-root dual._dsync TYPE66"
echo "  docker compose -f demo/docker-compose.yml logs -f parent-agent-dual0 parent-agent-dual1"
