#!/usr/bin/env bash
# RFC 9615: signal.lab publishes _dsboot copies of boot.lab CDS/CDNSKEY.
# parent-agent-boot validates those copies through the BIND validator and
# installs the parent DS. boot.lab starts with no DS at the fake root.
#
#   ./demo/scripts/35-dsboot-bootstrap.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret

echo "==> Signal name on distribution (signer is XFR-only)"
sig="$(compose exec -T distribution dig +norecurse @127.0.0.1 \
  _dsboot.boot.lab._signal.ns.signal.lab. CDS || true)"
echo "$sig" | head -20
if ! echo "$sig" | grep -q 'CDS'; then
  echo "FAIL: distribution is not publishing the RFC 9615 CDS signal" >&2
  echo "    signer AXFR excerpt:" >&2
  axfr_has signer signal.lab. '_dsboot|CDS|CDNSKEY' | head -10 >&2 || true
  exit 1
fi

echo "==> Validator authenticates the signal"
ad="$(compose exec -T validator dig +dnssec @127.0.0.1 \
  _dsboot.boot.lab._signal.ns.signal.lab. CDS || true)"
if ! echo "$ad" | grep -q 'ad'; then
  echo "FAIL: validator answer lacks the AD bit" >&2
  echo "$ad" | head -20
  exit 1
fi

echo "==> Wait for parent-agent-boot to install DS for boot.lab"
deadline=$((SECONDS + 90))
ok=0
while (( SECONDS < deadline )); do
  ds="$(compose exec -T tools dig +norecurse @fake-root boot.lab DS 2>/dev/null \
    | awk 'BEGIN{IGNORECASE=1} $4=="DS"{print}' || true)"
  if [[ -n "$ds" ]]; then
    ok=1
    break
  fi
  sleep 5
done
if [[ "$ok" -ne 1 ]]; then
  echo "FAIL: boot.lab DS not installed within 90s" >&2
  compose logs --since 5m parent-agent-boot 2>/dev/null | tail -30 || true
  exit 1
fi
echo "    parent DS present"
echo
echo "PASS: RFC 9615 bootstrap of boot.lab via signal.lab."
