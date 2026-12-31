#!/usr/bin/env bash
# AXFR signed zonemd-merkle3. from distribution and verify in the tools container.
# Requires compose up after bootstrap (100k zone + MERKLE3 stream publish).
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="zonemd-merkle3."
AXFR_NAME="zonemd-merkle3.signed"

header "Wait for signed SOA on distribution"
serial=""
for _i in $(seq 1 180); do
  serial="$(dig_at_notsig distribution "$ZONE" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
  if [[ -n "${serial:-}" && "$serial" =~ ^[0-9]+$ ]]; then
    echo "    distribution $ZONE SOA serial=$serial"
    break
  fi
  sleep 1
done
if [[ -z "${serial:-}" ]]; then
  echo "FAIL: distribution never served SOA for $ZONE" >&2
  exit 1
fi

header "Apex ZONEMD on distribution (scheme 240 MERKLE3)"
zmd="$(dig_at_notsig distribution "$ZONE" ZONEMD +noall +answer)"
echo "$zmd"
if ! echo "$zmd" | grep -E '[[:space:]]ZONEMD[[:space:]]+[0-9]+[[:space:]]+240[[:space:]]' >/dev/null; then
  echo "FAIL: expected MERKLE3 ZONEMD scheme 240" >&2
  exit 1
fi

header "AXFR from distribution into tools /tmp"
compose exec -T tools bash -lc \
  "dig @distribution ${ZONE} AXFR +noall +answer +onesoa > /tmp/${AXFR_NAME}"
compose exec -T tools bash -lc "wc -l /tmp/${AXFR_NAME}; grep -E '[[:space:]]ZONEMD[[:space:]]' /tmp/${AXFR_NAME} | head -3"

header "In-tree verify (MERKLE3 digest + DNSSEC)"
compose exec -T tools dwg-dnssec-signer verify \
  --zone "$ZONE" --input "/tmp/${AXFR_NAME}" --publication

header "BIND dnssec-verify (signatures; unknown scheme 240 is ignored)"
compose exec -T tools dnssec-verify -o "${ZONE%.}" -z -q "/tmp/${AXFR_NAME}"

echo
echo "OK — AXFR of ${ZONE} verified in the tools container (serial $serial)."
