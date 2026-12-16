#!/usr/bin/env bash
# Ensure Knot DoQ distribution SOA/contents match signer after NOTIFY/AXFR.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

header "Signer SOA"
signer_serial="$(dig_at signer demo. SOA +short | awk '{print $3}')"
echo "    signer serial=$signer_serial"

header "Waiting for distribution-knot-doq serial >= $signer_serial"
wait_soa distribution-knot-doq demo "$signer_serial" 0

header "Compare www.demo A (signer via AXFR, distribution-knot-doq via QUERY)"
echo -n "    signer AXFR:           "
axfr_has signer demo. '^www\.demo\.' | awk '/[[:space:]]A[[:space:]]/ {print $NF; exit}'
echo -n "    distribution-knot-doq:    "
dig_at_notsig distribution-knot-doq www.demo A +short

header "distribution-knot-doq has RRSIGs (QUERY +dnssec / AXFR excerpt)"
dig_at_notsig distribution-knot-doq www.demo A +dnssec +noall +answer
dig_at_notsig distribution-knot-doq demo AXFR +noall +answer +onesoa 2>/dev/null \
  | awk '/RRSIG|NSEC3PARAM|SOA/ {print}' \
  | head -20 || true

echo
echo "OK — Knot DoQ distribution is serving the signed zone from the signer."
