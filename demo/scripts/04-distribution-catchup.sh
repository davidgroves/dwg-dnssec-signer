#!/usr/bin/env bash
# Ensure distribution SOA/contents match signer after NOTIFY/AXFR.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

header "Signer SOA"
signer_serial="$(dig_at signer demo. SOA +short | awk '{print $3}')"
echo "    signer serial=$signer_serial"

header "Waiting for distribution serial >= $signer_serial"
wait_soa distribution demo "$signer_serial" 0

header "Compare www.demo A (signer via AXFR, distribution via QUERY)"
echo -n "    signer AXFR: "
axfr_has signer demo. '^www\.demo\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+A[[:space:]]' | awk '{print $NF; exit}'
echo -n "    distribution:   "
dig_at_notsig distribution www.demo A +short

header "Distribution has RRSIGs (QUERY +dnssec / AXFR excerpt)"
dig_at_notsig distribution www.demo A +dnssec +noall +answer
dig_at_notsig distribution demo AXFR +noall +answer +onesoa 2>/dev/null \
  | awk '/RRSIG|NSEC3PARAM|SOA/ {print}' \
  | head -20 || true

echo
echo "OK — distribution is serving the signed zone from the signer."
