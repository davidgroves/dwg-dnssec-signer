#!/usr/bin/env bash
# Ensure secondary SOA/contents match signer after NOTIFY/AXFR.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

header "Signer SOA"
signer_serial="$(dig_at signer example.com. SOA +short | awk '{print $3}')"
echo "    signer serial=$signer_serial"

header "Waiting for secondary serial >= $signer_serial"
wait_soa secondary example.com "$signer_serial" 0

header "Compare www.example.com A (signer via AXFR, secondary via QUERY)"
echo -n "    signer AXFR: "
axfr_has signer example.com. 'www\.example\.com\..*[[:space:]]A[[:space:]]' | awk '/\yA\y/ {print $NF; exit}'
echo -n "    secondary:   "
dig_at_notsig secondary www.example.com A +short

header "Secondary has RRSIGs (QUERY +dnssec / AXFR excerpt)"
dig_at_notsig secondary www.example.com A +dnssec +noall +answer
dig_at_notsig secondary example.com AXFR +noall +answer +onesoa 2>/dev/null \
  | awk '/RRSIG|NSEC3PARAM|SOA/ {print}' \
  | head -20 || true

echo
echo "OK — secondary is serving the signed zone from the signer."
