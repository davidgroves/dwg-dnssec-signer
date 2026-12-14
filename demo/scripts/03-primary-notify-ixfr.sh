#!/usr/bin/env bash
# Change unsigned primary via nsupdate; primary NOTIFYs signer; signer IXFRs + re-signs.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

signer_serial="$(dig_at signer example.com. SOA +short | awk '{print $3}')"
primary_serial="$(dig_at_notsig primary example.com SOA +short | awk '{print $3}')"
# Keep primary ahead of the signer's independent serial (UPDATE on the signer
# in 02 can leave local serial ≥ primary).
target_serial=$((signer_serial > primary_serial ? signer_serial + 1 : primary_serial + 1))

header "UPDATE add via-primary.example.com on PRIMARY (unsigned, SOA→${target_serial})"

nsupdate_to primary <<EOF
zone example.com.
update add via-primary.example.com. 300 A 198.51.100.60
update delete example.com. SOA
update add example.com. 3600 SOA ns.example.com. admin.example.com. ${target_serial} 7200 3600 1209600 3600
EOF

header "Primary SOA after UPDATE"
dig_at_notsig primary example.com SOA +short

header "Waiting for signer AXFR to include via-primary (NOTIFY or refresh_secs)"
for i in $(seq 1 60); do
  if axfr_has signer example.com. '^via-primary\.example\.com\.' >/dev/null 2>&1; then
    echo "    signer AXFR has via-primary.example.com"
    axfr_has signer example.com. '^via-primary\.example\.com\.' | head -5
    dig_at signer example.com. SOA +short
    echo
    echo "OK — ingress from primary → local re-sign complete."
    exit 0
  fi
  sleep 1
done

echo "timeout: signer never learned via-primary.example.com (signer serial was $signer_serial)" >&2
exit 1
