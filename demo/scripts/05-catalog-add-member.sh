#!/usr/bin/env bash
# Add a catalog member PTR on primary; signer loads newmember via template.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

header "Existing catalog member (SOA + AXFR)"
dig_at signer member. SOA +short || true
axfr_has signer member. '^app\.member\.example\.' | head -3 || true

header "UPDATE catalog: add m2.zones PTR newmember."
nsupdate_to primary <<'EOF'
zone catalog.
update add m2.zones.catalog. 3600 PTR newmember.
EOF

header "Waiting for signer to serve newmember"
for i in $(seq 1 90); do
  if dig_at signer newmember. SOA +short 2>/dev/null | grep -q .; then
    dig_at signer newmember. SOA +noall +answer
    axfr_has signer newmember. '^hello\.newmember\.example\.' | head -5
    echo
    echo "OK — catalog refresh loaded newmember and signed it."
    exit 0
  fi
  if (( i % 15 == 0 )); then
    tools sh -c "echo 'server primary 53
zone catalog.
notify
send' | nsupdate -y 'hmac-sha512:${TSIG_NAME}:$(tsig_secret)'" 2>/dev/null || true
  fi
  sleep 1
done

echo "timeout waiting for newmember on signer" >&2
exit 1
