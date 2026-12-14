#!/usr/bin/env bash
# TSIG UPDATE directly against the signer; watch serial and RRset appear (via AXFR).
set -euo pipefail
source "$(dirname "$0")/lib.sh"

before="$(dig_at signer example.com. SOA +short | awk '{print $3}')"
header "UPDATE add demo.example.com A on signer (serial was $before)"

nsupdate_to signer <<'EOF'
zone example.com.
update add demo.example.com. 300 A 198.51.100.50
EOF

wait_soa signer example.com. "$((before + 1))" 1

header "Confirm via AXFR (signer QUERY is SOA/AXFR/IXFR only)"
axfr_has signer example.com. '^demo\.example\.com\.' | head -5

echo
echo "OK — signer accepted UPDATE, bumped serial, and signed the RRset."
echo "    Secondary should catch up after NOTIFY (see 04-secondary-catchup.sh)."
