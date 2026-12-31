#!/usr/bin/env bash
# TSIG UPDATE directly against the signer; watch serial and RRset appear (via AXFR).
# UNRECOMMENDED ingest: prefer nsupdate on the unsigned primary, then NOTIFY/IXFR.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

echo
echo "NOTE: inbound DDNS (UPDATE) to the signer is UNRECOMMENDED."
echo "      Prefer AXFR/IXFR from the unsigned primary (scripts 03/04)."
echo

before="$(dig_at signer demo. SOA +short | awk '{print $3}')"
header "UPDATE add smoke.demo A on signer (serial was $before)"

nsupdate_to signer <<'EOF'
zone demo.
update add smoke.demo. 300 A 198.51.100.50
EOF

wait_soa signer demo. "$((before + 1))" 1

header "Confirm via AXFR (signer QUERY is SOA/AXFR/IXFR only)"
axfr_has signer demo. '^smoke\.demo\.[[:space:]]' | head -5

echo
echo "OK — signer accepted UPDATE, bumped serial, and signed the RRset."
echo "    Distribution should catch up after NOTIFY (see 04-distribution-catchup.sh)."
