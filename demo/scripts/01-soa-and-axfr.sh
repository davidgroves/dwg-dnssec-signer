#!/usr/bin/env bash
# Dig SOA at primary/signer/secondary; AXFR from signer (show RRSIG + NSEC3).
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

header "SOA at primary (unsigned, no TSIG required for query)"
dig_at_notsig primary example.com SOA +noall +answer

header "SOA at signer (TSIG required)"
wait_soa signer example.com. 1 1
dig_at signer example.com. SOA +noall +answer

header "SOA at secondary (signed slave)"
wait_soa secondary example.com 1 0
dig_at_notsig secondary example.com SOA +noall +answer

header "AXFR from signer (RRSIG / NSEC3 excerpt)"
dig_at signer example.com. AXFR +noall +answer +onesoa \
  | awk '/RRSIG|NSEC3|NSEC3PARAM|DNSKEY|SOA|www/ {print}' \
  | head -40

header "Signer-owned apex TXT (#Unsigned_Serial from unsigned primary SOA)"
primary_serial="$(dig_at_notsig primary example.com SOA +short | awk '{print $3}')"
txt="$(dig_at signer example.com. TXT +short)"
echo "    primary SOA serial=$primary_serial"
echo "    signer apex TXT=$txt"
if ! echo "$txt" | grep -q "#Unsigned_Serial: ${primary_serial}"; then
  echo "expected apex TXT to include #Unsigned_Serial: ${primary_serial}" >&2
  exit 1
fi

echo
echo "OK — signed zone is serving; denial + signatures + unsigned-serial TXT present."
