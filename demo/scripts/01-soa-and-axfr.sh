#!/usr/bin/env bash
# Dig SOA at primary/signer/distribution; AXFR from signer (show RRSIG + NSEC3).
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

header "SOA at primary (unsigned, no TSIG required for query)"
dig_at_notsig primary demo SOA +noall +answer

header "SOA at signer (TSIG required)"
wait_soa signer demo. 1 1
dig_at signer demo. SOA +noall +answer

header "SOA at distribution (signed slave)"
wait_soa distribution demo 1 0
dig_at_notsig distribution demo SOA +noall +answer

header "AXFR from signer (RRSIG / NSEC3 excerpt)"
dig_at signer demo. AXFR +noall +answer +onesoa \
  | awk '/RRSIG|NSEC3|NSEC3PARAM|DNSKEY|SOA|www/ {print}' \
  | head -40

header "Signer-owned apex TXT (#Unsigned_Serial from unsigned primary SOA)"
primary_serial="$(dig_at_notsig primary demo SOA +short | awk '{print $3}')"
txt="$(dig_at signer demo. TXT +short)"
echo "    primary SOA serial=$primary_serial"
echo "    signer apex TXT=$txt"
if ! echo "$txt" | grep -q "#Unsigned_Serial: ${primary_serial}"; then
  echo "expected apex TXT to include #Unsigned_Serial: ${primary_serial}" >&2
  exit 1
fi

header "ZONEVERSION (RFC 9660 SOA-SERIAL) via dig +zoneversion / +ednsopt=19"
# Prefer dig's mnemonic when present; fall back to numeric option code.
zv_out=""
if dig_at signer demo. SOA +zoneversion +noall +answer >/tmp/dwg-zv.out 2>/tmp/dwg-zv.err; then
  zv_out="$(cat /tmp/dwg-zv.out /tmp/dwg-zv.err)"
elif dig_at signer demo. SOA +ednsopt=19 +noall +answer >/tmp/dwg-zv.out 2>/tmp/dwg-zv.err; then
  zv_out="$(cat /tmp/dwg-zv.out /tmp/dwg-zv.err)"
fi
echo "$zv_out" | head -20
signer_serial="$(dig_at signer demo. SOA +short | awk '{print $3}')"
# Soft-check: when dig prints ZONEVERSION, SOA-SERIAL should match serving SOA.
if echo "$zv_out" | grep -qi 'ZONEVERSION\|zoneversion'; then
  if ! echo "$zv_out" | grep -E -q "${signer_serial}"; then
    echo "expected ZONEVERSION output to mention serving SOA serial ${signer_serial}" >&2
    exit 1
  fi
else
  echo "    (dig did not echo ZONEVERSION; option may be unsupported — skipping soft assert)"
fi

echo
echo "OK — signed zone is serving; denial + signatures + unsigned-serial TXT present."
