#!/usr/bin/env bash
# UNRECOMMENDED path: TSIG UPDATE into the signer for ddnslab., then signed
# DDNS out to Knot ddns-sink. Prefer AXFR/IXFR + NOTIFY (see 03/04).
set -euo pipefail
source "$(dirname "$0")/lib.sh"

echo
echo "NOTE: DDNS in and DDNS out are UNRECOMMENDED."
echo "      Prefer AXFR/IXFR plus NOTIFY: a peer that falls behind recovers"
echo "      with a full AXFR; a missed DDNS push has no catch-up path."
echo

before_signer="$(dig_at signer ddnslab. SOA +short | awk '{print $3}')"
before_sink="$(dig_at_notsig ddns-sink ddnslab. SOA +short | awk '{print $3}')"
header "UPDATE add smoke.ddnslab A on signer (signer serial was $before_signer; sink $before_sink)"

nsupdate_to signer <<'EOF'
zone ddnslab.
update add smoke.ddnslab. 300 A 198.51.100.83
EOF

wait_soa signer ddnslab. "$((before_signer + 1))" 1

header "Confirm signed owner on signer AXFR"
axfr_has signer ddnslab. '^smoke\.ddnslab\.' | head -5

header "Confirm DDNS out landed on ddns-sink (ordinary QUERY)"
ok=0
for _ in $(seq 1 30); do
  if dig_at_notsig ddns-sink smoke.ddnslab. A +short | grep -q '198.51.100.83'; then
    ok=1
    break
  fi
  sleep 1
done
if [[ "$ok" -ne 1 ]]; then
  echo "FAIL: ddns-sink never saw smoke.ddnslab. A 198.51.100.83" >&2
  echo "      Prefer AXFR/IXFR; DDNS out has no catch-up if the push fails." >&2
  exit 1
fi
dig_at_notsig ddns-sink smoke.ddnslab. A +short

after_sink="$(dig_at_notsig ddns-sink ddnslab. SOA +short | awk '{print $3}')"
if [[ -z "${after_sink:-}" || ! "$after_sink" =~ ^[0-9]+$ || "$after_sink" -le "${before_sink:-0}" ]]; then
  echo "FAIL: ddns-sink SOA serial did not advance (before=$before_sink after=$after_sink)" >&2
  exit 1
fi
echo "    ddns-sink ddnslab. SOA serial=$after_sink"

echo
echo "OK — signer accepted UPDATE and pushed signed DDNS to ddns-sink."
echo "    This path is UNRECOMMENDED; prefer AXFR/IXFR + NOTIFY."
