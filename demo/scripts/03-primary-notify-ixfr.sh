#!/usr/bin/env bash
# Change unsigned primary via nsupdate; primary NOTIFYs signer; signer IXFRs + re-signs.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

ZONE="example.com."
TOKEN_FILE="$DEMO_ROOT/secrets/control.token"
need_secret
if [[ ! -f "$TOKEN_FILE" ]]; then
  echo "missing $TOKEN_FILE — run ./scripts/00-bootstrap.sh first" >&2
  exit 1
fi
TOKEN="$(tr -d '\n' <"$TOKEN_FILE")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

signer_serial="$(dig_at signer "$ZONE" SOA +short | awk '{print $3}')"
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

header "Waiting for signer working serial ≥ ${target_serial} (NOTIFY or refresh_secs)"
# example.com is periodic+ZONEMD: dig sees the published view. Wait on working
# serial via ctl, then force publish so AXFR/TXT checks see the ingress.
for i in $(seq 1 60); do
  working="$(ctl zone "$ZONE" 2>/dev/null | sed -n 's/.*"working_serial"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -1 || true)"
  if [[ -n "${working:-}" && "$working" -ge "$target_serial" ]]; then
    echo "    signer working_serial=$working"
    break
  fi
  if [[ "$i" -eq 60 ]]; then
    echo "timeout: signer working serial never reached ${target_serial} (was $signer_serial)" >&2
    exit 1
  fi
  sleep 1
done

header "Publish so secondaries / dig see ingress (periodic mode)"
ctl publish "$ZONE"
sleep 1

header "Confirm via-primary + #Unsigned_Serial in published view"
if ! axfr_has signer "$ZONE" '^via-primary\.example\.com\.' >/dev/null 2>&1; then
  echo "published AXFR missing via-primary.example.com after publish" >&2
  exit 1
fi
axfr_has signer "$ZONE" '^via-primary\.example\.com\.' | head -5
dig_at signer "$ZONE" SOA +short
txt="$(dig_at signer "$ZONE" TXT +short)"
echo "    signer apex TXT=$txt"
if ! echo "$txt" | grep -q "#Unsigned_Serial: ${target_serial}"; then
  echo "expected #Unsigned_Serial: ${target_serial} after IXFR (got: $txt)" >&2
  exit 1
fi

echo
echo "OK — ingress from primary → local re-sign + unsigned-serial TXT update."
