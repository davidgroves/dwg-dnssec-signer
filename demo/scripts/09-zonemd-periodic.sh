#!/usr/bin/env bash
# Smoke: example.com. periodic publish + ZONEMD SHA-384.
# Requires compose up with rebuilt signer (zonemd in binary + inline.toml).
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="example.com."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

header "Confirm signer healthy + periodic/ZONEMD config loaded"
wait_soa signer "$ZONE" 1 1
ctl zone "$ZONE" || true
if ! curl -fsS "http://127.0.0.1:${SIGNER_METRICS_PORT:-19100}/metrics" 2>/dev/null \
  | grep -q 'inline_soa_serial\|inline_publish_dirty'; then
  echo "warning: metrics scrape failed (continuing)" >&2
fi

header "UPDATE on signer (working store; should stay unpublished until publish)"
serial_before="$(dig_at signer "$ZONE" SOA +short | awk '{print $3}' | head -1)"
echo "    published SOA before UPDATE: $serial_before"
owner="zonemd-smoke-$(date +%s).example.com."
nsupdate_to signer <<EOF
zone example.com.
update add ${owner} 300 A 192.0.2.200
EOF

# Under periodic mode the secondary-visible serial must not jump yet.
sleep 1
serial_mid="$(dig_at signer "$ZONE" SOA +short | awk '{print $3}' | head -1)"
echo "    published SOA after UPDATE (expect unchanged): $serial_mid"
if [[ "$serial_mid" != "$serial_before" ]]; then
  echo "FAIL: published serial advanced on UPDATE under periodic mode ($serial_before → $serial_mid)" >&2
  exit 1
fi

header "Force publish (computes ZONEMD under serve lock)"
ctl publish "$ZONE"
sleep 1
serial_after="$(dig_at signer "$ZONE" SOA +short | awk '{print $3}' | head -1)"
echo "    published SOA after publish: $serial_after"
if [[ "$serial_after" -le "$serial_before" ]]; then
  echo "FAIL: published serial did not advance ($serial_before → $serial_after)" >&2
  exit 1
fi

header "AXFR must carry apex ZONEMD + RRSIG ZONEMD"
axfr_has signer "$ZONE" '[[:space:]]IN[[:space:]]ZONEMD[[:space:]]' | head -5
axfr_has signer "$ZONE" '[[:space:]]IN[[:space:]]RRSIG[[:space:]]ZONEMD[[:space:]]' | head -3

header "Prometheus ZONEMD timing"
metrics="$(curl -fsS "http://127.0.0.1:${SIGNER_METRICS_PORT:-19100}/metrics")"
echo "$metrics" | grep -E 'zonemd_last_milliseconds|zonemd_seconds_count|zonemd_seconds_sum' \
  | grep -F 'example.com' || {
  echo "FAIL: missing zonemd metrics for example.com." >&2
  exit 1
}

header "Secondary catches up (NOTIFY after publish)"
wait_soa secondary example.com "$serial_after" 0
if ! dig_at_notsig secondary example.com AXFR +noall +answer 2>/dev/null \
  | grep -E '[[:space:]]IN[[:space:]]ZONEMD[[:space:]]' | head -2; then
  echo "FAIL: secondary AXFR missing ZONEMD" >&2
  exit 1
fi

echo
echo "OK — periodic ZONEMD publish smoke passed (serial $serial_before → $serial_after)."
