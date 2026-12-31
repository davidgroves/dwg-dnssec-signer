#!/usr/bin/env bash
# XoT mTLS transfer ACL: Knot pull of xotmtls. succeeds with the lab client
# identity; AXFR without that identity is refused.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="xotmtls."
CLIENT_CERT="/tls/xot-client.crt"
CLIENT_KEY="/tls/xot-client.key"

header "Lab client identity files"
tools test -r "$CLIENT_CERT"
tools test -r "$CLIENT_KEY"
echo "    $CLIENT_CERT $CLIENT_KEY"

header "Signer SOA for $ZONE"
wait_soa signer "$ZONE" 1 1
signer_serial="$(dig_at signer "$ZONE" SOA +short | awk '{print $3}')"
echo "    signer serial=$signer_serial"

header "Waiting for distribution-knot-xot serial >= $signer_serial"
wait_soa distribution-knot-xot xotmtls "$signer_serial" 0

header "Compare www.xotmtls A (Knot XoT QUERY)"
echo -n "    distribution-knot-xot:    "
www_a="$(dig_at_notsig distribution-knot-xot www.xotmtls A +short | head -1)"
echo "$www_a"
if [[ "$www_a" != "192.0.2.81" ]]; then
  echo "FAIL: expected www.xotmtls A 192.0.2.81 on Knot XoT" >&2
  exit 1
fi

header "XoT AXFR with lab client identity + TSIG"
ok_out="$(tools dig +"time=5" +"tries=2" +tls +tls-ca=/tls/ca.crt +tls-hostname=signer \
  +tls-certfile="$CLIENT_CERT" +tls-keyfile="$CLIENT_KEY" \
  -y "hmac-sha512:${TSIG_NAME}:$(tsig_secret)" \
  @signer -p 853 "$ZONE" AXFR +noall +answer +onesoa)"
echo "$ok_out" | head -8
if ! echo "$ok_out" | grep -E '[[:space:]]SOA[[:space:]]' >/dev/null; then
  echo "FAIL: XoT AXFR with client identity did not return SOA" >&2
  exit 1
fi
echo "    allowed"

header "XoT AXFR without client identity (TSIG + TLS only) must refuse"
deny_out="$(tools dig +"time=5" +"tries=2" +tls +tls-ca=/tls/ca.crt +tls-hostname=signer \
  -y "hmac-sha512:${TSIG_NAME}:$(tsig_secret)" \
  @signer -p 853 "$ZONE" AXFR +noall +comments 2>&1 || true)"
echo "$deny_out" | head -12
if echo "$deny_out" | grep -E '[[:space:]]SOA[[:space:]]' >/dev/null; then
  echo "FAIL: XoT AXFR without client identity returned zone data" >&2
  exit 1
fi
if ! echo "$deny_out" | grep -Eqi 'REFUSED|Transfer failed|timed out|connection reset|unexpected end'; then
  echo "FAIL: expected refusal without client identity" >&2
  exit 1
fi
echo "    refused"

header "Plaintext AXFR of $ZONE must refuse (transfer_auth=both)"
plain_out="$(dig_at signer "$ZONE" AXFR +noall +comments 2>&1 || true)"
echo "$plain_out" | head -8
if echo "$plain_out" | grep -E '[[:space:]]SOA[[:space:]]' >/dev/null; then
  echo "FAIL: plaintext AXFR of $ZONE returned zone data" >&2
  exit 1
fi
echo "    refused"

echo
echo "OK — Knot XoT pulled $ZONE with the lab client identity; XoT without it was refused."
