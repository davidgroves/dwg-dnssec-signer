#!/usr/bin/env bash
# Signed DELEG cut on lab zone deleg.: AXFR from the signer, show the cut and
# ADT DNSKEY, then in-tree verify. BIND and Unbound in this lab do not resolve
# DELEG as a delegation; this script does not query validator or mtl-unbound.
#
# dig may print DELEG as TYPE61440 and DELEGPARAM as TYPE54 when the local
# BIND tools do not know those mnemonics.
#
# Requires: bootstrap (ADT CSK + signer-bootstrap seed) and compose up.
#
#   ./demo/scripts/46-deleg-cut-axfr.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="deleg."
WORKDIR="$DEMO_ROOT/tmp/deleg-cut"
mkdir -p "$WORKDIR"
AXFR="$WORKDIR/deleg.axfr"

# BIND 9.21 prints DELEG; older dig prints TYPE61440 / TYPE54.
DELEG_RR='[[:space:]]IN[[:space:]]+(DELEG|TYPE61440)[[:space:]]'
DELEGPARAM_RR='[[:space:]]IN[[:space:]]+(DELEGPARAM|TYPE54)[[:space:]]'
RRSIG_DELEG='[[:space:]]RRSIG[[:space:]]+(DELEG|TYPE61440)[[:space:]]'

header "Wait for signed SOA on signer"
wait_soa signer "$ZONE" 1 1

header "AXFR signed $ZONE from signer"
dig_at signer "$ZONE" AXFR +noall +answer +onesoa >"$AXFR"
[[ -s "$AXFR" ]] || {
  echo "FAIL: empty AXFR for $ZONE from signer" >&2
  exit 1
}
echo "    $(wc -l <"$AXFR") records"

header "ADT DNSKEY (flags 259 = SEP+ADT) and signed DELEG at the cut"
if ! grep -E '[[:space:]]DNSKEY[[:space:]]+259[[:space:]]' "$AXFR" >/dev/null; then
  echo "FAIL: expected ADT+SEP DNSKEY flags 259" >&2
  grep -E '[[:space:]]DNSKEY[[:space:]]' "$AXFR" >&2 || true
  exit 1
fi
grep -E '[[:space:]]DNSKEY[[:space:]]+259[[:space:]]' "$AXFR" | head -3

if ! grep -E "^child\\.deleg\\..*${DELEG_RR}" "$AXFR" >/dev/null; then
  echo "FAIL: missing DELEG at child.deleg. cut" >&2
  exit 1
fi
if ! grep -E "^child\\.deleg\\..*${RRSIG_DELEG}" "$AXFR" >/dev/null; then
  echo "FAIL: DELEG at child.deleg. is not signed" >&2
  exit 1
fi
if ! grep -E "^only\\.deleg\\..*${DELEG_RR}" "$AXFR" >/dev/null; then
  echo "FAIL: missing DELEG-only cut at only.deleg." >&2
  exit 1
fi
if ! grep -E "^only\\.deleg\\..*${RRSIG_DELEG}" "$AXFR" >/dev/null; then
  echo "FAIL: DELEG at only.deleg. is not signed" >&2
  exit 1
fi
if ! grep -E "^params\\.deleg\\..*${DELEGPARAM_RR}" "$AXFR" >/dev/null; then
  echo "FAIL: missing DELEGPARAM at params.deleg." >&2
  exit 1
fi
grep -E "${DELEG_RR}|${DELEGPARAM_RR}" "$AXFR"
echo "    signed DELEG cuts present (DELEG or TYPE61440)"

header "In-tree verify"
# /zones is read-only in tools; dump under /tmp.
compose exec -T tools bash -lc \
  "dig +time=3 +tries=2 -y hmac-sha512:${TSIG_NAME}:$(tsig_secret) @signer ${ZONE} AXFR +noall +answer +onesoa > /tmp/deleg.signed"
compose exec -T tools dwg-dnssec-signer verify \
  --zone "$ZONE" --input /tmp/deleg.signed --memory-limit 64M

echo
echo "OK — signed DELEG cut on ${ZONE} AXFR verified in-tree."
echo "    Lab BIND validator and Unbound do not resolve DELEG as a delegation."
