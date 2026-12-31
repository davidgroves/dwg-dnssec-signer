#!/usr/bin/env bash
# SIG(0) as a transfer / UPDATE credential on isolated sig0lab.
# TSIG remains the default lab credential; this zone also sets
# [[sig0.keys]], allow_update_sig0, and transfer_sig0_keys.
# BIND dig/nsupdate are TSIG-only, so SIG(0) is spoken from tools via
# scripts/lab_sig0.py.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="sig0lab."
KEY="/keys/sig0/lab"
MARKER="sig0-$(date +%s)"
OWNER="${MARKER}.${ZONE}"

sig0() {
  tools python3 /scripts/lab_sig0.py --key "$KEY" "$@"
}

header "Wait for ${ZONE} SOA (TSIG still answers QUERY)"
wait_soa signer "$ZONE" 1 1

header "TSIG AXFR is refused (transfer_sig0_keys requires SIG(0))"
set +e
tsig_axfr="$(dig_at signer "$ZONE" AXFR +time=3 +tries=1 2>&1)"
tsig_rc=$?
set -e
echo "$tsig_axfr" | head -8
if echo "$tsig_axfr" | grep -q 'www\.sig0lab\.'; then
  echo "FAIL: TSIG AXFR of ${ZONE} succeeded; transfer_sig0_keys should refuse it" >&2
  exit 1
fi
if ! echo "$tsig_axfr" | grep -qiE 'REFUSED|NOTAUTH|Transfer failed'; then
  echo "FAIL: TSIG AXFR of ${ZONE} was not refused (dig exit $tsig_rc)" >&2
  exit 1
fi
echo "    TSIG AXFR refused"

header "SIG(0) AXFR from tools"
axfr_out="$(sig0 axfr "$ZONE")"
echo "$axfr_out" | head -20
echo "$axfr_out" | grep -q 'rcode=NOERROR'
echo "$axfr_out" | grep -q 'www\.sig0lab\. A 192.0.2.90'
echo "    SIG(0) AXFR included www.sig0lab."

header "TSIG UPDATE is refused (allow_update_sig0)"
set +e
nsupdate_to signer <<EOF
zone ${ZONE}
update add tsig-should-fail.${ZONE} 300 A 198.51.100.91
EOF
upd_rc=$?
set -e
if [[ "$upd_rc" -eq 0 ]]; then
  echo "FAIL: TSIG UPDATE on ${ZONE} succeeded; allow_update_sig0 should refuse it" >&2
  exit 1
fi
echo "    TSIG UPDATE refused (nsupdate exit $upd_rc)"

header "SIG(0) UPDATE add ${OWNER} A"
upd_out="$(sig0 update "$ZONE" "$OWNER" 198.51.100.90)"
echo "$upd_out"
echo "$upd_out" | grep -q 'rcode=NOERROR'

header "Confirm SIG(0) UPDATE via SIG(0) AXFR"
ok=0
for _ in $(seq 1 20); do
  if sig0 axfr "$ZONE" | grep -q "${MARKER}\\.sig0lab\\. A 198.51.100.90"; then
    ok=1
    break
  fi
  sleep 1
done
if [[ "$ok" -ne 1 ]]; then
  echo "FAIL: SIG(0) AXFR never showed ${OWNER}" >&2
  sig0 axfr "$ZONE" >&2 || true
  exit 1
fi
echo "    ${OWNER} A 198.51.100.90"

header "Refuse AXFR that carries both TSIG and SIG(0)"
set +e
mixed_axfr="$(sig0 mixed-axfr "$ZONE" 2>&1)"
mixed_axfr_rc=$?
set -e
echo "$mixed_axfr"
if [[ "$mixed_axfr_rc" -eq 0 ]] || echo "$mixed_axfr" | grep -q 'rcode=NOERROR'; then
  echo "FAIL: mixed TSIG+SIG(0) AXFR was accepted" >&2
  exit 1
fi
echo "$mixed_axfr" | grep -qE 'rcode=(NOTAUTH|REFUSED|FORMERR)'
echo "    mixed AXFR refused"

header "Refuse UPDATE that carries both TSIG and SIG(0)"
set +e
mixed_upd="$(sig0 mixed-update "$ZONE" "mixed-${MARKER}.${ZONE}" 198.51.100.92 2>&1)"
mixed_upd_rc=$?
set -e
echo "$mixed_upd"
if [[ "$mixed_upd_rc" -eq 0 ]] || echo "$mixed_upd" | grep -q 'rcode=NOERROR'; then
  echo "FAIL: mixed TSIG+SIG(0) UPDATE was accepted" >&2
  exit 1
fi
echo "$mixed_upd" | grep -qE 'rcode=(NOTAUTH|REFUSED|FORMERR)'
if sig0 axfr "$ZONE" | grep -q "mixed-${MARKER}\\.sig0lab\\."; then
  echo "FAIL: mixed UPDATE still published mixed-${MARKER}.${ZONE}" >&2
  exit 1
fi
echo "    mixed UPDATE refused"

echo
echo "OK — sig0lab. accepted SIG(0) AXFR/UPDATE from tools and refused"
echo "    TSIG-only transfer/UPDATE plus messages that carried both credentials."
