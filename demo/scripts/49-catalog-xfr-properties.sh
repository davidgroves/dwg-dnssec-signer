#!/usr/bin/env bash
# Catalog XFR properties (draft-axu) + TLSA → XoT in the compose lab.
#
# xfr.catalog. enables [catalogs.xfr_properties]. Member xfrmember. carries:
#   primaries + TLSA  → signer pulls the member over XoT primary:853
#   notify            → signer NOTIFY/AXFR to BIND distribution
#   allow-transfer    → lab subnet + TSIG xfer.lab. (seed)
# This script then switches allow-transfer to tls:lab-xfr-client. and checks
# that TCP+TSIG AXFR is refused while XoT with the lab client cert succeeds.
# Restores the seed TSIG allow-transfer RRset on exit.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

CATALOG="xfr.catalog."
MEMBER="xfrmember."
CLIENT_NAME="lab-xfr-client."
WAIT="${XFR_PROPS_WAIT:-90}"

need_secret
compose ps --status running --services 2>/dev/null | grep -qx signer \
  || { echo "signer is not running — cd demo && docker compose up --build -d" >&2; exit 1; }

restore_allow_transfer() {
  nsupdate_to primary >/dev/null 2>&1 <<'EOF' || true
zone xfr.catalog.
update delete allow-transfer.m1.zones.xfr.catalog.
update add allow-transfer.m1.zones.xfr.catalog. 0 APL 1:10.66.0.0/24
update add allow-transfer.m1.zones.xfr.catalog. 0 TXT "xfer.lab."
EOF
}
trap restore_allow_transfer EXIT

nudge() {
  tools sh -c "echo 'server primary 53
zone xfr.catalog.
notify
send' | nsupdate -y 'hmac-sha512:${TSIG_NAME}:$(tsig_secret)'" >/dev/null 2>&1 || true
  tools ctl refresh "$CATALOG" >/dev/null 2>&1 || true
}

wait_signer_soa() {
  local i
  for i in $(seq 1 "$WAIT"); do
    if dig_at signer "$MEMBER" SOA +short 2>/dev/null | grep -q .; then
      return 0
    fi
    if (( i % 15 == 0 )); then
      nudge
    fi
    sleep 1
  done
  return 1
}

header "Catalog ${CATALOG} XFR property RRs"
if ! dig_at primary "$CATALOG" AXFR +noall +answer | grep -E 'primaries|TLSA|notify|allow-transfer|PTR'; then
  echo "FAIL: primary ${CATALOG} is missing catalog XFR property RRs" >&2
  exit 1
fi

header "Primary XoT listener (catalog TLSA selects :853)"
if ! tools sh -c "dig +tls +tls-ca=/tls/ca.crt +tls-hostname=primary @primary -p 853 ${MEMBER} SOA +short" | grep -q .; then
  echo "FAIL: primary is not answering ${MEMBER} SOA over XoT :853" >&2
  exit 1
fi
echo "    primary ${MEMBER} SOA over XoT OK"

header "Waiting for signer to serve ${MEMBER} (primaries + TLSA → XoT)"
nudge
if ! wait_signer_soa; then
  echo "FAIL: signer did not load ${MEMBER} within ${WAIT}s (catalog TLSA XoT pull)" >&2
  echo "    check: docker compose logs signer | grep -E 'xfrmember|xot|853|catalog'" >&2
  exit 1
fi
dig_at signer "$MEMBER" SOA +noall +answer
axfr_has signer "$MEMBER" '^hello\.xfrmember\.' | head -5
echo "    signer loaded and signed ${MEMBER}"

header "Catalog notify → BIND distribution"
wait_soa distribution "$MEMBER" 1 0

header "Seed allow-transfer (TSIG) permits AXFR from tools"
axfr_has signer "$MEMBER" 'SOA' | head -2

header "Switch allow-transfer to tls:${CLIENT_NAME}"
nsupdate_to primary <<EOF
zone xfr.catalog.
update delete allow-transfer.m1.zones.xfr.catalog.
update add allow-transfer.m1.zones.xfr.catalog. 0 APL 1:10.66.0.0/24
update add allow-transfer.m1.zones.xfr.catalog. 0 TXT "tls:${CLIENT_NAME}"
EOF
nudge

refused=0
for i in $(seq 1 "$WAIT"); do
  if dig_at signer "$MEMBER" AXFR +comments 2>/dev/null | grep -q 'status: REFUSED'; then
    echo "    TCP+TSIG AXFR REFUSED (tls: identity required)"
    refused=1
    break
  fi
  if (( i % 15 == 0 )); then
    nudge
  fi
  sleep 1
done
if [[ "$refused" != "1" ]]; then
  echo "FAIL: TCP+TSIG AXFR of ${MEMBER} was not refused after tls: allow-transfer" >&2
  exit 1
fi

header "XoT + client cert ${CLIENT_NAME} AXFR"
xot_out="$(tools sh -c "dig +tls +tls-ca=/tls/ca.crt +tls-hostname=signer \
  +tls-certfile=/tls/xfr-client.crt +tls-keyfile=/tls/xfr-client.key \
  -y 'hmac-sha512:${TSIG_NAME}:$(tsig_secret)' @signer -p 853 ${MEMBER} AXFR +noall +answer" || true)"
if ! echo "$xot_out" | grep -E '^hello\.xfrmember\.' >/dev/null; then
  echo "FAIL: XoT mTLS AXFR of ${MEMBER} did not return hello.xfrmember." >&2
  echo "$xot_out" | head -20 >&2
  exit 1
fi
echo "$xot_out" | grep -E 'hello\.xfrmember\.|SOA' | head -5

echo
echo "OK — catalog primaries/TLSA pulled ${MEMBER} over XoT, notify reached distribution,"
echo "    and allow-transfer tls:${CLIENT_NAME} gated AXFR to the lab client cert."
