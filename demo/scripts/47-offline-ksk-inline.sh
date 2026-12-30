#!/usr/bin/env bash
# Standing compose zone offline-ksk.: SEP is Engine: offline; DNSKEY/CDS
# RRSIGs come from the imported SKR ([zones.offline_ksk]).
#
# Prerequisites: bootstrap (runs 47-offline-ksk-provision.sh), compose up.
#
#   ./demo/scripts/47-offline-ksk-inline.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

need_secret
ZONE="offline-ksk."
ONLINE="$DEMO_ROOT/keys/offline-ksk"
AIR="$DEMO_ROOT/airgap/offline-ksk"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

header "Online key_dir has Engine: offline stub and no KSK private"
if [[ ! -d "$ONLINE" ]]; then
  echo "FAIL: missing $ONLINE — run 00-bootstrap.sh" >&2
  exit 1
fi
if ! grep -q 'Engine: offline' "$ONLINE"/Koffline-ksk+*.private; then
  echo "FAIL: $ONLINE has no Engine: offline stub" >&2
  exit 1
fi
shopt -s nullglob
for key in "$ONLINE"/Koffline-ksk+*.key; do
  if grep -qE 'DNSKEY[[:space:]]+257[[:space:]]' "$key"; then
    priv="${key%.key}.private"
    if [[ ! -f "$priv" ]] || ! grep -q 'Engine: offline' "$priv"; then
      echo "FAIL: online KSK is not an Engine: offline stub" >&2
      ls -l "$ONLINE" >&2
      exit 1
    fi
  fi
done
shopt -u nullglob
if [[ ! -f "$ONLINE/.dwg-skr.json" ]]; then
  echo "FAIL: missing $ONLINE/.dwg-skr.json" >&2
  exit 1
fi
echo "    stub + SKR present; no online KSK private"

header "Air-gap KSK private stays off the signer mount"
if [[ ! -d "$AIR" ]] || ! compgen -G "$AIR/Koffline-ksk+*.private" >/dev/null; then
  echo "FAIL: missing air-gap KSK under $AIR" >&2
  exit 1
fi
if grep -q 'Engine: offline' "$AIR"/Koffline-ksk+*.private; then
  echo "FAIL: air-gap key is a stub; expected real KSK private" >&2
  exit 1
fi
echo "    $AIR holds the real KSK"

header "ctl skr-show"
skr_json="$(ctl skr-show "$ZONE")"
echo "$skr_json"
echo "$skr_json" | grep -q '"offline_ksk_enabled":true\|"offline_ksk_enabled": true' || {
  echo "FAIL: offline_ksk is not enabled" >&2
  exit 1
}

header "Wait for signed SOA on distribution"
wait_soa distribution offline-ksk 1 0

header "DNSKEY RRSIG key tag is the offline KSK"
dnskey_axfr="$(dig_at signer "$ZONE" AXFR +noall +answer +onesoa)"
echo "$dnskey_axfr" | awk 'BEGIN{IGNORECASE=1} $4=="DNSKEY" || ($4=="RRSIG" && $5=="DNSKEY") {print}'
ksk_tag="$(echo "$dnskey_axfr" | awk 'BEGIN{IGNORECASE=1} $4=="DNSKEY" && $5=="257" {print}' | head -1)"
# Key tag is not printed by dig; take it from the DNSKEY RRSIG.
dnskey_sig_tag="$(echo "$dnskey_axfr" | awk 'BEGIN{IGNORECASE=1} $4=="RRSIG" && $5=="DNSKEY" {print $11; exit}')"
zsk_soa_tag="$(echo "$dnskey_axfr" | awk 'BEGIN{IGNORECASE=1} $4=="RRSIG" && $5=="SOA" {print $11; exit}')"
echo "    DNSKEY RRSIG keytag=$dnskey_sig_tag  SOA RRSIG keytag=$zsk_soa_tag"
if [[ -z "${dnskey_sig_tag:-}" || -z "${zsk_soa_tag:-}" ]]; then
  echo "FAIL: missing DNSKEY or SOA RRSIG on signer AXFR" >&2
  exit 1
fi
if [[ "$dnskey_sig_tag" == "$zsk_soa_tag" ]]; then
  echo "FAIL: DNSKEY RRSIG used the ZSK tag; expected the offline KSK" >&2
  exit 1
fi

header "CDS / CDNSKEY RRSIGs also use the offline KSK tag"
cds_lines="$(echo "$dnskey_axfr" | awk 'BEGIN{IGNORECASE=1} $4=="CDS" || $4=="CDNSKEY" || ($4=="RRSIG" && ($5=="CDS" || $5=="CDNSKEY")) {print}')"
echo "$cds_lines"
if ! echo "$dnskey_axfr" | awk 'BEGIN{IGNORECASE=1} $4=="CDS" {found=1} END{exit !found}'; then
  echo "FAIL: offline-ksk. is not publishing CDS" >&2
  exit 1
fi
cds_sig_tag="$(echo "$dnskey_axfr" | awk 'BEGIN{IGNORECASE=1} $4=="RRSIG" && $5=="CDS" {print $11; exit}')"
if [[ "$cds_sig_tag" != "$dnskey_sig_tag" ]]; then
  echo "FAIL: CDS RRSIG keytag=$cds_sig_tag want KSK tag $dnskey_sig_tag" >&2
  exit 1
fi
echo "    CDS RRSIG keytag=$cds_sig_tag"

header "AXFR from distribution; in-tree verify + BIND dnssec-verify"
compose exec -T tools bash -lc \
  "dig @distribution ${ZONE} AXFR +noall +answer +onesoa > /tmp/offline-ksk.signed"
compose exec -T tools dwg-dnssec-signer verify \
  --zone "$ZONE" --input /tmp/offline-ksk.signed --publication
compose exec -T tools dnssec-verify -o offline-ksk -z -q /tmp/offline-ksk.signed

header "delv @validator www.offline-ksk (root TA → DS → zone)"
delv_out="$(tools delv -a /trust/root.keys @validator www.offline-ksk A 2>&1 || true)"
echo "$delv_out" | tail -20
if ! echo "$delv_out" | grep -qiE 'fully validated|authentic data'; then
  echo "FAIL: delv did not validate www.offline-ksk" >&2
  exit 1
fi

echo
echo "PASS: inline offline-ksk. (Engine: offline SEP, SKR DNSKEY/CDS RRSIGs)"
