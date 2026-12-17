#!/usr/bin/env bash
# BIND dnssec-policy → signer strip (unsign) → distribution remains unsigned.
#
# Pipeline:
#   primary (bindsigned. signed via dnssec-policy)
#     → signer (ingress.dnssec=unsign; no DNSKEY/RRSIG/NSEC*)
#     → distribution (unsigned slave of the signer)
#
# Soft-skip (exit 0) when the lab is down. Exit 1 on a failed assertion.
#
#   ./demo/scripts/36-bindsigned-strip.sh
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

ZONE="bindsigned."
WAIT="${BINDSIGNED_STRIP_WAIT:-120}"

need_secret
command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
compose ps --status running --services 2>/dev/null | grep -qx tools \
  || skip "lab tools container not running (cd demo && docker compose up -d)"

rr_counts() {
  awk '
    $4=="DNSKEY" {d++}
    $4=="RRSIG" {r++}
    $4=="NSEC" {n++}
    $4=="NSEC3" {n3++}
    $4=="NSEC3PARAM" {p++}
    END {printf "dnskey=%d rrsig=%d nsec=%d nsec3=%d nsec3param=%d\n", d+0, r+0, n+0, n3+0, p+0}
  ' "$1"
}

count_of() {
  sed -n "s/.*\b$1=\([^ ]*\).*/\1/p" <<<"$2"
}

header "BIND-signed ${ZONE} → signer strip → unsigned distribution"
dig_at primary "$ZONE" SOA +short >/dev/null 2>&1 \
  || skip "primary has no ${ZONE} (bootstrap / reset-primary-zones.sh + restart primary)"
dig_at signer "$ZONE" SOA +short >/dev/null 2>&1 \
  || skip "signer does not answer ${ZONE} (soft-reload signer after inline.toml update)"

mkdir -p "$DEMO_ROOT/tmp/bindsigned-strip"
prim_axfr="$DEMO_ROOT/tmp/bindsigned-strip/primary.axfr"
sig_axfr="$DEMO_ROOT/tmp/bindsigned-strip/signer.axfr"
dist_axfr="$DEMO_ROOT/tmp/bindsigned-strip/distribution.axfr"

echo "==> wait for BIND dnssec-policy signatures on primary"
prim_ok=0
for i in $(seq 1 "$WAIT"); do
  dig_at primary "$ZONE" AXFR +noall +answer >"$prim_axfr" 2>/dev/null || true
  counts="$(rr_counts "$prim_axfr")"
  if [[ "$(count_of dnskey "$counts")" -gt 0 && "$(count_of rrsig "$counts")" -gt 0 ]]; then
    prim_ok=1
    break
  fi
  sleep 1
done
echo "    primary: $counts"
[[ "$prim_ok" == "1" ]] \
  || fail "primary ${ZONE} never showed DNSKEY+RRSIG within ${WAIT}s (dnssec-policy / key-directory?)"

echo "==> wait for signer to serve stripped (unsigned) ${ZONE}"
sig_ok=0
for i in $(seq 1 "$WAIT"); do
  dig_at signer "$ZONE" AXFR +noall +answer >"$sig_axfr" 2>/dev/null || true
  counts="$(rr_counts "$sig_axfr")"
  if [[ "$(count_of dnskey "$counts")" == "0" \
     && "$(count_of rrsig "$counts")" == "0" \
     && "$(count_of nsec "$counts")" == "0" \
     && "$(count_of nsec3 "$counts")" == "0" ]] \
     && grep -q 'www\.bindsigned\.' "$sig_axfr"; then
    sig_ok=1
    break
  fi
  sleep 1
done
echo "    signer: $counts"
[[ "$sig_ok" == "1" ]] \
  || fail "signer ${ZONE} still has DNSSEC meta or missing www ($counts)"

if ctl zone "$ZONE" 2>/dev/null | grep -q '"dnssec_mode"[[:space:]]*:[[:space:]]*"unsign"'; then
  echo "    ctl zone dnssec_mode=unsign"
else
  echo "    (ctl zone dnssec_mode not asserted — older status JSON or soft-reload pending)"
fi

echo "==> wait for distribution to slave unsigned ${ZONE}"
dist_ok=0
for i in $(seq 1 "$WAIT"); do
  dig_at distribution "$ZONE" AXFR +noall +answer >"$dist_axfr" 2>/dev/null || true
  counts="$(rr_counts "$dist_axfr")"
  if [[ "$(count_of dnskey "$counts")" == "0" \
     && "$(count_of rrsig "$counts")" == "0" \
     && "$(count_of nsec "$counts")" == "0" \
     && "$(count_of nsec3 "$counts")" == "0" ]] \
     && grep -q 'www\.bindsigned\.' "$dist_axfr"; then
    dist_ok=1
    break
  fi
  sleep 1
done
echo "    distribution: $counts"
[[ "$dist_ok" == "1" ]] \
  || fail "distribution ${ZONE} still signed or missing www ($counts)"

echo "OK — primary BIND-signed; signer stripped; distribution unsigned"
