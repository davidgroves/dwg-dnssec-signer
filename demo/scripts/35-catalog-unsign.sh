#!/usr/bin/env bash
# Catalog group → unsigned-secondary template (ingress.dnssec=unsign).
#
# Adds `m2.zones.catalog. PTR newmember.` plus
# `group.m2.zones.catalog. TXT "unsign-group"` and checks the signer serves
# `newmember.` with no DNSKEY / RRSIG / NSEC / NSEC3; then removes the group TXT
# and checks the member returns to the default signed-secondary (NSEC3 + RRSIG).
# Restores the catalog like 05-catalog-add-member.sh (m2 PTR, no group).
#
# Soft-skip (exit 0) when the lab is down. Exit 1 on a failed assertion.
#
#   ./demo/scripts/35-catalog-unsign.sh
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

MEMBER="newmember."
WAIT="${UNSIGN_CATALOG_WAIT:-150}"

need_secret
command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
compose ps --status running --services 2>/dev/null | grep -qx tools \
  || skip "lab tools container not running (cd demo && docker compose up -d)"

nudge() {
  tools sh -c "echo 'server primary 53
zone catalog.
send' | nsupdate -y 'hmac-sha512:${TSIG_NAME}:$(tsig_secret)'" >/dev/null 2>&1 || true
}

catalog_restore() {
  nsupdate_to primary >/dev/null 2>&1 <<'EOF2' || true
zone catalog.
update delete group.m2.zones.catalog. TXT
update add m2.zones.catalog. 3600 PTR newmember.
EOF2
}

rr_counts() {
  # rr_counts <axfr-file> → "dnskey=N rrsig=M nsec=K nsec3=P nsec3param=Q"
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

header "Catalog group unsign-group → unsigned-secondary on ${MEMBER}"
dig_at signer catalog. SOA +short >/dev/null 2>&1 || skip "signer does not answer catalog. (lab not ready)"
dig_at primary "$MEMBER" SOA +short | grep -q . || skip "primary has no ${MEMBER} zone (bootstrap / reset-primary-zones.sh)"

# Confirm the demo config exposes the mapping (soft check via ctl / logs if missing).
echo "==> reset: drop m2 PTR + group TXT, wait for signer to unload ${MEMBER}"
nsupdate_to primary <<'EOF'
zone catalog.
update delete m2.zones.catalog. PTR
update delete group.m2.zones.catalog. TXT
EOF
for i in $(seq 1 "$WAIT"); do
  if ! dig_at signer "$MEMBER" SOA +short 2>/dev/null | grep -q .; then
    break
  fi
  (( i % 15 == 0 )) && nudge
  sleep 1
done
dig_at signer "$MEMBER" SOA +short 2>/dev/null | grep -q . \
  && fail "signer still serves ${MEMBER} ${WAIT}s after catalog PTR removal"
echo "    ${MEMBER} unloaded"

trap 'catalog_restore' EXIT
echo "==> add m2 PTR + group TXT \"unsign-group\""
nsupdate_to primary <<'EOF'
zone catalog.
update add m2.zones.catalog. 3600 PTR newmember.
update add group.m2.zones.catalog. 3600 TXT "unsign-group"
EOF
for i in $(seq 1 "$WAIT"); do
  dig_at signer "$MEMBER" SOA +short 2>/dev/null | grep -q . && break
  (( i % 15 == 0 )) && nudge
  sleep 1
done
if ! dig_at signer "$MEMBER" SOA +short 2>/dev/null | grep -q .; then
  fail "signer did not load ${MEMBER} within ${WAIT}s (need unsigned-secondary + unsign-group in inline.toml; soft-reload signer)"
fi

mkdir -p "$DEMO_ROOT/tmp/catalog-unsign"
axfr="$DEMO_ROOT/tmp/catalog-unsign/unsign-member.axfr"
dig_at signer "$MEMBER" AXFR +noall +answer >"$axfr"
counts="$(rr_counts "$axfr")"
echo "    group=unsign-group: $counts"
[[ "$(count_of dnskey "$counts")" == "0" ]] || fail "unsign member still has DNSKEY ($counts)"
[[ "$(count_of rrsig "$counts")" == "0" ]] || fail "unsign member still has RRSIG ($counts)"
[[ "$(count_of nsec "$counts")" == "0" && "$(count_of nsec3 "$counts")" == "0" ]] \
  || fail "unsign member still has NSEC/NSEC3 ($counts)"
echo "    no DNSKEY/RRSIG/NSEC* — unsigned serving confirmed"

# ctl status should report dnssec_mode=unsign when available
if ctl zone "$MEMBER" 2>/dev/null | grep -q '"dnssec_mode"[[:space:]]*:[[:space:]]*"unsign"'; then
  echo "    ctl zone dnssec_mode=unsign"
else
  echo "    (ctl zone dnssec_mode not asserted — older status JSON or soft-reload pending)"
fi

echo "==> remove group TXT → member returns to signed-secondary"
nsupdate_to primary <<'EOF'
zone catalog.
update delete group.m2.zones.catalog. TXT
EOF
flipped=0
for i in $(seq 1 "$WAIT"); do
  dig_at signer "$MEMBER" AXFR +noall +answer >"$axfr" 2>/dev/null || true
  counts="$(rr_counts "$axfr")"
  if [[ "$(count_of dnskey "$counts")" -gt 0 && "$(count_of rrsig "$counts")" -gt 0 ]]; then
    flipped=1
    break
  fi
  (( i % 15 == 0 )) && nudge
  sleep 2
done
echo "    after group removal: $counts"
[[ "$flipped" == "1" ]] \
  || fail "${MEMBER} did not return to a signed template after group TXT removal ($counts)"
echo "    flipped back to signed-secondary"
trap - EXIT
catalog_restore
echo "OK — catalog group unsign-group selects unsigned-secondary; removal restores default signing"
