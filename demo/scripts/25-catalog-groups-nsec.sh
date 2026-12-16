#!/usr/bin/env bash
# Denial-of-existence variants beyond the headline NSEC3 opt-out lab zones.
#
#   A. Catalog group → NSEC template (lab zone `newmember.`). inline.toml defines
#      `[catalogs.groups] "nsec-group" = "nsec-secondary"` but no lab zone uses it.
#      This script adds `m2.zones.catalog. PTR newmember.` plus
#      `group.m2.zones.catalog. TXT "nsec-group"` on the primary and checks the signer
#      serves `newmember.` with NSEC (no NSEC3 / NSEC3PARAM); then removes the group TXT
#      and checks the member flips to the catalog default (NSEC3 opt-out, flags=1).
#      It leaves the catalog as 05-catalog-add-member.sh does (m2 PTR present, no group).
#      Side effect: `newmember.` is briefly unloaded; the `changer` service may log a
#      failed wait for it during that window.
#   B. Full NSEC3 (no opt-out) vs opt-out with a deep empty-non-terminal chain
#      (RFC 5155): throwaway live daemon (live-lib.sh), no inline.toml change. Fixture owner
#      a.b.c.d.<zone> creates ENTs b.c.d / c.d / d. Expected NSEC3 owners:
#        no opt-out = apex, ns, www, a.b.c.d, b.c.d, c.d, d, del (insecure delegation)  → 8
#        opt-out    = same minus del                                                     → 7
#      Each case also verified by in-tree `verify` and BIND `dnssec-verify -z`.
#
# Soft-skip (exit 0) when the lab is down. Exit 1 on a failed assertion.
#
#   ./demo/scripts/25-catalog-groups-nsec.sh
#   NSEC_SKIP_CATALOG=1 ./demo/scripts/25-catalog-groups-nsec.sh   # part B only
#   NSEC_SKIP_NSEC3=1 ./demo/scripts/25-catalog-groups-nsec.sh     # part A only
#   NSEC_CASES=optout ./demo/scripts/25-catalog-groups-nsec.sh     # one part-B case (full|optout)
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

SKIP_A="${NSEC_SKIP_CATALOG:-0}"
SKIP_B="${NSEC_SKIP_NSEC3:-0}"
MEMBER="newmember."
WAIT="${NSEC_CATALOG_WAIT:-150}"

need_secret
command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
compose ps --status running --services 2>/dev/null | grep -qx tools \
  || skip "lab tools container not running (cd demo && docker compose up -d)"

denial_counts() {
  # denial_counts <axfr-file> → "nsec=N nsec3=M nsec3param=K optout=<0|1|?>"
  awk '
    $4=="NSEC"  {n++}
    $4=="NSEC3" {m++; if (flags=="") flags=$6}
    $4=="NSEC3PARAM" {p++}
    END {printf "nsec=%d nsec3=%d nsec3param=%d flags=%s\n", n, m, p, (flags==""?"-":flags)}
  ' "$1"
}

count_of() {
  # count_of <key> <counts-line>
  sed -n "s/.*\b$1=\([^ ]*\).*/\1/p" <<<"$2"
}

nudge() {
  # Best-effort: ask the signer to look at the catalog now (refresh_secs=15 otherwise).
  tools sh -c "echo 'server primary 53
zone catalog.
send' | nsupdate -y 'hmac-sha512:${TSIG_NAME}:$(tsig_secret)'" >/dev/null 2>&1 || true
}

catalog_restore() {
  # Leave the catalog like 05-catalog-add-member.sh does: m2 PTR present, no group TXT.
  nsupdate_to primary >/dev/null 2>&1 <<'EOF2' || true
zone catalog.
update delete group.m2.zones.catalog. TXT
update add m2.zones.catalog. 3600 PTR newmember.
EOF2
}

# =============================================================================
part_a() {
  header "A. Catalog group nsec-group → NSEC template on ${MEMBER}"
  dig_at signer catalog. SOA +short >/dev/null 2>&1 || skip "signer does not answer catalog. (lab not ready)"
  dig_at primary "$MEMBER" SOA +short | grep -q . || skip "primary has no ${MEMBER} zone (bootstrap / reset-primary-zones.sh)"

  echo "==> reset: drop m2 PTR + group TXT, wait for signer to unload ${MEMBER}"
  nsupdate_to primary <<'EOF'
zone catalog.
update delete m2.zones.catalog. PTR
update delete group.m2.zones.catalog. TXT
EOF
  local i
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
  echo "==> add m2 PTR + group TXT \"nsec-group\""
  nsupdate_to primary <<'EOF'
zone catalog.
update add m2.zones.catalog. 3600 PTR newmember.
update add group.m2.zones.catalog. 3600 TXT "nsec-group"
EOF
  for i in $(seq 1 "$WAIT"); do
    dig_at signer "$MEMBER" SOA +short 2>/dev/null | grep -q . && break
    (( i % 15 == 0 )) && nudge
    sleep 1
  done
  if ! dig_at signer "$MEMBER" SOA +short 2>/dev/null | grep -q .; then
    fail "signer did not load ${MEMBER} within ${WAIT}s of the nsec-group catalog update (check: docker compose logs signer | grep -E 'zone.refresh|denial_realign')"
  fi

  mkdir -p "$DEMO_ROOT/tmp/catalog-groups"
  local axfr="$DEMO_ROOT/tmp/catalog-groups/nsec-member.axfr" counts
  dig_at signer "$MEMBER" AXFR +noall +answer >"$axfr"
  counts="$(denial_counts "$axfr")"
  echo "    group=nsec-group: $counts"
  [[ "$(count_of nsec "$counts")" -gt 0 ]] || fail "no NSEC records in ${MEMBER} AXFR under nsec-group"
  [[ "$(count_of nsec3 "$counts")" == "0" && "$(count_of nsec3param "$counts")" == "0" ]] \
    || fail "${MEMBER} under nsec-group still has NSEC3/NSEC3PARAM ($counts)"
  cp "$axfr" "$DEMO_ROOT/zones/catalog-group-nsec.signed"
  tools dnssec-verify -o "${MEMBER%.}" -z -q /zones/catalog-group-nsec.signed \
    || fail "BIND dnssec-verify rejected the NSEC member zone"
  echo "    NSEC denial confirmed; BIND dnssec-verify ok"

  echo "==> remove group TXT → member returns to catalog default template (NSEC3 opt-out)"
  nsupdate_to primary <<'EOF'
zone catalog.
update delete group.m2.zones.catalog. TXT
EOF
  local flipped=0
  for i in $(seq 1 "$WAIT"); do
    dig_at signer "$MEMBER" AXFR +noall +answer >"$axfr" 2>/dev/null || true
    counts="$(denial_counts "$axfr")"
    if [[ "$(count_of nsec3param "$counts")" -gt 0 && "$(count_of nsec3 "$counts")" -gt 0 ]]; then
      flipped=1
      break
    fi
    (( i % 15 == 0 )) && nudge
    sleep 2
  done
  echo "    after group removal: $counts"
  [[ "$flipped" == "1" ]] \
    || fail "${MEMBER} did not switch back to NSEC3 after the group TXT was removed ($counts)"
  [[ "$(count_of flags "$counts")" == "1" ]] \
    || fail "default template should be NSEC3 opt-out (flags=1), got flags=$(count_of flags "$counts")"
  echo "    flipped to NSEC3 opt-out (default template signed-secondary)"
  trap - EXIT
  catalog_restore
  echo "    OK — catalog group nsec-group selects the NSEC template; removal restores the default"
}

# =============================================================================
verify_hard() {
  # verify_hard <label> <cmd...> — must succeed (bitmap mismatches are fatal).
  local label="$1" out rc=0
  shift
  out="$("$@" 2>&1)" || rc=$?
  if [[ "$rc" == "0" ]]; then
    echo "    $label: ok"
    return 0
  fi
  printf '%s\n' "$out" >&2
  fail "$label failed"
}

nsec3_case() {
  # nsec3_case <tag> <opt_out true|false> <expected NSEC3 owners> <expected flags>
  local tag="$1" optout="$2" want="$3" wflags="$4" zone counts algs
  zone="${tag}.nsec3.example."
  live_init "$tag"
  header "B. ${tag}: nsec3 opt_out=${optout} on ${zone}"
  live_keygen "$zone" 13 csk
  cat >"$LIVE_DIR/zone.zone" <<EOF
${zone} 3600 IN SOA ns.${zone} admin.${zone} 1 7200 3600 1209600 3600
${zone} 3600 IN NS ns.${zone}
ns.${zone} 3600 IN A 192.0.2.53
www.${zone} 300 IN A 192.0.2.80
a.b.c.d.${zone} 300 IN A 192.0.2.90
del.${zone} 3600 IN NS ns.del.${zone}
ns.del.${zone} 3600 IN A 192.0.2.99
EOF
  live_write_config "$zone" <<EOF
[zones.denial]
mode = "nsec3"
opt_out = ${optout}
[zones.signing]
journal = 32
inception = "now-1h"
expiration = "now+14d"
EOF
  live_start "$zone"
  live_axfr "$zone" "$LIVE_DIR/case.axfr"
  counts="$(denial_counts "$LIVE_DIR/case.axfr")"
  echo "    $counts"
  [[ "$(count_of nsec "$counts")" == "0" ]] || fail "${tag}: unexpected NSEC records in an NSEC3 zone"
  [[ "$(count_of nsec3param "$counts")" == "1" ]] || fail "${tag}: expected exactly one NSEC3PARAM ($counts)"
  [[ "$(count_of nsec3 "$counts")" == "$want" ]] \
    || fail "${tag}: expected $want NSEC3 owners (ENTs d/c.d/b.c.d included), got $(count_of nsec3 "$counts")"
  [[ "$(count_of flags "$counts")" == "$wflags" ]] \
    || fail "${tag}: expected NSEC3 flags=$wflags, got $(count_of flags "$counts")"
  echo "    NSEC3 owners=$want flags=$wflags (deep ENT chain present; opt-out=${optout})"
  cp "$LIVE_DIR/case.axfr" "$DEMO_ROOT/zones/nsec3-${tag}.signed"
  # ENT bitmaps are empty; insecure cuts are NS-only (RFC 5155 §7.1 / offline path).
  verify_hard "$tag in-tree verify" live_intree_verify "$zone" case.axfr
  verify_hard "$tag BIND dnssec-verify" tools dnssec-verify -o "${zone%.}" -z -q "/zones/nsec3-${tag}.signed"
  live_cleanup
  LIVE_STARTED=0
}

part_b() {
  local c
  for c in ${NSEC_CASES:-full optout}; do
    case "$c" in
      full) nsec3_case full false 8 0 ;;
      optout) nsec3_case optout true 7 1 ;;
      *) fail "unknown NSEC_CASES entry '$c' (full|optout)" ;;
    esac
  done
  echo
  echo "    OK — full NSEC3 keeps the insecure delegation; opt-out omits it; ENT chain d / c.d / b.c.d present in both"
}

[[ "$SKIP_A" == "1" ]] || part_a
[[ "$SKIP_B" == "1" ]] || part_b

echo
echo "OK — denial variants passed (catalog nsec-group$([[ "$SKIP_A" == "1" ]] && echo ' skipped'), full NSEC3 vs opt-out + deep ENT$([[ "$SKIP_B" == "1" ]] && echo ' skipped'))."
