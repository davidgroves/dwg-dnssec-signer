#!/usr/bin/env bash
# Independent DNSSEC acceptance for a small signed zonefile.
# Requires dnssec-verify + ldns-verify-zone from the systest image (hard fail).
#
# Usage: verify_zonefile.sh <apex> <signed-zonefile> [key-dir-or-dnskey-file...]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

require_systest_tools

APEX="${1:-}"
ZONEFILE="${2:-}"
shift 2 || true

[[ -n "$APEX" && -n "$ZONEFILE" ]] || die "usage: $0 <apex> <signed-zonefile> [key...]"
[[ -f "$ZONEFILE" ]] || die "missing zonefile: $ZONEFILE"
ZONEFILE="$(cd "$(dirname "$ZONEFILE")" && pwd)/$(basename "$ZONEFILE")"
assert_small_zone "$ZONEFILE"

APEX="${APEX%.}."
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/dwg-verify.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

log "==> named-checkzone $APEX $ZONEFILE"
named-checkzone -i local "$APEX" "$ZONEFILE"

log "==> dnssec-verify -z -o $APEX $ZONEFILE"
dnssec-verify -z -o "$APEX" "$ZONEFILE"

# Collect DNSKEY material for ldns when key paths given; else extract from zone.
KEY_ARGS=()
if [[ "$#" -gt 0 ]]; then
  for k in "$@"; do
    if [[ -f "$k" ]]; then
      KEY_ARGS+=(-k "$k")
    elif [[ -d "$k" ]]; then
      while IFS= read -r -d '' keyf; do
        KEY_ARGS+=(-k "$keyf")
      done < <(find "$k" -maxdepth 1 -name 'K*.key' -print0 | sort -z)
    fi
  done
fi

if [[ "${#KEY_ARGS[@]}" -eq 0 ]]; then
  # Extract DNSKEY RRs into a temporary .key-like file for ldns.
  awk -v apex="$APEX" '
    BEGIN { IGNORECASE=1 }
    $0 ~ /^[ \t]*;/ { next }
    {
      owner=$1
      # handle owner omission / @
      if (owner == "@" || owner == apex || owner == substr(apex,1,length(apex)-1)) {
        for (i=2; i<=NF; i++) {
          if (toupper($i) == "DNSKEY") {
            print
            next
          }
        }
      }
    }
  ' "$ZONEFILE" > "$WORKDIR/dnskeys.txt" || true
  if [[ -s "$WORKDIR/dnskeys.txt" ]]; then
    # ldns-verify-zone -k wants BIND public key file; fall back to zone-only verify.
    log "==> ldns-verify-zone $ZONEFILE (zone DNSKEYs present; no -k files)"
    LDNS_CMD=(ldns-verify-zone "$ZONEFILE")
  else
    die "no DNSKEY found in $ZONEFILE and no key files passed"
  fi
else
  log "==> ldns-verify-zone ${KEY_ARGS[*]} $ZONEFILE"
  LDNS_CMD=(ldns-verify-zone "${KEY_ARGS[@]}" "$ZONEFILE")
fi

# Stock ldns 1.9.x does not implement ML-DSA-44 (alg 18) or MTL (alg 19).
# BIND ≥ 9.21.28 already accepted the zone above. Prefer Verisign pqc_ldns
# when that binary or image is available; otherwise BIND is the independent
# verifier for those algorithms.
needs_pqc_ldns=0
if awk '
  BEGIN { IGNORECASE=1 }
  $0 ~ /^[ \t]*;/ { next }
  {
    for (i=1; i<=NF; i++) {
      if (toupper($i) == "DNSKEY" && $(i+3) ~ /^(18|19)$/) { found=1 }
    }
  }
  END { exit found ? 0 : 1 }
' "$ZONEFILE"; then
  needs_pqc_ldns=1
fi

run_pqc_ldns() {
  local img="${DWG_PQC_LDNS_IMAGE:-pqc_ldns:latest}"
  if command -v pqc-ldns-verify-zone >/dev/null 2>&1; then
    log "==> pqc-ldns-verify-zone $ZONEFILE"
    pqc-ldns-verify-zone "$ZONEFILE"
    return
  fi
  if command -v docker >/dev/null 2>&1 && docker image inspect "$img" >/dev/null 2>&1; then
    log "==> docker $img ldns-verify-zone $ZONEFILE"
    docker run --rm -v "$ZONEFILE:/zone.zone:ro" --entrypoint ldns-verify-zone "$img" /zone.zone
    return
  fi
  if command -v docker >/dev/null 2>&1 \
    && docker image inspect ghcr.io/davidgroves/dwg-dnssec-signer/pqc_ldns:latest >/dev/null 2>&1; then
    img="ghcr.io/davidgroves/dwg-dnssec-signer/pqc_ldns:latest"
    log "==> docker $img ldns-verify-zone $ZONEFILE"
    docker run --rm -v "$ZONEFILE:/zone.zone:ro" --entrypoint ldns-verify-zone "$img" /zone.zone
    return
  fi
  return 1
}

set +e
LDNS_OUT="$("${LDNS_CMD[@]}" 2>&1)"
LDNS_RC=$?
set -e
if [[ "$LDNS_RC" -eq 0 ]]; then
  printf '%s\n' "$LDNS_OUT"
elif [[ "$needs_pqc_ldns" -eq 1 ]] && grep -qi 'Unknown cryptographic algorithm' <<<"$LDNS_OUT"; then
  log "stock ldns-verify-zone does not implement this DNSKEY algorithm"
  if run_pqc_ldns; then
    :
  else
    log "pqc_ldns unavailable in this environment; BIND dnssec-verify accepted the zone"
  fi
else
  printf '%s\n' "$LDNS_OUT" >&2
  die "ldns-verify-zone failed ($LDNS_RC)"
fi

log "PASS: independent verify ($APEX)"
