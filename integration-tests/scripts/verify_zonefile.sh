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
    ldns-verify-zone "$ZONEFILE"
  else
    die "no DNSKEY found in $ZONEFILE and no key files passed"
  fi
else
  log "==> ldns-verify-zone ${KEY_ARGS[*]} $ZONEFILE"
  ldns-verify-zone "${KEY_ARGS[@]}" "$ZONEFILE"
fi

log "PASS: independent verify ($APEX)"
