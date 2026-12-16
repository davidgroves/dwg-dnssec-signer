#!/usr/bin/env bash
# Dump IXFR from serial OLD to current into a presentation file.
# Usage: ixfr_dump.sh <host:port> <apex> <old-serial> <outfile>
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

require_cmd dig

ADDR="${1:-}"
APEX="${2:-}"
OLD="${3:-}"
OUT="${4:-}"
[[ -n "$ADDR" && -n "$APEX" && -n "$OLD" && -n "$OUT" ]] \
  || die "usage: $0 <addr> <apex> <old-serial> <outfile>"

APEX="${APEX%.}."
HOST="${ADDR%:*}"
PORT="${ADDR##*:}"

# IXFR query: dig ixfr=SERIAL
dig +tcp +noall +answer @"$HOST" -p "$PORT" "$APEX" "IXFR=$OLD" > "$OUT.raw" \
  || die "IXFR failed"
grep -v '^;' "$OUT.raw" | grep -v '^$' > "$OUT" || true
[[ -s "$OUT" ]] || die "empty IXFR response"
# Count type SOA only (not "RRSIG SOA …"); AXFR fallback has exactly two SOAs.
soa_count="$(awk 'BEGIN{IGNORECASE=1} tolower($0) ~ /[[:space:]]in[[:space:]]soa[[:space:]]/ {c++} END{print c+0}' "$OUT")"
log "IXFR dump: $OUT (soa_rrs=$soa_count)"
# Dig output kept as "$OUT.raw"; presentation (no comments) is "$OUT".
