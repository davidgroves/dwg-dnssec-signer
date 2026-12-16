#!/usr/bin/env bash
# Dump an AXFR to a presentation zonefile (strips trailing SOA bookend).
# Usage: axfr_dump.sh <host:port|@addr> <apex> <outfile>
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

require_cmd dig

ADDR="${1:-}"
APEX="${2:-}"
OUT="${3:-}"
[[ -n "$ADDR" && -n "$APEX" && -n "$OUT" ]] || die "usage: $0 <addr> <apex> <outfile>"

APEX="${APEX%.}."
# Accept host:port or bare host
if [[ "$ADDR" == *:* && "$ADDR" != \[* ]]; then
  HOST="${ADDR%:*}"
  PORT="${ADDR##*:}"
  DIG_AT=("${HOST}" -p "$PORT")
else
  DIG_AT=("$ADDR")
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

dig +tcp +noall +answer +onesoa @"${DIG_AT[@]}" "$APEX" AXFR > "$TMP" \
  || die "AXFR failed for $APEX @${DIG_AT[*]}"

# dig +onesoa already drops the trailing SOA; keep the file.
grep -v '^;' "$TMP" | grep -v '^$' > "$OUT" || true
[[ -s "$OUT" ]] || die "empty AXFR for $APEX"
log "AXFR dumped: $OUT ($(wc -l < "$OUT") lines)"
