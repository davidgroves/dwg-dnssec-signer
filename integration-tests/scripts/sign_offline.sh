#!/usr/bin/env bash
# Offline sign a small zone with independent verify.
# Usage: sign_offline.sh --zone APEX --input IN --output OUT --key-dir DIR
#                        [--denial nsec|nsec3] [--nsec3-opt-out] [--no-verify]
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

require_cmd dwg-dnssec-signer

ZONE=""
INPUT=""
OUTPUT=""
KEY_DIR=""
DENIAL="nsec3"
OPT_OUT=0
VERIFY=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zone) ZONE="$2"; shift 2 ;;
    --input) INPUT="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --key-dir) KEY_DIR="$2"; shift 2 ;;
    --denial) DENIAL="$2"; shift 2 ;;
    --nsec3-opt-out) OPT_OUT=1; shift ;;
    --no-verify) VERIFY=0; shift ;;
    *) die "unknown arg: $1" ;;
  esac
done

[[ -n "$ZONE" && -n "$INPUT" && -n "$OUTPUT" && -n "$KEY_DIR" ]] \
  || die "need --zone --input --output --key-dir"

ARGS=(
  sign
  --zone "$ZONE"
  --input "$INPUT"
  --output "$OUTPUT"
  --key-dir "$KEY_DIR"
  --denial "$DENIAL"
  --memory-limit 256M
)
if [[ "$OPT_OUT" -eq 1 ]]; then
  ARGS+=(--nsec3-opt-out)
fi

dwg-dnssec-signer "${ARGS[@]}"
log "signed $OUTPUT"

if [[ "$VERIFY" -eq 1 ]]; then
  "$SCRIPT_DIR/verify_zonefile.sh" "$ZONE" "$OUTPUT" "$KEY_DIR"
fi
