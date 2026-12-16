#!/usr/bin/env bash
# Mint a CSK for a zone into key-dir.
# Usage: make_zone_keys.sh <apex> <alg> <key-dir>
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

require_cmd dwg-dnssec-signer

APEX="${1:-}"
ALG="${2:-}"
KEY_DIR="${3:-}"
[[ -n "$APEX" && -n "$ALG" && -n "$KEY_DIR" ]] || die "usage: $0 <apex> <alg> <key-dir>"
mkdir -p "$KEY_DIR"
dwg-dnssec-signer keygen --zone "$APEX" --algorithm "$ALG" --role csk --out-dir "$KEY_DIR"
log "keys in $KEY_DIR: $(ls "$KEY_DIR"/K*.key 2>/dev/null | xargs -n1 basename | tr '\n' ' ')"
