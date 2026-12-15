#!/bin/sh
# Always-approve review gate for dwg-dnssec-signer.
# Env: DWG_ZONE, DWG_SERIAL (signed), DWG_STAGE, DWG_ZONEFILE
set -eu
test -n "${DWG_ZONE:-}"
test -n "${DWG_STAGE:-}"
test -n "${DWG_ZONEFILE:-}"
test -f "$DWG_ZONEFILE"
exit 0
