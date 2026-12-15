#!/bin/sh
# Reject unless the zonefile contains at least one RRSIG (signed review).
set -eu
test -n "${DWG_ZONEFILE:-}"
test -f "$DWG_ZONEFILE"
grep -q ' RRSIG \|	RRSIG ' "$DWG_ZONEFILE"
