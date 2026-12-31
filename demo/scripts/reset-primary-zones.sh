#!/usr/bin/env bash
# Restore demo/zones/primary from committed seeds and drop BIND journals.
# Safe to run with the lab stopped; BIND will rewrite journals on next UPDATE.
# SOA serials are set to unix time so a still-running signer (unsigned serial
# kept in live state) will AXFR the restored zone instead of ignoring serial 1.
#
#   ./demo/scripts/reset-primary-zones.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
SEEDS="$DEMO/zones/seeds"
PRIMARY="$DEMO/zones/primary"

if [[ ! -d "$SEEDS" ]]; then
  echo "missing $SEEDS" >&2
  exit 1
fi

mkdir -p "$PRIMARY"
echo "==> Restoring primary zones from $SEEDS"
shopt -s nullglob
for src in "$SEEDS"/*.zone; do
  base="$(basename "$src")"
  cp -f -- "$src" "$PRIMARY/$base"
  echo "    $base"
done
# Seeds ship serial 1. Live state on the signer does not rewind with the files.
SERIAL="$(date +%s)"
echo "==> Setting restored SOA serials to $SERIAL"
for zf in "$PRIMARY"/*.zone; do
  awk -v s="$SERIAL" '
    BEGIN { done = 0 }
    !done && $0 ~ /;[[:space:]]*serial/ {
      sub(/[0-9]+/, s)
      done = 1
    }
    { print }
  ' "$zf" >"${zf}.tmp"
  mv "${zf}.tmp" "$zf"
done
echo "==> Generating ~100k-owner zonemd-merkle3. working set"
"$DEMO/scripts/zonemd-merkle3-00-genzone.sh"
# genzone writes SOA serial 1 with no "; serial" comment.
awk -v s="$SERIAL" '
  BEGIN { done = 0 }
  !done && tolower($0) ~ /[[:space:]]soa[[:space:]]/ {
    sub(/[[:space:]][0-9]+[[:space:]]/, " " s " ")
    done = 1
  }
  { print }
' "$PRIMARY/zonemd-merkle3.zone" >"$PRIMARY/zonemd-merkle3.zone.tmp"
mv "$PRIMARY/zonemd-merkle3.zone.tmp" "$PRIMARY/zonemd-merkle3.zone"
echo "==> Signing importzonemd. primary with SIMPLE ZONEMD"
"$DEMO/scripts/importzonemd-sign-primary.sh"
# Drop journals / inline-signing artifacts before chmod — often owned by BIND uid.
for jnl in "$PRIMARY"/*.jnl "$PRIMARY"/*.signed "$PRIMARY"/*.signed.jnl; do
  rm -f -- "$jnl" 2>/dev/null || true
done
# BIND dnssec-policy key dir for bindsigned. (regenerated on next named start).
rm -rf -- "$PRIMARY/keys/bindsigned" 2>/dev/null || true
mkdir -p "$PRIMARY/keys/bindsigned"
shopt -u nullglob

chmod -R a+rwX "$PRIMARY" 2>/dev/null || true
if compgen -G "$PRIMARY"/*.jnl >/dev/null 2>&1 \
  || compgen -G "$PRIMARY"/*.signed >/dev/null 2>&1; then
  echo "    warning: some *.jnl/*.signed remain (permission); stop the lab or remove as root" >&2
else
  echo "    cleared *.jnl / *.signed under $PRIMARY"
fi
echo "Done. Restart primary (and dependents) if the lab is running."
