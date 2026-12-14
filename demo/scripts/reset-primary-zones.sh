#!/usr/bin/env bash
# Restore demo/zones/primary from committed seeds and drop BIND journals.
# Safe to run with the lab stopped; BIND will rewrite journals on next UPDATE.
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
# Drop journals before chmod — they are often owned by the BIND container uid.
for jnl in "$PRIMARY"/*.jnl; do
  rm -f -- "$jnl" 2>/dev/null || true
done
shopt -u nullglob

chmod -R a+rwX "$PRIMARY" 2>/dev/null || true
if compgen -G "$PRIMARY"/*.jnl >/dev/null 2>&1; then
  echo "    warning: some *.jnl remain (permission); stop the lab or remove as root" >&2
else
  echo "    cleared *.jnl under $PRIMARY"
fi
echo "Done. Restart primary (and dependents) if the lab is running."
