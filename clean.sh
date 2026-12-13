#!/usr/bin/env bash
# Remove local spill / bench artifacts so the next sign or bench run starts clean.
# Does not touch comzone/, keys/, target/, or Cargo artifacts.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"

removed=0
rm_path() {
  local path="$1"
  if [[ -e "$path" || -L "$path" ]]; then
    echo "removing $path"
    rm -rf -- "$path"
    removed=$((removed + 1))
  fi
}

rm_path "$ROOT/tmp"
rm_path "$ROOT/spill"

# Leftover auto work dirs from killed runs or --skip-clean (under $TMPDIR).
SYS_TMP="${TMPDIR:-/tmp}"
SYS_TMP="${SYS_TMP%/}"
shopt -s nullglob
for path in \
  "$SYS_TMP"/dwg-dnssec-signer \
  "$SYS_TMP"/dwg-dnssec-signer-* \
  "$SYS_TMP"/dwg-dnssec-verify \
  "$SYS_TMP"/dwg-dnssec-verify-*
do
  rm_path "$path"
done
shopt -u nullglob

if [[ "$removed" -eq 0 ]]; then
  echo "nothing to clean"
else
  echo "cleaned $removed path(s)"
fi
