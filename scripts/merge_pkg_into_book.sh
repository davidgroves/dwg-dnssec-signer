#!/usr/bin/env bash
# Copy signed apt/dnf repo files into an mdBook output tree for a combined
# GitHub Pages artifact. Does not overwrite book/index.html.
#
# Usage:
#   ./scripts/merge_pkg_into_book.sh <pkg-out-dir> <book-dir>
set -euo pipefail

PKG="${1:?usage: $0 <pkg-out-dir> <book-dir>}"
BOOK="${2:?usage: $0 <pkg-out-dir> <book-dir>}"

[[ -d "$PKG" ]] || { echo "missing pkg out-dir: $PKG" >&2; exit 1; }
[[ -d "$BOOK" ]] || { echo "missing book dir: $BOOK" >&2; exit 1; }

cp -f "$PKG/gpg.key" "$BOOK/gpg.key"
[[ -f "$PKG/packages.html" ]] && cp -f "$PKG/packages.html" "$BOOK/packages.html"

shopt -s nullglob
for f in "$PKG"/*.sources "$PKG"/*.repo; do
  cp -f "$f" "$BOOK/$(basename "$f")"
done
shopt -u nullglob

if [[ -d "$PKG/deb" ]]; then
  rm -rf "$BOOK/deb"
  cp -a "$PKG/deb" "$BOOK/deb"
fi
if [[ -d "$PKG/rpm" ]]; then
  rm -rf "$BOOK/rpm"
  cp -a "$PKG/rpm" "$BOOK/rpm"
fi

echo "Merged package repo into $BOOK"
