#!/usr/bin/env bash
# Sign lab zone importzonemd. for the BIND primary, including SIMPLE ZONEMD.
# BIND 9.21 can serve and check ZONEMD; it does not generate the RR.
# Runtime primary file is gitignored; reset-primary-zones.sh restores the
# unsigned seed first, then this script writes the signed+ZONEMD image.
#
#   ./demo/scripts/importzonemd-sign-primary.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
ZONE="importzonemd."
SEED="$DEMO/zones/seeds/importzonemd.zone"
PRIMARY_ZONE="$DEMO/zones/primary/importzonemd.zone"
KEYDIR="$DEMO/keys/importzonemd-primary"

BIN="$(command -v dwg-dnssec-signer || true)"
if [[ -z "$BIN" ]]; then
  if [[ -x "$ROOT/target/release/dwg-dnssec-signer" ]]; then
    BIN="$ROOT/target/release/dwg-dnssec-signer"
  elif [[ -x "$ROOT/target/debug/dwg-dnssec-signer" ]]; then
    BIN="$ROOT/target/debug/dwg-dnssec-signer"
  else
    echo "Building dwg-dnssec-signer (release)…"
    (cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer)
    BIN="$ROOT/target/release/dwg-dnssec-signer"
  fi
fi

mkdir -p "$KEYDIR" "$DEMO/zones/primary"
if ! compgen -G "$KEYDIR/Kimportzonemd+*" >/dev/null 2>&1; then
  "$BIN" keygen --zone "$ZONE" --algorithm ed25519 --role csk --out-dir "$KEYDIR"
  echo "    generated primary CSK in $KEYDIR"
fi

soa_serial() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(r";\s*serial", text, re.I)
if m:
    line = text[text.rfind("\n", 0, m.start()) + 1 : m.start()]
    nums = re.findall(r"\d+", line)
    if nums:
        print(nums[-1])
        raise SystemExit
m = re.search(r"SOA\s+\S+\s+\S+\s*\(?\s*(\d+)", text, re.I | re.S)
print(m.group(1) if m else "")
PY
}

stamp_serial() {
  local file="$1" serial="$2"
  awk -v s="$serial" '
    BEGIN { done = 0 }
    !done && $0 ~ /;[[:space:]]*serial/ { sub(/[0-9]+/, s); done = 1 }
    { print }
  ' "$file" >"${file}.tmp"
  mv "${file}.tmp" "$file"
}

INPUT="$PRIMARY_ZONE"
serial=""
if [[ -f "$INPUT" ]]; then
  serial="$(soa_serial "$INPUT")"
fi
# Always sign from the unsigned seed so a previous signed image cannot nest.
cp -f -- "$SEED" "$INPUT"
if [[ -n "${serial:-}" && "$serial" =~ ^[0-9]+$ ]]; then
  stamp_serial "$INPUT" "$serial"
fi

OUT="${PRIMARY_ZONE}.signed.tmp"
rm -f -- "$OUT"
"$BIN" sign \
  --zone "$ZONE" \
  --input "$INPUT" \
  --output "$OUT" \
  --key-dir "$KEYDIR" \
  --denial nsec \
  --serial keep \
  --zonemd sha384 \
  --zonemd-scheme simple \
  --memory-limit 256M
mv -f -- "$OUT" "$PRIMARY_ZONE"
chmod a+rw "$PRIMARY_ZONE" 2>/dev/null || true
echo "    signed $PRIMARY_ZONE with SIMPLE ZONEMD"
