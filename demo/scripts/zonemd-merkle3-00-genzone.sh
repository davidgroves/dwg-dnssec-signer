#!/usr/bin/env bash
# Generate the ~100k-owner unsigned working set for lab zone zonemd-merkle3.
# Bootstrap and reset-primary-zones.sh run this after restoring seeds.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
OWNERS="${ZONEMD_MERKLE3_OWNERS:-100000}"
SECURE_FRAC="${ZONEMD_MERKLE3_SECURE_FRAC:-0.025}"
OUT="$DEMO/zones/primary/zonemd-merkle3.zone"

BIN="${DWG_DNSSEC_SIGNER:-}"
if [[ -z "$BIN" ]]; then
  if command -v dwg-dnssec-signer >/dev/null 2>&1; then
    BIN="$(command -v dwg-dnssec-signer)"
  elif [[ -x "$ROOT/target/release/dwg-dnssec-signer" ]]; then
    BIN="$ROOT/target/release/dwg-dnssec-signer"
  elif [[ -x "$ROOT/target/debug/dwg-dnssec-signer" ]]; then
    BIN="$ROOT/target/debug/dwg-dnssec-signer"
  else
    echo "Building dwg-dnssec-signer (release)…"
    (cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer)
    BIN="$ROOT/target/release/dwg-dnssec-signer"
  fi
fi

mkdir -p "$DEMO/keys/zonemd-merkle3" "$(dirname "$OUT")"
if ! compgen -G "$DEMO/keys/zonemd-merkle3/Kzonemd-merkle3+*" >/dev/null 2>&1; then
  "$BIN" keygen --zone zonemd-merkle3. --algorithm ed25519 --role csk \
    --out-dir "$DEMO/keys/zonemd-merkle3"
fi

echo "==> genzone --owners $OWNERS --secure-frac $SECURE_FRAC -> $OUT"
"$BIN" genzone \
  --owners "$OWNERS" \
  --secure-frac "$SECURE_FRAC" \
  --apex zonemd-merkle3. \
  --ns ns.zonemd-merkle3.=10.66.0.30 \
  -o "$OUT" \
  --progress

find "$DEMO/zones/primary" -name 'zonemd-merkle3.zone.jnl' -delete 2>/dev/null || true
chmod a+rw "$OUT" || true

echo
echo "Wrote $OUT ($OWNERS owners)."
echo "Reload lab so primary + signer pick up the zone:"
echo "  cd demo && docker compose restart primary signer"
