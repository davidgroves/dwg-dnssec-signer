#!/usr/bin/env bash
# Generate ~100k-owner com-like bench.example zone for the demo stack.
# Opt-in: casual compose keeps the tiny stub; run this before bench-01..03.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
OWNERS="${BENCH_OWNERS:-100000}"
SECURE_FRAC="${BENCH_SECURE_FRAC:-0.025}"
OUT="$DEMO/zones/primary/bench.example.zone"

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

mkdir -p "$DEMO/keys/bench.example" "$(dirname "$OUT")"
if ! compgen -G "$DEMO/keys/bench.example/Kbench.example+*" >/dev/null 2>&1; then
  "$BIN" keygen --zone bench.example. --algorithm ed25519 --role csk \
    --out-dir "$DEMO/keys/bench.example"
fi

echo "==> genzone --owners $OWNERS --secure-frac $SECURE_FRAC -> $OUT"
"$BIN" genzone \
  --owners "$OWNERS" \
  --secure-frac "$SECURE_FRAC" \
  --apex bench.example. \
  -o "$OUT" \
  --progress

# Drop primary journals so BIND reloads the new file content on restart.
find "$DEMO/zones/primary" -name 'bench.example.zone.jnl' -delete 2>/dev/null || true
chmod a+rw "$OUT" || true

echo
echo "Wrote $OUT ($OWNERS owners)."
echo "Reload lab so primary + signer pick up the zone:"
echo "  cd demo && docker compose restart primary signer"
echo "Then: ./scripts/bench-01-signing-speed.sh"
