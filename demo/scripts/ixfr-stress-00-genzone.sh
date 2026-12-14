#!/usr/bin/env bash
# Generate a large com-like zone for IXFR E2E pipeline stress.
#
# Default owners are intentionally aggressive (tens of millions). Override
# with IXFR_STRESS_OWNERS if the machine cannot hold the unsigned zone +
# BIND + redb working set. Release boxes should push toward 50M–100M.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
# 25M ≈ mid TLD-ish; raise for true release stress.
OWNERS="${IXFR_STRESS_OWNERS:-25000000}"
SECURE_FRAC="${IXFR_STRESS_SECURE_FRAC:-0.025}"
OUT="$DEMO/zones/primary/ixfrstress.example.zone"

BIN="${DWG_DNSSEC_SIGNER:-}"
if [[ -z "$BIN" ]]; then
  if [[ -x "$ROOT/target/release/dwg-dnssec-signer" ]]; then
    BIN="$ROOT/target/release/dwg-dnssec-signer"
  elif command -v dwg-dnssec-signer >/dev/null 2>&1; then
    BIN="$(command -v dwg-dnssec-signer)"
  else
    echo "Building dwg-dnssec-signer (release)…"
    (cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer)
    BIN="$ROOT/target/release/dwg-dnssec-signer"
  fi
fi

mkdir -p "$DEMO/keys/ixfrstress.example" "$(dirname "$OUT")"
if ! compgen -G "$DEMO/keys/ixfrstress.example/Kixfrstress.example+*" >/dev/null 2>&1; then
  "$BIN" keygen --zone ixfrstress.example. --algorithm ed25519 --role csk \
    --out-dir "$DEMO/keys/ixfrstress.example"
fi

echo "==> genzone --owners $OWNERS (secure-frac=$SECURE_FRAC) -> $OUT"
echo "    Expect multi-GiB output at 25M+; ensure disk headroom."
"$BIN" genzone \
  --owners "$OWNERS" \
  --secure-frac "$SECURE_FRAC" \
  --apex ixfrstress.example. \
  -o "$OUT" \
  --progress

find "$DEMO/zones/primary" -name 'ixfrstress.example.zone.jnl' -delete 2>/dev/null || true
chmod a+rw "$OUT" || true
BYTES=$(stat -c%s "$OUT" 2>/dev/null || stat -f%z "$OUT")
echo
echo "Wrote $OUT ($OWNERS owners, $BYTES bytes)."
echo "Reload lab (primary needs the new file; signer/secondary need empty data for clean AXFR bootstrap):"
echo "  cd demo && docker compose stop primary signer secondary"
echo "  docker compose rm -f -v secondary  # drop secondary-data volume if serials are stale"
echo "  docker volume rm dwg-inline-lab_secondary-data dwg-inline-lab_signer-data 2>/dev/null || true"
echo "  docker compose up -d"
echo "Then wait until dig @secondary ixfrstress.example SOA works, and run:"
echo "  ./scripts/ixfr_e2e_stress.py   # or demo/scripts/ixfr-stress-run.sh"
