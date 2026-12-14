#!/usr/bin/env bash
# Optional: show BIND 9.21 tools can dnssec-verify an ML-DSA (alg 18) zonefile.
# Full live signer cutover to mldsa44 is left as an advanced exercise; this script
# signs a tiny zone offline with mldsa44 and verifies it inside the tools container.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

ROOT="$(cd "$DEMO_ROOT/.." && pwd)"
WORKDIR="$DEMO_ROOT/tmp/alg18"
mkdir -p "$WORKDIR/keys"

header "BIND version in tools container"
tools dnssec-verify -V || true

BIN="$ROOT/target/release/dwg-dnssec-signer"
if [[ ! -x "$BIN" ]]; then
  BIN="$ROOT/target/debug/dwg-dnssec-signer"
fi
if [[ ! -x "$BIN" ]]; then
  echo "Building offline signer…"
  (cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer)
  BIN="$ROOT/target/release/dwg-dnssec-signer"
fi

header "Keygen ML-DSA-44 CSK + offline sign"
"$BIN" keygen --zone alg18.example. --algorithm mldsa44 --role csk --out-dir "$WORKDIR/keys"
cat >"$WORKDIR/alg18.example.zone" <<'EOF'
alg18.example. 3600 IN SOA ns.alg18.example. admin.alg18.example. 1 7200 3600 1209600 3600
alg18.example. 3600 IN NS ns.alg18.example.
ns.alg18.example. 3600 IN A 192.0.2.18
EOF

"$BIN" sign \
  --zone alg18.example. \
  --denial nsec3 \
  --inception -1h \
  --memory-limit 64M \
  --input "$WORKDIR/alg18.example.zone" \
  --output "$WORKDIR/alg18.example.signed" \
  --key-dir "$WORKDIR/keys" \
  --tmpdir "$WORKDIR/tmp"

header "dnssec-verify -z inside BIND 9.21 tools container"
# Mount is via ./zones — copy signed file under zones for the tools volume
cp "$WORKDIR/alg18.example.signed" "$DEMO_ROOT/zones/alg18.example.signed"
tools dnssec-verify -o alg18.example -z -q /zones/alg18.example.signed
echo
echo "OK — BIND dnssec-verify accepted an alg-18 (ML-DSA-44) signed zone."
