#!/usr/bin/env bash
# Init SoftHSM token and provision an ECDSA P-256 CSK for example.com via PKCS#11.
# Requires: softhsm2-util, SoftHSM module, Rust toolchain (example uses --features hsm).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
HSM="$DEMO/hsm"
KEYS="$DEMO/keys/example.com"
MODULE="${SOFTHSM_MODULE:-/usr/lib/softhsm/libsofthsm2.so}"
if [[ ! -e "$MODULE" && -e /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so ]]; then
  MODULE=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
fi

if [[ ! -e "$MODULE" ]]; then
  echo "SoftHSM module not found (set SOFTHSM_MODULE=)" >&2
  exit 1
fi
command -v softhsm2-util >/dev/null || {
  echo "softhsm2-util not on PATH" >&2
  exit 1
}

mkdir -p "$HSM/tokens" "$KEYS"
CONF="$HSM/softhsm2.conf"
cat >"$CONF" <<EOF
directories.tokendir = $HSM/tokens
objectstore.backend = file
log.level = INFO
EOF
export SOFTHSM2_CONF="$CONF"

if ! softhsm2-util --show-slots 2>/dev/null | grep -q 'dwg-demo'; then
  softhsm2-util --init-token --slot 0 --label dwg-demo --pin 1234 --so-pin 1234
fi

# Drop file-backed Ed25519 CSKs so the zone signs with the HSM key only.
shopt -s nullglob
for f in "$KEYS"/Kexample.com.+015+*; do
  echo "    removing file key $f"
  rm -f "$f"
done

(cd "$ROOT" && cargo run --quiet --features hsm --example hsm_softhsm_provision -- \
  --module "$MODULE" \
  --token-label dwg-demo \
  --pin 1234 \
  --zone example.com. \
  --out-dir "$KEYS" \
  --label example.com-csk \
  --server softhsm)

cat >"$HSM/hsm.toml" <<EOF
[[pkcs11]]
id = "softhsm"
module = "$MODULE"
token_label = "dwg-demo"
pin = "1234"
EOF

echo "==> SoftHSM ready (SOFTHSM2_CONF=$CONF)"
echo "    Merge [hsm] from demo/config/signer/inline-hsm-pkcs11.toml into inline.toml"
echo "    Mount $HSM into the signer and set SOFTHSM2_CONF=/hsm/softhsm2.conf"
echo "    Re-run 00-bootstrap.sh trust-anchor / DS steps for the new alg-13 key"
echo "    Rollover: ctl rollover-start example.com. --method csk  (auto CreateKeyPair on SoftHSM)"
echo "    Docs: demo/config/hsm/README.md (SoftHSM CSK rollover + KMIP CreateKeyPair)"
echo "    KMIP: see demo/config/hsm/README.md and compose --profile hsm"
