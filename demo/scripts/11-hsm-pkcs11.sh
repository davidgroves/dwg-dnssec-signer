#!/usr/bin/env bash
# Init SoftHSM token and provision an ECDSA P-256 CSK for pkcs11 via PKCS#11.
# Private material stays in SoftHSM; BIND .key/.private under keys/pkcs11 are
# Engine: pkcs11 pointers. Requires softhsm2-util + SoftHSM module + Rust (--features hsm).
#
# Safe to re-run: keeps an existing Kpkcs11+013+* pair; reinits token only if missing.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
HSM="$DEMO/hsm"
KEYS="$DEMO/keys/pkcs11"
ZONE="pkcs11."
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

# Container-facing conf (compose mounts demo/hsm → /hsm, SOFTHSM2_CONF=/hsm/softhsm2.conf).
cat >"$HSM/softhsm2.conf" <<EOF
directories.tokendir = /hsm/tokens
objectstore.backend = file
log.level = INFO
EOF

# Host-facing conf for this script (same token files, absolute tokendir).
HOST_CONF="$HSM/softhsm2.host.conf"
cat >"$HOST_CONF" <<EOF
directories.tokendir = $HSM/tokens
objectstore.backend = file
log.level = INFO
EOF
export SOFTHSM2_CONF="$HOST_CONF"

if ! softhsm2-util --show-slots 2>/dev/null | grep -q 'dwg-demo'; then
  softhsm2-util --init-token --slot 0 --label dwg-demo --pin 1234 --so-pin 1234
fi

cat >"$HSM/hsm.toml" <<EOF
[[pkcs11]]
id = "softhsm"
module = "$MODULE"
token_label = "dwg-demo"
pin = "1234"
EOF

# Drop leftover file-backed Ed25519 CSKs if someone ran a generic keygen here.
shopt -s nullglob
for f in "$KEYS"/Kpkcs11+015+*; do
  echo "    removing file key $f"
  rm -f "$f"
done
shopt -u nullglob

if compgen -G "$KEYS/Kpkcs11+013+*" >/dev/null 2>&1; then
  echo "==> SoftHSM PKCS#11 CSK already present under $KEYS (keep)"
else
  echo "==> Provisioning SoftHSM PKCS#11 CSK for $ZONE"
  (cd "$ROOT" && cargo run --quiet --features hsm -- keygen \
    --zone "$ZONE" \
    --algorithm 13 \
    --role csk \
    --engine pkcs11 \
    --hsm-server softhsm \
    --hsm-config "$HSM/hsm.toml" \
    --out-dir "$KEYS")
fi

echo "==> SoftHSM PKCS#11 ready"
echo "    Zone: pkcs11. (Engine: pkcs11 / Server: softhsm)"
echo "    Keys: $KEYS"
echo "    Rollover: ctl rollover-start pkcs11. --method csk"
echo "    Docs: demo/config/hsm/README.md"
