#!/usr/bin/env bash
# Provision lab key-store zones:
#   keystore.      encrypted keys.redb ([zones.keys] backend = "database", kek_file)
#   pkcs8.         PKCS#8 PEM sidecar (keygen --key-format pkcs8)
#   keystore-tpm.  keys.redb with TPM-sealed KEK (kek_tpm vs lab swtpm; Linux only)
#
# Safe to re-run: keeps existing CSKs, keys.redb, KEK files, and sealed blobs.
# Live-state dumps stay in 27-restart-and-backup.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
KEYS="$DEMO/keys"
HSM="$DEMO/hsm"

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

tpm_bin() {
  # kek_tpm import needs --features tpm (Linux only).
  echo "==> Building dwg-dnssec-signer --features tpm for kek_tpm import" >&2
  (cd "$ROOT" && cargo build --quiet --release --locked --features tpm --bin dwg-dnssec-signer)
  echo "$ROOT/target/release/dwg-dnssec-signer"
}

mkdir -p "$KEYS/keystore" "$KEYS/pkcs8" "$KEYS/keystore-tpm"

echo "==> Encrypted key store CSK for keystore. (database backend)"
if compgen -G "$KEYS/keystore/Kkeystore+*" >/dev/null 2>&1; then
  echo "    keep keys in $KEYS/keystore"
else
  "$BIN" keygen --zone keystore. --algorithm ed25519 --role csk --out-dir "$KEYS/keystore"
  echo "    generated CSK in $KEYS/keystore"
fi

if [[ ! -f "$KEYS/keystore.kek" ]]; then
  # --kek-file must already exist (32 raw bytes or base64).
  openssl rand -base64 32 >"$KEYS/keystore.kek"
  chmod 600 "$KEYS/keystore.kek"
  echo "    wrote $KEYS/keystore.kek"
fi
if [[ -f "$KEYS/keystore.redb" ]] \
  && "$BIN" keys list --zone keystore. --backend database \
    --keys-db "$KEYS/keystore.redb" --kek-file "$KEYS/keystore.kek" \
    | grep -q 'tag='; then
  echo "    keep $KEYS/keystore.redb"
else
  rm -f "$KEYS/keystore.redb"
  "$BIN" keys import --zone keystore. --from-dir "$KEYS/keystore" \
    --backend database --keys-db "$KEYS/keystore.redb" --kek-file "$KEYS/keystore.kek"
  echo "    imported keystore. into $KEYS/keystore.redb"
fi

echo "==> PKCS#8 sidecar CSK for pkcs8."
if compgen -G "$KEYS/pkcs8/Kpkcs8+*.pem" >/dev/null 2>&1 \
  && grep -qiE '^Engine:[[:space:]]*pkcs8' "$KEYS/pkcs8"/Kpkcs8+*.private 2>/dev/null; then
  echo "    keep PKCS#8 keys in $KEYS/pkcs8"
else
  rm -f "$KEYS/pkcs8"/Kpkcs8+*
  "$BIN" keygen --zone pkcs8. --algorithm ed25519 --role csk \
    --key-format pkcs8 --out-dir "$KEYS/pkcs8"
  echo "    generated PKCS#8 CSK in $KEYS/pkcs8"
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "SKIP keystore-tpm.: TPM-sealed KEK is Linux only; unsupported on macOS" >&2
  exit 0
fi

echo "==> TPM-sealed key store for keystore-tpm. (swtpm kek_tpm)"
# 13-tpm.sh already started compose swtpm and wrote tpm-host.toml.
if [[ ! -f "$HSM/tpm-host.toml" ]]; then
  echo "missing $HSM/tpm-host.toml (run 13-tpm.sh first)" >&2
  exit 1
fi

if compgen -G "$KEYS/keystore-tpm/Kkeystore-tpm+*" >/dev/null 2>&1; then
  echo "    keep keys in $KEYS/keystore-tpm"
else
  "$BIN" keygen --zone keystore-tpm. --algorithm ed25519 --role csk \
    --out-dir "$KEYS/keystore-tpm"
  echo "    generated software CSK in $KEYS/keystore-tpm"
fi

# Do not re-open swtpm just to list: extra unseals can exhaust object
# contexts or trip DA lockout. Keep the DB when both files exist.
if [[ -f "$KEYS/keystore-tpm.redb" && -f "$KEYS/keystore-tpm.kek.tpm" ]]; then
  echo "    keep $KEYS/keystore-tpm.redb + keystore-tpm.kek.tpm"
else
  TPM_BIN="$(tpm_bin)"
  rm -f "$KEYS/keystore-tpm.redb" "$KEYS/keystore-tpm.kek.tpm"
  "$TPM_BIN" keys import --zone keystore-tpm. --from-dir "$KEYS/keystore-tpm" \
    --backend database --keys-db "$KEYS/keystore-tpm.redb" \
    --kek-tpm "$KEYS/keystore-tpm.kek.tpm" --kek-tpm-server swtpm \
    --hsm-config "$HSM/tpm-host.toml"
  echo "    imported keystore-tpm. into TPM-sealed $KEYS/keystore-tpm.redb"
  # Host import can leave swtpm transient contexts; restart so the signer can unseal.
  if (cd "$DEMO" && docker compose ps --status running --services 2>/dev/null | grep -qx swtpm); then
    (cd "$DEMO" && docker compose restart swtpm >/dev/null)
    for _ in $(seq 1 30); do
      bash -c "echo >/dev/tcp/127.0.0.1/2321" 2>/dev/null && break
      sleep 1
    done
  fi
fi

echo "==> Key store ready"
echo "    keystore.      backend=database  kek_file=/keys/keystore.kek"
echo "    pkcs8.         Engine: pkcs8 + PEM sidecar"
echo "    keystore-tpm.  backend=database  kek_tpm=/keys/keystore-tpm.kek.tpm"
echo "    Exercise: demo/scripts/45-keystore-keybundle.sh"
