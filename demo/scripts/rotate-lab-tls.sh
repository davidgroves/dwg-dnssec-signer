#!/usr/bin/env bash
# Remint the shared lab CA and recreate TLS consumers.
# Lab-only PEMs; never reuse outside this compose stack.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
TLS="$DEMO/tls"
CERTS="$DEMO/hsm/kmip"

# shellcheck source=lab-tls-lib.sh
source "$DEMO/scripts/lab-tls-lib.sh"

echo "==> Rotate shared lab CA"
lab_tls_rotate_all "$TLS" "$CERTS"
echo "    CA fingerprint: $(openssl x509 -in "$TLS/ca.crt" -noout -fingerprint -sha256)"

if docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
else
  echo "docker compose not found; PEMs rotated, recreate consumers yourself" >&2
  exit 0
fi

echo "==> Recreate primary, kms, signer, Knot XoT, Knot DoQ"
(
  cd "$DEMO"
  "${COMPOSE[@]}" up -d --force-recreate --no-deps primary kms signer \
    distribution-knot-xot distribution-knot-doq
)

echo "Rotated lab TLS. Wait for primary/signer/Knot health, then run scripts 15, 16, 48, 49, and 50."
