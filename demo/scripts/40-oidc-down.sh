#!/usr/bin/env bash
# Tear down the optional OIDC front door and restore basic-auth Caddy.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEMO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$DEMO_DIR"

COMPOSE_AUTH=(docker compose -f docker-compose.yml -f docker-compose.auth.yml --profile auth)
COMPOSE=(docker compose -f docker-compose.yml)

echo "40-oidc-down: stopping entra / oauth2-proxy / auth-gateway / auth-seed…"
"${COMPOSE_AUTH[@]}" stop auth-seed oauth2-proxy entra auth-gateway 2>/dev/null || true
"${COMPOSE_AUTH[@]}" rm -f auth-seed oauth2-proxy entra auth-gateway 2>/dev/null || true

echo "40-oidc-down: restoring basic-auth ui-proxy…"
"${COMPOSE[@]}" up -d --force-recreate ui-proxy

echo "40-oidc-down: UI http://127.0.0.1:${SIGNER_UI_PORT:-19180}/ (demo / demo)"
