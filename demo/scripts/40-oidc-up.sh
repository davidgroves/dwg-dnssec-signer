#!/usr/bin/env bash
# Bring up the optional Entra + oauth2-proxy front door for the control UI.
# Lab-only. Requires the main stack (signer / dual / ui-proxy) already running
# or starts it as part of this compose project.
#
#   ./demo/scripts/40-oidc-up.sh
#   # open http://127.0.0.1:19180/  → Sign in with Entra ID
#   # users: demo/config/entra/README.md  (writer@… / pass-writer)
#
# Restore basic auth:
#   ./demo/scripts/40-oidc-down.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEMO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$DEMO_DIR"

COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.auth.yml --profile auth)

echo "40-oidc-up: starting auth-gateway / entra / oauth2-proxy / auth-seed + OIDC Caddyfile…"
"${COMPOSE[@]}" up -d auth-gateway entra oauth2-proxy auth-seed ui-proxy

ENTRA_PORT="${ENTRA_PORT:-18444}"
UI_PORT="${SIGNER_UI_PORT:-19180}"
echo "40-oidc-up: waiting for directory import…"
# auth-seed exits 0 after import; poll discovery + a known user via admin is overkill —
# wait until oauth2-proxy answers on the gateway and entra discovery is up.
i=0
until curl -sf "http://127.0.0.1:${ENTRA_PORT}/6f89cf12-978b-4d23-ac18-9ef0c127cf87/v2.0/.well-known/openid-configuration" >/dev/null; do
  i=$((i + 1))
  if [[ "$i" -gt 90 ]]; then
    echo "40-oidc-up: entra discovery not ready on :${ENTRA_PORT}" >&2
    "${COMPOSE[@]}" logs --tail=80 entra auth-seed auth-gateway || true
    exit 1
  fi
  sleep 1
done

# Wait for auth-seed container to finish (import).
i=0
while "${COMPOSE[@]}" ps auth-seed --status running --quiet 2>/dev/null | grep -q .; do
  i=$((i + 1))
  if [[ "$i" -gt 90 ]]; then
    echo "40-oidc-up: auth-seed still running" >&2
    "${COMPOSE[@]}" logs --tail=80 auth-seed || true
    exit 1
  fi
  sleep 1
done
seed_rc="$("${COMPOSE[@]}" ps auth-seed --format '{{.ExitCode}}' 2>/dev/null | head -1 || true)"
if [[ -n "$seed_rc" && "$seed_rc" != "0" && "$seed_rc" != "<no value>" ]]; then
  echo "40-oidc-up: auth-seed exit ${seed_rc}" >&2
  "${COMPOSE[@]}" logs --tail=80 auth-seed || true
  exit 1
fi

# Reload Caddy so the OIDC Caddyfile is active.
"${COMPOSE[@]}" exec -T ui-proxy caddy reload --config /etc/caddy/Caddyfile 2>/dev/null \
  || "${COMPOSE[@]}" up -d --force-recreate ui-proxy

echo "40-oidc-up: ready"
echo "  UI:    http://127.0.0.1:${UI_PORT}/"
echo "  Entra: http://127.0.0.1:${ENTRA_PORT}/ (sign-in after oauth2-proxy redirect)"
echo "  Try:   writer@dns-zone-manager.test / pass-writer"
echo "  Down:  ./scripts/40-oidc-down.sh"
