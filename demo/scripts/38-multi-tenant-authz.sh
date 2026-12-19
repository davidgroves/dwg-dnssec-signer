#!/usr/bin/env bash
# Multi-tenant control-plane demo (Experimental).
#
# Two customers:
#   alpha → catalog alpha.catalog. (member shop.alpha.) + static legacy.alpha.
#   beta → catalog beta.catalog. (member shop.beta.)
#
# Asserts:
#   - platform break-glass lists every tenant zone
#   - an alpha API key sees only Alpha zones; Beta apexes are 404
#   - alpha-view can GET shop.alpha. but refresh/keyroll is 403
#   - alpha-ops can refresh shop.alpha.; Beta refresh is 404
#   - proxy IdP headers for alpha-ops / beta-ops stay in scope
#   - unmatched IdP groups get 403 once tenant groups exist
#
# Needs a signer rebuilt from this tree, with the tenant zones loaded
# (`00-bootstrap.sh`, `reset-primary-zones.sh`, recreate primary + signer).
# Soft-skip when the control API or tenant zones are missing.
#
#   ./demo/scripts/38-multi-tenant-authz.sh
#   SIGNER_CONTROL_URL=http://127.0.0.1:29101 ./demo/scripts/38-multi-tenant-authz.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

skip() {
  echo
  echo "SKIP: $*"
  exit 0
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

need_secret
[[ -f "$DEMO_ROOT/secrets/control.token" ]] || skip "no secrets/control.token (run 00-bootstrap.sh)"
command -v curl >/dev/null 2>&1 || skip "curl not on PATH"
command -v python3 >/dev/null 2>&1 || skip "python3 not on PATH"

CONTROL="${SIGNER_CONTROL_URL:-http://127.0.0.1:${SIGNER_CONTROL_PORT:-19101}}"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
ROOT="$(cd "$DEMO_ROOT/.." && pwd)"

if ! curl -sf "$CONTROL/health" >/dev/null; then
  skip "signer control API is not reachable at $CONTROL (rebuild this tree's signer and recreate the lab)"
fi

code_get() {
  # code_get <auth-header-args...> <path>
  local path="${!#}"
  local args=("${@:1:$#-1}")
  curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' "${args[@]}" "$CONTROL$path"
}

apexes_from_zones() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(z["apex"] for z in d.get("zones",[])))' "$1"
}

list_zones() {
  local dest="$1"
  shift
  local code
  code="$(curl -sS -o "$dest" -w '%{http_code}' "$@" "$CONTROL/v1/zones")"
  echo "$code"
}

host_ctl() {
  local bin=""
  if [[ -n "${DWG_INLINE_BIN:-}" && -x "$DWG_INLINE_BIN" ]]; then
    bin="$DWG_INLINE_BIN"
  elif [[ -x "$ROOT/target/debug/dwg-dnssec-signer-inline" ]]; then
    bin="$ROOT/target/debug/dwg-dnssec-signer-inline"
  elif [[ -x "$ROOT/target/release/dwg-dnssec-signer-inline" ]]; then
    bin="$ROOT/target/release/dwg-dnssec-signer-inline"
  elif command -v dwg-dnssec-signer-inline >/dev/null 2>&1; then
    bin="$(command -v dwg-dnssec-signer-inline)"
  fi
  if [[ -n "$bin" ]]; then
    "$bin" ctl --url "$CONTROL" "$@"
    return
  fi
  compose exec -T signer dwg-dnssec-signer-inline ctl \
    --url http://127.0.0.1:9101 "$@"
}

header "Wait for tenant zones on the signer"
ready=0
saw_platform=0
for i in $(seq 1 60); do
  code="$(list_zones /tmp/dwg-mt-wait.$$ -H "Authorization: Bearer $TOKEN" || true)"
  if [[ "$code" == "200" ]]; then
    all="$(apexes_from_zones /tmp/dwg-mt-wait.$$)"
    missing=""
    for z in alpha.catalog. shop.alpha. legacy.alpha. beta.catalog. shop.beta.; do
      [[ " $all " == *" $z "* ]] || missing="$missing $z"
    done
    if [[ -z "$missing" ]]; then
      ready=1
      echo "    tenant zones present"
      break
    fi
    # Old lab / signer without this tree's catalogs: platform zones are up,
    # tenant apexes never appear.
    if [[ " $all " == *" demo. "* ]]; then
      saw_platform=$((saw_platform + 1))
      if [[ "$saw_platform" -ge 8 && "$missing" == " alpha.catalog. shop.alpha. legacy.alpha. beta.catalog. shop.beta." ]]; then
        skip "signer is not listing tenant zones (bootstrap keys, reset-primary-zones.sh, recreate primary + signer from this tree)"
      fi
    fi
  fi
  sleep 1
done
if [[ "$ready" != "1" ]]; then
  skip "signer is not listing tenant zones (bootstrap keys, reset-primary-zones.sh, recreate primary + signer from this tree)"
fi

header "Platform break-glass sees every tenant zone"
code="$(list_zones /tmp/dwg-mt-all.$$ -H "Authorization: Bearer $TOKEN")"
[[ "$code" == "200" ]] || fail "break-glass /v1/zones HTTP $code"
all="$(apexes_from_zones /tmp/dwg-mt-all.$$)"
for z in alpha.catalog. shop.alpha. legacy.alpha. beta.catalog. shop.beta. demo.; do
  [[ " $all " == *" $z "* ]] || fail "break-glass missing $z in: $all"
done
echo "    listed: $all"

mint_key() {
  local name="$1" group="$2" privs="$3"
  local body
  body="$(python3 -c 'import json,sys; print(json.dumps({"name":sys.argv[1],"groups":[{"name":sys.argv[2],"privileges":sys.argv[3].split(",")}]}))' "$name" "$group" "$privs")"
  code="$(curl -sS -o /tmp/dwg-mt-mint.$$ -w '%{http_code}' \
    -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    -d "$body" "$CONTROL/v1/api-keys")"
  [[ "$code" == "200" ]] || fail "mint $name HTTP $code $(cat /tmp/dwg-mt-mint.$$)"
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["secret"])' /tmp/dwg-mt-mint.$$
}

header "Mint scoped API keys"
ALPHA_OPS="$(mint_key alpha-ops alpha view,operate,keyroll)"
ALPHA_VIEW="$(mint_key alpha-view alpha view)"
BETA_OPS="$(mint_key beta-ops beta view,operate,keyroll)"
echo "    minted alpha-ops / alpha-view / beta-ops"

expect() {
  local want="$1" got="$2" label="$3"
  [[ "$got" == "$want" ]] || fail "$label: HTTP $got (want $want) $(cat /tmp/dwg-mt-body.$$ 2>/dev/null || true)"
  echo "    $label → $got"
}

header "Alpha ops key is catalog-scoped"
code="$(list_zones /tmp/dwg-mt-alpha.$$ -H "X-API-Key: $ALPHA_OPS")"
[[ "$code" == "200" ]] || fail "alpha-ops /v1/zones HTTP $code"
alpha_list="$(apexes_from_zones /tmp/dwg-mt-alpha.$$)"
for z in alpha.catalog. shop.alpha. legacy.alpha.; do
  [[ " $alpha_list " == *" $z "* ]] || fail "alpha-ops missing $z in: $alpha_list"
done
for z in beta.catalog. shop.beta. demo. catalog.; do
  [[ " $alpha_list " != *" $z "* ]] || fail "alpha-ops leaked $z in: $alpha_list"
done
echo "    alpha-ops zones: $alpha_list"

code="$(code_get -H "X-API-Key: $ALPHA_OPS" /v1/zones/shop.alpha.)"
expect 200 "$code" "alpha-ops GET shop.alpha."
code="$(code_get -H "X-API-Key: $ALPHA_OPS" /v1/zones/shop.beta.)"
expect 404 "$code" "alpha-ops GET shop.beta."
code="$(code_get -H "X-API-Key: $ALPHA_OPS" /v1/zones/demo.)"
expect 404 "$code" "alpha-ops GET demo."

header "View cannot operate; ops can refresh own zone only"
code="$(code_get -H "X-API-Key: $ALPHA_VIEW" /v1/zones/shop.alpha.)"
expect 200 "$code" "alpha-view GET shop.alpha."
code="$(curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' \
  -H "X-API-Key: $ALPHA_VIEW" -H "Content-Type: application/json" \
  -d '{"force":true}' "$CONTROL/v1/zones/shop.alpha./refresh")"
expect 403 "$code" "alpha-view refresh shop.alpha."
code="$(curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' \
  -X PUT -H "X-API-Key: $ALPHA_VIEW" -H "Content-Type: application/json" \
  -d '{"preset":"manual","reason":"tenant-demo"}' \
  "$CONTROL/v1/zones/shop.alpha./rollover/strategy")"
expect 403 "$code" "alpha-view strategy PUT shop.alpha."

code="$(curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' \
  -H "X-API-Key: $ALPHA_OPS" -H "Content-Type: application/json" \
  -d '{"force":true}' "$CONTROL/v1/zones/shop.alpha./refresh")"
[[ "$code" != "403" && "$code" != "404" ]] || fail "alpha-ops refresh shop.alpha. HTTP $code $(cat /tmp/dwg-mt-body.$$)"
echo "    alpha-ops refresh shop.alpha. → $code"
code="$(curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' \
  -H "X-API-Key: $ALPHA_OPS" -H "Content-Type: application/json" \
  -d '{"force":true}' "$CONTROL/v1/zones/shop.beta./refresh")"
expect 404 "$code" "alpha-ops refresh shop.beta."
code="$(curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' \
  -X PUT -H "X-API-Key: $ALPHA_OPS" -H "Content-Type: application/json" \
  -d '{"preset":"manual","reason":"tenant-demo"}' \
  "$CONTROL/v1/zones/shop.alpha./rollover/strategy")"
[[ "$code" != "403" && "$code" != "404" ]] || fail "alpha-ops keyroll shop.alpha. HTTP $code $(cat /tmp/dwg-mt-body.$$)"
echo "    alpha-ops strategy PUT shop.alpha. → $code"
code="$(curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' \
  -H "X-API-Key: $ALPHA_OPS" -X POST "$CONTROL/v1/shutdown" -H "Content-Type: application/json" -d '{}')"
expect 403 "$code" "alpha-ops shutdown"

header "Beta ops key cannot see Alpha"
code="$(list_zones /tmp/dwg-mt-beta.$$ -H "X-API-Key: $BETA_OPS")"
[[ "$code" == "200" ]] || fail "beta-ops /v1/zones HTTP $code"
beta_list="$(apexes_from_zones /tmp/dwg-mt-beta.$$)"
[[ " $beta_list " == *" shop.beta. "* ]] || fail "beta-ops missing shop.beta. in: $beta_list"
[[ " $beta_list " != *" shop.alpha. "* ]] || fail "beta-ops leaked shop.alpha. in: $beta_list"
echo "    beta-ops zones: $beta_list"

header "IdP group headers (oauth2-proxy contract)"
code="$(curl -sS -o /tmp/dwg-mt-idp.$$ -w '%{http_code}' \
  -H "X-Auth-Request-Email: alphaops@dns-zone-manager.test" \
  -H "X-Auth-Request-Groups: alpha-ops" \
  "$CONTROL/v1/zones")"
[[ "$code" == "200" ]] || fail "IdP alpha-ops /v1/zones HTTP $code"
idp_list="$(apexes_from_zones /tmp/dwg-mt-idp.$$)"
[[ " $idp_list " == *" shop.alpha. "* ]] || fail "IdP alpha-ops missing shop.alpha."
[[ " $idp_list " != *" shop.beta. "* ]] || fail "IdP alpha-ops leaked shop.beta."
echo "    IdP alpha-ops zones: $idp_list"
code="$(code_get -H "X-Auth-Request-Email: alphaops@dns-zone-manager.test" \
  -H "X-Auth-Request-Groups: alpha-ops" /v1/zones/shop.beta.)"
expect 404 "$code" "IdP alpha-ops GET shop.beta."
code="$(code_get -H "X-Auth-Request-Email: alphaview@dns-zone-manager.test" \
  -H "X-Auth-Request-Groups: alpha-view" /v1/zones/shop.alpha.)"
expect 200 "$code" "IdP alpha-view GET shop.alpha."
code="$(curl -sS -o /tmp/dwg-mt-body.$$ -w '%{http_code}' \
  -H "X-Auth-Request-Email: alphaview@dns-zone-manager.test" \
  -H "X-Auth-Request-Groups: alpha-view" -H "Content-Type: application/json" \
  -d '{"force":true}' "$CONTROL/v1/zones/shop.alpha./refresh")"
expect 403 "$code" "IdP alpha-view refresh shop.alpha."
code="$(curl -sS -o /tmp/dwg-mt-idp.$$ -w '%{http_code}' \
  -H "X-Auth-Request-Email: betaops@dns-zone-manager.test" \
  -H "X-Auth-Request-Groups: b52d2c8e-56f3-4fae-aa36-6d18647c37f8" \
  "$CONTROL/v1/zones")"
[[ "$code" == "200" ]] || fail "IdP beta-ops UUID /v1/zones HTTP $code"
idp_beta="$(apexes_from_zones /tmp/dwg-mt-idp.$$)"
[[ " $idp_beta " == *" shop.beta. "* ]] || fail "IdP beta-ops UUID missing shop.beta."
[[ " $idp_beta " != *" shop.alpha. "* ]] || fail "IdP beta-ops UUID leaked shop.alpha."
echo "    IdP beta-ops UUID zones: $idp_beta"
code="$(code_get -H "X-Auth-Request-Email: nobody@dns-zone-manager.test" \
  -H "X-Auth-Request-Groups: other" /v1/zones)"
expect 403 "$code" "unmatched IdP /v1/zones"

header "ctl --api-key stays in Alpha scope"
host_ctl --api-key "$ALPHA_OPS" zones >/tmp/dwg-mt-ctl.$$
ctl_list="$(apexes_from_zones /tmp/dwg-mt-ctl.$$)"
[[ " $ctl_list " == *" shop.alpha. "* ]] || fail "ctl --api-key missing shop.alpha."
[[ " $ctl_list " != *" shop.beta. "* ]] || fail "ctl --api-key leaked shop.beta."
echo "    ctl --api-key zones: $ctl_list"

rm -f /tmp/dwg-mt-*.$$
echo
echo "OK — Alpha and Beta tenant keys/IdP groups stayed inside their catalogs."
echo "UI (OIDC): ./scripts/40-oidc-up.sh then sign in as alphaops@… / pass-alphaops"
echo "  or alphaview@… / pass-alphaview, betaops@… / pass-betaops."
echo "Basic-auth demo/demo stays platform operator and still sees every zone."
