#!/usr/bin/env bash
# Generate TSIG secret, DNSSEC keys, BIND key include, and validator trust-anchor.
# Run from repo root or demo/:
#   ./demo/scripts/00-bootstrap.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
KEYS="$DEMO/keys"
SECRETS="$DEMO/secrets"
TA="$DEMO/config/validator/trust-anchors"

mkdir -p "$KEYS" "$SECRETS" "$TA" \
  "$KEYS/example.com" \
  "$KEYS/catalog.example" \
  "$KEYS/member.example" \
  "$KEYS/newmember.example" \
  "$KEYS/churn1.example" \
  "$KEYS/churn2.example" \
  "$KEYS/bench.example" \
  "$KEYS/ixfrstress.example"

echo "==> Lab secrets (committed under demo/secrets/ — not for production)"
# TSIG / control token / hook HMAC ship in-tree so compose works without
# inventing credentials. Regen BIND key includes from xfer.b64 every run.
if [[ ! -f "$SECRETS/xfer.b64" ]]; then
  echo "missing $SECRETS/xfer.b64 (expected committed lab secret)" >&2
  exit 1
fi
if [[ ! -f "$SECRETS/control.token" ]]; then
  echo "missing $SECRETS/control.token (expected committed lab secret)" >&2
  exit 1
fi
if [[ ! -f "$SECRETS/hook.secret" ]]; then
  echo "missing $SECRETS/hook.secret (expected committed lab secret)" >&2
  exit 1
fi
SECRET="$(tr -d '\n' <"$SECRETS/xfer.b64")"
echo "    using $SECRETS/xfer.b64"
echo "    using $SECRETS/control.token"
echo "    using $SECRETS/hook.secret"

cat >"$SECRETS/xfer.key" <<EOF
key "xfer.example.com." {
    algorithm hmac-sha512;
    secret "$SECRET";
};
EOF
echo "    wrote $SECRETS/xfer.key"

# nsupdate / dig -k style key file (BIND)
cat >"$SECRETS/xfer.private" <<EOF
key "xfer.example.com." {
    algorithm hmac-sha512;
    secret "$SECRET";
};
EOF

echo "==> DNSSEC CSKs (Ed25519)"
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

for zone in example.com catalog.example member.example newmember.example \
  churn1.example churn2.example bench.example ixfrstress.example; do
  dir="$KEYS/$zone"
  if compgen -G "$dir/K${zone}+*" >/dev/null 2>&1; then
    echo "    keep keys in $dir"
  else
    "$BIN" keygen --zone "${zone}." --algorithm ed25519 --role csk --out-dir "$dir"
    echo "    generated CSK in $dir"
  fi
done

echo "==> Validator trust-anchor (static-ds SHA-256)"
KEYFILE="$(ls "$KEYS/example.com"/Kexample.com+015+*.key | head -1)"
BASE="${KEYFILE%.key}"
DS="$("$BIN" ds --key "$BASE" --digest sha256)"
# DS line: name TTL IN DS tag alg digesttype HEX
tag="$(echo "$DS" | awk '{print $5}')"
alg="$(echo "$DS" | awk '{print $6}')"
dtype="$(echo "$DS" | awk '{print $7}')"
digest="$(echo "$DS" | awk '{print $8}')"
cat >"$TA/example.com.keys" <<EOF
trust-anchors {
    example.com. static-ds $tag $alg $dtype "$digest";
};
EOF
echo "    wrote $TA/example.com.keys"
echo "    $DS"

echo "==> Seed DS into parent zone com. (for parent-agent lab rolls)"
PARENT_ZONE="$DEMO/zones/primary/com.zone"
# Rebuild a minimal parent zone with the live CSK DS (serial bumped each bootstrap).
# Zone apex must be com. so example.com is in-zone for BIND UPDATEs.
SERIAL="$(date +%s)"
cat >"$PARENT_ZONE" <<EOF
\$TTL 3600
com.			IN SOA	ns.com. admin.com. (
				${SERIAL}     ; serial
				7200       ; refresh
				3600       ; retry
				1209600    ; expire
				3600       ; minimum
				)
			NS	ns.com.
ns.com.			A	10.66.0.10
example.com.		NS	ns.example.com.
ns.example.com.		A	10.66.0.10
$DS
EOF
echo "    wrote $PARENT_ZONE (serial $SERIAL)"

echo "==> Writable primary zone files (for nsupdate); drop BIND journals"
chmod -R a+rwX "$DEMO/zones/primary" || true
# Dynamic UPDATEs land in *.jnl beside the zone files; remove so serials reset.
find "$DEMO/zones/primary" -name '*.jnl' -delete 2>/dev/null || true
echo "    cleared any *.jnl under zones/primary"

# Copy .env if missing
if [[ ! -f "$DEMO/.env" && -f "$DEMO/.env.example" ]]; then
  cp "$DEMO/.env.example" "$DEMO/.env"
  echo "    created demo/.env from .env.example"
fi

echo
echo "Bootstrap complete."
echo "  cd demo && docker compose up --build -d"
echo "  ./scripts/01-soa-and-axfr.sh"
