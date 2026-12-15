#!/usr/bin/env bash
# Generate TSIG secret, DNSSEC keys, BIND key include, fake-root DS, validator trust-anchor.
# Run from repo root or demo/:
#   ./demo/scripts/00-bootstrap.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
KEYS="$DEMO/keys"
SECRETS="$DEMO/secrets"
TA="$DEMO/config/validator/trust-anchors"
FAKE_ROOT="$DEMO/zones/fake-root"

mkdir -p "$KEYS" "$SECRETS" "$TA" "$FAKE_ROOT" \
  "$KEYS/demo" \
  "$KEYS/pkcs11" \
  "$KEYS/kmip" \
  "$KEYS/catalog" \
  "$KEYS/member" \
  "$KEYS/newmember" \
  "$KEYS/churn1" \
  "$KEYS/churn2" \
  "$KEYS/bench" \
  "$KEYS/ixfrstress" \
  "$KEYS/manual-zsk-roll" \
  "$KEYS/manual-ksk-roll" \
  "$KEYS/manual-csk-roll" \
  "$KEYS/child.fastroll"

echo "==> Lab secrets (committed under demo/secrets/ — not for production)"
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
key "xfer.lab." {
    algorithm hmac-sha512;
    secret "$SECRET";
};
EOF
echo "    wrote $SECRETS/xfer.key"

cat >"$SECRETS/xfer.private" <<EOF
key "xfer.lab." {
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

for zone in demo catalog member newmember churn1 churn2 bench ixfrstress; do
  dir="$KEYS/$zone"
  if compgen -G "$dir/K${zone}+*" >/dev/null 2>&1; then
    echo "    keep keys in $dir"
  else
    "$BIN" keygen --zone "${zone}." --algorithm ed25519 --role csk --out-dir "$dir"
    echo "    generated CSK in $dir"
  fi
done

# Fastroll child: KSK + ZSK (scheduled ZSK/KSK rolls + parent DS updates).
FAST_CHILD=child.fastroll
FAST_DIR="$KEYS/$FAST_CHILD"
if compgen -G "$FAST_DIR/K${FAST_CHILD}+*" >/dev/null 2>&1; then
  echo "    keep keys in $FAST_DIR"
else
  mkdir -p "$FAST_DIR"
  "$BIN" keygen --zone "${FAST_CHILD}." --algorithm ed25519 --role ksk --out-dir "$FAST_DIR"
  "$BIN" keygen --zone "${FAST_CHILD}." --algorithm ed25519 --role zsk --out-dir "$FAST_DIR"
  echo "    generated KSK+ZSK in $FAST_DIR"
fi

for zone in manual-zsk-roll manual-ksk-roll; do
  dir="$KEYS/$zone"
  if compgen -G "$dir/K${zone}+*" >/dev/null 2>&1; then
    echo "    keep keys in $dir"
  else
    mkdir -p "$dir"
    "$BIN" keygen --zone "${zone}." --algorithm ed25519 --role ksk --out-dir "$dir"
    "$BIN" keygen --zone "${zone}." --algorithm ed25519 --role zsk --out-dir "$dir"
    echo "    generated KSK+ZSK in $dir"
  fi
done
CSK_ZONE=manual-csk-roll
CSK_DIR="$KEYS/$CSK_ZONE"
if compgen -G "$CSK_DIR/K${CSK_ZONE}+*" >/dev/null 2>&1; then
  echo "    keep keys in $CSK_DIR"
else
  mkdir -p "$CSK_DIR"
  "$BIN" keygen --zone "${CSK_ZONE}." --algorithm ed25519 --role csk --out-dir "$CSK_DIR"
  echo "    generated CSK in $CSK_DIR"
fi

echo "==> SoftHSM CSK for pkcs11 (PKCS#11)"
"$DEMO/scripts/11-hsm-pkcs11.sh"

echo "==> Cosmian CSK for kmip (KMIP; starts compose kms)"
"$DEMO/scripts/12-hsm-kmip.sh"

pick_sep_key() {
  local dir="$1" zone="$2"
  local k
  k="$(ls "$dir"/K${zone}+015+*.key 2>/dev/null | while read -r f; do
    grep -q '257' "$f" && echo "$f" && break
  done | head -1)"
  if [[ -z "${k:-}" ]]; then
    k="$(ls "$dir"/K${zone}+015+*.key | head -1)"
  fi
  echo "$k"
}

echo "==> Validator trust-anchor (static-ds SHA-256)"
KEYFILE="$(pick_sep_key "$KEYS/demo" demo)"
BASE="${KEYFILE%.key}"
DS="$("$BIN" ds --key "$BASE" --digest sha256)"
tag="$(echo "$DS" | awk '{print $5}')"
alg="$(echo "$DS" | awk '{print $6}')"
dtype="$(echo "$DS" | awk '{print $7}')"
digest="$(echo "$DS" | awk '{print $8}')"
cat >"$TA/demo.keys" <<EOF
trust-anchors {
    demo. static-ds $tag $alg $dtype "$digest";
};
EOF
echo "    wrote $TA/demo.keys"
echo "    $DS"

echo "==> Restore primary zones from committed seeds (runtime dir is gitignored)"
"$DEMO/scripts/reset-primary-zones.sh"

ROOT_SERIAL="$(date +%s)"
KSK_KEY="$(pick_sep_key "$KEYS/manual-ksk-roll" manual-ksk-roll)"
CSK_KEY="$(pick_sep_key "$KEYS/manual-csk-roll" manual-csk-roll)"
KSK_DS="$("$BIN" ds --key "${KSK_KEY%.key}" --digest sha256)"
CSK_DS="$("$BIN" ds --key "${CSK_KEY%.key}" --digest sha256)"

echo "==> Seed fake-root zone . (TLD NS/glue/DS)"
cat >"$FAKE_ROOT/root.zone" <<EOF
; Fake root + parent of lab TLDs (writable; parent-agents UPDATE DS here).
\$TTL 60
.	IN SOA	ns.root.lab. admin.root.lab. (
		${ROOT_SERIAL} ; serial
		120        ; refresh
		60         ; retry
		3600       ; expire
		60         ; minimum
		)
	NS	ns.root.lab.
ns.root.lab.	A	10.66.0.11
; Lab TLDs → primary content; DS for rolls that use parent-zone .
demo.			NS	ns.demo.
ns.demo.		A	10.66.0.10
$DS
manual-zsk-roll.	NS	ns.manual-zsk-roll.
ns.manual-zsk-roll.	A	10.66.0.10
manual-ksk-roll.	NS	ns.manual-ksk-roll.
ns.manual-ksk-roll.	A	10.66.0.10
$KSK_DS
manual-csk-roll.	NS	ns.manual-csk-roll.
ns.manual-csk-roll.	A	10.66.0.10
$CSK_DS
pkcs11.			NS	ns.pkcs11.
ns.pkcs11.		A	10.66.0.10
kmip.			NS	ns.kmip.
ns.kmip.		A	10.66.0.10
catalog.		NS	ns.catalog.
ns.catalog.		A	10.66.0.10
member.			NS	ns.member.
ns.member.		A	10.66.0.10
newmember.		NS	ns.newmember.
ns.newmember.		A	10.66.0.10
churn1.			NS	ns.churn1.
ns.churn1.		A	10.66.0.10
churn2.			NS	ns.churn2.
ns.churn2.		A	10.66.0.10
bench.			NS	ns.bench.
ns.bench.		A	10.66.0.10
ixfrstress.		NS	ns.ixfrstress.
ns.ixfrstress.		A	10.66.0.10
; Parent TLD for child.fastroll (DS lives in zone fastroll. on this host).
fastroll.		NS	ns.fastroll.
ns.fastroll.		A	10.66.0.11
EOF
echo "    wrote $FAKE_ROOT/root.zone (serial $ROOT_SERIAL)"
chmod a+rw "$FAKE_ROOT/root.zone" || true

echo "==> Seed fake-root zone fastroll. (DS for child.fastroll)"
FAST_KSK="$(pick_sep_key "$FAST_DIR" "$FAST_CHILD")"
FAST_BASE="${FAST_KSK%.key}"
FAST_DS="$("$BIN" ds --key "$FAST_BASE" --digest sha256)"
FAST_SERIAL="$(date +%s)"
cat >"$FAKE_ROOT/fastroll.zone" <<EOF
\$TTL 2
fastroll.		IN SOA	ns.fastroll. admin.fastroll. (
				${FAST_SERIAL} ; serial
				30         ; refresh
				10         ; retry
				300        ; expire
				2          ; minimum
				)
			NS	ns.fastroll.
ns.fastroll.		A	10.66.0.11
child.fastroll.		NS	ns.child.fastroll.
ns.child.fastroll.	A	10.66.0.10
$FAST_DS
EOF
echo "    wrote $FAKE_ROOT/fastroll.zone (serial $FAST_SERIAL)"
echo "    $FAST_DS"
chmod a+rw "$FAKE_ROOT/fastroll.zone" || true
# Drop journals so BIND reloads clean zone text.
rm -f "$FAKE_ROOT"/*.jnl 2>/dev/null || true
chmod -R a+rwX "$FAKE_ROOT" 2>/dev/null || true

# Copy .env if missing
if [[ ! -f "$DEMO/.env" && -f "$DEMO/.env.example" ]]; then
  cp "$DEMO/.env.example" "$DEMO/.env"
  echo "    created demo/.env from .env.example"
fi

echo
echo "Bootstrap complete."
echo "  cd demo && docker compose up --build -d"
echo "  ./scripts/01-soa-and-axfr.sh"
