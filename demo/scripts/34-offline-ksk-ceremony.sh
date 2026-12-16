#!/usr/bin/env bash
# Host-local air-gapped KSK ceremony dry-run (no docker / dual lab).
#
# Simulates online + air-gap directories on one machine:
#   keygen (air) → export-public → ksk request → ksk sign → ksk import → sign --skr → verify
#
#   ./demo/scripts/34-offline-ksk-ceremony.sh
#
# Uses a built/release binary from PATH or target/release|debug.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

BIN="${DWG_SIGNER_BIN:-}"
if [[ -z "$BIN" ]]; then
  for c in \
    "$REPO_ROOT/target/release/dwg-dnssec-signer" \
    "$REPO_ROOT/target/debug/dwg-dnssec-signer" \
    "$(command -v dwg-dnssec-signer 2>/dev/null || true)"; do
    if [[ -n "$c" && -x "$c" ]]; then
      BIN="$c"
      break
    fi
  done
fi
if [[ -z "${BIN:-}" || ! -x "$BIN" ]]; then
  echo "dwg-dnssec-signer not found — build with cargo build --release or set DWG_SIGNER_BIN" >&2
  exit 1
fi

ROOT="${OFFLINE_KSK_TMP:-$(mktemp -d /tmp/dwg-offline-ksk-XXXXXX)}"
AIR="$ROOT/airgap"
ONLINE="$ROOT/online"
ZONE="example.com."
mkdir -p "$AIR" "$ONLINE"

cleanup() {
  if [[ -z "${OFFLINE_KSK_KEEP:-}" ]]; then
    rm -rf "$ROOT"
  else
    echo "kept workdir: $ROOT"
  fi
}
trap cleanup EXIT

echo "==> Binary: $BIN"
echo "==> Workdir: $ROOT"

echo "==> Air gap: keygen KSK + ZSK"
KSK_BASE="$("$BIN" keygen --zone "$ZONE" --algorithm ed25519 --role ksk --out-dir "$AIR" | tr -d '\r')"
ZSK_BASE="$("$BIN" keygen --zone "$ZONE" --algorithm ed25519 --role zsk --out-dir "$AIR" | tr -d '\r')"
echo "    KSK=$KSK_BASE"
echo "    ZSK=$ZSK_BASE"

echo "==> Online: copy ZSK; export-public KSK stub only"
cp "${ZSK_BASE}.key" "${ZSK_BASE}.private" "$ONLINE/"
"$BIN" ksk export-public --key "$KSK_BASE" --out-dir "$ONLINE"

ZONEFILE="$ROOT/example.com.zone"
cat >"$ZONEFILE" <<'EOF'
$TTL 3600
@ IN SOA ns hostmaster 1 3600 600 86400 3600
@ IN NS ns
ns IN A 192.0.2.1
www IN A 192.0.2.2
EOF

echo "==> Refuse sign without --skr (Engine: offline present)"
if "$BIN" sign \
  --zone "$ZONE" --input "$ZONEFILE" --output "$ROOT/bad.signed" \
  --key-dir "$ONLINE" --denial nsec --memory-limit 512M \
  --tmpdir "$ROOT/tmp-bad" --start-clean --quiet 2>"$ROOT/bad.err"; then
  echo "FAIL: sign without --skr should have failed" >&2
  exit 1
fi
grep -Eiq 'skr|offline' "$ROOT/bad.err" || {
  echo "FAIL: unexpected error (want --skr/offline hint):" >&2
  cat "$ROOT/bad.err" >&2
  exit 1
}
echo "    refused OK"

echo "==> Ceremony: request → sign → import"
KSR="$ROOT/req.ksr"
SKR="$ROOT/resp.skr"
"$BIN" ksk request \
  --zone "$ZONE" --key-dir "$ONLINE" -o "$KSR" \
  --from now --to now+30d --slot-secs 86400 --validity-secs 172800 \
  --dnskey-ttl 3600
"$BIN" ksk sign --ksr "$KSR" --key-dir "$AIR" -o "$SKR"
IMPORT_ERR="$("$BIN" ksk import --skr "$SKR" --key-dir "$ONLINE" --zone "$ZONE" 2>&1)"
echo "$IMPORT_ERR"
SKR_FOR_SIGN="$(echo "$IMPORT_ERR" | sed -n 's/.*use --skr //p' | awk '{print $1}' | head -1)"
[[ -n "$SKR_FOR_SIGN" && -f "$SKR_FOR_SIGN" ]] || SKR_FOR_SIGN="$SKR"

echo "==> sign --skr + verify"
"$BIN" sign \
  --zone "$ZONE" --input "$ZONEFILE" --output "$ROOT/example.com.signed" \
  --key-dir "$ONLINE" --skr "$SKR_FOR_SIGN" \
  --cds --cdnskey --dnskey-ttl 3600 --cds-ttl 3600 \
  --denial nsec --memory-limit 512M \
  --tmpdir "$ROOT/tmp-sign" --start-clean --quiet --verify-after
"$BIN" verify \
  --zone "$ZONE" --input "$ROOT/example.com.signed" \
  --memory-limit 512M --tmpdir "$ROOT/tmp-v" --start-clean

echo "PASS: offline KSK ceremony (KSR→SKR→sign --skr→verify)"
echo "Guide: docs/src/guides/offline-ksk.md"
