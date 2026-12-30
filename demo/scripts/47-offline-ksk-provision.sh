#!/usr/bin/env bash
# Provision lab zone offline-ksk.: air-gap KSK, online ZSK + Engine: offline
# stub, KSR→SKR ceremony, import SKR into the online key_dir.
#
# Air-gap private material lives under demo/airgap/ (not mounted into the
# signer). Online keys: demo/keys/offline-ksk/. Safe to re-run: keeps keys
# and refreshes the SKR when remaining coverage drops below 7 days.
#
#   ./demo/scripts/47-offline-ksk-provision.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DEMO="$ROOT/demo"
ZONE="offline-ksk."
ONLINE="$DEMO/keys/offline-ksk"
AIR="$DEMO/airgap/offline-ksk"
MEDIA="$DEMO/tmp/offline-ksk"
DNSKEY_TTL=3600
# Refresh when the covering bundle has < 7 days left (validity is 30 days).
MIN_COVERAGE_SECS=$((7 * 86400))

BIN="${DWG_SIGNER_BIN:-}"
if [[ -z "$BIN" ]]; then
  if [[ -x "$ROOT/target/release/dwg-dnssec-signer" ]]; then
    BIN="$ROOT/target/release/dwg-dnssec-signer"
  elif [[ -x "$ROOT/target/debug/dwg-dnssec-signer" ]]; then
    BIN="$ROOT/target/debug/dwg-dnssec-signer"
  else
    BIN="$(command -v dwg-dnssec-signer || true)"
  fi
fi
if [[ -z "${BIN:-}" || ! -x "$BIN" ]]; then
  echo "dwg-dnssec-signer not found — build with cargo build --release or set DWG_SIGNER_BIN" >&2
  exit 1
fi

mkdir -p "$ONLINE" "$AIR" "$MEDIA"

have_online_stub=0
have_online_zsk=0
have_air_ksk=0
if grep -l 'Engine: offline' "$ONLINE"/Koffline-ksk+*.private >/dev/null 2>&1; then
  have_online_stub=1
fi
if grep -lE 'DNSKEY[[:space:]]+256[[:space:]]' "$ONLINE"/Koffline-ksk+*.key >/dev/null 2>&1; then
  have_online_zsk=1
fi
if grep -lE 'DNSKEY[[:space:]]+257[[:space:]]' "$AIR"/Koffline-ksk+*.key >/dev/null 2>&1 \
  && compgen -G "$AIR/Koffline-ksk+*.private" >/dev/null 2>&1; then
  have_air_ksk=1
fi

if [[ "$have_air_ksk" -eq 0 ]]; then
  echo "==> Air gap: mint KSK for $ZONE"
  rm -f "$AIR"/Koffline-ksk+*
  "$BIN" keygen --zone "$ZONE" --algorithm ed25519 --role ksk --out-dir "$AIR"
fi

if [[ "$have_online_zsk" -eq 0 ]]; then
  echo "==> Online: mint ZSK for $ZONE"
  rm -f "$ONLINE"/Koffline-ksk+*
  "$BIN" keygen --zone "$ZONE" --algorithm ed25519 --role zsk --out-dir "$ONLINE"
fi

# Never leave a real KSK private key in the online dir.
shopt -s nullglob
for priv in "$ONLINE"/Koffline-ksk+*.private; do
  if ! grep -q 'Engine: offline' "$priv"; then
    flags="$(awk '/DNSKEY/ {print $4; exit}' "${priv%.private}.key" 2>/dev/null || true)"
    if [[ "$flags" == "257" ]]; then
      echo "    removing online KSK private material $priv"
      rm -f "$priv" "${priv%.private}.key"
      have_online_stub=0
    fi
  fi
done
shopt -u nullglob

if [[ "$have_online_stub" -eq 0 ]] \
  || ! grep -l 'Engine: offline' "$ONLINE"/Koffline-ksk+*.private >/dev/null 2>&1; then
  echo "==> Export Engine: offline KSK stub into online key_dir"
  KSK_KEY="$(grep -lE 'DNSKEY[[:space:]]+257[[:space:]]' "$AIR"/Koffline-ksk+*.key | head -1)"
  [[ -n "$KSK_KEY" ]] || {
    echo "missing air-gap KSK in $AIR" >&2
    exit 1
  }
  "$BIN" ksk export-public --key "${KSK_KEY%.key}" --out-dir "$ONLINE"
fi

need_ceremony=1
if [[ -f "$ONLINE/.dwg-skr.json" ]]; then
  if "$BIN" ksk show --key-dir "$ONLINE" --zone "$ZONE" >"$MEDIA/skr-show.txt" 2>"$MEDIA/skr-show.err"; then
    # ksk show prints remaining coverage; keep a still-fresh SKR.
    rem="$(awk -F= '/^coverage_remaining_secs=/ {print $2; exit}' "$MEDIA/skr-show.txt" || true)"
    if [[ -n "${rem:-}" && "$rem" =~ ^[0-9]+$ && "$rem" -ge "$MIN_COVERAGE_SECS" ]]; then
      need_ceremony=0
      echo "==> Keep SKR in $ONLINE (coverage remaining ${rem}s)"
    fi
  fi
fi

if [[ "$need_ceremony" -eq 1 ]]; then
  echo "==> Ceremony: ksk request → sign → import (DNSKEY/CDS TTL $DNSKEY_TTL)"
  KSR="$MEDIA/offline-ksk.ksr"
  SKR="$MEDIA/offline-ksk.skr"
  "$BIN" ksk request \
    --zone "$ZONE" --key-dir "$ONLINE" -o "$KSR" \
    --from now --to now+365d --slot-secs 86400 --validity-secs 2592000 \
    --dnskey-ttl "$DNSKEY_TTL"
  "$BIN" ksk sign --ksr "$KSR" --key-dir "$AIR" -o "$SKR"
  "$BIN" ksk import --skr "$SKR" --key-dir "$ONLINE" --zone "$ZONE"
fi

# Online dir must not contain the air-gap KSK private key (ZSK .private is fine).
shopt -s nullglob
for key in "$ONLINE"/Koffline-ksk+*.key; do
  if grep -qE 'DNSKEY[[:space:]]+257[[:space:]]' "$key"; then
    priv="${key%.key}.private"
    if [[ ! -f "$priv" ]] || ! grep -q 'Engine: offline' "$priv"; then
      echo "FAIL: online KSK $key is not an Engine: offline stub" >&2
      exit 1
    fi
  fi
done
shopt -u nullglob
if ! grep -q 'Engine: offline' "$ONLINE"/Koffline-ksk+*.private; then
  echo "FAIL: online $ONLINE missing Engine: offline stub" >&2
  exit 1
fi
if [[ ! -f "$ONLINE/.dwg-skr.json" ]]; then
  echo "FAIL: missing $ONLINE/.dwg-skr.json after ceremony" >&2
  exit 1
fi

chmod -R a+rX "$ONLINE" "$AIR" 2>/dev/null || true
echo "==> offline-ksk. ready"
echo "    air gap: $AIR (KSK private; not mounted into signer)"
echo "    online:  $ONLINE (ZSK + Engine: offline stub + SKR)"
echo "    Zone TOML: [zones.offline_ksk] enabled = true"
