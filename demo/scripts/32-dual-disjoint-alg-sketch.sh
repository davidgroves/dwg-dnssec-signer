#!/usr/bin/env bash
# Model 2 disjoint UNIVERSAL algorithms in the compose lab.
#
# dual-signer0/1 already set signing.multi_alg_policy = "multi-alg-rules".
# This script mints a peer ZSK whose algorithm differs from the live local
# keys (alg 8 vs alg 13 when the dual zone is still on the bootstrap alg)
# and imports that public key with ctl peer-dnskey-add. Under the default
# RFC 4035 "all" policy the same import is rejected.
#
# Each signer keeps signing with its own keys; the imported peer key is
# DNSKEY ballast for the Model 2 union. The script removes the demo key
# afterwards so dual-driver's same-alg peer sync is left as it found it.
#
# Requires: 00-bootstrap.sh + compose up (dual-signer0/1, distributions).
#
#   ./demo/scripts/32-dual-disjoint-alg-sketch.sh
#   DISJOINT_KEEP=1 ./demo/scripts/32-dual-disjoint-alg-sketch.sh
#
# Offline equivalent:
#
#   dwg-dnssec-signer sign ... --extra-dnskey peer-zsk.key \
#     --multi-alg-policy multi-alg-rules
#
# See docs/src/guides/multi-signer.md and STANDARDS.md § Multi-signer DNSSEC.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="dual."
PROVIDER="disjoint-alg-demo"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
WORKDIR="${DEMO_ROOT}/tmp/dual-disjoint-alg"
KEYDIR="$WORKDIR/keys"
KEEP="${DISJOINT_KEEP:-0}"
IMPORTED_TAG=""

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" \
    --output-format json "$@"
}
ctl1() {
  compose exec -T dual-signer1 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" \
    --output-format json "$@"
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

cleanup() {
  local rc=$?
  if [[ -n "${IMPORTED_TAG:-}" && "$KEEP" != "1" ]]; then
    echo "==> Remove demo peer key tag=$IMPORTED_TAG"
    ctl0 peer-dnskey-remove "$ZONE" --key-tag "$IMPORTED_TAG" >/dev/null 2>&1 || true
    ctl1 peer-dnskey-remove "$ZONE" --key-tag "$IMPORTED_TAG" >/dev/null 2>&1 || true
    ctl0 publish "$ZONE" >/dev/null 2>&1 || true
    ctl1 publish "$ZONE" >/dev/null 2>&1 || true
  elif [[ -n "${IMPORTED_TAG:-}" && "$KEEP" == "1" ]]; then
    echo "    DISJOINT_KEEP=1: left peer key tag=$IMPORTED_TAG imported"
  fi
  return "$rc"
}
trap cleanup EXIT

dnskey_algs() {
  # dnskey_algs <distribution-service>
  local host="$1"
  compose exec -T "$host" dig +short +norecurse @127.0.0.1 dual DNSKEY 2>/dev/null \
    | awk 'NF >= 3 { print $3 }' | sort -n | uniq | tr '\n' ' ' | sed 's/[[:space:]]*$//'
}

dnskey_has_alg() {
  local host="$1" alg="$2"
  compose exec -T "$host" dig +short +norecurse @127.0.0.1 dual DNSKEY 2>/dev/null \
    | awk -v alg="$alg" 'NF >= 3 && $3 == alg { found=1 } END { exit found ? 0 : 1 }'
}

soa_rrsig_algs() {
  local host="$1"
  compose exec -T "$host" dig +norecurse +dnssec @127.0.0.1 dual SOA 2>/dev/null \
    | awk 'BEGIN{IGNORECASE=1} $4=="RRSIG" && $5=="SOA" { print $6 }' \
    | sort -n | uniq | tr '\n' ' ' | sed 's/[[:space:]]*$//'
}

wait_dnskey_alg() {
  local host="$1" alg="$2" want_present="$3"
  local i
  for i in $(seq 1 45); do
    if dnskey_has_alg "$host" "$alg"; then
      [[ "$want_present" == "1" ]] && return 0
    else
      [[ "$want_present" == "0" ]] && return 0
    fi
    sleep 2
  done
  return 1
}

find_offline_bin() {
  if command -v dwg-dnssec-signer >/dev/null 2>&1; then
    command -v dwg-dnssec-signer
    return 0
  fi
  local root
  root="$(cd "$DEMO_ROOT/.." && pwd)"
  if [[ -x "$root/target/release/dwg-dnssec-signer" ]]; then
    echo "$root/target/release/dwg-dnssec-signer"
    return 0
  fi
  if [[ -x "$root/target/debug/dwg-dnssec-signer" ]]; then
    echo "$root/target/debug/dwg-dnssec-signer"
    return 0
  fi
  return 1
}

keygen_peer_zsk() {
  local alg="$1"
  mkdir -p "$KEYDIR"
  rm -f "$KEYDIR"/Kdual+*.key "$KEYDIR"/Kdual+*.private
  local bin=""
  if bin="$(find_offline_bin)"; then
    if [[ "$alg" == "8" ]]; then
      "$bin" keygen --zone "$ZONE" --algorithm 8 --role zsk --bits 2048 --out-dir "$KEYDIR" >/dev/null
    else
      "$bin" keygen --zone "$ZONE" --algorithm "$alg" --role zsk --out-dir "$KEYDIR" >/dev/null
    fi
    return 0
  fi
  compose exec -T dual-signer0 mkdir -p /tmp/dual-disjoint-alg
  compose exec -T dual-signer0 sh -c 'rm -f /tmp/dual-disjoint-alg/Kdual+*.key /tmp/dual-disjoint-alg/Kdual+*.private'
  if [[ "$alg" == "8" ]]; then
    compose exec -T dual-signer0 \
      dwg-dnssec-signer keygen --zone "$ZONE" --algorithm 8 --role zsk --bits 2048 \
      --out-dir /tmp/dual-disjoint-alg >/dev/null
  else
    compose exec -T dual-signer0 \
      dwg-dnssec-signer keygen --zone "$ZONE" --algorithm "$alg" --role zsk \
      --out-dir /tmp/dual-disjoint-alg >/dev/null
  fi
  local keyfile
  keyfile="$(compose exec -T dual-signer0 sh -c 'ls /tmp/dual-disjoint-alg/Kdual+*.key' | tr -d '\r' | head -1)"
  [[ -n "$keyfile" ]] || fail "keygen in dual-signer0 produced no .key"
  compose exec -T dual-signer0 cat "$keyfile" >"$KEYDIR/peer-zsk.key"
}

peer_key_path() {
  if [[ -f "$KEYDIR/peer-zsk.key" ]]; then
    echo "$KEYDIR/peer-zsk.key"
    return 0
  fi
  local f
  f="$(ls "$KEYDIR"/Kdual+*.key 2>/dev/null | head -1 || true)"
  [[ -n "$f" ]] || fail "missing peer ZSK .key under $KEYDIR"
  echo "$f"
}

presentation_from_key() {
  python3 - "$1" <<'PY'
import sys
text = open(sys.argv[1], encoding="utf-8").read().split()
try:
    i = text.index("DNSKEY")
except ValueError:
    sys.exit("no DNSKEY in key file")
print(" ".join(text[i + 1 :]))
PY
}

echo "==> Wait for dual signers + distributions"
for svc in dual-signer0 dual-signer1 distribution-dual0 distribution-dual1; do
  compose exec -T "$svc" true >/dev/null 2>&1 || {
    echo "service $svc not up — run: cd demo && docker compose up --build -d" >&2
    exit 1
  }
done

echo "==> Confirm dual signers use multi-alg-rules"
for svc in dual-signer0 dual-signer1; do
  policy="$(compose exec -T "$svc" grep -E '^[[:space:]]*multi_alg_policy' /config/inline.toml | tr -d '\r' || true)"
  echo "    $svc: $policy"
  echo "$policy" | grep -q 'multi-alg-rules' || fail "$svc is not on multi-alg-rules"
done

echo "==> Seed Model 2 peer keys if the lists are empty"
seed_if_empty() {
  local ctl="$1" peer_provider="$2"
  local n
  n="$($ctl peer-dnskey-list "$ZONE" 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("peers") or []))' 2>/dev/null || echo 0)"
  if [[ "$n" -eq 0 ]]; then
    $ctl peer-dnskey-add "$ZONE" --key /keys/peers/peer-zsk.key --provider "$peer_provider" >/dev/null || true
    $ctl peer-dnskey-add "$ZONE" --key /keys/peers/peer-ksk.key --provider "$peer_provider" >/dev/null || true
    $ctl publish "$ZONE" >/dev/null || true
  fi
}
seed_if_empty ctl0 dual-signer1
seed_if_empty ctl1 dual-signer0

echo "==> Live local DNSKEY algorithms"
LOCAL0="$(dnskey_algs distribution-dual0)"
LOCAL1="$(dnskey_algs distribution-dual1)"
echo "    distribution-dual0: ${LOCAL0:-none}"
echo "    distribution-dual1: ${LOCAL1:-none}"
[[ -n "$LOCAL0" ]] || fail "no DNSKEY algorithms at distribution-dual0"

# Prefer alg 8 vs the bootstrap alg 13. If the live local set is already
# only alg 8, import alg 13 instead so the peer stays disjoint.
PEER_ALG=8
if echo " $LOCAL0 $LOCAL1 " | grep -qw 8 && ! echo " $LOCAL0 $LOCAL1 " | grep -qw 13; then
  PEER_ALG=13
fi
if echo " $LOCAL0 $LOCAL1 " | grep -qw "$PEER_ALG"; then
  fail "peer alg $PEER_ALG is already in the live DNSKEY set ($LOCAL0 / $LOCAL1); wait for dual-driver or pick another UNIVERSAL alg"
fi
echo "    importing disjoint peer ZSK alg $PEER_ALG (local $LOCAL0)"

echo "==> Mint peer ZSK alg $PEER_ALG for $ZONE"
mkdir -p "$WORKDIR"
keygen_peer_zsk "$PEER_ALG"
KEYFILE="$(peer_key_path)"
PRESENTATION="$(presentation_from_key "$KEYFILE")"
echo "    $KEYFILE"
echo "    presentation: $PRESENTATION"
echo "$PRESENTATION" | awk -v alg="$PEER_ALG" '$1==256 && $3==alg { ok=1 } END { exit ok ? 0 : 1 }' \
  || fail "minted key is not a ZSK alg $PEER_ALG: $PRESENTATION"

echo "==> Import peer ZSK on both dual signers (provider $PROVIDER)"
add0="$(ctl0 peer-dnskey-add "$ZONE" --presentation "$PRESENTATION" --provider "$PROVIDER")"
add1="$(ctl1 peer-dnskey-add "$ZONE" --presentation "$PRESENTATION" --provider "$PROVIDER")"
echo "$add0"
echo "$add1"
IMPORTED_TAG="$(printf '%s' "$add0" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("key_tag") or "")')"
[[ -n "$IMPORTED_TAG" ]] || fail "peer-dnskey-add did not return the imported alg $PEER_ALG key"
echo "    imported key tag=$IMPORTED_TAG alg=$PEER_ALG"

echo "==> peer-dnskey-list"
echo "--- dual-signer0 ---"
ctl0 peer-dnskey-list "$ZONE"
echo "--- dual-signer1 ---"
ctl1 peer-dnskey-list "$ZONE"
ctl0 peer-dnskey-list "$ZONE" | python3 -c '
import json,sys
d=json.load(sys.stdin)
alg=int(sys.argv[1]); tag=int(sys.argv[2])
ok=any(int(p.get("key_tag"))==tag and int(p.get("algorithm"))==alg for p in d.get("peers") or [])
sys.exit(0 if ok else 1)
' "$PEER_ALG" "$IMPORTED_TAG" || fail "dual-signer0 peer list missing alg $PEER_ALG tag $IMPORTED_TAG"
ctl1 peer-dnskey-list "$ZONE" | python3 -c '
import json,sys
d=json.load(sys.stdin)
alg=int(sys.argv[1]); tag=int(sys.argv[2])
ok=any(int(p.get("key_tag"))==tag and int(p.get("algorithm"))==alg for p in d.get("peers") or [])
sys.exit(0 if ok else 1)
' "$PEER_ALG" "$IMPORTED_TAG" || fail "dual-signer1 peer list missing alg $PEER_ALG tag $IMPORTED_TAG"

echo "==> Publish and wait for the disjoint DNSKEY on both distributions"
ctl0 publish "$ZONE" || true
ctl1 publish "$ZONE" || true
for host in distribution-dual0 distribution-dual1; do
  wait_dnskey_alg "$host" "$PEER_ALG" 1 || fail "$host DNSKEY never published alg $PEER_ALG"
  algs="$(dnskey_algs "$host")"
  echo "    $host DNSKEY algs: $algs"
  echo " $algs " | grep -qw "$PEER_ALG" || fail "$host missing peer alg $PEER_ALG"
  # Local UNIVERSAL alg must still be present (the live signer keys).
  local_ok=0
  for a in $LOCAL0; do
    echo " $algs " | grep -qw "$a" && local_ok=1
  done
  [[ "$local_ok" -eq 1 ]] || fail "$host lost local DNSKEY algs ($LOCAL0); have $algs"
done

echo "==> Local SOA RRSIGs stay on the signer algorithms (peer key is not a signer)"
for host in distribution-dual0 distribution-dual1; do
  rrsig="$(soa_rrsig_algs "$host")"
  echo "    $host SOA RRSIG algs: ${rrsig:-none}"
  [[ -n "$rrsig" ]] || fail "$host SOA has no RRSIG"
  if echo " $rrsig " | grep -qw "$PEER_ALG"; then
    fail "$host SOA RRSIG includes peer alg $PEER_ALG (signer should keep its own keys)"
  fi
done

echo
echo "PASS: imported disjoint peer ZSK alg $PEER_ALG (tag $IMPORTED_TAG) under multi-alg-rules."
echo "    local DNSKEY algs were $LOCAL0 / $LOCAL1; each signer still signed with its own keys."
if [[ "$KEEP" == "1" ]]; then
  echo "    DISJOINT_KEEP=1: peer key left imported. Remove with:"
  echo "      ctl peer-dnskey-remove dual. --key-tag $IMPORTED_TAG"
fi
