#!/usr/bin/env bash
# Model 2 dual. fastroll: watch dual-signer0 lab_fast rolls + owner-mediated peer sync.
#
# dual-signer0 rolls continuously (ZSK ~4m / KSK ~12m). dual-signer1 stays manual.
# This script (zone owner helper) imports dual0's published public ZSK/SEP into
# dual1 — no signer↔signer traffic. Parent-agent refreshes owned SEP tags itself.
#
#   ./demo/scripts/31-dual-fastroll-watch.sh
#
# UI: http://127.0.0.1:19180/dual0/  and  /dual1/  (demo / demo)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="dual."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
KEYS0="$DEMO_ROOT/keys/dual-signer0/dual"
KEYS1="$DEMO_ROOT/keys/dual-signer1/dual"
PEERS0="$DEMO_ROOT/keys/dual-signer0/peers"
PEERS1="$DEMO_ROOT/keys/dual-signer1/peers"

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}
ctl1() {
  compose exec -T dual-signer1 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

# BIND .key → "flags protocol algorithm base64" (single line).
key_presentation() {
  python3 - "$1" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
# Strip comments; join continuation lines.
lines = []
for raw in text.splitlines():
    s = raw.split(";", 1)[0].strip()
    if s:
        lines.append(s)
blob = " ".join(lines)
m = re.search(r"\bDNSKEY\b\s+(\d+)\s+(\d+)\s+(\d+)\s+([0-9A-Za-z+/= \t]+)", blob, re.I)
if not m:
    sys.exit(1)
flags, proto, alg, b64 = m.group(1), m.group(2), m.group(3), re.sub(r"\s+", "", m.group(4))
print(f"{flags} {proto} {alg} {b64}")
PY
}

seed_peers_from_files() {
  # Initial API peers from bootstrap copies (TOML peers omitted so removals work).
  local n
  n="$(ctl0 peer-dnskey-list "$ZONE" 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("peers") or []))' 2>/dev/null || echo 0)"
  if [[ "$n" -eq 0 && -f "$PEERS0/peer-zsk.key" ]]; then
    echo "==> Seed dual-signer0 peers from keys/dual-signer0/peers"
    ctl0 peer-dnskey-add "$ZONE" --key /keys/peers/peer-zsk.key --provider dual-signer1 || true
    ctl0 peer-dnskey-add "$ZONE" --key /keys/peers/peer-ksk.key --provider dual-signer1 || true
    ctl0 publish "$ZONE" || true
  fi
  n="$(ctl1 peer-dnskey-list "$ZONE" 2>/dev/null | python3 -c 'import sys,json; print(len(json.load(sys.stdin).get("peers") or []))' 2>/dev/null || echo 0)"
  if [[ "$n" -eq 0 && -f "$PEERS1/peer-zsk.key" ]]; then
    echo "==> Seed dual-signer1 peers from keys/dual-signer1/peers"
    ctl1 peer-dnskey-add "$ZONE" --key /keys/peers/peer-zsk.key --provider dual-signer0 || true
    ctl1 peer-dnskey-add "$ZONE" --key /keys/peers/peer-ksk.key --provider dual-signer0 || true
    ctl1 publish "$ZONE" || true
  fi
}

# Sync published local keys from $1 (0|1) into the other peer's peer-dnskeys.
# Presentations come from live DNSKEY at the source distribution (container-minted
# .key files are often root:0600 and unreadable on the host).
sync_peers() {
  local src="$1"
  local src_ctl dst_ctl dist provider
  if [[ "$src" == "0" ]]; then
    src_ctl=ctl0
    dst_ctl=ctl1
    dist="distribution-dual0"
    provider="dual-signer0"
  else
    src_ctl=ctl1
    dst_ctl=ctl0
    dist="distribution-dual1"
    provider="dual-signer1"
  fi

  local zone_f="$DEMO_ROOT/tmp/dual-zone-$src.json"
  local peer_f="$DEMO_ROOT/tmp/dual-peers-$src.json"
  local dns_f="$DEMO_ROOT/tmp/dual-dnskey-$src.txt"
  $src_ctl zone "$ZONE" >"$zone_f" 2>/dev/null || true
  $dst_ctl peer-dnskey-list "$ZONE" >"$peer_f" 2>/dev/null || true
  compose exec -T "$dist" dig +short +norecurse @127.0.0.1 dual DNSKEY \
    >"$dns_f" 2>/dev/null || true
  [[ -s "$zone_f" && -s "$peer_f" ]] || return 0

  python3 - "$zone_f" "$peer_f" "$provider" "$dns_f" \
    >"$DEMO_ROOT/tmp/dual-peer-sync.cmds" <<'PY' || true
import base64, json, sys

zone = json.load(open(sys.argv[1], encoding="utf-8"))
peers = json.load(open(sys.argv[2], encoding="utf-8"))
provider = sys.argv[3]
dnskey_txt = open(sys.argv[4], encoding="utf-8").read()

want = set()
for k in zone.get("keys") or []:
    if k.get("origin") == "peer":
        continue
    if k.get("state") not in ("published", "active", "future"):
        continue
    want.add(int(k["key_tag"]))

def keytag(flags, proto, alg, b64):
    rdata = flags.to_bytes(2, "big") + bytes([proto, alg]) + base64.b64decode(b64)
    ac = 0
    for i, b in enumerate(rdata):
        ac += (b << 8) if i % 2 == 0 else b
    ac += ac >> 16
    return ac & 0xFFFF

pres = {}
for line in dnskey_txt.splitlines():
    parts = line.split()
    if len(parts) < 4:
        continue
    try:
        flags, proto, alg = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        continue
    b64 = "".join(parts[3:])
    try:
        tag = keytag(flags, proto, alg, b64)
    except Exception:
        continue
    if tag in want:
        pres[tag] = f"{flags} {proto} {alg} {b64}"

have = {int(p["key_tag"]): p for p in (peers.get("peers") or [])}
for tag, presentation in sorted(pres.items()):
    if tag not in have:
        print(f"ADD\t{tag}\t{presentation}")
for tag, p in sorted(have.items()):
    if p.get("provider") != provider:
        continue
    if p.get("origin") == "toml":
        continue
    if tag not in want:
        print(f"DEL\t{tag}")
PY

  local line op tag rest changed=0
  while IFS=$'\t' read -r op tag rest || [[ -n "${op:-}" ]]; do
    [[ -z "${op:-}" ]] && continue
    if [[ "$op" == "ADD" ]]; then
      echo "    sync: +peer tag=$tag ($provider → other)"
      if $dst_ctl peer-dnskey-add "$ZONE" --presentation "$rest" --provider "$provider" >/dev/null; then
        changed=1
      fi
    elif [[ "$op" == "DEL" ]]; then
      echo "    sync: -peer tag=$tag"
      if $dst_ctl peer-dnskey-remove "$ZONE" --key-tag "$tag" >/dev/null; then
        changed=1
      fi
    fi
  done <"$DEMO_ROOT/tmp/dual-peer-sync.cmds" 2>/dev/null || true
  if [[ "$changed" -eq 1 ]]; then
    $dst_ctl publish "$ZONE" >/dev/null || true
  fi
}

mkdir -p "$DEMO_ROOT/tmp"

echo "==> Wait for dual signers"
for svc in dual-signer0 dual-signer1; do
  compose exec -T "$svc" true >/dev/null 2>&1 || {
    echo "service $svc not up — run: cd demo && docker compose up --build -d" >&2
    exit 1
  }
done

seed_peers_from_files
# One-shot bidirectional sync from on-disk keys (covers bootstrap + mid-roll).
sync_peers 0
sync_peers 1
ctl0 publish "$ZONE" || true
ctl1 publish "$ZONE" || true

echo "Watching $ZONE Model 2 fastroll on dual-signer0 (Ctrl-C to stop)"
echo "  UI: http://127.0.0.1:19180/dual0/  (rolling)  http://127.0.0.1:19180/dual1/  (peer)"
echo

while true; do
  ts="$(date -u +%H:%M:%S)"
  sync_peers 0
  roll="$(ctl0 rollover-status "$ZONE" 2>/dev/null || true)"
  strat="$(ctl0 rollover-strategy --zone "$ZONE" 2>/dev/null || true)"
  phase="$(echo "$roll" | python3 -c 'import sys,json; d=json.load(sys.stdin); r=d.get("roll") or {}; print(r.get("phase","idle"), r.get("method","") or "", r.get("resign_percent","") or "")' 2>/dev/null || echo "idle")"
  preset="$(echo "$strat" | python3 -c 'import sys,json; d=json.load(sys.stdin); e=d.get("effective") or {}; print(e.get("preset","?"), "override="+str(d.get("overridden",False)))' 2>/dev/null || echo "?")"
  peers1="$(ctl1 peer-dnskey-list "$ZONE" 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); print(",".join(str(p["key_tag"]) for p in d.get("peers") or []))' 2>/dev/null || echo "?")"
  ds="$(compose exec -T tools dig +norecurse @fake-root dual DS 2>/dev/null \
    | awk 'BEGIN{IGNORECASE=1} $4=="DS"{printf "%s ", $5}' || true)"
  n0="$(compose exec -T distribution-dual0 dig +short +norecurse @127.0.0.1 dual DNSKEY 2>/dev/null | grep -c . || true)"
  n1="$(compose exec -T distribution-dual1 dig +short +norecurse @127.0.0.1 dual DNSKEY 2>/dev/null | grep -c . || true)"
  printf '%s  strat=%-24s  roll=%-36s  peer1_tags=%-20s  DNSKEY %s/%s  DS=%s\n' \
    "$ts" "$preset" "$phase" "$peers1" "$n0" "$n1" "${ds:---}"
  sleep 5
done
