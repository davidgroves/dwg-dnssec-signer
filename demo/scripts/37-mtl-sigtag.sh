#!/usr/bin/env bash
# Alg 19 MTL / SigTag lab: signer publishes full RRSIGs for mtl. and
# sigtag.mtl.; mtl-mode-nsd serves them; mtl-mode-unbound validates.
# A second NSD query with a matching SigTag should return condensed RRSIGs
# that Unbound can still authenticate.
#
# Off the default smoke path. Needs bootstrap keys/DS, the rebuilt signer
# image (draft-07), and Verisign images mtl-nsd / mtl-unbound / pqc_ldns.
#
#   ./demo/scripts/00-bootstrap.sh
#   ./scripts/interop/verisign/build_images.sh
#   cd demo && docker compose up --build -d
#   ./scripts/37-mtl-sigtag.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

ROOT="$(cd "$DEMO_ROOT/.." && pwd)"
WORKDIR="$DEMO_ROOT/tmp/mtl-sigtag"
LDNS_IMAGE="${DWG_PQC_LDNS_IMAGE:-pqc_ldns:latest}"
NSD_IMAGE="${MTL_NSD_IMAGE:-mtl-nsd:latest}"
UNBOUND_IMAGE="${MTL_UNBOUND_IMAGE:-mtl-unbound:latest}"
SIGTAG_OPT=65050

fail() { echo "FAIL: $*" >&2; exit 1; }
skip() { echo; echo "SKIP: $*"; exit 0; }

need_secret
command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
compose ps --status running --services 2>/dev/null | grep -qx signer \
  || skip "lab signer is not running (cd demo && docker compose up -d)"
compose ps --status running --services 2>/dev/null | grep -qx tools \
  || skip "tools container is not running"

docker image inspect "$NSD_IMAGE" >/dev/null 2>&1 \
  || skip "image $NSD_IMAGE missing (run ./scripts/interop/verisign/build_images.sh)"
docker image inspect "$UNBOUND_IMAGE" >/dev/null 2>&1 \
  || skip "image $UNBOUND_IMAGE missing (run ./scripts/interop/verisign/build_images.sh)"
[[ -f "$DEMO_ROOT/config/mtl-unbound/trust-anchors.conf" ]] \
  || fail "missing mtl-unbound trust anchors — re-run 00-bootstrap.sh"
[[ -d "$DEMO_ROOT/keys/mtl" && -d "$DEMO_ROOT/keys/sigtag.mtl" ]] \
  || fail "missing alg 19 keys — re-run 00-bootstrap.sh"

header "Start mtl-mode-nsd + mtl-mode-unbound (compose profile mtl)"
compose --profile mtl up -d mtl-nsd mtl-unbound

wait_soa_plain() {
  local host="$1" zone="$2"
  local i serial
  for i in $(seq 1 60); do
    serial="$(dig_at_notsig "$host" "$zone" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
    if [[ -n "${serial:-}" && "$serial" =~ ^[0-9]+$ ]]; then
      echo "    $host $zone SOA serial=$serial"
      return 0
    fi
    sleep 1
  done
  fail "timeout waiting for $host $zone SOA"
}

header "SOA on signer (TSIG) and NSD"
wait_soa signer mtl. 1 1
wait_soa signer sigtag.mtl. 1 1
wait_soa_plain mtl-nsd mtl.
wait_soa_plain mtl-nsd sigtag.mtl.

BIN="$ROOT/target/release/dwg-dnssec-signer"
if [[ ! -x "$BIN" ]]; then
  BIN="$ROOT/target/debug/dwg-dnssec-signer"
fi
if [[ ! -x "$BIN" ]]; then
  echo "Building offline signer…"
  (cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer)
  BIN="$ROOT/target/release/dwg-dnssec-signer"
fi

pick_csk() {
  local dir="$1"
  local f
  f="$(ls "$dir"/K*.key 2>/dev/null | while read -r k; do
    grep -E -q '[[:space:]]257[[:space:]]' "$k" && echo "$k" && break
  done | head -1)"
  [[ -n "${f:-}" ]] || f="$(ls "$dir"/K*.key 2>/dev/null | head -1)"
  echo "$f"
}

rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"

assert_full_rrsigs() {
  local axfr="$1" label="$2"
  python3 - "$axfr" "$label" <<'PY'
import base64, sys
path, label = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8", errors="replace").read().splitlines()
n = 0
for line in text:
    parts = line.split()
    if "RRSIG" not in parts:
        continue
    i = parts.index("RRSIG")
    # RRSIG type_covered alg labels orig_ttl exp incep tag signer sig...
    if i + 9 >= len(parts):
        continue
    if parts[i + 2] != "19":
        print(f"{label}: RRSIG alg {parts[i+2]} (want 19)", file=sys.stderr)
        sys.exit(1)
    sig_b64 = "".join(parts[i + 9 :])
    raw = base64.b64decode(sig_b64)
    # Full = condensed (>=76) + signed ladder (ML-DSA 2420 + framing).
    if len(raw) < 76 + 36 + 2420:
        print(f"{label}: RRSIG signature {len(raw)} bytes looks condensed-only", file=sys.stderr)
        sys.exit(1)
    if raw[0] != 0 or raw[1] != 0:
        print(f"{label}: condensed flags not 0 (got {raw[0]:02x}{raw[1]:02x})", file=sys.stderr)
        sys.exit(1)
    n += 1
if n == 0:
    print(f"{label}: no alg 19 RRSIGs", file=sys.stderr)
    sys.exit(1)
print(f"    {label}: {n} full alg 19 RRSIG(s)")
PY
}

verify_axfr() {
  local zone="$1" keydir="$2"
  local axfr="$WORKDIR/${zone%.}.axfr"
  local key ds
  header "AXFR $zone from signer"
  dig_at signer "$zone" AXFR +noall +answer >"$axfr"
  [[ -s "$axfr" ]] || fail "empty AXFR for $zone"
  assert_full_rrsigs "$axfr" "$zone"
  key="$(pick_csk "$DEMO_ROOT/keys/$keydir")"
  [[ -n "$key" ]] || fail "no CSK in keys/$keydir"
  ds="$("$BIN" ds --key "${key%.key}" --digest sha256)"
  printf '%s\n' "$ds" >"$WORKDIR/${zone%.}.ds"
  echo "==> in-tree verify $zone"
  "$BIN" verify --zone "$zone" --input "$axfr" --trust-anchor "$WORKDIR/${zone%.}.ds" \
    --memory-limit 64M --tmpdir "$WORKDIR/tmp-verify-${zone%.}" >/dev/null \
    || fail "in-tree verify rejected $zone"
  if docker image inspect "$LDNS_IMAGE" >/dev/null 2>&1; then
    echo "==> pqc_ldns ldns-verify-zone $zone ($LDNS_IMAGE)"
    awk -v z="${zone}" 'tolower($1)==z && $4=="DNSKEY"' "$axfr" >"$WORKDIR/${zone%.}.dnskey"
    docker run --rm -v "$WORKDIR:/work:ro" "$LDNS_IMAGE" \
      ldns-verify-zone -k "/work/${zone%.}.dnskey" "/work/${zone%.}.axfr" >/dev/null \
      || fail "pqc_ldns rejected $zone"
  else
    echo "    pqc_ldns skipped: image $LDNS_IMAGE not present"
  fi
}

verify_axfr mtl. mtl
verify_axfr sigtag.mtl. sigtag.mtl

header "Unbound AD for www.mtl. and www.sigtag.mtl."
wait_unbound() {
  local q="$1" i out
  for i in $(seq 1 40); do
    out="$(dig_at_notsig mtl-unbound "$q" A +dnssec +noall +comments +answer 2>/dev/null || true)"
    if echo "$out" | grep -q ' flags:.*\bad\b'; then
      echo "$out" | head -20
      echo "    AD set for $q"
      return 0
    fi
    sleep 1
  done
  echo "$out" >&2
  fail "Unbound did not set AD for $q"
}
wait_unbound www.mtl.
wait_unbound www.sigtag.mtl.

header "SigTag: matching tag yields condensed RRSIGs on NSD"
python3 - "$WORKDIR/mtl.axfr" "$WORKDIR/sigtag.hex" <<'PY'
import base64, sys
axfr, out = sys.argv[1], sys.argv[2]
sid = None
right = None
for line in open(axfr, encoding="utf-8", errors="replace"):
    parts = line.split()
    if "RRSIG" not in parts:
        continue
    i = parts.index("RRSIG")
    if i + 9 >= len(parts) or parts[i + 1] != "SOA" or parts[i + 2] != "19":
        continue
    raw = base64.b64decode("".join(parts[i + 9 :]))
    # condensed: flags(2) SID(32) ...
    sid = raw[2:34]
    # walk condensed to signed ladder
    sib = int.from_bytes(raw[74:76], "big")
    clen = 76 + sib * 16
    ladder = raw[clen:]
    if len(ladder) < 36:
        raise SystemExit("SOA RRSIG missing signed ladder")
    rungs = int.from_bytes(ladder[34:36], "big")
    off = 36 + (rungs - 1) * 32
    right = int.from_bytes(ladder[off + 8 : off + 16], "big")
    break
if sid is None or right is None:
    raise SystemExit("could not parse apex SOA RRSIG SigTag")
open(out, "w").write(sid.hex() + right.to_bytes(8, "big").hex())
print(f"    SigTag SID||right = {sid.hex()}{right:016x}")
PY
TAG_HEX="$(cat "$WORKDIR/sigtag.hex")"

rrsig_sig_lens() {
  # rrsig_sig_lens <dig-output-file> — decoded signature lengths for type A
  python3 - "$1" <<'PY'
import base64, sys
lens = []
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    parts = line.split()
    if "RRSIG" not in parts:
        continue
    i = parts.index("RRSIG")
    if i + 2 >= len(parts) or parts[i + 1] != "A":
        continue
    raw = base64.b64decode("".join(parts[i + 9 :]))
    lens.append(len(raw))
print(" ".join(str(n) for n in lens) if lens else "")
PY
}

dig_at_notsig mtl-nsd www.mtl. A +dnssec +tcp +noall +answer >"$WORKDIR/full.out"
FULL_LENS="$(rrsig_sig_lens "$WORKDIR/full.out")"
[[ -n "$FULL_LENS" ]] || fail "NSD full query returned no A RRSIGs (BIND dig may need +tcp)"
echo "    full A RRSIG signature lengths: $FULL_LENS"

dig_at_notsig mtl-nsd www.mtl. A +dnssec +tcp +ednsopt=${SIGTAG_OPT}:${TAG_HEX} +noall +answer \
  >"$WORKDIR/condensed.out"
COND_LENS="$(rrsig_sig_lens "$WORKDIR/condensed.out")"
[[ -n "$COND_LENS" ]] || fail "NSD SigTag query returned no A RRSIGs"
echo "    condensed A RRSIG signature lengths: $COND_LENS"

python3 - "$FULL_LENS" "$COND_LENS" <<'PY'
import sys
full = [int(x) for x in sys.argv[1].split()]
cond = [int(x) for x in sys.argv[2].split()]
if not full or not cond:
    raise SystemExit("missing RRSIG lengths")
if min(cond) >= min(full):
    raise SystemExit(f"SigTag did not shrink A RRSIGs ({cond} vs full {full})")
if min(cond) >= 76 + 2420:
    raise SystemExit(f"condensed length still looks full: {cond}")
print(f"    A RRSIG shrank {min(full)} → {min(cond)} bytes")
PY

header "Unbound still validates after SigTag (second query)"
wait_unbound www.mtl.
wait_unbound www.sigtag.mtl.

echo
echo "OK — mtl. / sigtag.mtl. signed full, NSD+Unbound validate, SigTag condensed RRSIGs still AD."
