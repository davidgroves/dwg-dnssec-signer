#!/usr/bin/env bash
# Algorithm steady-state matrix: for each of RSA-SHA256 (8, ≥2048-bit), ECDSA P-256 (13),
# ECDSA P-384 (14), Ed25519 (15) and Ed448 (16): keygen KSK+ZSK, offline-sign a small
# zone, then verify with the in-tree `verify` (incl. DS trust-anchor) and with ISC BIND
# `dnssec-verify` inside the tools container. Exit 1 on the first failure.
#
# Offline only: no live zones are added to inline.toml (that would need primary /
# distribution / bootstrap changes per alg). Live algorithm rolls are 14-alg-cycle-watch.sh.
#
# Requires: compose up (tools container). No bootstrap secrets are needed beyond a running
# `tools` service. Builds the offline signer if no binary exists.
#
#   ./demo/scripts/18-alg-matrix.sh
#   ALG_MATRIX_ALGS="13 15" ./demo/scripts/18-alg-matrix.sh
#   ALG_MATRIX_DENIAL="nsec3-optout nsec3 nsec" ./demo/scripts/18-alg-matrix.sh
#   ALG_MATRIX_RSA_BITS=3072 ./demo/scripts/18-alg-matrix.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

ROOT="$(cd "$DEMO_ROOT/.." && pwd)"
WORKDIR="$DEMO_ROOT/tmp/alg-matrix"
ALGS="${ALG_MATRIX_ALGS:-8 13 14 15 16}"
DENIALS="${ALG_MATRIX_DENIAL:-nsec3-optout nsec}"
RSA_BITS="${ALG_MATRIX_RSA_BITS:-2048}"

if [[ "$RSA_BITS" -lt 2048 ]]; then
  echo "FAIL: alg 8 requires >=2048-bit RSA (ALG_MATRIX_RSA_BITS=$RSA_BITS)" >&2
  exit 1
fi

alg_label() {
  case "$1" in
    8) echo "rsasha256" ;;
    13) echo "ecdsap256sha256" ;;
    14) echo "ecdsap384sha384" ;;
    15) echo "ed25519" ;;
    16) echo "ed448" ;;
    *) echo "alg$1" ;;
  esac
}

BIN="$ROOT/target/release/dwg-dnssec-signer"
if [[ ! -x "$BIN" ]]; then
  BIN="$ROOT/target/debug/dwg-dnssec-signer"
fi
if [[ ! -x "$BIN" ]]; then
  echo "Building offline signer…"
  (cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer)
  BIN="$ROOT/target/release/dwg-dnssec-signer"
fi

header "BIND dnssec-verify in tools container"
tools dnssec-verify -V

rm -rf "$WORKDIR"
mkdir -p "$WORKDIR"

# Small fixture: apex + glue-less in-bailiwick data, insecure delegation, secure delegation.
write_zone() {
  local zone="$1" path="$2"
  cat >"$path" <<EOF
${zone} 3600 IN SOA ns.${zone} admin.${zone} 1 7200 3600 1209600 3600
${zone} 3600 IN NS ns.${zone}
ns.${zone} 3600 IN A 192.0.2.53
www.${zone} 300 IN A 192.0.2.80
www.${zone} 300 IN AAAA 2001:db8::80
txt.${zone} 300 IN TXT "alg matrix"
sub.${zone} 3600 IN NS ns.sub.${zone}
ns.sub.${zone} 3600 IN A 192.0.2.99
sec.${zone} 3600 IN NS ns.sec.${zone}
sec.${zone} 3600 IN DS 12345 13 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ns.sec.${zone} 3600 IN A 192.0.2.100
EOF
}

# Run a noisy command quietly; dump its output only on failure.
quiet() {
  local log rc=0
  log="$(mktemp)"
  "$@" >"$log" 2>&1 || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    cat "$log" >&2
    rm -f "$log"
    return "$rc"
  fi
  rm -f "$log"
}

pass=0
for alg in $ALGS; do
  label="$(alg_label "$alg")"
  zone="alg${alg}.matrix.example."
  zname="${zone%.}"
  kdir="$WORKDIR/keys/alg${alg}"
  mkdir -p "$kdir"

  header "alg ${alg} (${label}): keygen KSK + ZSK for ${zone}"
  bits_args=()
  if [[ "$alg" == "8" ]]; then
    bits_args=(--bits "$RSA_BITS")
  fi
  quiet "$BIN" keygen --zone "$zone" --algorithm "$alg" --role ksk --out-dir "$kdir" "${bits_args[@]}"
  quiet "$BIN" keygen --zone "$zone" --algorithm "$alg" --role zsk --out-dir "$kdir" "${bits_args[@]}"

  if [[ "$alg" == "8" ]]; then
    # RSA modulus must be >=2048 (aws-lc-rs); sanity-check what keygen emitted.
    ksk_key="$(ls "$kdir"/K"${zname}"+008+*.key | head -1)"
    pub_b64="$(awk '/DNSKEY/ {for (i=7;i<=NF;i++) printf "%s", $i}' "$ksk_key")"
    approx_bits="$(( $(printf '%s' "$pub_b64" | base64 -d 2>/dev/null | wc -c) * 8 ))"
    if [[ "$approx_bits" -lt 2048 ]]; then
      echo "FAIL: alg 8 DNSKEY looks <2048 bits (~${approx_bits})" >&2
      exit 1
    fi
    echo "    RSA public key ≈ ${approx_bits} bits (>=2048 required)"
  fi

  # Parent DS (SHA-256) from the KSK for the local trust-anchor check.
  ksk_base="$(ls "$kdir"/K"${zname}"+*.key | while read -r f; do
    if grep -q ' 257 ' "$f"; then echo "${f%.key}"; break; fi
  done)"
  [[ -n "$ksk_base" ]] || { echo "FAIL: could not find KSK for alg $alg" >&2; exit 1; }
  "$BIN" ds --key "$ksk_base" >"$WORKDIR/alg${alg}.ds"

  for denial in $DENIALS; do
    tag="alg${alg}-${denial}"
    in="$WORKDIR/${tag}.zone"
    out="$DEMO_ROOT/zones/matrix-${tag}.signed"
    write_zone "$zone" "$in"
    sign_args=(--zone "$zone" --inception -1h --memory-limit 64M
      --input "$in" --output "$out" --key-dir "$kdir" --tmpdir "$WORKDIR/tmp-${tag}")
    case "$denial" in
      nsec3-optout) sign_args+=(--denial nsec3 --nsec3-opt-out) ;;
      nsec3) sign_args+=(--denial nsec3) ;;
      nsec) sign_args+=(--denial nsec) ;;
      *) echo "unknown denial mode: $denial" >&2; exit 1 ;;
    esac

    echo "==> sign ${tag}"
    quiet "$BIN" sign "${sign_args[@]}"

    echo "==> in-tree verify ${tag}"
    quiet "$BIN" verify --zone "$zone" --input "$out" --trust-anchor "$WORKDIR/alg${alg}.ds" \
      --memory-limit 64M --tmpdir "$WORKDIR/tmp-verify-${tag}"

    echo "==> BIND dnssec-verify ${tag} (tools container)"
    tools dnssec-verify -o "$zname" -z -q "/zones/matrix-${tag}.signed"

    echo "==> named-checkzone ${tag}"
    quiet tools named-checkzone -q "$zname" "/zones/matrix-${tag}.signed"

    # Apex DNSKEY must carry this algorithm only; every RRSIG must use it too.
    algs_seen="$(awk -v z="$zone" '$1==z && $3=="IN" && $4=="DNSKEY" {print $7}' "$out" | sort -u | tr '\n' ' ')"
    if [[ "${algs_seen% }" != "$alg" ]]; then
      echo "FAIL: ${tag} DNSKEY algorithm(s) '${algs_seen}', expected only ${alg}" >&2
      exit 1
    fi
    bad_sig="$(awk '$4=="RRSIG" && $6!="'"$alg"'" {c++} END {print c+0}' "$out")"
    if [[ "$bad_sig" != "0" ]]; then
      echo "FAIL: ${tag} has ${bad_sig} RRSIG(s) not using algorithm ${alg}" >&2
      exit 1
    fi
    pass=$((pass + 1))
  done
done

echo
echo "OK — algorithm matrix passed (${pass} signed zones: algs [${ALGS}] × denial [${DENIALS}])."
