#!/usr/bin/env bash
# Live MTL-ML-DSA-44 (alg 19, draft-kaizer-dnsop-ml-dsa-mtl-dnssec): a real inline
# daemon signs a zone with an alg-19 CSK (batched Merkle-tree-ladder signing queue),
# survives a DDNS burst, and the AXFR is checked by:
#   - in-tree `verify` (always)
#   - Verisign `pqc_ldns` `ldns-verify-zone` (only if the docker image is present;
#     default pqc_ldns:latest, override DWG_PQC_LDNS_IMAGE) — soft-skipped otherwise
# BIND has no alg 19 support, so there is no dnssec-verify step.
#
# Throwaway daemon container on the lab network (see live-lib.sh); inline.toml,
# primary, and distribution are untouched. Zone: alg19live.
# Soft-skip (exit 0) when the lab is down or the lab image has no alg 19.
#
# Requires: compose up (signer image + tools).
#
#   ./demo/scripts/20-alg19-mtl-live.sh
#   ALG19_BURST=40 ./demo/scripts/20-alg19-mtl-live.sh          # DDNS burst size (default 16; 0 = skip)
#   ALG19_DENIAL=nsec ./demo/scripts/20-alg19-mtl-live.sh       # nsec instead of nsec3 opt-out
#   DWG_REQUIRE_PQC_LDNS=1 ./demo/scripts/20-alg19-mtl-live.sh  # fail instead of skipping ldns
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

ZONE="alg19live."
DENIAL="${ALG19_DENIAL:-nsec3-optout}"
BURST="${ALG19_BURST:-16}"
LDNS_IMAGE="${DWG_PQC_LDNS_IMAGE:-pqc_ldns:latest}"

live_init alg19

header "Keygen MTL-ML-DSA-44 CSK for $ZONE (offline tool from lab signer image)"
if ! live_keygen "$ZONE" 19 csk 2>"$LIVE_DIR/keygen.err"; then
  cat "$LIVE_DIR/keygen.err" >&2
  skip "lab signer image cannot generate alg 19 keys (rebuild: cd demo && docker compose build signer)"
fi
ls "$LIVE_DIR/keys/${ZONE%.}"

live_write_zone "$ZONE"
case "$DENIAL" in
  nsec3-optout)
    live_write_config "$ZONE" <<'EOF'
[zones.denial]
mode = "nsec3"
opt_out = true
[zones.signing]
journal = 64
inception = "now-1h"
expiration = "now+14d"
EOF
    ;;
  nsec)
    live_write_config "$ZONE" <<'EOF'
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 64
inception = "now-1h"
expiration = "now+14d"
EOF
    ;;
  *) fail "unknown ALG19_DENIAL=$DENIAL (nsec3-optout|nsec)" ;;
esac

header "Start live daemon ($LIVE_NAME) and sign $ZONE"
live_start "$ZONE"

LDNS_STATE="unchecked"
ldns_available() {
  docker image inspect "$LDNS_IMAGE" >/dev/null 2>&1
}

check_axfr() {
  # check_axfr <label>
  local label="$1" algs bad
  live_axfr "$ZONE" "$LIVE_DIR/${label}.axfr"
  algs="$(live_dnskey_algs "$LIVE_DIR/${label}.axfr" "$ZONE")"
  [[ "$algs" == "19" ]] || fail "$label: apex DNSKEY algorithm(s) '$algs', expected only 19"
  bad="$(live_rrsig_bad "$LIVE_DIR/${label}.axfr" 19)"
  [[ "$bad" == "0" ]] || fail "$label: $bad RRSIG(s) not using algorithm 19"
  [[ "$(live_rrsig_count "$LIVE_DIR/${label}.axfr")" -gt 0 ]] || fail "$label: no RRSIGs in AXFR"
  echo "    $label: DNSKEY alg=19, $(live_rrsig_count "$LIVE_DIR/${label}.axfr") RRSIG(s) all alg 19"

  echo "==> in-tree verify ($label)"
  live_intree_verify "$ZONE" "${label}.axfr" || fail "$label: in-tree verify rejected the live zone"

  if ldns_available; then
    echo "==> pqc_ldns ldns-verify-zone ($label, $LDNS_IMAGE)"
    awk -v z="$ZONE" 'tolower($1)==z && $4=="DNSKEY"' "$LIVE_DIR/${label}.axfr" >"$LIVE_DIR/trust.dnskey"
    docker run --rm -v "$LIVE_DIR:/work:ro" "$LDNS_IMAGE" \
      ldns-verify-zone -k /work/trust.dnskey "/work/${label}.axfr" >/dev/null \
      || fail "$label: pqc_ldns ldns-verify-zone rejected the live alg-19 zone"
    LDNS_STATE="passed"
  elif [[ "${DWG_REQUIRE_PQC_LDNS:-0}" =~ ^(1|true|yes)$ ]]; then
    fail "DWG_REQUIRE_PQC_LDNS set but image $LDNS_IMAGE is not present"
  else
    LDNS_STATE="skipped (image $LDNS_IMAGE not present)"
    echo "    pqc_ldns skipped: image $LDNS_IMAGE not present (build Verisign pqc_ldns, or set DWG_PQC_LDNS_IMAGE)"
  fi
}

header "Initial AXFR: algorithms + verification"
check_axfr initial

if [[ "$BURST" -gt 0 ]]; then
  header "DDNS burst: $BURST parallel UPDATEs (MTL sign queue batches RRsets)"
  before="$(live_serial "$ZONE")"
  pids=()
  for i in $(seq 1 "$BURST"); do
    (
      nsupdate_to "$LIVE_NAME" <<EOF >/dev/null 2>&1
zone ${ZONE}
update add burst${i}.${ZONE} 300 A 198.51.100.$((i % 250 + 1))
EOF
    ) &
    pids+=("$!")
    # Modest fan-out so tools exec does not stampede.
    if (( i % 4 == 0 )); then wait "${pids[@]}" 2>/dev/null || true; pids=(); fi
  done
  if [[ ${#pids[@]} -gt 0 ]]; then wait "${pids[@]}" 2>/dev/null || true; fi

  # Wait for every burst owner to appear (UPDATE is synchronous, but be tolerant).
  have=0
  for _ in $(seq 1 30); do
    live_axfr "$ZONE" "$LIVE_DIR/burst-probe.axfr"
    have="$(awk -v z="$ZONE" 'tolower($1) ~ /^burst[0-9]+\./ && $4=="A" {n++} END {print n+0}' "$LIVE_DIR/burst-probe.axfr")"
    [[ "$have" -ge "$BURST" ]] && break
    sleep 1
  done
  [[ "$have" -ge "$BURST" ]] || fail "only $have/$BURST burst owners visible after UPDATE burst"
  after="$(live_serial "$ZONE")"
  [[ "$after" -gt "$before" ]] || fail "serial did not advance during burst ($before → $after)"
  echo "    $have/$BURST burst owners present; serial $before → $after"

  header "Post-burst AXFR: algorithms + verification"
  check_axfr burst
  sigs="$(grep -cE '^burst[0-9]+\..*[[:space:]]RRSIG[[:space:]]A ' "$LIVE_DIR/burst.axfr" || true)"
  [[ "$sigs" -ge "$BURST" ]] || fail "expected >= $BURST alg-19 RRSIGs over burst A RRsets, got $sigs"
  echo "    $sigs alg-19 RRSIGs cover the burst A RRsets"
else
  echo
  echo "    (DDNS burst skipped: ALG19_BURST=0)"
fi

echo
burst_note=""
[[ "$BURST" -gt 0 ]] && burst_note=" + $BURST-update burst"
echo "OK — live alg 19 (MTL-ML-DSA-44): daemon signed${burst_note}; in-tree verify passed; pqc_ldns: $LDNS_STATE ($DENIAL)."
