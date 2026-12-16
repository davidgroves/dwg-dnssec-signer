#!/usr/bin/env bash
# Live ML-DSA-44 (alg 18): a real `dwg-dnssec-signer-inline` daemon signs a zone with
# an alg-18 CSK, takes a TSIG UPDATE, and the AXFR is verified by the in-tree `verify`
# and by BIND >= 9.21.28 `dnssec-verify` in the tools container.
#
# Goes beyond 07-alg18-optional.sh (offline `sign` only). The daemon is a throwaway
# container started from the lab signer image on the lab network (see live-lib.sh);
# inline.toml, primary, and distribution are untouched. Zone: alg18live.
#
# Soft-skip (exit 0) when the lab is down. When BIND in `tools` is older than 9.21.28
# the BIND verify steps are skipped (in-tree verify still runs).
#
# Requires: compose up (signer image + tools). No bootstrap keys needed beyond lab secrets.
#
#   ./demo/scripts/19-alg18-live.sh
#   ALG18_DENIAL=nsec ./demo/scripts/19-alg18-live.sh     # nsec instead of nsec3 opt-out
#   LIVE_KEEP=1 ./demo/scripts/19-alg18-live.sh           # leave dwg-lab-live-alg18 running
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

ZONE="alg18live."
DENIAL="${ALG18_DENIAL:-nsec3-optout}"
MIN_BIND="${ALG18_MIN_BIND:-9.21.28}"

live_init alg18

header "BIND version in tools container"
BIND_OK=0
if bind_version_ge "$MIN_BIND"; then
  BIND_OK=1
else
  echo "    note: BIND dnssec-verify older than $MIN_BIND (or unknown) — BIND steps will be skipped"
fi

header "Keygen ML-DSA-44 CSK for $ZONE (offline tool from lab signer image)"
live_keygen "$ZONE" 18 csk
ls "$LIVE_DIR/keys/${ZONE%.}"

live_write_zone "$ZONE"
case "$DENIAL" in
  nsec3-optout)
    live_write_config "$ZONE" <<'EOF'
[zones.denial]
mode = "nsec3"
opt_out = true
[zones.signing]
journal = 32
inception = "now-1h"
expiration = "now+14d"
EOF
    ;;
  nsec)
    live_write_config "$ZONE" <<'EOF'
[zones.denial]
mode = "nsec"
[zones.signing]
journal = 32
inception = "now-1h"
expiration = "now+14d"
EOF
    ;;
  *) fail "unknown ALG18_DENIAL=$DENIAL (nsec3-optout|nsec)" ;;
esac

header "Start live daemon ($LIVE_NAME) and sign $ZONE"
live_start "$ZONE"

check_axfr() {
  # check_axfr <label>: algs, in-tree verify, BIND verify on the current AXFR.
  local label="$1" algs bad out
  live_axfr "$ZONE" "$LIVE_DIR/${label}.axfr"
  algs="$(live_dnskey_algs "$LIVE_DIR/${label}.axfr" "$ZONE")"
  [[ "$algs" == "18" ]] || fail "$label: apex DNSKEY algorithm(s) '$algs', expected only 18"
  bad="$(live_rrsig_bad "$LIVE_DIR/${label}.axfr" 18)"
  [[ "$bad" == "0" ]] || fail "$label: $bad RRSIG(s) not using algorithm 18"
  [[ "$(live_rrsig_count "$LIVE_DIR/${label}.axfr")" -gt 0 ]] || fail "$label: no RRSIGs in AXFR"
  echo "    $label: DNSKEY alg=18, $(live_rrsig_count "$LIVE_DIR/${label}.axfr") RRSIG(s) all alg 18"

  echo "==> in-tree verify ($label)"
  live_intree_verify "$ZONE" "${label}.axfr" || fail "$label: in-tree verify rejected the live zone"

  if [[ "$BIND_OK" == "1" ]]; then
    echo "==> BIND dnssec-verify ($label, tools container)"
    out="live-alg18-${label}.signed"
    cp "$LIVE_DIR/${label}.axfr" "$DEMO_ROOT/zones/$out"
    bind_verify_file "$ZONE" "$out" || fail "$label: BIND dnssec-verify rejected the live alg-18 zone"
  fi
}

header "Initial AXFR: algorithms + verification"
check_axfr initial

header "Live TSIG UPDATE on the daemon (incremental ML-DSA signing)"
before="$(live_serial "$ZONE")"
nsupdate_to "$LIVE_NAME" <<EOF
zone ${ZONE}
update add upd.${ZONE} 300 A 198.51.100.18
update add upd.${ZONE} 300 AAAA 2001:db8::18
EOF
wait_soa "$LIVE_NAME" "$ZONE" "$((before + 1))" 1 || fail "serial did not advance after UPDATE"
axfr_has "$LIVE_NAME" "$ZONE" "^upd\\.${ZONE//./\\.}[[:space:]]" >/dev/null \
  || fail "UPDATE owner upd.${ZONE} missing from AXFR"

header "Post-UPDATE AXFR: algorithms + verification"
check_axfr updated
grep -E "^upd\\.${ZONE//./\\.}[[:space:]].*[[:space:]]RRSIG[[:space:]]A " "$LIVE_DIR/updated.axfr" >/dev/null \
  || fail "no alg-18 RRSIG covering upd.${ZONE} A"

echo
if [[ "$BIND_OK" == "1" ]]; then
  echo "OK — live alg 18 (ML-DSA-44): daemon signed + UPDATE re-signed; in-tree verify and BIND dnssec-verify passed ($DENIAL)."
else
  echo "OK — live alg 18 (ML-DSA-44): daemon signed + UPDATE re-signed; in-tree verify passed ($DENIAL). BIND verify skipped (needs >= $MIN_BIND)."
fi
