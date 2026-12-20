#!/usr/bin/env bash
# Apply a BIND-distribution AXFR impairment profile and retransfer slow.
#   ./demo/scripts/slow-xfr-on.sh slow30|latency|loss|wan
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"
# shellcheck source=slow-xfr-lib.sh
source "$(dirname "$0")/slow-xfr-lib.sh"

PROFILE="${1:-slow30}"
RETRANSFER="${SLOW_XFR_RETRANSFER:-1}"

header "Apply impairment profile $PROFILE"
slow_xfr_apply "$PROFILE"

if [[ "$RETRANSFER" != "1" ]]; then
  echo "    skip retransfer (SLOW_XFR_RETRANSFER=$RETRANSFER)"
  exit 0
fi

header "Retransfer slow. from signer to BIND distribution"
signer_serial="$(dig_at signer slow. SOA +short | awk '{print $3}')"
slow_axfr_count() {
  compose logs signer 2>/dev/null | grep '"zone":"slow."' | grep '"qtype_name":"AXFR"' | grep -c '"peer":"10.66.0.30' || true
}
before="$(slow_axfr_count)"
start_ns="$(date +%s%N)"
compose exec -T distribution sh -c 'cat >/tmp/rndc.conf <<EOF
key "rndc-key" {
    algorithm hmac-sha256;
    secret "ZHdnLWxhYi1ybmRjLWtleS1ub3QtZm9yLXByb2R1Y3Rpb24=";
};
options {
    default-key "rndc-key";
    default-server 127.0.0.1;
};
EOF
rndc -c /tmp/rndc.conf retransfer slow'
ok=0
serial=""
for _ in $(seq 1 90); do
  serial="$(dig_at_notsig distribution slow SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
  after="$(slow_axfr_count)"
  if [[ "${after:-0}" -gt "${before:-0}" && -n "${serial:-}" && "$serial" == "$signer_serial" ]]; then
    ok=1
    break
  fi
  sleep 1
done
end_ns="$(date +%s%N)"
elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
echo "    signer serial=$signer_serial distribution serial=${serial:-none}"
echo "    wall_ms=$elapsed_ms"
if [[ "$ok" -ne 1 ]]; then
  echo "slow. retransfer did not complete" >&2
  compose logs --since 3m distribution | tail -30 >&2 || true
  exit 1
fi
echo
echo "OK — profile $PROFILE applied; slow. AXFR wall_ms=$elapsed_ms"
