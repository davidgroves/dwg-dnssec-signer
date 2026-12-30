#!/usr/bin/env bash
# RFC 10026 / RFC 9567: dual signers advertise report_agent on DSYNC NOTIFY;
# parent-agent-dual0 POSTs reports to report-sink. This script adds a parent
# DS that is not in dual. CDS, keeps the valid DS so the DNS parental agent
# can still resolve ns0.dual, and waits for the webhook.
#
# Replacing every dual. DS with a bogus record makes the validating resolver
# SERVFAIL, so parent-agent-dual0 cannot look up the child nameservers.
# Model 2 ns0/ns1 CDS RRsets also differ by RRSIG, so dual0 reports
# "rejected" (child nameservers disagree) once it can poll.
#
# Requires: 00-bootstrap.sh + compose up (dual signers, parent-agent-dual0,
# report-sink). Rebuild/restart after pulling so report_agent and
# --report-webhook / --report-smtp are live.
#
#   ./demo/scripts/46-parent-report.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

need_secret
ZONE="dual."
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"
XFER_B64="$(tr -d '\n' <"$DEMO_ROOT/secrets/xfer.b64")"
# SHA-256 digest that cannot match a dual. DNSKEY.
BOGUS_DS="65535 13 2 0000000000000000000000000000000000000000000000000000000000000001"
RNDC_SECRET="ZHdnLWxhYi1ybmRjLWtleS1ub3QtZm9yLXByb2R1Y3Rpb24="

ctl0() {
  compose exec -T dual-signer0 \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

sink_get() {
  compose exec -T tools curl -fsS "http://report-sink:8080$1"
}

sink_jq() {
  compose exec -T tools sh -c "curl -fsS http://report-sink:8080$1 | jq $2"
}

flush_validator() {
  compose exec -T validator sh -c "cat >/tmp/rndc.conf <<EOF
key \"rndc-key\" {
  algorithm hmac-sha256;
  secret \"${RNDC_SECRET}\";
};
options {
  default-key \"rndc-key\";
  default-server 127.0.0.1;
  default-port 953;
};
EOF
rndc -c /tmp/rndc.conf flush" >/dev/null
}

wait_validator_ns0() {
  local i
  for i in $(seq 1 30); do
    if compose exec -T tools dig +time=2 +tries=1 @validator ns0.dual A +short 2>/dev/null \
      | grep -q '10.66.0.33'; then
      return 0
    fi
    sleep 1
  done
  echo "FAIL: validator cannot resolve ns0.dual A" >&2
  return 1
}

nsupdate_root() {
  local file="$1"
  compose cp "$file" tools:/tmp/parent-report.nsup >/dev/null
  compose exec -T tools nsupdate -v /tmp/parent-report.nsup
}

restore_ds() {
  local saved="$1"
  local nsup
  nsup="$(mktemp)"
  {
    echo "server fake-root 53"
    echo "key hmac-sha512:xfer.lab. ${XFER_B64}"
    echo "zone ."
    echo "update delete ${ZONE} DS"
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      echo "update add ${ZONE} 10 DS ${line}"
    done <<<"$saved"
    echo "send"
  } >"$nsup"
  nsupdate_root "$nsup" || true
  rm -f "$nsup"
  flush_validator || true
}

echo "==> Wait for dual signers, parental agent, and report-sink"
for svc in dual-signer0 dual-signer1 parent-agent-dual0 parent-agent-dual1 fake-root report-sink tools validator; do
  compose exec -T "$svc" true >/dev/null 2>&1 || {
    echo "service $svc not up — run: cd demo && docker compose up --build -d" >&2
    exit 1
  }
done
sink_get /health >/dev/null

echo "==> Pause dual-driver and parent-agent-dual1 so they do not race the planted DS"
compose stop dual-driver parent-agent-dual1 >/dev/null || true

echo "==> Publish CSYNC so DSYNC NOTIFY carries RFC 9567 Report-Channel"
ctl0 csync-set "$ZONE" --types NS,A,AAAA --immediate || true
ctl0 publish "$ZONE" || true
compose exec -T dual-signer1 \
  dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" \
  csync-set "$ZONE" --types NS,A,AAAA --immediate || true
compose exec -T dual-signer1 \
  dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" \
  publish "$ZONE" || true
sleep 3

echo "==> Snapshot current dual. DS on fake-root"
saved_ds="$(compose exec -T tools dig +norecurse @fake-root dual DS +short 2>/dev/null \
  | awk 'NF>=4 {print}' || true)"
if [[ -z "$saved_ds" ]]; then
  echo "FAIL: no dual. DS on fake-root" >&2
  compose start parent-agent-dual1 dual-driver >/dev/null || true
  exit 1
fi
echo "$saved_ds"

cleanup() {
  echo "==> Restore dual. DS and restart paused services"
  restore_ds "$saved_ds"
  compose start parent-agent-dual0 parent-agent-dual1 dual-driver >/dev/null || true
}
trap cleanup EXIT

echo "==> Flush validator and wait until ns0.dual resolves"
flush_validator
wait_validator_ns0

echo "==> Add a parent DS that is not in dual. CDS (keep the valid DS)"
NSUP="$(mktemp)"
cat >"$NSUP" <<EOF
server fake-root 53
key hmac-sha512:xfer.lab. ${XFER_B64}
zone .
update add ${ZONE} 10 DS ${BOGUS_DS}
send
EOF
nsupdate_root "$NSUP"
rm -f "$NSUP"
flush_validator
wait_validator_ns0
compose exec -T tools dig +norecurse @fake-root dual DS +short

echo "==> Reset report-sink and restart parent-agent-dual0 so report back-off is clear"
compose exec -T tools curl -fsS -X POST "http://report-sink:8080/reset" >/dev/null
compose restart parent-agent-dual0 >/dev/null
sleep 2

echo "==> Wait for report-sink webhook (mismatch or rejected) ≤90s"
deadline=$((SECONDS + 90))
got=""
while (( SECONDS < deadline )); do
  if compose exec -T tools sh -c 'curl -fsS http://report-sink:8080/reports | jq -e '\''map(select(.child == "dual." and (.condition == "mismatch" or .condition == "rejected"))) | length > 0'\''' >/dev/null 2>&1; then
    got=1
    break
  fi
  sleep 2
done

echo "--- report-sink /reports ---"
sink_jq /reports . || sink_get /reports
echo "--- report-sink /mail ---"
sink_jq /mail . || sink_get /mail
echo "--- parent-agent-dual0 (recent report lines) ---"
compose logs --since 3m parent-agent-dual0 2>/dev/null \
  | grep -E 'report |rejected|mismatch|Report-Channel' | tail -20 || true

if [[ -z "$got" ]]; then
  echo "FAIL: report-sink did not receive a dual. mismatch/rejected webhook" >&2
  echo "    rebuild/restart if report_agent / --report-webhook are missing:" >&2
  echo "      cd demo && docker compose up --build -d dual-signer0 dual-signer1 parent-agent-dual0 report-sink" >&2
  exit 1
fi

echo "PASS: parental agent reported the dual. CDS/DS problem to the webhook sidecar."
echo "  • dual-signer0/1 [zones.dsync] report_agent = errors.ns0.dual."
echo "  • parent-agent-dual0 --report-webhook http://report-sink:8080/report"
echo "  • parent-agent-dual0 --report-smtp report-sink:2525 --report-from parent-agent@lab.test"
echo "  curl -s http://report-sink:8080/reports   # from tools"
echo "  docker compose -f demo/docker-compose.yml logs -f parent-agent-dual0 report-sink"
