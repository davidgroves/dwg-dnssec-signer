#!/usr/bin/env bash
# Assert lab observability: Prometheus has inline_* and parent_agent_* series;
# Loki has OTLP events.
# Requires: compose up (signer, lgtm healthy), bootstrap done. Exit 1 on empty/missing.
#
# Prometheus (lgtm) is not published on the host; queries go through Grafana's
# datasource proxy (http://127.0.0.1:${GRAFANA_PORT:-13000}) and fall back to
# `docker compose exec lgtm curl 127.0.0.1:9090`.
#
#   OBS_SKIP_LOKI=1       skip the OTLP/Loki check
#   OBS_WAIT_SECS=90      max wait for first scrape / OTLP ingest (default 90)
#   OBS_ZONES="demo."     zones that must expose per-zone series (space-separated)
#   GRAFANA_PORT=13000    host Grafana port
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

GRAFANA_URL="http://127.0.0.1:${GRAFANA_PORT:-13000}"
WAIT_SECS="${OBS_WAIT_SECS:-90}"
OBS_ZONES="${OBS_ZONES:-demo.}"
SIGNER_METRICS="http://127.0.0.1:${SIGNER_METRICS_PORT:-19100}/metrics"
SERVICE_NAME="dwg-dnssec-signer-inline"

# Series that must exist (non-empty vector) once the signer has served traffic.
REQUIRED_SERIES=(
  inline_zones
  inline_soa_serial
  inline_working_soa_serial
  inline_unsigned_soa_serial
  inline_rss_bytes
  inline_dns_requests_total
  inline_dns_request_duration_seconds_count
  inline_xfr_in_total
  inline_xfr_out_total
  inline_notify_out_total
  inline_publish_total
  inline_resign_tick_duration_seconds_count
  # dwg-dnssec-parent-agent (polls/state come from the parental dual agents)
  parent_agent_info
  parent_agent_polls_total
  parent_agent_cds_state
)

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

prom_query() {
  # prom_query <promql> → JSON on stdout
  local q="$1" out
  if out="$(curl -fsS -G "${GRAFANA_URL}/api/datasources/proxy/uid/prometheus/api/v1/query" \
    --data-urlencode "query=${q}" 2>/dev/null)"; then
    printf '%s' "$out"
    return 0
  fi
  compose exec -T lgtm curl -fsS -G "http://127.0.0.1:9090/api/v1/query" \
    --data-urlencode "query=${q}"
}

prom_count() {
  # prom_count <promql> → number of vector samples (0 on error)
  prom_query "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    print(len(d["data"]["result"]) if d.get("status") == "success" else 0)
except Exception:
    print(0)
' 2>/dev/null || echo 0
}

prom_first_value() {
  prom_query "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    r = d["data"]["result"]
    print(r[0]["value"][1] if r else "")
except Exception:
    print("")
' 2>/dev/null || true
}

wait_series() {
  # wait_series <promql> <label>
  local q="$1" label="$2" n i
  for i in $(seq 1 "$WAIT_SECS"); do
    n="$(prom_count "$q")"
    if [[ "$n" =~ ^[0-9]+$ && "$n" -gt 0 ]]; then
      echo "    OK  $label ($n series)"
      return 0
    fi
    sleep 1
  done
  fail "missing or empty Prometheus series: $label (query: $q)"
}

header "Grafana / Prometheus reachable"
curl -fsS "${GRAFANA_URL}/api/health" >/dev/null 2>&1 \
  || fail "Grafana not reachable at ${GRAFANA_URL} (compose lgtm up?)"

header "Signer raw /metrics has inline_* (host scrape)"
raw="$(curl -fsS "$SIGNER_METRICS" 2>/dev/null || true)"
[[ -n "$raw" ]] || fail "empty scrape from $SIGNER_METRICS"
printf '%s\n' "$raw" | grep -q '^inline_' || fail "no inline_* lines in raw /metrics"
echo "    OK  $(printf '%s\n' "$raw" | grep -c '^inline_') inline_* lines"

header "Prometheus scrape target up (job=signer)"
up_val=""
for _ in $(seq 1 "$WAIT_SECS"); do
  up_val="$(prom_first_value 'up{job="signer"}')"
  [[ "$up_val" == "1" ]] && break
  sleep 1
done
[[ "$up_val" == "1" ]] || fail "up{job=\"signer\"} != 1 (got '${up_val:-empty}')"
echo "    OK  up{job=\"signer\"} = 1"

header "Required inline_* series in Prometheus"
for s in "${REQUIRED_SERIES[@]}"; do
  wait_series "$s" "$s"
done

header "Per-zone series"
for z in $OBS_ZONES; do
  wait_series "inline_soa_serial{zone=\"${z}\"}" "inline_soa_serial{zone=\"${z}\"}"
  v="$(prom_first_value "inline_soa_serial{zone=\"${z}\"}")"
  [[ "$v" =~ ^[0-9]+(\.[0-9]+)?$ ]] && [[ "${v%.*}" -ge 1 ]] \
    || fail "inline_soa_serial{zone=\"${z}\"} not a positive serial (got '${v:-empty}')"
done

header "Daemon sanity values"
zones_n="$(prom_first_value 'sum(inline_zones)')"
echo "    inline_zones = ${zones_n:-?}"
[[ "${zones_n%.*}" =~ ^[0-9]+$ && "${zones_n%.*}" -ge 1 ]] \
  || fail "inline_zones expected ≥1 (got '${zones_n:-empty}')"
rss="$(prom_first_value 'max(inline_rss_bytes)')"
echo "    inline_rss_bytes = ${rss:-?}"
[[ "${rss%.*}" =~ ^[0-9]+$ && "${rss%.*}" -gt 0 ]] \
  || fail "inline_rss_bytes expected >0 (got '${rss:-empty}')"
otlp_err="$(prom_first_value 'sum(inline_otlp_export_errors_total)')"
otlp_drop="$(prom_first_value 'sum(inline_otlp_dropped_total)')"
echo "    otlp export errors=${otlp_err:-0} dropped=${otlp_drop:-0} (informational)"

if [[ "${OBS_SKIP_LOKI:-0}" != "1" ]]; then
  header "Loki: OTLP wide events for ${SERVICE_NAME}"
  loki_n=0
  for _ in $(seq 1 "$WAIT_SECS"); do
    end_ns="$(($(date +%s) * 1000000000))"
    start_ns="$(( ($(date +%s) - 900) * 1000000000 ))"
    loki_n="$(curl -fsS -G "${GRAFANA_URL}/api/datasources/proxy/uid/loki/loki/api/v1/query_range" \
      --data-urlencode "query={service_name=\"${SERVICE_NAME}\"}" \
      --data-urlencode "start=${start_ns}" \
      --data-urlencode "end=${end_ns}" \
      --data-urlencode "limit=20" 2>/dev/null \
      | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    n = 0
    for s in d["data"]["result"]:
        n += len(s.get("values", []))
    print(n)
except Exception:
    print(0)
' 2>/dev/null || echo 0)"
    [[ "$loki_n" =~ ^[0-9]+$ && "$loki_n" -gt 0 ]] && break
    sleep 2
  done
  [[ "$loki_n" =~ ^[0-9]+$ && "$loki_n" -gt 0 ]] \
    || fail "no Loki log lines for {service_name=\"${SERVICE_NAME}\"} in the last 15m"
  echo "    OK  $loki_n recent log line(s)"
else
  echo
  echo "    (Loki check skipped: OBS_SKIP_LOKI=1)"
fi

echo
echo "OK — observability assertions passed (Prometheus inline_* + Loki OTLP)."
