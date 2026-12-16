#!/usr/bin/env bash
# Prove signing speed on bench: forced AXFR rebuild + DDNS update latency.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/bench-lib.sh"

need_secret
[[ -f "$CONTROL_TOKEN_FILE" ]] || {
  echo "missing control token — run ./scripts/00-bootstrap.sh" >&2
  exit 1
}

bench_run_dir >/dev/null
header "Bench run dir: $BENCH_RUN"
header "SOA check ($BENCH_ZONE)"
wait_soa signer "$BENCH_ZONE" 1 1

header "Force upstream AXFR refresh (denial rebuild path)"
before_metrics="$(scrape_metrics || true)"
before_xfr="$(metric_counter "$before_metrics" "inline_xfr_in_total{zone=\"${BENCH_ZONE}\",type=\"axfr\",outcome=\"ok\"}")"
t0="$(date +%s%N)"
ctl_refresh true true | tee "$BENCH_RUN/refresh.json"
AXFR_OK=false
axfr_ms=""
for _ in $(seq 1 180); do
  m="$(scrape_metrics || true)"
  now_xfr="$(metric_counter "$m" "inline_xfr_in_total{zone=\"${BENCH_ZONE}\",type=\"axfr\",outcome=\"ok\"}")"
  if awk -v a="$now_xfr" -v b="$before_xfr" 'BEGIN{exit !(a+0 > b+0)}'; then
    axfr_ms=$((($(date +%s%N) - t0) / 1000000))
    AXFR_OK=true
    break
  fi
  sleep 1
done
if [[ -z "${axfr_ms:-}" ]]; then
  axfr_ms=$((($(date +%s%N) - t0) / 1000000))
fi
echo "    force AXFR wall_ms=$axfr_ms ok=$AXFR_OK"
warn_soft "force_axfr" "$axfr_ms" "${SOFT_XFR_MS:-}"

header "DDNS UPDATE latency (50 single-RR updates to signer)"
LAT_FILE="$BENCH_RUN/update_latencies_ms.txt"
: >"$LAT_FILE"
for i in $(seq 1 50); do
  owner="speed-${i}.bench."
  start="$(date +%s%N)"
  nsupdate_to signer <<EOF
zone ${BENCH_ZONE}
update add ${owner} 300 A 198.51.100.$((i % 200 + 1))
EOF
  end="$(date +%s%N)"
  echo $(((end - start) / 1000000)) >>"$LAT_FILE"
done

read -r p50_ms p99_ms mean_ms < <(python3 - "$LAT_FILE" <<'PY'
import sys
xs = sorted(int(l) for l in open(sys.argv[1]) if l.strip())
def q(p):
    if not xs:
        return 0
    i = min(len(xs) - 1, max(0, int(round(p * (len(xs) - 1)))))
    return xs[i]
mean = int(sum(xs) / len(xs)) if xs else 0
print(q(0.50), q(0.99), mean)
PY
)
echo "    client UPDATE p50_ms=$p50_ms p99_ms=$p99_ms mean_ms=$mean_ms"
warn_soft "update_p99" "$p99_ms" "${SOFT_UPDATE_P99_MS:-}"

after_metrics="$(scrape_metrics || true)"
prom_p50="$(hist_quantile "$after_metrics" "inline_dns_request_duration_seconds" 'opcode="UPDATE"' 0.50 || true)"
prom_p99="$(hist_quantile "$after_metrics" "inline_dns_request_duration_seconds" 'opcode="UPDATE"' 0.99 || true)"
prom_p50_ms=""; prom_p99_ms=""
if [[ -n "${prom_p50:-}" ]]; then
  prom_p50_ms="$(python3 -c "print(int(float('$prom_p50')*1000))")"
fi
if [[ -n "${prom_p99:-}" ]]; then
  prom_p99_ms="$(python3 -c "print(int(float('$prom_p99')*1000))")"
fi
echo "    prometheus UPDATE hist p50_ms=${prom_p50_ms:-n/a} p99_ms=${prom_p99_ms:-n/a}"

python3 - "$BENCH_RUN/report.json" "$axfr_ms" "$AXFR_OK" "$p50_ms" "$p99_ms" "$mean_ms" \
  "${prom_p50_ms:-}" "${prom_p99_ms:-}" <<'PY'
import json, sys
path, axfr_ms, axfr_ok, p50, p99, mean, pp50, pp99 = sys.argv[1:9]
rep = {
    "bench": "signing-speed",
    "zone": "bench.",
    "force_axfr_wall_ms": int(axfr_ms),
    "force_axfr_ok": axfr_ok.lower() == "true",
    "update_samples": 50,
    "update_client_p50_ms": int(p50),
    "update_client_p99_ms": int(p99),
    "update_client_mean_ms": int(mean),
    "update_prom_p50_ms": int(pp50) if pp50 else None,
    "update_prom_p99_ms": int(pp99) if pp99 else None,
}
json.dump(rep, open(path, "w"), indent=2)
print(path)
PY
stamp_report_git "$BENCH_RUN/report.json"

if [[ "$AXFR_OK" != "true" ]]; then
  echo "FAIL: force AXFR did not complete" >&2
  exit 1
fi
echo
echo "OK — signing-speed report: $BENCH_RUN/report.json"
