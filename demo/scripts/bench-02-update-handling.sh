#!/usr/bin/env bash
# Sustained update handling: DDNS batches to signer + primary XFR ingress bursts.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/bench-lib.sh"

need_secret
bench_run_dir >/dev/null
header "Bench run dir: $BENCH_RUN"
wait_soa signer "$BENCH_ZONE" 1 1

DDNS_ROUNDS="${BENCH_DDNS_ROUNDS:-20}"
# Each UPDATE ≤256 RR changes (inline hot-path cap).
BATCH_SIZE="${BENCH_DDNS_BATCH:-32}"
XFR_BURSTS="${BENCH_XFR_BURSTS:-20}"

header "DDNS batches to signer ($DDNS_ROUNDS × $BATCH_SIZE RR changes)"
before="$(scrape_metrics || true)"
before_upd="$(metric_counter "$before" "inline_dns_requests_total{zone=\"${BENCH_ZONE}\",opcode=\"UPDATE\"}")"
DDNS_LAT="$BENCH_RUN/ddns_batch_ms.txt"
: >"$DDNS_LAT"
ddns_fail=0
for r in $(seq 1 "$DDNS_ROUNDS"); do
  body="zone ${BENCH_ZONE}"
  for j in $(seq 1 "$BATCH_SIZE"); do
    body+=$'\n'"update add ddns-b${r}-n${j}.bench. 300 A 203.0.113.$(( (r + j) % 200 + 1 ))"
  done
  start="$(date +%s%N)"
  if nsupdate_to signer <<<"$body"; then
    echo $((( $(date +%s%N) - start ) / 1000000)) >>"$DDNS_LAT"
  else
    ddns_fail=$((ddns_fail + 1))
    echo "FAIL round $r" >>"$DDNS_LAT.err"
  fi
done
after="$(scrape_metrics || true)"
after_upd="$(metric_counter "$after" "inline_dns_requests_total{zone=\"${BENCH_ZONE}\",opcode=\"UPDATE\"}")"
read -r ddns_p50 ddns_p99 ddns_mean < <(python3 - "$DDNS_LAT" <<'PY'
import sys
xs=[int(l) for l in open(sys.argv[1]) if l.strip().isdigit()]
xs=sorted(xs)
def q(p):
  if not xs: return 0
  return xs[min(len(xs)-1, max(0, int(round(p*(len(xs)-1)))))]
print(q(0.5), q(0.99), int(sum(xs)/len(xs)) if xs else 0)
PY
)
echo "    DDNS batch p50_ms=$ddns_p50 p99_ms=$ddns_p99 mean_ms=$ddns_mean fails=$ddns_fail"

header "Primary UPDATE bursts → signer IXFR/AXFR ingress ($XFR_BURSTS)"
XFR_LAT="$BENCH_RUN/xfr_ingress_ms.txt"
: >"$XFR_LAT"
xfr_fail=0
for r in $(seq 1 "$XFR_BURSTS"); do
  owner="xfr-burst-${r}.bench."
  start="$(date +%s%N)"
  nsupdate_to primary <<EOF
zone ${BENCH_ZONE}
update add ${owner} 300 A 198.51.100.$((r % 200 + 1))
EOF
  if ms="$(wait_axfr_has_timed signer "$BENCH_ZONE" "^xfr-burst-${r}\\.bench\\.example\\." 90)"; then
    echo "$ms" >>"$XFR_LAT"
  else
    xfr_fail=$((xfr_fail + 1))
  fi
done
read -r xfr_p50 xfr_p99 xfr_mean < <(python3 - "$XFR_LAT" <<'PY'
import sys
xs=[int(l) for l in open(sys.argv[1]) if l.strip().isdigit()]
xs=sorted(xs)
def q(p):
  if not xs: return 0
  return xs[min(len(xs)-1, max(0, int(round(p*(len(xs)-1)))))]
print(q(0.5), q(0.99), int(sum(xs)/len(xs)) if xs else 0)
PY
)
echo "    XFR ingress p50_ms=$xfr_p50 p99_ms=$xfr_p99 mean_ms=$xfr_mean fails=$xfr_fail"
warn_soft "xfr_ingress_p99" "$xfr_p99" "${SOFT_XFR_MS:-}"

final="$(scrape_metrics || true)"
xfr_in_ok="$(metric_counter "$final" "inline_xfr_in_total{zone=\"${BENCH_ZONE}\",type=\"ixfr\",outcome=\"ok\"}")"
xfr_in_axfr="$(metric_counter "$final" "inline_xfr_in_total{zone=\"${BENCH_ZONE}\",type=\"axfr\",outcome=\"ok\"}")"

python3 - "$BENCH_RUN/report.json" \
  "$DDNS_ROUNDS" "$BATCH_SIZE" "$ddns_p50" "$ddns_p99" "$ddns_mean" "$ddns_fail" \
  "$XFR_BURSTS" "$xfr_p50" "$xfr_p99" "$xfr_mean" "$xfr_fail" \
  "$xfr_in_ok" "$xfr_in_axfr" <<'PY'
import json, sys
(path, rounds, batch, dp50, dp99, dmean, dfail,
 bursts, xp50, xp99, xmean, xfail, ixfr_ok, axfr_ok) = sys.argv[1:]
rep = {
  "bench": "update-handling",
  "zone": "bench.",
  "ddns_rounds": int(rounds),
  "ddns_batch_size": int(batch),
  "ddns_p50_ms": int(dp50),
  "ddns_p99_ms": int(dp99),
  "ddns_mean_ms": int(dmean),
  "ddns_fails": int(dfail),
  "xfr_bursts": int(bursts),
  "xfr_ingress_p50_ms": int(xp50),
  "xfr_ingress_p99_ms": int(xp99),
  "xfr_ingress_mean_ms": int(xmean),
  "xfr_fails": int(xfail),
  "inline_xfr_in_ixfr_ok": float(ixfr_ok),
  "inline_xfr_in_axfr_ok": float(axfr_ok),
}
json.dump(rep, open(path, "w"), indent=2)
print(path)
PY
stamp_report_git "$BENCH_RUN/report.json"

if [[ "$ddns_fail" -ne 0 || "$xfr_fail" -ne 0 ]]; then
  echo "FAIL: update handling had failures (ddns=$ddns_fail xfr=$xfr_fail)" >&2
  exit 1
fi
echo
echo "OK — update-handling report: $BENCH_RUN/report.json"
