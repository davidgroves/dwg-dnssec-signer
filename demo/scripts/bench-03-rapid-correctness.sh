#!/usr/bin/env bash
# Overlapping DDNS + primary XFR churn; dnssec-verify each cycle.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
source "$(dirname "$0")/bench-lib.sh"

need_secret
bench_run_dir >/dev/null
header "Bench run dir: $BENCH_RUN"
wait_soa signer "$BENCH_ZONE" 1 1

CYCLES="${BENCH_CORRECTNESS_CYCLES:-10}"
verify_fails=0
presence_fails=0
cycles_ok=0

for c in $(seq 1 "$CYCLES"); do
  header "Cycle $c / $CYCLES"
  id="c${c}-$(date +%s)"
  ddns_owner="rapid-ddns-${id}.bench."
  xfr_owner="rapid-xfr-${id}.bench."

  # Overlap: DDNS to signer and UPDATE on primary nearly together.
  nsupdate_to signer <<EOF &
zone ${BENCH_ZONE}
update add ${ddns_owner} 300 A 198.51.100.10
EOF
  ddns_pid=$!
  nsupdate_to primary <<EOF &
zone ${BENCH_ZONE}
update add ${xfr_owner} 300 A 198.51.100.20
EOF
  xfr_pid=$!
  wait "$ddns_pid" || presence_fails=$((presence_fails + 1))
  wait "$xfr_pid" || presence_fails=$((presence_fails + 1))

  if ! wait_axfr_has_timed signer "$BENCH_ZONE" "^rapid-ddns-${id}\\.bench\\.example\\." 90 >/dev/null; then
    echo "    FAIL: missing DDNS owner on signer AXFR"
    presence_fails=$((presence_fails + 1))
    continue
  fi
  if ! wait_axfr_has_timed signer "$BENCH_ZONE" "^rapid-xfr-${id}\\.bench\\.example\\." 90 >/dev/null; then
    echo "    FAIL: missing XFR owner on signer AXFR"
    presence_fails=$((presence_fails + 1))
    continue
  fi

  if ! axfr_has signer "$BENCH_ZONE" '[[:space:]]NSEC3[[:space:]]' >/dev/null; then
    echo "    FAIL: AXFR missing NSEC3"
    presence_fails=$((presence_fails + 1))
    continue
  fi
  if ! axfr_has signer "$BENCH_ZONE" '[[:space:]]RRSIG[[:space:]]' >/dev/null; then
    echo "    FAIL: AXFR missing RRSIG"
    presence_fails=$((presence_fails + 1))
    continue
  fi

  zf="$BENCH_RUN/axfr-cycle-${c}.zone"
  dump_axfr signer "$BENCH_ZONE" "$zf"
  if verify_out="$(verify_axfr_file "$zf" "$BENCH_ZONE_BARE")"; then
    echo "    dnssec-verify: $verify_out"
  else
    echo "    FAIL: dnssec-verify"
    verify_fails=$((verify_fails + 1))
    continue
  fi
  cycles_ok=$((cycles_ok + 1))
done

python3 - "$BENCH_RUN/report.json" "$CYCLES" "$cycles_ok" "$verify_fails" "$presence_fails" <<'PY'
import json, sys
path, cycles, ok, vfail, pfail = sys.argv[1:]
rep = {
  "bench": "rapid-correctness",
  "zone": "bench.",
  "cycles": int(cycles),
  "cycles_ok": int(ok),
  "verify_fails": int(vfail),
  "presence_fails": int(pfail),
  "passed": int(vfail) == 0 and int(pfail) == 0 and int(ok) == int(cycles),
}
json.dump(rep, open(path, "w"), indent=2)
print(path)
PY
stamp_report_git "$BENCH_RUN/report.json"

if [[ "$verify_fails" -ne 0 || "$presence_fails" -ne 0 || "$cycles_ok" -ne "$CYCLES" ]]; then
  echo "FAIL: rapid-correctness verify_fails=$verify_fails presence_fails=$presence_fails ok=$cycles_ok/$CYCLES" >&2
  exit 1
fi
echo
echo "OK — rapid-correctness report: $BENCH_RUN/report.json"
