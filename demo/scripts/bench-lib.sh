#!/usr/bin/env bash
# Shared helpers for demo bench-0*.sh (sourced after lib.sh).
# shellcheck disable=SC2034

BENCH_ZONE="${BENCH_ZONE:-bench.}"
BENCH_ZONE_BARE="${BENCH_ZONE%.}"
METRICS_URL="${BENCH_METRICS_URL:-http://127.0.0.1:${SIGNER_METRICS_PORT:-19100}/metrics}"
CONTROL_URL="${BENCH_CONTROL_URL:-http://127.0.0.1:${SIGNER_CONTROL_PORT:-19101}}"
CONTROL_TOKEN_FILE="${CONTROL_TOKEN_FILE:-$DEMO_ROOT/secrets/control.token}"
SOFT_UPDATE_P99_MS="${BENCH_SOFT_UPDATE_P99_MS:-}"
SOFT_XFR_MS="${BENCH_SOFT_XFR_MS:-}"

bench_run_dir() {
  local stamp
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  BENCH_RUN="$DEMO_ROOT/tmp/bench/${stamp}-$$"
  mkdir -p "$BENCH_RUN"
  echo "$BENCH_RUN"
}

control_token() {
  if [[ ! -f "$CONTROL_TOKEN_FILE" ]]; then
    echo "missing $CONTROL_TOKEN_FILE — run ./scripts/00-bootstrap.sh" >&2
    return 1
  fi
  tr -d '\n' <"$CONTROL_TOKEN_FILE"
}

# Control paths use apex without a trailing dot; the API normalizes.
ctl_apex() {
  local a="${1:-$BENCH_ZONE}"
  printf '%s' "${a%.}"
}

ctl_post() {
  # ctl_post <path> <json-body>
  local path="$1" body="$2" tok
  tok="$(control_token)"
  curl -fsS -X POST \
    -H "Authorization: Bearer ${tok}" \
    -H "Content-Type: application/json" \
    -d "$body" \
    "${CONTROL_URL}${path}"
}

ctl_get() {
  local path="$1" tok
  tok="$(control_token)"
  curl -fsS -H "Authorization: Bearer ${tok}" "${CONTROL_URL}${path}"
}

ctl_refresh() {
  # ctl_refresh [force=true] [axfr=true]
  local force="${1:-true}" axfr="${2:-true}"
  ctl_post "/v1/zones/$(ctl_apex)/refresh" "{\"force\":${force},\"axfr\":${axfr}}"
}

scrape_metrics() {
  curl -fsS "$METRICS_URL"
}

# Extract histogram quantile from Prometheus text exposition (approx via buckets).
# Usage: hist_quantile <metrics_text> <metric_basename> <label_filter> <q>
# label_filter e.g. opcode=\"UPDATE\"  (raw substring match on the series line)
hist_quantile() {
  local text="$1" metric="$2" filter="$3" q="$4"
  python3 - "$text" "$metric" "$filter" "$q" <<'PY'
import sys
text, metric, filt, q = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
buckets = []
count = 0.0
for line in text.splitlines():
    if line.startswith("#"):
        continue
    if not line.startswith(metric + "_bucket"):
        if line.startswith(metric + "_count") and (not filt or filt in line):
            try:
                count = float(line.rsplit(None, 1)[-1])
            except ValueError:
                pass
        continue
    if filt and filt not in line:
        continue
    # ..._bucket{...,le="0.05"} 123
    try:
        le = line.split('le="', 1)[1].split('"', 1)[0]
        if le == "+Inf":
            le_v = float("inf")
        else:
            le_v = float(le)
        val = float(line.rsplit(None, 1)[-1])
        buckets.append((le_v, val))
    except (IndexError, ValueError):
        continue
if not buckets or count <= 0:
    print("")
    sys.exit(0)
buckets.sort()
target = q * count
prev_le, prev_c = 0.0, 0.0
for le, c in buckets:
    if c >= target:
        # linear interpolate within bucket
        if c == prev_c or le == float("inf"):
            print(f"{le if le != float('inf') else prev_le:.6f}")
        else:
            frac = (target - prev_c) / (c - prev_c)
            print(f"{prev_le + frac * (le - prev_le):.6f}")
        break
    prev_le, prev_c = le, c
else:
    print(f"{buckets[-1][0]:.6f}" if buckets[-1][0] != float("inf") else "")
PY
}

metric_counter() {
  # metric_counter <text> <exact_metric_prefix_match_line_startswith>
  local text="$1" prefix="$2"
  echo "$text" | awk -v p="$prefix" '
    $0 !~ /^#/ && index($0, p) == 1 {
      print $NF; found=1; exit
    }
    END { if (!found) print "0" }
  '
}

timed_ms() {
  # timed_ms <command...> — prints elapsed ms on stdout; command inherits fds
  local start end
  start="$(date +%s%N)"
  "$@"
  end="$(date +%s%N)"
  echo $(((end - start) / 1000000))
}

wait_axfr_has_timed() {
  # wait_axfr_has_timed <host> <zone> <pat> <secs> → echoes wait_ms
  local host="$1" zone="$2" pat="$3" secs="${4:-120}"
  local start end i
  start="$(date +%s%N)"
  for i in $(seq 1 "$secs"); do
    if dig_at "$host" "$zone" AXFR +noall +answer 2>/dev/null | grep -E "$pat" >/dev/null; then
      end="$(date +%s%N)"
      echo $(((end - start) / 1000000))
      return 0
    fi
    sleep 1
  done
  echo "timeout waiting AXFR /$pat/ on $host $zone" >&2
  return 1
}

dump_axfr() {
  # dump_axfr <host> <zone> <outfile>
  local host="$1" zone="$2" out="$3"
  dig_at "$host" "$zone" AXFR +noall +answer >"$out"
}

verify_axfr_file() {
  # verify_axfr_file <zonefile> <zone> — uses dnssec-verify in tools
  local zf="$1" zone="$2"
  # Mount path inside tools: scripts dump under /zones or we pipe via stdin file on host.
  # Copy into a tools-visible path under demo/zones (ro mount) — use tmp via compose cp.
  local base
  base="$(basename "$zf")"
  compose cp "$zf" "tools:/tmp/$base" >/dev/null
  if tools dnssec-verify -z -o "$zone" "/tmp/$base" >/dev/null 2>"$BENCH_RUN/verify.err"; then
    echo ok
    return 0
  fi
  echo fail
  return 1
}

warn_soft() {
  local name="$1" value_ms="$2" limit_ms="$3"
  if [[ -n "$limit_ms" && -n "$value_ms" && "$value_ms" =~ ^[0-9]+$ && "$value_ms" -gt "$limit_ms" ]]; then
    echo "WARN: $name ${value_ms}ms exceeds soft cap ${limit_ms}ms" >&2
  fi
}

write_report_json() {
  # write_report_json <python-dict-literal-or-json-string>
  local payload="$1"
  python3 -c "import json,sys; json.dump(json.loads(sys.argv[1]), open(sys.argv[2],'w'), indent=2); print(sys.argv[2])" \
    "$payload" "$BENCH_RUN/report.json"
  stamp_report_git "$BENCH_RUN/report.json"
}

bench_git_sha() {
  git -C "$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" rev-parse HEAD 2>/dev/null || echo ""
}

stamp_report_git() {
  # stamp_report_git [path] — add git SHA so release --include-inline can bind evidence
  local path="${1:-$BENCH_RUN/report.json}"
  local sha
  [[ -f "$path" ]] || return 0
  sha="$(bench_git_sha)"
  [[ -n "$sha" ]] || return 0
  python3 -c "
import json, sys
p, sha = sys.argv[1], sys.argv[2]
d = json.load(open(p))
d['git'] = sha
json.dump(d, open(p, 'w'), indent=2)
print(p)
" "$path" "$sha"
}
