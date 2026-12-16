#!/usr/bin/env bash
# Per-algorithm paced UPDATE load on throwaway inline daemons (live-lib).
#
# Models NOTIFY→IXFR-style incremental signing: X deltas/sec × Y RR changes,
# waiting for SOA advance after each delta. Zone is genzone'd into the
# throwaway bootstrap (default 100k owners, NSEC3 opt-out).
#
# Profiles (DAEMON_MATRIX_PROFILES, comma list):
#   release — X=10 Y=32 duration=60s  (default / gated)
#   burst   — X=50 Y=1  duration=30s  (report-only)
#   bulk    — X=2  Y=256 duration=60s (report-only)
#
# Soft-skip (exit 0) when the lab is down. Soft-fail rows when achieved rate
# < 80% of target or p99_ms > soft cap; hard-fail on crash / zero samples.
#
#   ./demo/scripts/bench-04-alg-notify-rate.sh
#   DAEMON_MATRIX_ALGS="13 15" DAEMON_MATRIX_OWNERS=5000 \
#     DAEMON_MATRIX_PROFILES=release ./demo/scripts/bench-04-alg-notify-rate.sh
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"
# shellcheck source=bench-lib.sh
source "$(dirname "$0")/bench-lib.sh"

ROOT="$(cd "$DEMO_ROOT/../" && pwd)"
ALGS="${DAEMON_MATRIX_ALGS:-8 13 14 15 16 18 19}"
OWNERS="${DAEMON_MATRIX_OWNERS:-100000}"
SECURE_FRAC="${DAEMON_MATRIX_SECURE_FRAC:-0.10}"
PROFILES_CSV="${DAEMON_MATRIX_PROFILES:-release}"
SOFT_P99_MS="${DAEMON_MATRIX_SOFT_P99_MS:-5000}"
RATE_MIN_FRAC="${DAEMON_MATRIX_RATE_MIN_FRAC:-0.80}"
OUT_DIR="${REPORT_DIR:-${DAEMON_MATRIX_OUT:-$DEMO_ROOT/tmp/daemon-matrix}}"
ZONE="ratematrix."

profile_xy() {
  # profile_xy <name> → prints: x y duration
  case "$1" in
    release) echo "10 32 60" ;;
    burst) echo "50 1 30" ;;
    bulk) echo "2 256 60" ;;
    *) fail "unknown profile: $1 (release|burst|bulk)" ;;
  esac
}

alg_cli() {
  case "$1" in
    8) echo "rsasha256" ;;
    13) echo "ecdsap256sha256" ;;
    14) echo "ecdsap384sha384" ;;
    15) echo "ed25519" ;;
    16) echo "ed448" ;;
    18) echo "mldsa44" ;;
    19) echo "mtl-ml-dsa-44" ;;
    *) echo "$1" ;;
  esac
}

# Soft-skip if lab down (live_init exits 0 via skip).
live_init ratebench

mkdir -p "$OUT_DIR"
GIT="$(bench_git_sha)"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
ROWS_JSONL="$OUT_DIR/rows.jsonl"
: >"$ROWS_JSONL"
HARD_FAIL=0
SOFT_FAIL=0

# Host offline binary for genzone (faster than docker round-trip).
BIN="$ROOT/target/release/dwg-dnssec-signer"
if [[ ! -x "$BIN" ]]; then
  echo "==> build offline signer for genzone"
  (cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer)
  BIN="$ROOT/target/release/dwg-dnssec-signer"
fi

IFS=',' read -r -a PROFILES <<<"$PROFILES_CSV"

for alg in $ALGS; do
  label="$(alg_cli "$alg")"
  tag="rate${alg}"
  # Re-init per alg so keys/zone are clean (live_init already ran once for lab check).
  LIVE_TAG="$tag"
  LIVE_NAME="dwg-lab-live-${LIVE_TAG}"
  LIVE_DIR="$DEMO_ROOT/tmp/live/${LIVE_TAG}"
  LIVE_STARTED=0
  rm -rf "$LIVE_DIR"
  mkdir -p "$LIVE_DIR/keys/${ZONE%.}"

  header "alg $alg ($label): keygen + ${OWNERS}-owner zone"
  bits_args=()
  if [[ "$alg" == "8" ]]; then
    bits_args=(--bits "${DAEMON_MATRIX_RSA_BITS:-2048}")
  fi
  "$BIN" keygen --zone "$ZONE" --algorithm "$label" --role csk \
    --out-dir "$LIVE_DIR/keys/${ZONE%.}" "${bits_args[@]}" >/dev/null

  "$BIN" genzone \
    --owners "$OWNERS" \
    --secure-frac "$SECURE_FRAC" \
    --apex "$ZONE" \
    -o "$LIVE_DIR/zone.zone" \
    --progress

  LIVE_DAEMON_EXTRA='metrics_listen = "0.0.0.0:9100"'
  live_write_config "$ZONE" <<'EOF'
[zones.denial]
mode = "nsec3"
opt_out = true
[zones.signing]
journal = 256
inception = "now-1h"
expiration = "now+14d"
EOF

  header "Start $LIVE_NAME"
  live_start "$ZONE"

  for profile in "${PROFILES[@]}"; do
    profile="${profile// /}"
    [[ -n "$profile" ]] || continue
    read -r px py pdur < <(profile_xy "$profile")
    row_out="$OUT_DIR/alg${alg}-${profile}.json"
    header "alg $alg profile=$profile X=$px Y=$py duration=${pdur}s"
    set +e
    python3 -B "$ROOT/scripts/bench_daemon_rate.py" \
      --demo "$DEMO_ROOT" \
      --server "$LIVE_NAME" \
      --zone "$ZONE" \
      --x "$px" \
      --y "$py" \
      --duration "$pdur" \
      --container "$LIVE_NAME" \
      --alg "$alg" \
      --profile "$profile" \
      --git "$GIT" \
      --out "$row_out"
    rate_rc=$?
    set -e

    if [[ ! -f "$row_out" ]]; then
      echo "FAIL: missing $row_out" >&2
      HARD_FAIL=$((HARD_FAIL + 1))
      continue
    fi

    # Enrich + soft/hard verdict
    python3 - "$row_out" "$ROWS_JSONL" "$SOFT_P99_MS" "$RATE_MIN_FRAC" \
      "$rate_rc" "$OWNERS" <<'PY'
import json, sys
path, out_jl, soft_p99, rate_min, rate_rc, owners = sys.argv[1:7]
row = json.load(open(path))
soft_p99 = float(soft_p99)
rate_min = float(rate_min)
rate_rc = int(rate_rc)
ach = float(row.get("achieved_deltas_per_s") or 0)
target = float(row.get("target_x") or 0)
p99 = row.get("p99_ms")
soft = []
if rate_rc != 0 or row.get("broke") or int(row.get("samples") or 0) == 0:
    verdict = "hard_fail"
elif target > 0 and ach < rate_min * target:
    soft.append(f"achieved {ach:.2f}/s < {rate_min:.0%} of target {target:g}/s")
    verdict = "soft_fail"
elif p99 is not None and float(p99) > soft_p99:
    soft.append(f"p99_ms {p99} > soft cap {soft_p99:g}")
    verdict = "soft_fail"
else:
    verdict = "pass"
row["verdict"] = verdict
row["soft_notes"] = soft
row["owners"] = int(owners)
json.dump(row, open(path, "w"), indent=2)
open(out_jl, "a", encoding="utf-8").write(json.dumps(row) + "\n")
print(f"    verdict={verdict} achieved={ach:.2f}/s p99={p99} samples={row.get('samples')}")
if soft:
    print("    soft:", "; ".join(soft))
PY
    v="$(python3 -c "import json; print(json.load(open('$row_out'))['verdict'])")"
    case "$v" in
      hard_fail) HARD_FAIL=$((HARD_FAIL + 1)) ;;
      soft_fail) SOFT_FAIL=$((SOFT_FAIL + 1)) ;;
    esac
  done

  # Tear down this alg's daemon before the next.
  if [[ "$LIVE_STARTED" == "1" ]]; then
    docker rm -f "$LIVE_NAME" >/dev/null 2>&1 || true
    LIVE_STARTED=0
  fi
done

ENDED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
OUT_JSON="$OUT_DIR/daemon_matrix.json"
python3 - "$ROWS_JSONL" "$OUT_JSON" "$GIT" "$STARTED" "$ENDED" \
  "$OWNERS" "$SECURE_FRAC" "$ALGS" "$PROFILES_CSV" "$SOFT_P99_MS" "$RATE_MIN_FRAC" <<'PY'
import json, sys
from pathlib import Path
(
    rows_path, out_path, git, started, ended, owners, secure_frac, algs,
    profiles_csv, soft_p99, rate_min,
) = sys.argv[1:12]
rows = []
for line in Path(rows_path).read_text(encoding="utf-8").splitlines():
    if line.strip():
        rows.append(json.loads(line))
hard = sum(1 for r in rows if r.get("verdict") == "hard_fail")
soft = sum(1 for r in rows if r.get("verdict") == "soft_fail")
passed = sum(1 for r in rows if r.get("verdict") == "pass")
report = {
    "schema": 1,
    "bench": "daemon_matrix",
    "git": git or None,
    "started": started,
    "ended": ended,
    "config": {
        "owners": int(owners),
        "secure_frac": float(secure_frac),
        "algs": [int(x) for x in algs.split()],
        "profiles": [p.strip() for p in profiles_csv.split(",") if p.strip()],
        "soft_p99_ms": float(soft_p99),
        "rate_min_frac": float(rate_min),
        "denial": "nsec3-optout",
    },
    "rows": rows,
    "passed": passed,
    "soft_fail": soft,
    "hard_fail": hard,
    "ok": hard == 0 and len(rows) > 0,
}
Path(out_path).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(out_path)
PY

echo
echo "daemon_matrix: hard_fail=$HARD_FAIL soft_fail=$SOFT_FAIL → $OUT_JSON"
# Soft fails warn but do not fail the harness for the first baseline seed;
# hard fails (crash / zero samples) fail the stage.
if [[ "$HARD_FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
