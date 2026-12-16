#!/usr/bin/env bash
# Offline alg × denial performance matrix for Track B reporting.
#
# Defaults (tagged-release profile):
#   1_000_000 owners, --secure-frac 0.10, CSK, 16 threads, 2G RSS
#   algs 8 13 14 15 16 18 19 × nsec / nsec3 / nsec3-optout  → 21 cells
#
# Writes REPORT_DIR/offline_matrix.json (or OUT_DIR/offline_matrix.json).
# Smoke: MATRIX_OWNERS=10000 ./scripts/bench_offline_matrix.sh
#
# Env knobs:
#   MATRIX_ALGS MATRIX_DENIALS MATRIX_OWNERS MATRIX_SECURE_FRAC
#   MATRIX_MEM MATRIX_THREADS MATRIX_RSA_BITS OUT_DIR REPORT_DIR
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

ALGS="${MATRIX_ALGS:-8 13 14 15 16 18 19}"
DENIALS="${MATRIX_DENIALS:-nsec nsec3 nsec3-optout}"
OWNERS="${MATRIX_OWNERS:-1000000}"
SECURE_FRAC="${MATRIX_SECURE_FRAC:-0.10}"
MEM="${MATRIX_MEM:-2G}"
THREADS="${MATRIX_THREADS:-16}"
RSA_BITS="${MATRIX_RSA_BITS:-2048}"
APEX="${MATRIX_APEX:-matrix.}"
OUT_DIR="${REPORT_DIR:-${OUT_DIR:-$ROOT/tmp/perf-matrix}}"
WORKDIR="$OUT_DIR/offline-work"
ZONE_FILE="$OUT_DIR/matrix.unsigned"

usage() {
  echo "usage: $0"
  echo "  Env: MATRIX_ALGS MATRIX_DENIALS MATRIX_OWNERS MATRIX_SECURE_FRAC"
  echo "       MATRIX_MEM MATRIX_THREADS MATRIX_RSA_BITS REPORT_DIR|OUT_DIR"
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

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

mem_gib() {
  # MATRIX_MEM like 2G / 512M → integer GiB for measure_rss (ceil for M).
  local m="$1"
  case "$m" in
    *G|*g) echo "${m%[Gg]}" ;;
    *M|*m)
      local mb="${m%[Mm]}"
      echo $(( (mb + 1023) / 1024 ))
      ;;
    *)
      echo "UNVERIFIED: MATRIX_MEM must end in G or M (got $m)" >&2
      exit 2
      ;;
  esac
}

git_sha() {
  git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo ""
}

mkdir -p "$OUT_DIR" "$WORKDIR"
LIMIT_GIB="$(mem_gib "$MEM")"
[[ "$LIMIT_GIB" -ge 1 ]] || LIMIT_GIB=1

echo "==> build release offline signer"
cargo build --release --locked --bin dwg-dnssec-signer --target-dir "$ROOT/target"
BIN="$ROOT/target/release/dwg-dnssec-signer"

if [[ ! -f "$ZONE_FILE" ]] || [[ "${MATRIX_FORCE_GENZONE:-0}" == "1" ]]; then
  echo "==> genzone --owners $OWNERS --secure-frac $SECURE_FRAC --apex $APEX"
  "$BIN" genzone \
    --owners "$OWNERS" \
    --secure-frac "$SECURE_FRAC" \
    --apex "$APEX" \
    -o "$ZONE_FILE" \
    --progress
else
  echo "==> reusing $ZONE_FILE (set MATRIX_FORCE_GENZONE=1 to regenerate)"
fi

GIT="$(git_sha)"
HOST_CPU="$(uname -m)"
HOST_SYS="$(uname -s)"
STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
CELLS_JSON="$WORKDIR/cells.jsonl"
: >"$CELLS_JSON"
PASS=0
FAIL=0

for alg in $ALGS; do
  label="$(alg_cli "$alg")"
  kdir="$WORKDIR/keys/alg${alg}"
  rm -rf "$kdir"
  mkdir -p "$kdir"
  bits_args=()
  if [[ "$alg" == "8" ]]; then
    bits_args=(--bits "$RSA_BITS")
  fi
  echo "==> keygen alg $alg ($label) CSK"
  "$BIN" keygen --zone "$APEX" --algorithm "$label" --role csk \
    --out-dir "$kdir" "${bits_args[@]}" >/dev/null

  for denial in $DENIALS; do
    tag="alg${alg}-${denial}"
    cell_dir="$WORKDIR/cells/$tag"
    rm -rf "$cell_dir"
    mkdir -p "$cell_dir/spill"
    signed="$cell_dir/signed"
    meas="$cell_dir/measurement.log"
    sign_log="$cell_dir/sign.log"

    denial_args=(--denial nsec)
    opt_out=false
    case "$denial" in
      nsec) denial_args=(--denial nsec) ;;
      nsec3) denial_args=(--denial nsec3) ;;
      nsec3-optout)
        denial_args=(--denial nsec3 --nsec3-opt-out)
        opt_out=true
        ;;
      *)
        echo "FAIL: unknown denial mode: $denial" >&2
        exit 2
        ;;
    esac

    echo "==> sign $tag (owners=$OWNERS mem=$MEM threads=$THREADS)"
    set +e
    python3 -B "$ROOT/scripts/measure_rss.py" --limit-gib "$LIMIT_GIB" --report "$meas" \
      "$BIN" sign \
      --zone "$APEX" \
      --input "$ZONE_FILE" \
      --output "$signed" \
      --key-dir "$kdir" \
      "${denial_args[@]}" \
      --memory-limit "$MEM" \
      --tmpdir "$cell_dir/spill" \
      --threads "$THREADS" \
      --quiet \
      --stats \
      >"$sign_log" 2>&1
    rc=$?
    set -e

    wall_ms=""
    peak_rss=""
    owners_per_s=""
    if [[ -f "$meas" ]]; then
      wall_ms="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^wall_ms=/){split($i,a,"="); print a[2]}}' "$meas")"
      peak_rss="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^os_peak_rss_bytes=/){split($i,a,"="); print a[2]}}' "$meas")"
    fi
    if [[ -n "${wall_ms:-}" && "$wall_ms" =~ ^[0-9]+$ && "$wall_ms" -gt 0 ]]; then
      owners_per_s="$(python3 -c "print(round($OWNERS * 1000 / $wall_ms, 1))")"
    fi

    ok=false
    if [[ "$rc" -eq 0 && -s "$signed" && -n "${wall_ms:-}" && -n "${peak_rss:-}" ]]; then
      ok=true
      PASS=$((PASS + 1))
      echo "    OK wall_ms=$wall_ms peak_rss=$peak_rss owners_per_s=${owners_per_s:-n/a}"
    else
      FAIL=$((FAIL + 1))
      echo "    FAIL rc=$rc wall_ms=${wall_ms:-?} peak_rss=${peak_rss:-?} (see $sign_log)" >&2
      # Keep going so the report still has partial rows; exit non-zero at end.
    fi

    python3 - "$CELLS_JSON" "$alg" "$label" "$denial" "$opt_out" "$OWNERS" \
      "$SECURE_FRAC" "$THREADS" "$MEM" "$LIMIT_GIB" "${wall_ms:-}" "${peak_rss:-}" \
      "${owners_per_s:-}" "$ok" "$rc" <<'PY'
import json, sys
(
    path, alg, label, denial, opt_out, owners, secure_frac, threads, mem,
    limit_gib, wall_ms, peak_rss, owners_per_s, ok, rc,
) = sys.argv[1:16]

def maybe_int(s):
    return int(s) if s.isdigit() else None

def maybe_float(s):
    try:
        return float(s) if s else None
    except ValueError:
        return None

row = {
    "alg": int(alg),
    "alg_label": label,
    "denial": denial,
    "opt_out": opt_out == "true",
    "owners": int(owners),
    "secure_frac": float(secure_frac),
    "threads": int(threads),
    "memory_limit": mem,
    "limit_gib": int(limit_gib),
    "wall_ms": maybe_int(wall_ms),
    "peak_rss": maybe_int(peak_rss),
    "owners_per_s": maybe_float(owners_per_s),
    "ok": ok == "true",
    "exit": int(rc),
}
with open(path, "a", encoding="utf-8") as f:
    f.write(json.dumps(row) + "\n")
PY
    # Drop signed output to save disk; keep measurement + short log tail.
    rm -f "$signed"
  done
done

ENDED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
OUT_JSON="$OUT_DIR/offline_matrix.json"
python3 - "$CELLS_JSON" "$OUT_JSON" <<PY
import json, sys
from pathlib import Path

cells_path, out_path = Path(sys.argv[1]), Path(sys.argv[2])
cells = []
for line in cells_path.read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if line:
        cells.append(json.loads(line))
report = {
    "schema": 1,
    "bench": "offline_matrix",
    "git": "$GIT",
    "started": "$STARTED",
    "ended": "$ENDED",
    "host": {"system": "$HOST_SYS", "machine": "$HOST_CPU"},
    "config": {
        "owners": int("$OWNERS"),
        "secure_frac": float("$SECURE_FRAC"),
        "apex": "$APEX",
        "threads": int("$THREADS"),
        "memory_limit": "$MEM",
        "algs": [int(x) for x in "$ALGS".split()],
        "denials": "$DENIALS".split(),
    },
    "cells": cells,
    "passed": int("$PASS"),
    "failed": int("$FAIL"),
    "ok": int("$FAIL") == 0 and int("$PASS") > 0,
}
out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
print(out_path)
PY

echo
echo "offline_matrix: passed=$PASS failed=$FAIL → $OUT_JSON"
if [[ "$FAIL" -ne 0 || "$PASS" -eq 0 ]]; then
  exit 1
fi
exit 0
