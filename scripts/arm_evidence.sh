#!/usr/bin/env bash
# Native aarch64 evidence checklist (GitHub `ubuntu-24.04-arm` or a real ARM host).
#
# Default (CI / quick): force-scalar lib tests + stress_rss --quick.
# Optional: RUN_BENCHES=1 for Criterion parse/sha1 benches (slow; dispatch only).
#
# Writes a summary under OUT_DIR (default tmp/arm-evidence/<stamp>/).
# Never commit that directory.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${OUT_DIR:-$ROOT/tmp/arm-evidence/$STAMP}"
mkdir -p "$OUT_DIR"
SUMMARY="$OUT_DIR/summary.txt"
: >"$SUMMARY"

log() {
  echo "$*" | tee -a "$SUMMARY"
}

log "=== ARM evidence $STAMP ==="
log "host: $(uname -a)"
if [[ -r /proc/cpuinfo ]]; then
  log "cpu model: $(awk -F: '/model name|Hardware|Model/{gsub(/^ /,"",$2); print $2; exit}' /proc/cpuinfo)"
  log "cpu cores: $(nproc 2>/dev/null || echo unknown)"
fi
{
  echo "--- rustc -vV ---"
  rustc -vV
} | tee -a "$SUMMARY"

log
log "==> cargo test --release --locked --features force-scalar --lib"
t0="$(date +%s)"
cargo test --release --locked --features force-scalar --lib 2>&1 | tee "$OUT_DIR/force-scalar-lib.log"
t1="$(date +%s)"
log "force-scalar lib: $((t1 - t0))s"

if [[ "${RUN_BENCHES:-0}" =~ ^(1|true|yes)$ ]]; then
  export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-4}"
  log
  log "==> cargo bench parse_bench (force-scalar baseline + default)"
  cargo bench --locked --features force-scalar --bench parse_bench -- --save-baseline scalar \
    2>&1 | tee "$OUT_DIR/parse_bench_scalar.log"
  cargo bench --locked --bench parse_bench -- --baseline scalar \
    2>&1 | tee "$OUT_DIR/parse_bench_default.log"
  log
  log "==> cargo bench sha1_bench"
  cargo bench --locked --bench sha1_bench 2>&1 | tee "$OUT_DIR/sha1_bench.log"
else
  log
  log "==> skipping Criterion benches (set RUN_BENCHES=1 to enable)"
fi

log
log "==> stress_rss.py --quick"
t0="$(date +%s)"
python3 -B "$ROOT/scripts/stress_rss.py" --quick 2>&1 | tee "$OUT_DIR/stress_rss_quick.log"
t1="$(date +%s)"
log "stress_rss --quick: $((t1 - t0))s"

log
log "PASS: ARM evidence written under $OUT_DIR"
echo "$OUT_DIR"
