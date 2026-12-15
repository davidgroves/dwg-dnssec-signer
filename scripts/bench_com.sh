#!/usr/bin/env bash
# Linux .com release gate. Each run keeps its own CSK, signed zone and logs.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Prefer zones/com.unsigned (release snapshot); fall back to comzone/com.txt.
if [[ -z "${ZONE_FILE:-}" ]]; then
  if [[ -f "$ROOT/zones/com.unsigned" ]]; then
    ZONE_FILE="$ROOT/zones/com.unsigned"
  else
    ZONE_FILE="$ROOT/comzone/com.txt"
  fi
fi
OUT_DIR="${OUT_DIR:-$ROOT/tmp/bench}"

usage() {
  echo "usage: $0 [--progress-lines|--tui|--quiet]"
  echo "  ZONE_FILE: .com snapshot (default zones/com.unsigned, else comzone/com.txt)"
  echo "  OUT_DIR: parent for new run (allow 4x input bytes free)"
  echo "  Fixed: alg 13 CSK, NSEC3 opt-out, 16 threads, 8 GiB peak RSS"
  echo "  After sign (unless SKIP_VERIFY=1):"
  echo "    - in-tree verify --publication @ 8 GiB (full zone; BIND/ldns cannot)"
  echo "    - independent dnspython RRSIG samples (SAMPLE_COUNT, default 64)"
}

unverified() {
  echo "UNVERIFIED: $*" >&2
  exit 2
}

if (( $# > 1 )); then usage >&2; exit 2; fi
PROGRESS_FLAG="${1:---progress-lines}"
case "$PROGRESS_FLAG" in
  --tui|--progress-lines|--quiet) ;;
  -h|--help)
    usage
    exit 0
    ;;
  *) usage >&2; exit 2 ;;
esac

if [[ "${MEM:-8G}" != 8G || "${THREADS:-16}" != 16 ]]; then
  unverified "the .com gate requires MEM=8G and THREADS=16"
fi
[[ -f "$ZONE_FILE" && -r "$ZONE_FILE" && -s "$ZONE_FILE" ]] ||
  unverified "missing, unreadable or empty .com snapshot: $ZONE_FILE"

trap 'unverified "could not prepare benchmark; see error above"' ERR
mkdir -p -- "$OUT_DIR"
# Leave room for simultaneous sort spills, temporary body, tuples and staged
# output. This is a .com planning estimate, not a bound on arbitrary zones.
INPUT_BYTES=$(stat -Lc %s -- "$ZONE_FILE")
NEEDED=$((4 * INPUT_BYTES))
AVAILABLE=$(df -B1 --output=avail -- "$OUT_DIR" | awk 'NR == 2 {print $1}')
[[ "$AVAILABLE" =~ ^[0-9]+$ ]] || unverified "cannot determine free space in $OUT_DIR"
(( AVAILABLE >= NEEDED )) ||
  unverified "$OUT_DIR needs $NEEDED free bytes (4x input); available=$AVAILABLE"

(cd "$ROOT" && cargo build --release --locked --bin dwg-dnssec-signer --target-dir "$ROOT/target")
BIN="$ROOT/target/release/dwg-dnssec-signer"
RUN=$(mktemp -d -- "$OUT_DIR/com.XXXXXXXX")
echo "run=$RUN input_bytes=$INPUT_BYTES"
"$BIN" keygen --zone com. --algorithm ecdsap256sha256 --role csk --out-dir "$RUN/keys"

SIGN_ARGS=(
  python3 "$ROOT/scripts/measure_rss.py" --limit-gib 8 --report "$RUN/measurement.log"
  "$BIN" sign
  --zone com.
  --input "$ZONE_FILE"
  --output "$RUN/com.signed"
  --key-dir "$RUN/keys"
  --denial nsec3
  --nsec3-opt-out
  --memory-limit 8G
  --tmpdir "$RUN/spill"
  --threads 16
  "$PROGRESS_FLAG"
  --stats
)

trap 'echo "UNVERIFIED: benchmark failed (exit=$?); run=$RUN" >&2' ERR
# Preserve both stdout and stderr for the TUI. In line mode pipefail also
# catches log writes failing if the filesystem fills during the run.
if [[ "$PROGRESS_FLAG" == "--tui" ]]; then
  "${SIGN_ARGS[@]}"
else
  "${SIGN_ARGS[@]}" 2>&1 | tee -- "$RUN/sign.log"
fi
[[ -s "$RUN/com.signed" ]] || unverified "no signed output"

# --- Credibility beyond RSS + non-empty ------------------------------------
# Full-zone BIND/ldns cannot load multi-GiB .com even on ~96 GiB hosts.
# Track B instead:
#   1) Full-zone in-tree verify under the same 8 GiB RSS cap (our differentiator)
#   2) Independent sampled RRSIG checks via dnspython (never loads the whole zone)
SKIP_VERIFY="${SKIP_VERIFY:-0}"
SAMPLE_COUNT="${SAMPLE_COUNT:-64}"
if [[ "$SKIP_VERIFY" != "1" ]]; then
  echo "==> in-tree verify --publication (8 GiB RSS)"
  # BIND key filenames are K{owner}+{alg}+{tag}.key (no trailing dot on owner).
  shopt -s nullglob
  anchors=("$RUN"/keys/Kcom+*.key)
  shopt -u nullglob
  [[ ${#anchors[@]} -eq 1 && -f "${anchors[0]}" ]] ||
    unverified "missing trust-anchor key in $RUN/keys"
  ANCHOR="${anchors[0]}"
  VERIFY_ARGS=(
    python3 "$ROOT/scripts/measure_rss.py" --limit-gib 8 --report "$RUN/verify_measurement.log"
    "$BIN" verify
    --zone com.
    --input "$RUN/com.signed"
    --publication
    --trust-anchor "$ANCHOR"
    --memory-limit 8G
    --tmpdir "$RUN/verify-spill"
    --threads 16
    --stats
  )
  "${VERIFY_ARGS[@]}" 2>&1 | tee -- "$RUN/verify.log"
  echo "==> independent RRSIG sample (dnspython, n=${SAMPLE_COUNT})"
  ZONE_APEX=com. SAMPLE_COUNT="$SAMPLE_COUNT" \
    python3 "$ROOT/scripts/verify_com_independent_sample.py" "$RUN/com.signed" \
    | tee -- "$RUN/independent_sample.log"
fi

echo "PASS: .com alg 13 NSEC3 opt-out, 16 threads, peak RSS <= 8 GiB; run=$RUN"
if [[ "$SKIP_VERIFY" != "1" ]]; then
  echo "PASS: in-tree verify --publication @ 8 GiB + independent dnspython RRSIG samples"
fi
