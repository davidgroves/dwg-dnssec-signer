#!/usr/bin/env bash
# Non-interactive lab smoke: run the self-checking walkthroughs in order, fail fast.
#
# Prerequisites (not done here):
#   ./demo/scripts/00-bootstrap.sh          # keys, TSIG, TLS, DS trust-anchor, seeds
#   (cd demo && docker compose up --build -d)   # wait until signer/distribution are healthy
#
# Default sequence (each must exit 0):
#   01 02 03 04 05 06 08 09 10 15 16
# Skipped on purpose: 00 (provision), 07 (offline alg18), 11/12 (HSM provision),
# 13/14 (infinite watch loops), bench-* / ixfr-stress-* (opt-in, long).
#
#   ./demo/scripts/smoke.sh
#   SMOKE_SKIP="08" ./demo/scripts/smoke.sh        # skip the long parent-DS roll
#   SMOKE_EXTRAS="18 26" ./demo/scripts/smoke.sh   # append 18-alg-matrix + 26-observability-assert
#   SMOKE_EXTRAS="18 21 26" ./demo/scripts/smoke.sh
#   ./demo/scripts/smoke.sh 01 04                  # explicit list (prefix or full script name)
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

DEFAULT_SEQ=(01 02 03 04 05 06 08 09 10 15 16)
SKIP=" ${SMOKE_SKIP:-} "
EXTRAS=(${SMOKE_EXTRAS:-})

if [[ $# -gt 0 ]]; then
  SEQ=("$@")
else
  SEQ=("${DEFAULT_SEQ[@]}" "${EXTRAS[@]}")
fi

resolve_script() {
  # resolve_script <NN|NN-name[.sh]> → path on stdout
  local id="$1" f
  if [[ -f "$SCRIPT_DIR/$id" ]]; then
    echo "$SCRIPT_DIR/$id"
    return 0
  fi
  if [[ -f "$SCRIPT_DIR/${id}.sh" ]]; then
    echo "$SCRIPT_DIR/${id}.sh"
    return 0
  fi
  for f in "$SCRIPT_DIR/${id}"-*.sh; do
    if [[ -f "$f" ]]; then
      echo "$f"
      return 0
    fi
  done
  return 1
}

header "Preflight"
need_secret
if ! compose ps --status running --services 2>/dev/null | grep -qx signer; then
  echo "signer is not running — start the lab: (cd demo && docker compose up --build -d)" >&2
  exit 1
fi
wait_soa signer demo. 1 1

started="$(date +%s)"
ran=()
skipped=()
for id in "${SEQ[@]}"; do
  if [[ "$SKIP" == *" ${id} "* ]]; then
    echo
    echo "--- skip $id (SMOKE_SKIP)"
    skipped+=("$id")
    continue
  fi
  if ! path="$(resolve_script "$id")"; then
    echo "FAIL: no script matching '$id' under $SCRIPT_DIR" >&2
    exit 1
  fi
  name="$(basename "$path")"
  header "smoke: $name"
  t0="$(date +%s)"
  rc=0
  bash "$path" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    echo >&2
    echo "SMOKE FAIL: $name exited $rc after $(($(date +%s) - t0))s" >&2
    echo "  ran ok: ${ran[*]:-none}" >&2
    exit "$rc"
  fi
  echo "--- ok $name ($(($(date +%s) - t0))s)"
  ran+=("$name")
done

echo
echo "OK — smoke passed in $(($(date +%s) - started))s: ${ran[*]}"
if [[ ${#skipped[@]} -gt 0 ]]; then
  echo "    skipped: ${skipped[*]}"
fi
