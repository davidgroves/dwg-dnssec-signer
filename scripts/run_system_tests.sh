#!/usr/bin/env bash
# Track B entry for the Cascade-style container system-test suite.
# Host needs: Docker/Podman + act (+ cargo unless SYSTEM_TESTS_BUILD_INSIDE=1).
# Peer servers and dnssec-verify/ldns-verify-zone come from the systest image.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

EXTRA=()
if [[ "${SYSTEM_TESTS_RELEASE:-1}" == "1" ]]; then
  EXTRA+=(+release)
fi
if [[ "${SYSTEM_TESTS_BUILD_INSIDE:-0}" == "1" ]]; then
  EXTRA+=(+build-inside)
fi
if [[ "${SYSTEM_TESTS_NOBUILD:-0}" == "1" ]]; then
  EXTRA+=(+nobuild)
fi

# Optional: SYSTEM_TESTS_JOB=offline-sign-verify to run a single act job.
ACT_ARGS=()
if [[ -n "${SYSTEM_TESTS_JOB:-}" ]]; then
  ACT_ARGS+=(--job "$SYSTEM_TESTS_JOB")
fi
# shellcheck disable=SC2206
ACT_ARGS+=(${SYSTEM_TESTS_ACT_ARGS:-})

echo "==> act-wrapper ${EXTRA[*]:-} ${ACT_ARGS[*]:-}"
exec "$ROOT/act-wrapper" "${EXTRA[@]+"${EXTRA[@]}"}" "${ACT_ARGS[@]+"${ACT_ARGS[@]}"}"
