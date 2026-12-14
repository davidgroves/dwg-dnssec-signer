#!/usr/bin/env bash
# Run the IXFR E2E pipeline stress against the demo compose stack.
# Prereq: ixfr-stress-00-genzone.sh + compose up with ixfrstress.example loaded.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
exec python3 -B "$ROOT/scripts/ixfr_e2e_stress.py" "$@"
