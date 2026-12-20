#!/usr/bin/env bash
# Clear BIND-distribution AXFR impairment.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"
# shellcheck source=slow-xfr-lib.sh
source "$(dirname "$0")/slow-xfr-lib.sh"

header "Clear impairment"
slow_xfr_apply off
echo
echo "OK — distribution AXFR path is unshaped."
