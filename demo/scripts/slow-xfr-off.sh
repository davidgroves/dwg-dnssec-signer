#!/usr/bin/env bash
# Clear BIND AXFR impairment on every dedicated demo hop.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "$0")/lib.sh"
# shellcheck source=slow-xfr-lib.sh
source "$(dirname "$0")/slow-xfr-lib.sh"

slow_xfr_stop_all_compose_loops

clear_hop() {
  local zone="$1" sidecar="$2"
  SLOW_XFR_ZONE="$zone"
  SLOW_XFR_SIDECAR="$sidecar"
  header "Clear impairment on $sidecar"
  slow_xfr_apply off
}

clear_hop slow distribution-slow-impair
clear_hop lossy distribution-lossy-impair
clear_hop highlatency distribution-highlatency-impair
clear_hop jittery distribution-jittery-impair
echo
echo "OK — impaired AXFR hops are unshaped."
