#!/usr/bin/env bash
# Lab DNSViz web UI: form is up, live analysis of www.demo returns notices + graph.
# Not part of default smoke.sh.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

PORT="${DNSVIZ_PORT:-19170}"
BASE="http://127.0.0.1:${PORT}"

header "DNSViz UI on ${BASE}"
curl -fsS "${BASE}/healthz" | grep -qx ok
home="$(curl -fsS "${BASE}/")"
echo "$home" | grep -q 'Lab DNSViz'
echo "$home" | grep -q 'name="zone"'
echo "$home" | grep -q '>Custom<'
echo "$home" | grep -q '>demo<'
echo "$home" | grep -q '>child.fastroll<'
echo "$home" | grep -q '>ddnslab<'
echo "$home" | grep -q 'name="name"'

header "Analyze www.demo (lab fake-root + bootstrap KSK)"
html="$(curl -fsS --max-time 120 "${BASE}/analyze?name=www.demo")"
echo "$html" | grep -q 'www.demo'
echo "$html" | grep -q '/static/dnsviz/'
echo "$html" | grep -q 'Notices'
echo "$html" | grep -q 'DNSKEY legend'
echo "$html" | grep -q 'auth_graph'
if echo "$html" | grep -q 'file://'; then
  echo "graph HTML still contains file:// asset URLs" >&2
  exit 1
fi

echo
echo "OK — DNSViz UI analyzed www.demo. Open ${BASE}/"
