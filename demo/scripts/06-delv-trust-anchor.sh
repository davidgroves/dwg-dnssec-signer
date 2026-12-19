#!/usr/bin/env bash
# Validate via the recursive BIND (lab root TA → signed fake-root → demo.).
set -euo pipefail
source "$(dirname "$0")/lib.sh"

header "Root trust-anchor file on host"
sed -n '1,8p' "$DEMO_ROOT/config/validator/trust-anchors/root.keys"

header "dig @fake-root . DNSKEY (expect alg 8 KSK+ZSK)"
dnskey_out="$(dig_at_notsig fake-root . DNSKEY +dnssec +noall +answer)"
echo "$dnskey_out"
echo "$dnskey_out" | grep -Eq 'DNSKEY[[:space:]]+257[[:space:]]+3[[:space:]]+8' \
  || { echo "fake-root is not publishing an alg 8 KSK" >&2; exit 1; }

header "dig @validator www.demo +dnssec (expect AD)"
dig_out="$(dig_at_notsig validator www.demo A +dnssec +noall +answer +comments)"
echo "$dig_out"

header "delv @validator (chain from lab root TA)"
delv_rc=0
tools delv -a /trust/root.keys @validator www.demo A +rtrace 2>&1 | tee /tmp/delv-out.txt | tail -40 || delv_rc=$?

ad_ok=0
delv_ok=0
echo "$dig_out" | grep -q ' flags:.*\bad\b' && ad_ok=1
grep -qiE 'fully validated|authentic data' /tmp/delv-out.txt && delv_ok=1

if [[ "$ad_ok" -eq 1 && "$delv_ok" -eq 1 ]]; then
  echo
  echo "OK — validator AD and delv fully validated www.demo (root TA → fake-root → demo)."
  exit 0
fi

echo
echo "validation did not show AD / fully validated — check root TA, fake-root signatures, and demo DS" >&2
echo "    AD=$ad_ok delv_ok=$delv_ok delv_rc=$delv_rc" >&2
exit 1
