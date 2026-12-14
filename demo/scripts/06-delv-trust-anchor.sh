#!/usr/bin/env bash
# Validate via the recursive BIND (static-ds trust-anchor → AD bit).
set -euo pipefail
source "$(dirname "$0")/lib.sh"

header "Trust-anchor file on host"
sed -n '1,8p' "$DEMO_ROOT/config/validator/trust-anchors/example.com.keys"

header "dig @validator www.example.com +dnssec (expect AD)"
dig_out="$(dig_at_notsig validator www.example.com A +dnssec +noall +answer +comments)"
echo "$dig_out"

header "delv @validator (island-of-trust; may still chase parents)"
tools delv @validator www.example.com A +rtrace 2>&1 | tee /tmp/delv-out.txt | tail -40 || true

if echo "$dig_out" | grep -q ' flags:.*\bad\b'; then
  echo
  echo "OK — validator set the AD bit for www.example.com (bootstrap DS matches CSK)."
  exit 0
fi

if grep -qiE 'fully validated|authentic data' /tmp/delv-out.txt; then
  echo
  echo "OK — delv reported authentic data."
  exit 0
fi

echo
echo "validation did not show AD / authentic data — check trust-anchor vs DNSKEY tag" >&2
exit 1
