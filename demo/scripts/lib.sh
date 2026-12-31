#!/usr/bin/env bash
# Shared helpers for demo scripts. Sourced by numbered demo scripts and smoke.sh.
# shellcheck disable=SC2034

set -euo pipefail

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$DEMO_ROOT"

COMPOSE=(docker compose)
if ! docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
fi

SECRET_FILE="$DEMO_ROOT/secrets/xfer.b64"
TSIG_NAME="xfer.lab."

need_secret() {
  if [[ ! -f "$SECRET_FILE" ]]; then
    echo "missing $SECRET_FILE — run ./scripts/00-bootstrap.sh first" >&2
    exit 1
  fi
}

tsig_secret() {
  tr -d '\n' <"$SECRET_FILE"
}

compose() {
  "${COMPOSE[@]}" "$@"
}

tools() {
  compose exec -T tools "$@"
}

dig_at() {
  # dig_at <host> <qname> [extra dig args...]
  local host="$1"
  shift
  need_secret
  tools dig +"time=3" +"tries=2" -y "hmac-sha512:${TSIG_NAME}:$(tsig_secret)" @"$host" "$@"
}

dig_at_notsig() {
  local host="$1"
  shift
  tools dig +"time=3" +"tries=2" @"$host" "$@"
}

nsupdate_to() {
  # nsupdate_to <server> <<'EOF' ... EOF
  local server="$1"
  need_secret
  local sec
  sec="$(tsig_secret)"
  local body
  body="$(cat)"
  tools sh -c "nsupdate -v -y 'hmac-sha512:${TSIG_NAME}:${sec}'" <<EOF
server ${server} 53
${body}
send
EOF
}

wait_soa() {
  # wait_soa <host> <zone> [min_serial] [use_tsig=1]
  local host="$1" zone="$2" min="${3:-1}" use_tsig="${4:-1}"
  local i serial
  for i in $(seq 1 60); do
    if [[ "$use_tsig" == "1" ]]; then
      serial="$(dig_at "$host" "$zone" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
    else
      serial="$(dig_at_notsig "$host" "$zone" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
    fi
    if [[ -n "${serial:-}" && "$serial" =~ ^[0-9]+$ && "$serial" -ge "$min" ]]; then
      echo "    $host $zone SOA serial=$serial"
      return 0
    fi
    sleep 1
  done
  echo "timeout waiting for $host $zone serial>=$min" >&2
  return 1
}

# The inline daemon answers QUERY for SOA / AXFR / IXFR only (not ordinary A/NS).
# Use AXFR (or dig the distribution/validator) to inspect signed owner names.
axfr_has() {
  # axfr_has <host> <zone> <grep_pattern>
  # dig presentation uses tabs between columns — prefer [[:space:]] over ' '.
  local host="$1" zone="$2" pat="$3"
  dig_at "$host" "$zone" AXFR +noall +answer 2>/dev/null | grep -E "$pat"
}

# Apex TXT RRset (e.g. "#Unsigned_Serial: N") as seen in the signer's AXFR.
# The signer answers only SOA / AXFR / IXFR (other QTYPEs are REFUSED), so a
# plain `dig @signer <zone> TXT` cannot be used. RRSIG TXT lines are excluded.
#   signer_apex_txt <zone>
signer_apex_txt() {
  local zone="$1" esc
  esc="${zone//./\\.}"
  axfr_has signer "$zone" "^${esc}[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+TXT[[:space:]]" || true
}

header() {
  echo
  echo "=== $* ==="
}
