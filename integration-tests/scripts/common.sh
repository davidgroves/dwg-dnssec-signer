#!/usr/bin/env bash
# Shared helpers for container system tests. Source from other scripts.
# All peer / verify tools are expected inside the systest image — never soft-skip.

set -euo pipefail

# Max owners for independent dnssec-verify / ldns-verify-zone (not .com-scale).
DWG_SYSTEST_MAX_OWNERS="${DWG_SYSTEST_MAX_OWNERS:-5000}"

# Default ports inside the act container (127.0.0.1).
DWG_INLINE_PORT="${DWG_INLINE_PORT:-5353}"
DWG_BIND_PRIMARY_PORT="${DWG_BIND_PRIMARY_PORT:-1053}"
DWG_KNOT_SECONDARY_PORT="${DWG_KNOT_SECONDARY_PORT:-1054}"
DWG_NSD_SECONDARY_PORT="${DWG_NSD_SECONDARY_PORT:-1055}"
DWG_CONTROL_PORT="${DWG_CONTROL_PORT:-9101}"

DWG_WORKDIR="${DWG_WORKDIR:-${GITHUB_WORKSPACE:-$PWD}/work}"
DWG_LOGDIR="${DWG_LOGDIR:-$DWG_WORKDIR/logs}"

log() { echo "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required command '$1' (must be in systest image)"
}

require_systest_tools() {
  require_cmd dnssec-verify
  require_cmd named-checkzone
  require_cmd ldns-verify-zone
  require_cmd dig
  require_cmd dwg-dnssec-signer
  require_cmd dwg-dnssec-signer-inline
  require_cmd python3
}

ensure_workdir() {
  mkdir -p "$DWG_WORKDIR" "$DWG_LOGDIR"
}

# Count distinct owner names in a presentation zonefile (rough; good enough for size guard).
count_owners() {
  local zonefile="$1"
  awk '
    BEGIN { n=0 }
    /^[ \t]*;/ { next }
    /^[ \t]*$/ { next }
    /^\$/ { next }
    /^[^ \t]/ {
      o=$1
      if (!(o in seen)) { seen[o]=1; n++ }
    }
    END { print n+0 }
  ' "$zonefile"
}

assert_small_zone() {
  local zonefile="$1"
  local owners
  owners="$(count_owners "$zonefile")"
  if [[ "$owners" -gt "$DWG_SYSTEST_MAX_OWNERS" ]]; then
    die "zone $zonefile has $owners owners > DWG_SYSTEST_MAX_OWNERS=$DWG_SYSTEST_MAX_OWNERS (independent verify is small-zone only)"
  fi
  log "zone size ok: $owners owners (<= $DWG_SYSTEST_MAX_OWNERS)"
}

wait_tcp() {
  local host="$1" port="$2" timeout_s="${3:-30}"
  local i=0
  while (( i < timeout_s )); do
    if (echo >/dev/tcp/"$host"/"$port") >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  die "timeout waiting for $host:$port"
}

# dig_at ADDR ZONE [extra dig args...] — ADDR is host, host:port, or @host.
dig_at() {
  local addr="$1" zone="$2"
  shift 2
  local host port
  addr="${addr#@}"
  if [[ "$addr" == \[*\]:* ]]; then
    # [ipv6]:port — not used in systest defaults
    die "IPv6 dig_at not implemented: $addr"
  elif [[ "$addr" == *:* && "$addr" != *:*:* ]]; then
    host="${addr%:*}"
    port="${addr##*:}"
    dig +tcp @"$host" -p "$port" "$zone" "$@"
  else
    dig +tcp @"$addr" "$zone" "$@"
  fi
}

wait_soa() {
  local addr="$1" zone="$2" timeout_s="${3:-60}"
  local i=0
  while (( i < timeout_s )); do
    if dig_at "$addr" "$zone" +time=1 +tries=1 SOA +short 2>/dev/null | grep -q .; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  die "timeout waiting for SOA $zone @$addr"
}

soa_serial() {
  local addr="$1" zone="$2"
  dig_at "$addr" "$zone" +short SOA | awk '{print $3; exit}'
}
