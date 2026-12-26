#!/usr/bin/env bash
# Start/stop in-container peer servers (BIND primary, Knot secondary, NSD secondary).
# Usage: manage_peers.sh setup-bind-primary|start-bind-primary|stop-bind-primary|...
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

ensure_workdir
PEER_DIR="${DWG_PEER_DIR:-$DWG_WORKDIR/peers}"
mkdir -p "$PEER_DIR"

setup_bind_primary() {
  local zonefile="${1:-}"
  local apex="${2:-example.test.}"
  [[ -n "$zonefile" && -f "$zonefile" ]] || die "setup-bind-primary needs zonefile"
  require_cmd named
  local dir="$PEER_DIR/bind-primary"
  mkdir -p "$dir/zones"
  cp "$zonefile" "$dir/zones/zone.db"
  apex="${apex%.}."
  cat > "$dir/named.conf" <<EOF
options {
  directory "$dir";
  listen-on port ${DWG_BIND_PRIMARY_PORT} { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  allow-transfer { 127.0.0.0/8; };
  allow-update { 127.0.0.0/8; };
  dnssec-validation no;
  pid-file "$dir/named.pid";
  session-keyfile "$dir/session.key";
};
zone "$apex" {
  type primary;
  file "$dir/zones/zone.db";
  allow-update { 127.0.0.0/8; };
};
EOF
  log "BIND primary config at $dir (port $DWG_BIND_PRIMARY_PORT)"
}

start_bind_primary() {
  require_cmd named
  local dir="$PEER_DIR/bind-primary"
  [[ -f "$dir/named.conf" ]] || die "run setup-bind-primary first"
  if [[ -f "$dir/named.pid" ]] && kill -0 "$(cat "$dir/named.pid")" 2>/dev/null; then
    log "BIND primary already running"
    return 0
  fi
  named -c "$dir/named.conf" -g >>"$DWG_LOGDIR/bind-primary.log" 2>&1 &
  echo $! > "$dir/named.pid"
  wait_tcp 127.0.0.1 "$DWG_BIND_PRIMARY_PORT" 30
  log "BIND primary up on :$DWG_BIND_PRIMARY_PORT"
}

stop_bind_primary() {
  local dir="$PEER_DIR/bind-primary"
  if [[ -f "$dir/named.pid" ]]; then
    kill -TERM "$(cat "$dir/named.pid")" 2>/dev/null || true
    rm -f "$dir/named.pid"
  fi
  pkill -f "named -c $dir/named.conf" 2>/dev/null || true
}

setup_knot_secondary() {
  local apex="${1:-example.test.}"
  local primary_addr="${2:-127.0.0.1@${DWG_BIND_PRIMARY_PORT}}"
  require_cmd knotd
  apex="${apex%.}."
  local dir="$PEER_DIR/knot-secondary"
  mkdir -p "$dir/journals" "$dir/timers" "$dir/keys"
  # AF_UNIX sun_path is ~108 bytes; long DWG_WORKDIR paths break knot.sock.
  local rundir="/tmp/dwg-knot-${DWG_KNOT_SECONDARY_PORT}"
  rm -rf "$rundir"
  mkdir -p "$rundir"
  # Knot 3.x resolves remote/acl ids at parse time — declare them before zone.
  cat > "$dir/knot.conf" <<EOF
server:
  listen: 127.0.0.1@${DWG_KNOT_SECONDARY_PORT}
  rundir: "$rundir"
  # Keep the container uid; jobs run as dwg.

log:
  - target: "$DWG_LOGDIR/knot-secondary.log"
    any: info

database:
  storage: "$dir"
  journal-db: "$dir/journals"
  timer-db: "$dir/timers"
  kasp-db: "$dir/keys"

remote:
  - id: master1
    address: $primary_addr

acl:
  - id: acl_xfer
    address: 127.0.0.0/8
    action: [transfer, notify]

zone:
  - domain: $apex
    master: master1
    acl: [acl_xfer]
    zonefile-sync: -1
    zonefile-load: none
    journal-content: all
EOF
  log "Knot secondary config at $dir (port $DWG_KNOT_SECONDARY_PORT)"
}

start_knot_secondary() {
  require_cmd knotd
  local dir="$PEER_DIR/knot-secondary"
  [[ -f "$dir/knot.conf" ]] || die "run setup-knot-secondary first"
  if [[ -f "$dir/knot.pid" ]] && kill -0 "$(cat "$dir/knot.pid")" 2>/dev/null; then
    log "Knot secondary already running"
    return 0
  fi
  knotd -c "$dir/knot.conf" >>"$DWG_LOGDIR/knot-secondary.stdout" 2>&1 &
  echo $! > "$dir/knot.pid"
  wait_tcp 127.0.0.1 "$DWG_KNOT_SECONDARY_PORT" 30
  log "Knot secondary up on :$DWG_KNOT_SECONDARY_PORT"
}

stop_knot_secondary() {
  local dir="$PEER_DIR/knot-secondary"
  if [[ -f "$dir/knot.pid" ]]; then
    kill -TERM "$(cat "$dir/knot.pid")" 2>/dev/null || true
    rm -f "$dir/knot.pid"
  fi
  # Prefer knotc stop when available
  if [[ -f "$dir/knot.conf" ]] && command -v knotc >/dev/null; then
    knotc -c "$dir/knot.conf" stop 2>/dev/null || true
  fi
}

setup_nsd_secondary() {
  local apex="${1:-example.test.}"
  local primary_host="${2:-127.0.0.1}"
  local primary_port="${3:-$DWG_INLINE_PORT}"
  require_cmd nsd
  apex="${apex%.}."
  local dir="$PEER_DIR/nsd-secondary"
  mkdir -p "$dir/zones" "$dir/xfrd"
  cat > "$dir/nsd.conf" <<EOF
server:
  ip-address: 127.0.0.1@${DWG_NSD_SECONDARY_PORT}
  do-ip6: no
  zonesdir: "$dir/zones"
  database: ""
  pidfile: "$dir/nsd.pid"
  xfrdfile: "$dir/xfrd/xfrd.state"
  logfile: "$DWG_LOGDIR/nsd-secondary.log"
  username: ""

remote-control:
  control-enable: no

pattern:
  name: "secondary"
  allow-notify: 127.0.0.0/8 NOKEY
  # NSD 4.15 wants addr@port (space-separated port is parsed as a key name).
  request-xfr: AXFR $primary_host@$primary_port NOKEY
  provide-xfr: 127.0.0.0/8 NOKEY

zone:
  name: "$apex"
  zonefile: "$apex.zone"
  include-pattern: "secondary"
EOF
  log "NSD secondary config at $dir (port $DWG_NSD_SECONDARY_PORT)"
}

start_nsd_secondary() {
  require_cmd nsd
  local dir="$PEER_DIR/nsd-secondary"
  [[ -f "$dir/nsd.conf" ]] || die "run setup-nsd-secondary first"
  nsd -c "$dir/nsd.conf" -d >>"$DWG_LOGDIR/nsd-secondary.stdout" 2>&1 &
  echo $! > "$dir/nsd.pid.bg"
  wait_tcp 127.0.0.1 "$DWG_NSD_SECONDARY_PORT" 30
  log "NSD secondary up on :$DWG_NSD_SECONDARY_PORT"
}

stop_nsd_secondary() {
  local dir="$PEER_DIR/nsd-secondary"
  if [[ -f "$dir/nsd.pid" ]]; then
    kill -TERM "$(cat "$dir/nsd.pid")" 2>/dev/null || true
  fi
  if [[ -f "$dir/nsd.pid.bg" ]]; then
    kill -TERM "$(cat "$dir/nsd.pid.bg")" 2>/dev/null || true
  fi
  rm -f "$dir/nsd.pid" "$dir/nsd.pid.bg"
}

stop_all() {
  stop_bind_primary || true
  stop_knot_secondary || true
  stop_nsd_secondary || true
}

cmd="${1:-}"
shift || true
case "$cmd" in
  setup-bind-primary) setup_bind_primary "$@" ;;
  start-bind-primary) start_bind_primary "$@" ;;
  stop-bind-primary) stop_bind_primary "$@" ;;
  setup-knot-secondary) setup_knot_secondary "$@" ;;
  start-knot-secondary) start_knot_secondary "$@" ;;
  stop-knot-secondary) stop_knot_secondary "$@" ;;
  setup-nsd-secondary) setup_nsd_secondary "$@" ;;
  start-nsd-secondary) start_nsd_secondary "$@" ;;
  stop-nsd-secondary) stop_nsd_secondary "$@" ;;
  stop-all) stop_all ;;
  *)
    cat <<EOF >&2
Usage: $0 <command> [args]
  setup-bind-primary <zonefile> [apex]
  start-bind-primary | stop-bind-primary
  setup-knot-secondary [apex] [primary_addr]
  start-knot-secondary | stop-knot-secondary
  setup-nsd-secondary [apex] [primary_host] [primary_port]
  start-nsd-secondary | stop-nsd-secondary
  stop-all
EOF
    exit 1
    ;;
esac
