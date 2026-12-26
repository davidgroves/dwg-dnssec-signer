#!/bin/bash
# Start as root so NET_ADMIN can be made ambient, then run as the lab uid.
# iproute2 drop_cap() clears file capabilities unless CAP_NET_ADMIN is
# inheritable on the calling process.
set -euo pipefail

uid="${DWG_LAB_UID:-1000}"
gid="${DWG_LAB_GID:-1000}"

if [[ "$(id -u)" -eq 0 ]]; then
  exec setpriv --reuid="$uid" --regid="$gid" --clear-groups \
    --inh-caps=+net_admin --ambient-caps=+net_admin \
    -- "$@"
fi

exec "$@"
