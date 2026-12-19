#!/bin/bash
# Substitute lab TSIG into nsd.conf and run mtl-mode-nsd as a signer secondary.
set -euo pipefail

if [[ ! -f /secrets/xfer.b64 ]]; then
  echo "missing /secrets/xfer.b64" >&2
  exit 1
fi
SECRET="$(tr -d '\n' </secrets/xfer.b64)"
mkdir -p /var/nsd/data/zones /tmp
sed "s|__TSIG_SECRET__|${SECRET}|" /config/nsd.conf.in >/tmp/nsd.conf
chown -R nsd:nsd /var/nsd /tmp/nsd.conf
chmod 644 /tmp/nsd.conf
exec /usr/local/sbin/nsd -d -c /tmp/nsd.conf
