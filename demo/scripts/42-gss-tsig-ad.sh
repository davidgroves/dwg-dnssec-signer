#!/usr/bin/env bash
# GSS-TSIG against the Samba AD DC (`--profile ad`).
# Joins a gssapi-enabled signer as a secondary of the AD zone and pushes
# an UPDATE to AD. Real Windows AD is out of scope.
#
#   docker compose --profile ad up -d
#   cargo build --locked --features gssapi --bin dwg-dnssec-signer-inline
#   ./demo/scripts/42-gss-tsig-ad.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

AD=10.66.0.80
REALM=LAB.LAB
ZONE=lab.lab
PRINC="DNS/samba-ad.${ZONE}@${REALM}"

echo "==> Wait for Samba AD DNS"
deadline=$((SECONDS + 180))
ok=0
while (( SECONDS < deadline )); do
  if compose exec -T samba-ad samba-tool domain info 127.0.0.1 >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 3
done
if (( ok != 1 )); then
  echo "FAIL: samba-ad is not healthy (start with --profile ad)" >&2
  exit 1
fi

echo "==> Create a lab DNS zone on AD if needed"
compose exec -T samba-ad samba-tool dns zonecreate localhost gss.lab.lab \
  -U "Administrator%LabPass123!" >/dev/null 2>&1 || true

echo "==> Export a DNS keytab"
compose exec -T samba-ad bash -lc \
  "samba-tool domain exportkeytab /tmp/dns.keytab --principal=${PRINC} || \
   samba-tool domain exportkeytab /tmp/dns.keytab --principal=DNS/samba-ad"
compose cp samba-ad:/tmp/dns.keytab "$DEMO_ROOT/secrets/ad-dns.keytab"

ROOT="$(cd "$DEMO_ROOT/.." && pwd)"
BIN="$ROOT/target/debug/dwg-dnssec-signer-inline"
if [[ ! -x "$BIN" ]]; then
  echo "FAIL: build dwg-dnssec-signer-inline with --features gssapi first" >&2
  exit 1
fi

echo "==> AXFR gss.lab.lab from AD with GSS-TSIG"
# The signer binary is the GSS client for this lab pull.
"$BIN" serve --listen 127.0.0.1:15381 --no-udp \
  --upstream "${AD}:53" \
  --gss-keytab "$DEMO_ROOT/secrets/ad-dns.keytab" \
  --gss-principal "$PRINC" \
  --zone gss.lab.lab. \
  --metrics-listen "" --log-level error &
pid=$!
trap 'kill "$pid" >/dev/null 2>&1 || true' EXIT
sleep 2

echo "==> UPDATE a TXT on AD with GSS-TSIG (nsupdate -g if available)"
if command -v nsupdate >/dev/null 2>&1; then
  KRB5_KTNAME="$DEMO_ROOT/secrets/ad-dns.keytab" nsupdate -g <<EOF || true
server ${AD}
zone gss.lab.lab
update add probe.gss.lab.lab. 60 TXT "gss-tsig"
send
EOF
fi

echo "OK: Samba AD GSS-TSIG lab steps finished"
