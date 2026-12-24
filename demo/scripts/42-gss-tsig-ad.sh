#!/usr/bin/env bash
# GSS-TSIG against the Samba AD DC (default compose stack).
# Samba internal DNS accepts GSS-TSIG queries and UPDATEs. It does not
# answer AXFR, so this lab pulls SOA with GSS-TSIG and pushes a TXT UPDATE.
# Real Windows AD is out of scope.
#
#   docker compose up -d
#   cargo build --locked --features gssapi --bin dwg-dnssec-signer-inline
#   ./demo/scripts/42-gss-tsig-ad.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

AD=10.66.0.81
REALM=GSS-TSIG-SAMBA.LAB
ZONE=gss.gss-tsig-samba.lab
CLIENT_USER=dwg-gss
CLIENT_PASS='LabPass123!'
CLIENT_PRINC="${CLIENT_USER}@${REALM}"
SERVICE_PRINC="dns@samba-ad.gss-tsig-samba.lab"
LISTEN=127.0.0.1:15381

ROOT="$(cd "$DEMO_ROOT/.." && pwd)"
BIN="$ROOT/target/debug/dwg-dnssec-signer-inline"
KEYGEN="$ROOT/target/debug/dwg-dnssec-signer"
WORKDIR="$DEMO_ROOT/tmp/gss-lab"
KEYTAB="$WORKDIR/dwg-gss.keytab"
KRB5_CONF="$WORKDIR/krb5.conf"
CCACHE="$WORKDIR/krb5.ccache"
ZONEFILE="$WORKDIR/${ZONE}.zone"
KEYDIR="$WORKDIR/keys"
SIGNER_LOG="$WORKDIR/signer.log"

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
  echo "FAIL: samba-ad is not healthy (default compose stack)" >&2
  exit 1
fi

echo "==> Create a lab DNS zone on AD if needed"
compose exec -T samba-ad samba-tool dns zonecreate localhost "$ZONE" \
  -U "Administrator%LabPass123!" >/dev/null 2>&1 || true

echo "==> Create a client principal (DNS machine accounts cannot get a TGT)"
if ! compose exec -T samba-ad samba-tool user show "$CLIENT_USER" >/dev/null 2>&1; then
  compose exec -T samba-ad samba-tool user create "$CLIENT_USER" "$CLIENT_PASS"
fi
compose exec -T samba-ad bash -lc \
  "samba-tool domain exportkeytab /tmp/dwg-gss.keytab --principal=${CLIENT_PRINC}"
mkdir -p "$WORKDIR" "$KEYDIR"
compose cp samba-ad:/tmp/dwg-gss.keytab "$KEYTAB"
chmod 600 "$KEYTAB"

cat >"$KRB5_CONF" <<EOF
[libdefaults]
    default_realm = ${REALM}
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
[realms]
    ${REALM} = {
        kdc = ${AD}
        admin_server = ${AD}
    }
[domain_realm]
    .gss-tsig-samba.lab = ${REALM}
    gss-tsig-samba.lab = ${REALM}
EOF

kinit_keytab() {
  export KRB5_CONFIG="$KRB5_CONF"
  export KRB5CCNAME="FILE:${CCACHE}"
  if command -v kinit >/dev/null 2>&1 && kinit -k -t "$KEYTAB" -c "$CCACHE" "$CLIENT_PRINC" 2>/dev/null; then
    return 0
  fi
  python3 - "$KEYTAB" "$CCACHE" "$CLIENT_PRINC" <<'PY'
import sys
import krb5

keytab, ccache, principal = sys.argv[1:]
ctx = krb5.init_context()
kt = krb5.kt_resolve(ctx, ("FILE:" + keytab).encode())
opt = krb5.get_init_creds_opt_alloc(ctx)
princ = krb5.parse_name_flags(ctx, principal.encode())
creds = krb5.get_init_creds_keytab(ctx, princ, opt, kt)
name = ("FILE:" + ccache).encode()
cc = krb5.cc_resolve(ctx, name)
krb5.cc_initialize(ctx, cc, princ)
krb5.cc_store_cred(ctx, cc, creds)
PY
}

echo "==> Obtain a TGT for ${CLIENT_PRINC}"
kinit_keytab

if [[ ! -x "$BIN" ]]; then
  echo "FAIL: build dwg-dnssec-signer-inline with --features gssapi first" >&2
  exit 1
fi
if ! "$BIN" serve --help 2>&1 | grep -q -- '--gss-keytab'; then
  echo "FAIL: $BIN was not built with --features gssapi" >&2
  exit 1
fi

if [[ ! -f "$ZONEFILE" ]]; then
  cat >"$ZONEFILE" <<EOF
\$TTL 60
@ IN SOA samba-ad.gss-tsig-samba.lab. hostmaster.gss-tsig-samba.lab. 1 900 600 86400 3600
@ IN NS samba-ad.gss-tsig-samba.lab.
EOF
fi
if ! compgen -G "$KEYDIR/K${ZONE}+*" >/dev/null 2>&1; then
  if [[ ! -x "$KEYGEN" ]]; then
    echo "FAIL: build dwg-dnssec-signer first (needed for lab zone keys)" >&2
    exit 1
  fi
  "$KEYGEN" keygen --zone "${ZONE}." --algorithm ed25519 --role csk --out-dir "$KEYDIR" >/dev/null
fi

if ss -lnt | grep -q '127.0.0.1:15381'; then
  echo "FAIL: 127.0.0.1:15381 is already in use" >&2
  exit 1
fi

echo "==> Pull ${ZONE} SOA from AD with GSS-TSIG"
export KRB5_CONFIG="$KRB5_CONF"
export KRB5CCNAME="FILE:${CCACHE}"
export KRB5_KTNAME="$KEYTAB"
"$BIN" serve --listen "$LISTEN" --no-udp \
  --upstream "${AD}:53" \
  --refresh-secs 2 \
  --gss-keytab "$KEYTAB" \
  --gss-principal "$SERVICE_PRINC" \
  --zone "${ZONE}." \
  --input "$ZONEFILE" \
  --key-dir "$KEYDIR" \
  --metrics-listen "" --log-level info --log-format json \
  >"$SIGNER_LOG" 2>&1 &
pid=$!
trap 'kill "$pid" >/dev/null 2>&1 || true' EXIT

ad_serial="$(dig @"$AD" "${ZONE}." SOA +short | awk '{print $3}' | head -1)"
serial=""
for _ in $(seq 1 30); do
  if ! kill -0 "$pid" 2>/dev/null; then
    echo "FAIL: GSS signer exited" >&2
    tail -40 "$SIGNER_LOG" >&2 || true
    exit 1
  fi
  serial="$(dig @127.0.0.1 -p 15381 "${ZONE}." SOA +tcp +short 2>/dev/null | awk '{print $3}' | head -1 || true)"
  if [[ -n "${serial:-}" && "$serial" == "$ad_serial" ]]; then
    break
  fi
  sleep 1
done
if [[ -z "${serial:-}" || "$serial" != "$ad_serial" ]]; then
  echo "FAIL: GSS SOA refresh did not match AD (signer=${serial:-none} ad=${ad_serial:-none})" >&2
  tail -40 "$SIGNER_LOG" >&2 || true
  exit 1
fi
echo "    GSS SOA serial=${serial}"

MARKER="gss-$(date +%s)"
OWNER="probe-${MARKER}.${ZONE}"
echo "==> UPDATE ${OWNER} TXT with GSS-TSIG"
python3 - "$AD" "$SERVICE_PRINC" "$ZONE" "$OWNER" "$MARKER" <<'PY'
import socket, struct, sys, time, gssapi

ad, service, zone, owner, marker = sys.argv[1:]
AD = (ad, 53)

def enc_name(name):
    if name in (".", ""):
        return b"\x00"
    out = b""
    for lab in name.strip(".").split("."):
        b = lab.encode()
        out += bytes([len(b)]) + b
    return out + b"\x00"

def recvn(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf += chunk
    return buf

def dec_name(msg, off):
    labels = []
    jumped = False
    start = off
    while True:
        llen = msg[off]
        if llen == 0:
            off += 1
            break
        if llen & 0xC0 == 0xC0:
            ptr = ((llen & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                start = off + 2
            off = ptr
            jumped = True
            continue
        off += 1
        labels.append(msg[off:off + llen].decode())
        off += llen
    return (".".join(labels) + "." if labels else "."), (start if jumped else off)

def tsig_vars(key, t):
    v = enc_name(key) + struct.pack("!HI", 255, 0) + enc_name("gss-tsig.")
    v += struct.pack("!HIH", (t >> 32) & 0xFFFF, t & 0xFFFFFFFF, 300)
    v += struct.pack("!HH", 0, 0)
    return v

sock = socket.create_connection(AD, 10)
name = gssapi.Name(service, name_type=gssapi.NameType.hostbased_service)
ctx = gssapi.SecurityContext(
    name=name,
    creds=gssapi.Credentials(usage="initiate"),
    flags=[
        gssapi.RequirementFlag.mutual_authentication,
        gssapi.RequirementFlag.integrity,
    ],
    mech=gssapi.MechType.kerberos,
)
keyname = f"p{int(time.time() * 1000)}.gss.dwg."
in_tok = None
qid = 1
while True:
    out = ctx.step(in_tok)
    if out is None:
        break
    now = int(time.time())
    msg = struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 1) + enc_name(keyname) + struct.pack("!HH", 249, 1)
    rdata = (
        enc_name("gss-tsig.")
        + struct.pack("!IIHHH", now, now + 3600, 3, 0, len(out))
        + out
        + struct.pack("!HH", 0, 0)
    )
    msg += enc_name(keyname) + struct.pack("!HHIH", 249, 255, 0, len(rdata)) + rdata
    sock.sendall(struct.pack("!H", len(msg)) + msg)
    n = struct.unpack("!H", recvn(sock, 2))[0]
    resp = recvn(sock, n)
    qid += 1
    qd, an, ns, ar = struct.unpack("!HHHH", resp[4:12])
    off = 12
    for _ in range(qd):
        _, off = dec_name(resp, off)
        off += 4
    token = None
    for _ in range(an + ns + ar):
        _, off = dec_name(resp, off)
        rtype, clas, ttl, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        rdata = resp[off:off + rdlen]
        off += rdlen
        if rtype == 249:
            _, p = dec_name(rdata, 0)
            *_, err, klen = struct.unpack("!IIHHH", rdata[p:p + 14])
            p += 14
            token = rdata[p:p + klen]
    in_tok = token
    if ctx.complete and not token:
        break

txt = bytes([len(marker)]) + marker.encode()
update = struct.pack("!HHHHHH", 77, 0x2800, 1, 0, 1, 0)
update += enc_name(zone + ".") + struct.pack("!HH", 6, 1)
update += enc_name(owner + ".") + struct.pack("!HHIH", 16, 1, 60, len(txt)) + txt
now = int(time.time())
mac = ctx.get_signature(update + tsig_vars(keyname, now))
msg = bytearray(update)
msg[10:12] = struct.pack("!H", 1)
rdata = (
    enc_name("gss-tsig.")
    + struct.pack("!HIH", (now >> 32) & 0xFFFF, now & 0xFFFFFFFF, 300)
    + struct.pack("!H", len(mac))
    + mac
    + struct.pack("!HHH", 77, 0, 0)
)
signed = bytes(msg) + enc_name(keyname) + struct.pack("!HHIH", 250, 255, 0, len(rdata)) + rdata
sock.sendall(struct.pack("!H", len(signed)) + signed)
sock.settimeout(5)
n = struct.unpack("!H", recvn(sock, 2))[0]
body = recvn(sock, n)
rcode = body[3] & 15
sock.close()
if rcode != 0:
    raise SystemExit(f"GSS UPDATE rcode {rcode}")
PY

got="$(dig @"$AD" "${OWNER}." TXT +short | tr -d '"')"
if [[ "$got" != "$MARKER" ]]; then
  echo "FAIL: AD did not publish ${OWNER} TXT (got '${got}')" >&2
  exit 1
fi
echo "    AD TXT ${OWNER} = ${got}"

echo
echo "OK: Samba AD GSS-TSIG SOA refresh and UPDATE succeeded"
