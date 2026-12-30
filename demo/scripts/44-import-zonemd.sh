#!/usr/bin/env bash
# Inbound XFR SIMPLE ZONEMD verify on importzonemd.
#
# Pipeline:
#   primary (pre-signed + SIMPLE ZONEMD; BIND cannot emit ZONEMD)
#     → signer verifies RFC 8976 digest, then strip-and-resign
#     → distribution slaves the re-signed zone
#
# Shows: accept of a good digest, reject of a deliberately broken digest,
# and [daemon].ignore_bad_import_zonemd accepting the same broken transfer.
#
# Soft-skip (exit 0) when the lab is down. Exit 1 on a failed assertion.
#
#   ./demo/scripts/44-import-zonemd.sh
set -euo pipefail
# shellcheck source=live-lib.sh
source "$(dirname "$0")/live-lib.sh"

ZONE="importzonemd."
WAIT="${IMPORT_ZONEMD_WAIT:-120}"
CFG="$DEMO_ROOT/config/signer/inline.toml"
PRIMARY_ZONE="$DEMO_ROOT/zones/primary/importzonemd.zone"
TOKEN="$(tr -d '\n' <"$DEMO_ROOT/secrets/control.token")"

need_secret
command -v docker >/dev/null 2>&1 || skip "docker not on PATH"
compose ps --status running --services 2>/dev/null | grep -qx tools \
  || skip "lab tools container not running (cd demo && docker compose up -d)"

ctl() {
  compose exec -T signer \
    dwg-dnssec-signer-inline ctl --url http://127.0.0.1:9101 --token "$TOKEN" "$@"
}

soa_serial() {
  local host="$1"
  dig_at "$host" "$ZONE" SOA +short 2>/dev/null | awk '{print $3}' | head -1 || true
}

# Inline default serial_policy is increment, so signer SOA is not the
# primary serial. Apex TXT #Unsigned_Serial tracks the ingested image.
unsigned_serial() {
  dig_at signer "$ZONE" AXFR +noall +answer 2>/dev/null \
    | sed -n 's/.*#Unsigned_Serial: \([0-9][0-9]*\).*/\1/p' | head -1 || true
}

bump_primary_serial() {
  python3 - "$PRIMARY_ZONE" <<'PY'
import pathlib, re, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
def bump(match: re.Match[str]) -> str:
    return match.group(1) + str(int(match.group(2)) + 1)
new_text, n = re.subn(
    r"(SOA\s+\S+\s+\S+\s+)(\d+)",
    bump,
    text,
    count=1,
    flags=re.I | re.S,
)
if n != 1:
    sys.exit("could not bump SOA serial")
path.write_text(new_text)
PY
}

zonemd_scheme() {
  dig_at "$1" "$ZONE" ZONEMD +noall +answer 2>/dev/null \
    | awk '/[[:space:]]ZONEMD[[:space:]]/ { print $6; exit }'
}

dnskey_blob() {
  dig_at "$1" "$ZONE" AXFR +noall +answer 2>/dev/null \
    | awk '$4=="DNSKEY" { print $0 }' | sort
}

rndc_primary() {
  tools rndc -s primary "$@"
}

restore_lab() {
  if [[ -f "${CFG_BACKUP:-}" ]]; then
    cp -f -- "$CFG_BACKUP" "$CFG"
  fi
  if [[ -f "$PRIMARY_ZONE" ]]; then
    bump_primary_serial || true
  fi
  if [[ -x "$DEMO_ROOT/scripts/importzonemd-sign-primary.sh" ]]; then
    "$DEMO_ROOT/scripts/importzonemd-sign-primary.sh" >/dev/null 2>&1 || true
  fi
  rndc_primary reload importzonemd >/dev/null 2>&1 || true
  ctl reload >/dev/null 2>&1 || true
  ctl refresh "$ZONE" --force --axfr >/dev/null 2>&1 || true
}

header "Inbound SIMPLE ZONEMD on ${ZONE}"
dig_at primary "$ZONE" SOA +short >/dev/null 2>&1 \
  || skip "primary has no ${ZONE} (bootstrap / reset-primary-zones.sh + restart primary)"
dig_at signer "$ZONE" SOA +short >/dev/null 2>&1 \
  || skip "signer does not answer ${ZONE} (soft-reload signer after inline.toml update)"

mkdir -p "$DEMO_ROOT/tmp/import-zonemd"
CFG_BACKUP="$DEMO_ROOT/tmp/import-zonemd/inline.toml.bak"
cp -f -- "$CFG" "$CFG_BACKUP"
trap restore_lab EXIT

echo "==> wait for primary SIMPLE ZONEMD + DNSKEY"
prim_ok=0
for _i in $(seq 1 "$WAIT"); do
  scheme="$(zonemd_scheme primary || true)"
  keys="$(dnskey_blob primary || true)"
  if [[ "$scheme" == "1" && -n "$keys" ]]; then
    prim_ok=1
    break
  fi
  sleep 1
done
echo "    primary ZONEMD scheme=${scheme:-none}"
[[ "$prim_ok" == "1" ]] \
  || fail "primary ${ZONE} never published SIMPLE ZONEMD (scheme 1) within ${WAIT}s"

echo "==> wait for signer strip-and-resign (own DNSKEY, zone present)"
sig_ok=0
for _i in $(seq 1 "$WAIT"); do
  sig_serial="$(soa_serial signer || true)"
  sig_keys="$(dnskey_blob signer || true)"
  if [[ -n "${sig_serial:-}" && "$sig_serial" =~ ^[0-9]+$ && -n "$sig_keys" ]] \
     && dig_at signer "$ZONE" AXFR +noall +answer 2>/dev/null | grep -q 'www\.importzonemd\.'; then
    sig_ok=1
    break
  fi
  sleep 1
done
[[ "$sig_ok" == "1" ]] || fail "signer never strip-and-resigned ${ZONE} within ${WAIT}s"
prim_keys="$(dnskey_blob primary)"
if [[ "$prim_keys" == "$sig_keys" ]]; then
  fail "signer DNSKEY matches primary; expected strip-and-resign with lab keys"
fi
good_unsigned="$(unsigned_serial)"
prim_serial="$(soa_serial primary)"
[[ -n "${good_unsigned:-}" && "$good_unsigned" == "$prim_serial" ]] \
  || fail "signer #Unsigned_Serial=${good_unsigned:-none} does not match primary serial ${prim_serial:-none}"
echo "    accept: good digest; signer serial=$sig_serial unsigned=$good_unsigned (re-signed)"

echo "==> publish a deliberately broken ZONEMD digest on primary"
# Bump SOA, re-sign so ZONEMD serial matches, then flip only the digest.
bump_primary_serial
echo "    bumped SOA serial before re-sign"
"$DEMO_ROOT/scripts/importzonemd-sign-primary.sh" >/dev/null 2>&1
python3 - "$PRIMARY_ZONE" <<'PY'
import pathlib, re, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
# Flip the last hex nibble of the first ZONEMD digest. Leave serial/scheme/alg.
m = re.search(r"(ZONEMD\s+\d+\s+\d+\s+\d+\s+)([0-9A-Fa-f\s]+)", text)
if not m:
    sys.exit("no ZONEMD RR in primary zone file")
digest = re.sub(r"\s+", "", m.group(2))
if len(digest) < 2:
    sys.exit("ZONEMD digest too short")
last = digest[-1]
flipped = "0" if last.lower() != "0" else "1"
new_digest = digest[:-1] + flipped
hex_iter = iter(new_digest)
def repl_hex(chunk: str) -> str:
    out = []
    for ch in chunk:
        if ch in "0123456789abcdefABCDEF":
            out.append(next(hex_iter))
        else:
            out.append(ch)
    return "".join(out)
path.write_text(text[: m.start(2)] + repl_hex(m.group(2)) + text[m.end(2) :])
print("    corrupted ZONEMD digest")
PY
rndc_primary reload importzonemd
sleep 1
bad_serial="$(soa_serial primary)"
echo "    primary serial after break: $bad_serial"
scheme_bad="$(zonemd_scheme primary || true)"
[[ "$scheme_bad" == "1" ]] || fail "primary dropped ZONEMD after reload"

before_reject="$(unsigned_serial)"
echo "==> force signer AXFR; expect reject (#Unsigned_Serial stays $before_reject)"
reject_since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
ctl refresh "$ZONE" --force --axfr >/dev/null 2>&1 || true
rejected=0
for _i in $(seq 1 30); do
  now="$(unsigned_serial || true)"
  if [[ "$now" == "$before_reject" ]]; then
    rejected=1
  else
    rejected=0
    break
  fi
  sleep 1
done
logs="$(compose logs --no-color --since "$reject_since" signer 2>/dev/null || true)"
# Avoid grep -q in a pipefail pipeline: a match can SIGPIPE the upstream grep.
mismatch_logs="$(grep -F 'importzonemd' <<<"$logs" | grep -F 'inbound ZONEMD digest mismatch' || true)"
[[ -n "$mismatch_logs" ]] \
  || fail "signer logs did not report inbound ZONEMD digest mismatch"
echo "    signer logs report inbound ZONEMD digest mismatch"
[[ "$rejected" == "1" ]] \
  || fail "signer accepted broken ZONEMD (#Unsigned_Serial $(unsigned_serial); expected $before_reject)"
echo "    reject: broken digest; signer #Unsigned_Serial stayed $before_reject"

echo "==> enable ignore_bad_import_zonemd and reload"
python3 - "$CFG" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
if "ignore_bad_import_zonemd" in text:
    text = text.replace("ignore_bad_import_zonemd = false", "ignore_bad_import_zonemd = true")
    if "ignore_bad_import_zonemd = true" not in text:
        sys.exit("could not flip ignore_bad_import_zonemd")
else:
    needle = 'control_token_file = "/secrets/control.token"\n'
    if needle not in text:
        sys.exit("control_token_file missing from inline.toml")
    text = text.replace(
        needle,
        needle + "ignore_bad_import_zonemd = true\n",
        1,
    )
path.write_text(text)
print("    set [daemon].ignore_bad_import_zonemd = true")
PY
ctl reload
ctl refresh "$ZONE" --force --axfr >/dev/null 2>&1 || true
ignored=0
for _i in $(seq 1 "$WAIT"); do
  now="$(unsigned_serial || true)"
  if [[ -n "${now:-}" && "$now" == "$bad_serial" ]]; then
    ignored=1
    break
  fi
  sleep 1
done
[[ "$ignored" == "1" ]] \
  || fail "ignore_bad_import_zonemd did not accept broken digest (#Unsigned_Serial $(unsigned_serial), primary $bad_serial)"
echo "    ignore: signer accepted unsigned serial $(unsigned_serial)"

echo "==> restore good primary digest and default reject policy"
trap - EXIT
restore_lab
sleep 2
good_ok=0
for _i in $(seq 1 "$WAIT"); do
  scheme="$(zonemd_scheme primary || true)"
  ps="$(soa_serial primary || true)"
  us="$(unsigned_serial || true)"
  if [[ "$scheme" == "1" && -n "${ps:-}" && "$us" == "$ps" ]]; then
    good_ok=1
    break
  fi
  sleep 1
done
[[ "$good_ok" == "1" ]] || fail "lab did not recover a good ${ZONE} ZONEMD after restore"

echo "OK — ${ZONE}: accepted good SIMPLE ZONEMD, rejected a broken digest, ignore path accepted"
